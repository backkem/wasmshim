//! A call, a reply or a one-way call (`binder_transaction`), and what ends one: its buffer
//! freed, its sender told it failed.
//!
//! The data is copied from the sender into a buffer of the receiver's area, and each object
//! the offsets name is translated on the way: an object of the sender's own becomes a handle
//! of the receiver's (a node made for it if it had none), a handle becomes the receiver's
//! handle on the same node (or the object itself, if the receiver owns it), and a descriptor
//! is taken from the sender, to be installed in the receiver when it reads the call. A
//! failure undoes what was translated and tells the sender in one of the `BR_*` errors, with
//! the reason in its extended error.

use wasmshim_linux_abi::Errno;

use crate::alloc::align8;
use crate::uapi::{
    FLAT_BINDER_OBJECT_SIZE, FlatObject, TransactionData, br, object, object_size, tf,
};
use crate::{Area, Binder, Env, Queue, Txn, Work};

/// A failure: the `BR_*` error and the reason (`return_error_param`).
#[derive(Clone, Copy, Debug)]
struct Fail(u32, Errno);

/// How far a failed call got: what must be undone.
enum Undo {
    /// Nothing was allocated; the node's count taken for the call is dropped.
    Before,
    /// A buffer at this offset of the receiver's area, its objects translated up to the offset
    /// of the offsets array reached.
    Buffer { buf: u64, translated_to: u64 },
}

impl<F, A: Area> Binder<F, A> {
    /// `binder_transaction`: thread `th` of `proc` sends `tr`.
    pub(crate) fn transaction<E: Env<File = F>>(
        &mut self,
        proc: u64,
        th: u64,
        tr: &TransactionData,
        reply: bool,
        extra: u64,
        env: &mut E,
    ) {
        let t = self.new_id();
        let mut in_reply_to = None;
        let mut target_node = None;
        let r = self.transaction_inner(
            proc,
            th,
            tr,
            reply,
            extra,
            env,
            t,
            &mut in_reply_to,
            &mut target_node,
        );
        let Err((Fail(error, param), undo)) = r else {
            return;
        };
        match undo {
            Undo::Before => {
                if let Some(n) = target_node {
                    self.dec_node(n, true, false);
                }
            }
            Undo::Buffer { buf, translated_to } => {
                if let Some(tx) = self.txns.remove(&t) {
                    for (f, _) in tx.fd_fixups {
                        self.dropped.push(f);
                    }
                    let target_proc = tx.buffer_proc;
                    self.buffer_release(target_proc, buf, Some(translated_to));
                    if let Some(a) = self
                        .procs
                        .get_mut(&target_proc)
                        .and_then(|p| p.alloc.as_mut())
                    {
                        if let Some(b) = a.buffers.get_mut(&buf) {
                            b.txn = None;
                        }
                        a.free_buf(buf);
                    }
                }
            }
        }
        self.txns.remove(&t);
        let ee = (t as u32, error, -i32::from(param.0));
        let Some(thread) = self.threads.get_mut(&th) else {
            return;
        };
        if let Some(irt) = in_reply_to {
            thread.return_error = br::TRANSACTION_COMPLETE;
            self.enqueue(Queue::Thread(th), Work::Error { reply: false }, true);
            if let Some(from) = self.txns.get(&irt).and_then(|x| x.from)
                && let Some(ft) = self.threads.get_mut(&from)
                && ft.ee.1 == br::OK
            {
                ft.ee = ee;
            }
            self.send_failed_reply(irt, error);
        } else {
            thread.ee = ee;
            thread.return_error = error;
            self.enqueue(Queue::Thread(th), Work::Error { reply: false }, true);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn transaction_inner<E: Env<File = F>>(
        &mut self,
        proc: u64,
        th: u64,
        tr: &TransactionData,
        reply: bool,
        extra: u64,
        env: &mut E,
        t: u64,
        in_reply_to: &mut Option<u64>,
        target_node: &mut Option<u64>,
    ) -> Result<(), (Fail, Undo)> {
        let before = |e: u32, p: Errno| (Fail(e, p), Undo::Before);
        let oneway = !reply && tr.flags & tf::ONE_WAY != 0;
        let target_proc;
        let mut target_thread = None;
        if reply {
            let irt = self
                .threads
                .get(&th)
                .and_then(|t| t.stack)
                .ok_or(before(br::FAILED_REPLY, Errno::EPROTO))?;
            let x = self
                .txns
                .get(&irt)
                .ok_or(before(br::FAILED_REPLY, Errno::EPROTO))?;
            if x.to_thread != Some(th) {
                return Err(before(br::FAILED_REPLY, Errno::EPROTO));
            }
            let (to_parent, from) = (x.to_parent, x.from);
            if let Some(thread) = self.threads.get_mut(&th) {
                thread.stack = to_parent;
            }
            *in_reply_to = Some(irt);
            let tt = from
                .filter(|f| self.threads.contains_key(f))
                .ok_or(before(br::DEAD_REPLY, Errno::EINVAL))?;
            if self.threads.get(&tt).and_then(|t| t.stack) != Some(irt) {
                *in_reply_to = None;
                return Err(before(br::FAILED_REPLY, Errno::EPROTO));
            }
            target_thread = Some(tt);
            target_proc = self
                .threads
                .get(&tt)
                .map(|t| t.proc)
                .ok_or(before(br::DEAD_REPLY, Errno::EINVAL))?;
        } else {
            let handle = tr.handle();
            let node = if handle != 0 {
                self.get_ref(proc, handle, true)
                    .map(|r| r.node)
                    .ok_or(before(br::FAILED_REPLY, Errno::EINVAL))?
            } else {
                let ctx = self.procs.get(&proc).map(|p| p.ctx);
                ctx.and_then(|c| self.contexts.get(&c))
                    .and_then(|c| c.mgr)
                    .ok_or(before(br::DEAD_REPLY, Errno::EINVAL))?
            };
            // `binder_get_node_refs_for_txn`: a count for the call while it lives.
            let owner = self.nodes.get(&node).and_then(|n| n.proc);
            let Some(owner) = owner else {
                return Err(before(br::DEAD_REPLY, Errno::EINVAL));
            };
            let _ = self.inc_node(node, true, false, None);
            *target_node = Some(node);
            let pid = |p: u64| self.procs.get(&p).map(|p| p.pid);
            if handle == 0 && pid(owner) == pid(proc) {
                return Err(before(br::FAILED_REPLY, Errno::EINVAL));
            }
            if owner == proc {
                return Err(before(br::FAILED_REPLY, Errno::EINVAL));
            }
            target_proc = owner;
            // `security_binder_transaction`: refused as `EPERM`, whatever the module said.
            if env.may_transact(proc, target_proc).is_err() {
                return Err(before(br::FAILED_REPLY, Errno::EPERM));
            }
            let thread = self.threads.get(&th);
            let first_is_txn = thread
                .and_then(|t| t.todo.front())
                .is_some_and(|w| matches!(w, Work::Txn(_)));
            if !oneway && first_is_txn {
                return Err(before(br::FAILED_REPLY, Errno::EPROTO));
            }
            if !oneway && let Some(top) = thread.and_then(|t| t.stack) {
                if self.txns.get(&top).and_then(|x| x.to_thread) != Some(th) {
                    return Err(before(br::FAILED_REPLY, Errno::EPROTO));
                }
                // A thread of the target already waiting on this chain takes the call.
                let mut at = Some(top);
                while let Some(x) = at.and_then(|a| self.txns.get(&a)) {
                    if let Some(from) = x.from
                        && self.threads.get(&from).map(|t| t.proc) == Some(target_proc)
                    {
                        target_thread = Some(from);
                        break;
                    }
                    at = x.from_parent;
                }
            }
        }

        let (sender_euid, sender_pid) = self
            .procs
            .get(&proc)
            .map(|p| (p.euid, p.pid))
            .unwrap_or_default();
        let secctx = target_node
            .and_then(|n| self.nodes.get(&n))
            .is_some_and(|n| n.txn_security_ctx)
            .then(|| {
                env.security_context(proc)
                    .unwrap_or_else(|| self.security_context.clone())
            });
        let mut extra_total = extra;
        let mut secctx_room = 0;
        if let Some(s) = &secctx {
            secctx_room = align8(s.len() as u64).unwrap_or(u64::MAX);
            extra_total = extra_total
                .checked_add(secctx_room)
                .ok_or(before(br::FAILED_REPLY, Errno::EINVAL))?;
        }
        let alloc = self
            .procs
            .get_mut(&target_proc)
            .and_then(|p| p.alloc.as_mut())
            .ok_or(before(br::DEAD_REPLY, Errno::ESRCH))?;
        let buf = alloc
            .new_buf(
                tr.data_size,
                tr.offsets_size,
                extra_total,
                oneway,
                sender_pid,
            )
            .map_err(|e| before(br::FAILED_REPLY, e))?;
        let base = alloc.base;
        let undo = |e: u32, p: Errno, to: u64| {
            (
                Fail(e, p),
                Undo::Buffer {
                    buf,
                    translated_to: to,
                },
            )
        };
        let off_start = align8(tr.data_size).unwrap_or(0);
        self.txns.insert(
            t,
            Txn {
                from: (!reply && !oneway).then_some(th),
                from_parent: None,
                to_parent: None,
                to_proc: Some(target_proc),
                to_thread: target_thread,
                buffer_proc: target_proc,
                buffer: Some(buf),
                target_node: *target_node,
                code: tr.code,
                flags: tr.flags,
                sender_euid,
                need_reply: false,
                fd_fixups: Vec::new(),
                security_ctx: 0,
            },
        );
        if let Some(b) = self
            .alloc_of(target_proc)
            .and_then(|a| a.buffers.get_mut(&buf))
        {
            b.txn = Some(t);
            b.target_node = *target_node;
            b.clear_on_free = tr.flags & tf::CLEAR_BUF != 0;
        }
        if let Some(s) = &secctx {
            // At the end of the extra space: data, offsets and extra rounded up, less its room.
            let at = align8(tr.offsets_size)
                .and_then(|o| off_start.checked_add(o))
                .and_then(|o| align8(extra_total).and_then(|e| o.checked_add(e)))
                .and_then(|o| o.checked_sub(secctx_room))
                .ok_or(undo(br::FAILED_REPLY, Errno::EINVAL, off_start))?;
            if self.copy_to_buf(target_proc, buf, at, s).is_ok()
                && let Some(x) = self.txns.get_mut(&t)
            {
                x.security_ctx = base.saturating_add(buf).saturating_add(at);
            }
        }
        // The offsets, from the sender.
        let offsets = read_user(env, tr.offsets, tr.offsets_size).ok_or(undo(
            br::FAILED_REPLY,
            Errno::EFAULT,
            off_start,
        ))?;
        self.copy_to_buf(target_proc, buf, off_start, &offsets)
            .map_err(|_| undo(br::FAILED_REPLY, Errno::EFAULT, off_start))?;
        if !tr.offsets_size.is_multiple_of(8) {
            return Err(undo(br::FAILED_REPLY, Errno::EINVAL, off_start));
        }
        if !extra.is_multiple_of(8) {
            return Err(undo(br::FAILED_REPLY, Errno::EINVAL, off_start));
        }
        let mut off_min = 0u64;
        let mut user_offset = 0u64;
        for (i, chunk) in offsets.as_chunks::<8>().0.iter().enumerate() {
            let at = off_start + 8 * i as u64;
            let object_offset = u64::from_le_bytes(*chunk);
            // The bytes before the object.
            if object_offset != user_offset {
                let ok = object_offset > user_offset
                    && read_user(
                        env,
                        tr.buffer.wrapping_add(user_offset),
                        object_offset - user_offset,
                    )
                    .is_some_and(|d| self.copy_to_buf(target_proc, buf, user_offset, &d).is_ok());
                if !ok {
                    return Err(undo(br::FAILED_REPLY, Errno::EFAULT, at));
                }
            }
            let Some(mut fp) = get_object(env, tr.buffer, tr.data_size, object_offset) else {
                return Err(undo(br::FAILED_REPLY, Errno::EINVAL, at));
            };
            let size = object_size(fp.kind).unwrap_or(0);
            if object_offset < off_min {
                return Err(undo(br::FAILED_REPLY, Errno::EINVAL, at));
            }
            user_offset = object_offset + size;
            off_min = user_offset;
            let r = match fp.kind {
                object::BINDER | object::WEAK_BINDER => {
                    self.translate_binder(proc, th, target_proc, &mut fp, env)
                }
                object::HANDLE | object::WEAK_HANDLE => {
                    self.translate_handle(proc, target_proc, &mut fp, env)
                }
                object::FD => {
                    let allow = match *in_reply_to {
                        Some(irt) => self
                            .txns
                            .get(&irt)
                            .is_some_and(|x| x.flags & tf::ACCEPT_FDS != 0),
                        None => target_node
                            .and_then(|n| self.nodes.get(&n))
                            .is_some_and(|n| n.accept_fds),
                    };
                    if !allow {
                        Err(Errno::EPERM)
                    } else if let Some(file) = env.file(fp.handle()) {
                        // `security_binder_transfer_file`: refused as `EPERM`.
                        if env.may_transfer_file(proc, target_proc, &file).is_err() {
                            env.release(file);
                            Err(Errno::EPERM)
                        } else {
                            if let Some(x) = self.txns.get_mut(&t) {
                                x.fd_fixups.push((file, object_offset + 8));
                            }
                            fp.binder = 0;
                            Ok(())
                        }
                    } else {
                        Err(Errno::EBADF)
                    }
                }
                // Scatter-gather objects (`BINDER_TYPE_PTR`, `_FDA`) are not modelled.
                _ => Err(Errno::EINVAL),
            };
            let r = r.and_then(|()| {
                self.copy_to_buf(
                    target_proc,
                    buf,
                    object_offset,
                    &fp.bytes()[..size as usize],
                )
            });
            if let Err(e) = r {
                return Err(undo(br::FAILED_REPLY, e, at));
            }
        }
        let off_end = off_start.saturating_add(tr.offsets_size);
        // The rest of the data.
        if tr.data_size > user_offset {
            let ok = read_user(
                env,
                tr.buffer.wrapping_add(user_offset),
                tr.data_size - user_offset,
            )
            .is_some_and(|d| self.copy_to_buf(target_proc, buf, user_offset, &d).is_ok());
            if !ok {
                return Err(undo(br::FAILED_REPLY, Errno::EFAULT, off_end));
            }
        }
        let spam = self
            .alloc_of(target_proc)
            .and_then(|a| a.buffers.get(&buf))
            .is_some_and(|b| b.spam_suspect);
        let complete = Work::Complete { spam };
        if reply {
            let (Some(irt), Some(tt)) = (*in_reply_to, target_thread) else {
                return Err(undo(br::FAILED_REPLY, Errno::EPROTO, off_end));
            };
            self.enqueue(Queue::Thread(th), complete, true);
            self.pop_transaction(tt, irt);
            self.enqueue(Queue::Thread(tt), Work::Txn(t), true);
            self.free_transaction(irt);
        } else if !oneway {
            self.enqueue(Queue::Thread(th), complete, false);
            let parent = self.threads.get(&th).and_then(|x| x.stack);
            if let Some(x) = self.txns.get_mut(&t) {
                x.need_reply = true;
                x.from_parent = parent;
            }
            if let Some(thread) = self.threads.get_mut(&th) {
                thread.stack = Some(t);
            }
            if let Err(e) = self.proc_transaction(t, target_proc, target_thread) {
                self.pop_transaction(th, t);
                self.dequeue(Queue::Thread(th), complete);
                return Err(undo(e, Errno(0), off_end));
            }
        } else {
            let r = self.proc_transaction(t, target_proc, None);
            self.enqueue(Queue::Thread(th), complete, true);
            if let Err(e) = r {
                self.dequeue(Queue::Thread(th), complete);
                return Err(undo(e, Errno(0), off_end));
            }
        }
        Ok(())
    }

    /// The area of process `p`.
    pub(crate) fn alloc_of(&mut self, p: u64) -> Option<&mut crate::alloc::Alloc<A>> {
        self.procs.get_mut(&p).and_then(|p| p.alloc.as_mut())
    }

    /// Copies `data` into buffer `buf` of process `p`'s area, `off` bytes in.
    pub(crate) fn copy_to_buf(&self, p: u64, buf: u64, off: u64, data: &[u8]) -> Result<(), Errno> {
        self.procs
            .get(&p)
            .and_then(|p| p.alloc.as_ref())
            .ok_or(Errno::ESRCH)?
            .copy_to(buf, off, data)
    }

    /// `binder_translate_binder`: an object of the sender's own.
    fn translate_binder<E: Env<File = F>>(
        &mut self,
        proc: u64,
        th: u64,
        target_proc: u64,
        fp: &mut FlatObject,
        env: &mut E,
    ) -> Result<(), Errno> {
        let node = self.new_node(proc, *fp);
        if self.nodes.get(&node).is_none_or(|n| n.cookie != fp.cookie) {
            return Err(Errno::EINVAL);
        }
        // `security_binder_transfer_binder`: refused as `EPERM`.
        if env.may_transfer_binder(proc, target_proc).is_err() {
            return Err(Errno::EPERM);
        }
        let strong = fp.kind == object::BINDER;
        let desc = self.inc_ref_for_node(target_proc, node, strong, Some(th))?;
        fp.kind = if strong {
            object::HANDLE
        } else {
            object::WEAK_HANDLE
        };
        fp.binder = u64::from(desc);
        fp.cookie = 0;
        Ok(())
    }

    /// `binder_translate_handle`: a handle of the sender's.
    fn translate_handle<E: Env<File = F>>(
        &mut self,
        proc: u64,
        target_proc: u64,
        fp: &mut FlatObject,
        env: &mut E,
    ) -> Result<(), Errno> {
        let strong = fp.kind == object::HANDLE;
        let node = self
            .get_ref(proc, fp.handle(), strong)
            .map(|r| r.node)
            .ok_or(Errno::EINVAL)?;
        // `security_binder_transfer_binder`: refused as `EPERM`.
        if env.may_transfer_binder(proc, target_proc).is_err() {
            return Err(Errno::EPERM);
        }
        let (owner, ptr, cookie) = self
            .nodes
            .get(&node)
            .map(|n| (n.proc, n.ptr, n.cookie))
            .ok_or(Errno::EINVAL)?;
        if owner == Some(target_proc) {
            fp.kind = if strong {
                object::BINDER
            } else {
                object::WEAK_BINDER
            };
            fp.binder = ptr;
            fp.cookie = cookie;
            self.inc_node(node, strong, false, None)?;
        } else {
            let desc = self.inc_ref_for_node(target_proc, node, strong, None)?;
            fp.binder = u64::from(desc);
            fp.cookie = 0;
        }
        Ok(())
    }

    /// `binder_proc_transaction`: queues call `t` to `proc` (to `thread`, if one is waiting on
    /// its chain). A one-way call to a node already handling one waits on the node.
    fn proc_transaction(&mut self, t: u64, proc: u64, thread: Option<u64>) -> Result<(), u32> {
        let (node, oneway) = match self.txns.get(&t) {
            Some(x) => (x.target_node, x.flags & tf::ONE_WAY != 0),
            None => return Err(br::DEAD_REPLY),
        };
        if !self.procs.contains_key(&proc)
            || thread.is_some_and(|th| !self.threads.contains_key(&th))
        {
            return Err(br::DEAD_REPLY);
        }
        let mut pending_async = false;
        if oneway && let Some(n) = node.and_then(|n| self.nodes.get_mut(&n)) {
            if n.has_async_transaction {
                pending_async = true;
            } else {
                n.has_async_transaction = true;
            }
        }
        if let Some(th) = thread {
            self.enqueue(Queue::Thread(th), Work::Txn(t), true);
        } else if !pending_async {
            self.enqueue(Queue::Proc(proc), Work::Txn(t), true);
        } else if let Some(n) = node.and_then(|n| self.nodes.get_mut(&n)) {
            n.async_todo.push_back(t);
        }
        Ok(())
    }

    /// `binder_pop_transaction_ilocked`.
    pub(crate) fn pop_transaction(&mut self, th: u64, t: u64) {
        let parent = self.txns.get(&t).and_then(|x| x.from_parent);
        if let Some(thread) = self.threads.get_mut(&th) {
            thread.stack = parent;
        }
        if let Some(x) = self.txns.get_mut(&t) {
            x.from = None;
        }
    }

    /// `binder_free_transaction`: forgets `t`; its buffer stays (the receiver frees it).
    pub(crate) fn free_transaction(&mut self, t: u64) {
        let Some(x) = self.txns.remove(&t) else {
            return;
        };
        if x.to_proc.is_some()
            && let Some(off) = x.buffer
            && let Some(b) = self
                .alloc_of(x.buffer_proc)
                .and_then(|a| a.buffers.get_mut(&off))
            && b.txn == Some(t)
        {
            b.txn = None;
        }
        for (f, _) in x.fd_fixups {
            self.dropped.push(f);
        }
    }

    /// `binder_send_failed_reply`: the sender of call `t` (or of the first call down its chain
    /// whose sender still waits) is told `error`.
    pub(crate) fn send_failed_reply(&mut self, mut t: u64, error: u32) {
        loop {
            let Some(x) = self.txns.get(&t) else {
                return;
            };
            if let Some(from) = x.from.filter(|f| self.threads.contains_key(f)) {
                self.pop_transaction(from, t);
                if let Some(ft) = self.threads.get_mut(&from)
                    && ft.reply_error == br::OK
                {
                    ft.reply_error = error;
                    self.enqueue(Queue::Thread(from), Work::Error { reply: true }, true);
                }
                self.free_transaction(t);
                return;
            }
            let next = x.from_parent;
            self.free_transaction(t);
            match next {
                Some(n) => t = n,
                None => return,
            }
        }
    }

    /// `binder_cleanup_transaction`: a call that cannot be delivered fails its sender; anything
    /// else is dropped.
    pub(crate) fn cleanup_transaction(&mut self, t: u64, error: u32) {
        let call = self
            .txns
            .get(&t)
            .is_some_and(|x| x.target_node.is_some() && x.flags & tf::ONE_WAY == 0);
        if call {
            self.send_failed_reply(t, error);
        } else {
            self.free_transaction(t);
        }
    }

    /// `binder_free_buf`: frees buffer `off` of `proc`'s area, its counts with it; a one-way
    /// call waiting on its node goes to the process.
    pub(crate) fn free_buf(&mut self, proc: u64, off: u64) {
        let Some(b) = self.alloc_of(proc).and_then(|a| a.buffers.get_mut(&off)) else {
            return;
        };
        let (txn, async_txn, target) = (b.txn.take(), b.async_txn, b.target_node);
        if let Some(x) = txn.and_then(|t| self.txns.get_mut(&t)) {
            x.buffer = None;
        }
        if async_txn && let Some(n) = target {
            let next = self.nodes.get_mut(&n).map(|n| n.async_todo.pop_front());
            match next {
                Some(Some(t)) => self.enqueue(Queue::Proc(proc), Work::Txn(t), true),
                Some(None) => {
                    if let Some(n) = self.nodes.get_mut(&n) {
                        n.has_async_transaction = false;
                    }
                }
                None => {}
            }
        }
        self.buffer_release(proc, off, None);
        if let Some(a) = self.alloc_of(proc) {
            a.free_buf(off);
        }
    }

    /// `binder_transaction_buffer_release`: drops the counts buffer `off` of `proc`'s area
    /// holds: on its node, and of the objects its offsets name up to `off_end` (all of them:
    /// `None`). Descriptors are the receiver's to close.
    pub(crate) fn buffer_release(&mut self, proc: u64, off: u64, off_end: Option<u64>) {
        let Some(a) = self.procs.get(&proc).and_then(|p| p.alloc.as_ref()) else {
            return;
        };
        let Some(b) = a.buffers.get(&off) else {
            return;
        };
        let (data_size, offsets_size, target) = (b.data_size, b.offsets_size, b.target_node);
        let off_start = align8(data_size).unwrap_or(u64::MAX);
        let off_end = off_end.unwrap_or(off_start.saturating_add(offsets_size));
        let mut objects = Vec::new();
        let mut at = off_start;
        while at < off_end {
            let mut w = [0u8; 8];
            if a.copy_from(off, at, &mut w).is_ok() {
                let object_offset = u64::from_le_bytes(w);
                let mut ob = [0u8; FLAT_BINDER_OBJECT_SIZE];
                let readable = object_offset
                    .checked_add(FLAT_BINDER_OBJECT_SIZE as u64)
                    .is_some_and(|end| end <= data_size)
                    && a.copy_from(off, object_offset, &mut ob).is_ok();
                if readable {
                    objects.push(FlatObject::parse(&ob));
                }
            }
            at = at.saturating_add(8);
        }
        if let Some(n) = target {
            self.dec_node(n, true, false);
        }
        for fp in objects {
            match fp.kind {
                object::BINDER | object::WEAK_BINDER => {
                    if let Some(&n) = self.procs.get(&proc).and_then(|p| p.nodes.get(&fp.binder)) {
                        self.dec_node(n, fp.kind == object::BINDER, false);
                    }
                }
                object::HANDLE | object::WEAK_HANDLE => {
                    let _ = self.update_ref(proc, fp.handle(), false, fp.kind == object::HANDLE);
                }
                _ => {}
            }
        }
    }
}

/// Reads `len` bytes of the caller's at `addr` (`None`: a fault, or more than a buffer holds).
fn read_user<E: Env>(env: &mut E, addr: u64, len: u64) -> Option<Vec<u8>> {
    if len > crate::alloc::MAX_AREA {
        return None;
    }
    let mut v = vec![0u8; usize::try_from(len).ok()?];
    addr.checked_add(len)?;
    env.read(addr, &mut v).ok()?;
    Some(v)
}

/// `binder_get_object` from the sender: the object at `offset` of its data, if it is a whole
/// object of a known type inside the data.
fn get_object<E: Env>(env: &mut E, buffer: u64, data_size: u64, offset: u64) -> Option<FlatObject> {
    if offset > data_size {
        return None;
    }
    let read_size = (data_size - offset).min(FLAT_BINDER_OBJECT_SIZE as u64);
    if read_size < 4 {
        return None;
    }
    let mut b = [0u8; FLAT_BINDER_OBJECT_SIZE];
    env.read(buffer.checked_add(offset)?, &mut b[..read_size as usize])
        .ok()?;
    let fp = FlatObject::parse(&b);
    let size = object_size(fp.kind)?;
    if data_size < size || offset > data_size - size {
        return None;
    }
    Some(fp)
}
