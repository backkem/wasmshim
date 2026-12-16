//! The read half of `BINDER_WRITE_READ` (`binder_thread_read`): what a thread is told.
//!
//! A read starts with `BR_NOOP` (when nothing was read before), waits for work unless there
//! is some, and then writes one return per piece of work while room is left for the largest
//! (a call with its security context): the thread's own work first, then the process's if the
//! thread is free to take it (a looper with no call on its stack). A death notice ends the
//! read, as a call may follow it. At the end the driver may ask for another looper thread
//! (`BR_SPAWN_LOOPER`, written over the read's first word).

use wasmshim_linux_abi::Errno;

use crate::alloc::align8;
use crate::uapi::{TRANSACTION_DATA_SECCTX_SIZE, TransactionData, br, looper, tf};
use crate::{Area, Binder, DeathKind, Env, Queue, Work};

/// Why a read stopped short.
pub(crate) enum Stop {
    /// It would wait.
    Block,
    /// It failed.
    Errno(Errno),
}

impl From<Errno> for Stop {
    fn from(e: Errno) -> Self {
        Stop::Errno(e)
    }
}

/// The caller's read buffer, written in order.
struct Out<'e, E> {
    env: &'e mut E,
    ptr: u64,
}

impl<E: Env> Out<'_, E> {
    fn put(&mut self, data: &[u8]) -> Result<(), Errno> {
        self.env.write(self.ptr, data).map_err(|_| Errno::EFAULT)?;
        self.ptr = self
            .ptr
            .checked_add(data.len() as u64)
            .ok_or(Errno::EFAULT)?;
        Ok(())
    }
    fn u32(&mut self, v: u32) -> Result<(), Errno> {
        self.put(&v.to_le_bytes())
    }
    fn u64(&mut self, v: u64) -> Result<(), Errno> {
        self.put(&v.to_le_bytes())
    }
}

impl<F, A: Area> Binder<F, A> {
    /// `binder_thread_read`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn thread_read<E: Env<File = F>>(
        &mut self,
        proc: u64,
        th: u64,
        buffer: u64,
        size: u64,
        consumed: &mut u64,
        nonblock: bool,
        env: &mut E,
    ) -> Result<(), Stop> {
        let end = buffer.checked_add(size).ok_or(Errno::EFAULT)?;
        let start = buffer.checked_add(*consumed).ok_or(Errno::EFAULT)?;
        let mut out = Out { env, ptr: start };
        if *consumed == 0 {
            out.u32(br::NOOP)?;
        }
        let mut retried = false;
        let proc_work = loop {
            let proc_work = self.available_for_proc_work(th);
            if !self.has_work(th, proc_work) {
                if nonblock {
                    return Err(Errno::EAGAIN.into());
                }
                if let Some(t) = self.threads.get_mut(&th) {
                    t.looper |= looper::WAITING;
                }
                if proc_work && let Some(p) = self.procs.get_mut(&proc) {
                    p.waiting.insert(th);
                }
                return Err(Stop::Block);
            }
            let has_list_work = self.threads.get(&th).is_some_and(|t| !t.todo.is_empty())
                || (proc_work && self.procs.get(&proc).is_some_and(|p| !p.todo.is_empty()));
            let need_return = self.threads.get(&th).is_some_and(|t| t.need_return);
            // Woken with nothing to read: Linux waits again (`goto retry`).
            if !has_list_work && out.ptr == buffer.wrapping_add(4) && !need_return && !retried {
                if let Some(t) = self.threads.get_mut(&th) {
                    t.process_todo = false;
                }
                retried = true;
                continue;
            }
            break proc_work;
        };
        loop {
            let q = if self.threads.get(&th).is_some_and(|t| !t.todo.is_empty()) {
                Queue::Thread(th)
            } else if proc_work && self.procs.get(&proc).is_some_and(|p| !p.todo.is_empty()) {
                Queue::Proc(proc)
            } else {
                break;
            };
            if end.saturating_sub(out.ptr) < TRANSACTION_DATA_SECCTX_SIZE as u64 + 4 {
                break;
            }
            let Some(w) = self.list(q).and_then(|l| l.pop_front()) else {
                break;
            };
            if let Some(t) = self.threads.get_mut(&th)
                && t.todo.is_empty()
            {
                t.process_todo = false;
            }
            match w {
                Work::Txn(t) => {
                    if self.deliver(proc, th, t, &mut out)? {
                        break;
                    }
                }
                Work::Error { reply } => {
                    let Some(t) = self.threads.get_mut(&th) else {
                        continue;
                    };
                    let slot = if reply {
                        &mut t.reply_error
                    } else {
                        &mut t.return_error
                    };
                    let cmd = std::mem::replace(slot, br::OK);
                    out.u32(cmd)?;
                }
                Work::Complete { spam } => {
                    let enabled = self.procs.get(&proc).is_some_and(|p| p.spam_detection);
                    out.u32(if spam && enabled {
                        br::ONEWAY_SPAM_SUSPECT
                    } else {
                        br::TRANSACTION_COMPLETE
                    })?;
                }
                Work::Node(n) => self.node_work(proc, n, &mut out)?,
                Work::Death(d) => {
                    let Some(death) = self.deaths.get_mut(&d) else {
                        continue;
                    };
                    death.queued = None;
                    let (kind, cookie) = (death.kind, death.cookie);
                    let cmd = if kind == DeathKind::Clear {
                        self.deaths.remove(&d);
                        br::CLEAR_DEATH_NOTIFICATION_DONE
                    } else {
                        self.enqueue(Queue::Delivered(proc), Work::Death(d), false);
                        br::DEAD_BINDER
                    };
                    out.u32(cmd)?;
                    out.u64(cookie)?;
                    if cmd == br::DEAD_BINDER {
                        break;
                    }
                }
            }
        }
        // `done`: another looper, if none is asked for or waiting and the pool has room.
        let Some(p) = self.procs.get(&proc) else {
            return Err(Errno::EINVAL.into());
        };
        let is_looper = self
            .threads
            .get(&th)
            .is_some_and(|t| t.looper & (looper::REGISTERED | looper::ENTERED) != 0);
        if p.requested_threads == 0
            && p.waiting.is_empty()
            && p.requested_threads_started < p.max_threads
            && is_looper
        {
            if let Some(p) = self.procs.get_mut(&proc) {
                p.requested_threads += 1;
            }
            out.env
                .write(buffer, &br::SPAWN_LOOPER.to_le_bytes())
                .map_err(|_| Errno::EFAULT)?;
        }
        *consumed = out.ptr.saturating_sub(buffer);
        Ok(())
    }

    /// A `BINDER_WORK_NODE`: tells the owner what to hold now, and frees a node no one holds.
    fn node_work<E: Env>(
        &mut self,
        proc: u64,
        node: u64,
        out: &mut Out<'_, E>,
    ) -> Result<(), Errno> {
        let Some(n) = self.nodes.get_mut(&node) else {
            return Ok(());
        };
        n.queued = None;
        let strong = n.internal_strong > 0 || n.local_strong > 0;
        let weak = !n.refs.is_empty() || n.local_weak > 0 || strong;
        let (has_strong, has_weak) = (n.has_strong_ref, n.has_weak_ref);
        if weak && !has_weak {
            n.has_weak_ref = true;
            n.pending_weak_ref = true;
            n.local_weak = n.local_weak.saturating_add(1);
        }
        if strong && !has_strong {
            n.has_strong_ref = true;
            n.pending_strong_ref = true;
            n.local_strong = n.local_strong.saturating_add(1);
        }
        if !strong && has_strong {
            n.has_strong_ref = false;
        }
        if !weak && has_weak {
            n.has_weak_ref = false;
        }
        let (ptr, cookie) = (n.ptr, n.cookie);
        if !weak && !strong {
            if let Some(p) = self.procs.get_mut(&proc)
                && p.nodes.get(&ptr) == Some(&node)
            {
                p.nodes.remove(&ptr);
            }
            self.nodes.remove(&node);
        }
        let mut put = |cmd: u32| -> Result<(), Errno> {
            out.u32(cmd)?;
            out.u64(ptr)?;
            out.u64(cookie)
        };
        if weak && !has_weak {
            put(br::INCREFS)?;
        }
        if strong && !has_strong {
            put(br::ACQUIRE)?;
        }
        if !strong && has_strong {
            put(br::RELEASE)?;
        }
        if !weak && has_weak {
            put(br::DECREFS)?;
        }
        Ok(())
    }

    /// Delivers transaction `t` to thread `th` of `proc`. `true`: it was delivered, and the read
    /// ends there.
    fn deliver<E: Env<File = F>>(
        &mut self,
        proc: u64,
        th: u64,
        t: u64,
        out: &mut Out<'_, E>,
    ) -> Result<bool, Errno> {
        let Some(x) = self.txns.get(&t) else {
            return Ok(false);
        };
        let Some(buf) = x.buffer else {
            self.cleanup_transaction(t, br::DEAD_REPLY);
            return Ok(false);
        };
        let mut trd = TransactionData::default();
        let cmd_base = match x.target_node.and_then(|n| self.nodes.get(&n)) {
            Some(n) => {
                trd.target = n.ptr;
                trd.cookie = n.cookie;
                br::TRANSACTION
            }
            None if x.target_node.is_some() => {
                trd.target = 0;
                br::TRANSACTION
            }
            None => br::REPLY,
        };
        trd.code = x.code;
        trd.flags = x.flags;
        trd.sender_euid = x.sender_euid;
        trd.sender_pid = x
            .from
            .and_then(|f| self.threads.get(&f))
            .and_then(|f| self.procs.get(&f.proc))
            .map_or(0, |p| p.pid as i32);
        let oneway = x.flags & tf::ONE_WAY != 0;
        let security_ctx = x.security_ctx;
        // Descriptors first: each is installed, or none is.
        let fixups = self
            .txns
            .get_mut(&t)
            .map(|x| std::mem::take(&mut x.fd_fixups))
            .unwrap_or_default();
        let mut installed = Vec::new();
        let mut failed = false;
        let mut files = fixups.into_iter();
        for (file, at) in files.by_ref() {
            match out.env.install(file) {
                Ok(fd) => {
                    installed.push(fd);
                    if self.copy_to_buf(proc, buf, at, &fd.to_le_bytes()).is_err() {
                        failed = true;
                        break;
                    }
                }
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if failed {
            for (f, _) in files {
                self.dropped.push(f);
            }
            for fd in installed {
                out.env.close(fd);
            }
            if let Some(b) = self.alloc_of(proc).and_then(|a| a.buffers.get_mut(&buf)) {
                b.txn = None;
            }
            if let Some(x) = self.txns.get_mut(&t) {
                x.buffer = None;
            }
            self.cleanup_transaction(t, br::FAILED_REPLY);
            self.free_buf(proc, buf);
            if cmd_base == br::REPLY {
                out.u32(br::FAILED_REPLY)?;
                return Ok(true);
            }
            return Ok(false);
        }
        let Some(a) = self.alloc_of(proc) else {
            return Ok(false);
        };
        let (base, data_size, offsets_size) = match a.buffers.get(&buf) {
            Some(b) => (a.base, b.data_size, b.offsets_size),
            None => return Ok(false),
        };
        trd.data_size = data_size;
        trd.offsets_size = offsets_size;
        trd.buffer = base.saturating_add(buf);
        trd.offsets = trd
            .buffer
            .saturating_add(align8(data_size).unwrap_or(u64::MAX));
        let (cmd, with_ctx) = if security_ctx != 0 && cmd_base == br::TRANSACTION {
            (br::TRANSACTION_SEC_CTX, true)
        } else {
            (cmd_base, false)
        };
        let written = out.u32(cmd).and_then(|()| {
            out.put(&trd.bytes())?;
            if with_ctx {
                out.u64(security_ctx)?;
            }
            Ok(())
        });
        if let Err(e) = written {
            self.cleanup_transaction(t, br::FAILED_REPLY);
            return Err(e);
        }
        if let Some(b) = self.alloc_of(proc).and_then(|a| a.buffers.get_mut(&buf)) {
            b.allow_user_free = true;
        }
        if cmd != br::REPLY && !oneway {
            let parent = self.threads.get(&th).and_then(|t| t.stack);
            if let Some(x) = self.txns.get_mut(&t) {
                x.to_parent = parent;
                x.to_thread = Some(th);
            }
            if let Some(thread) = self.threads.get_mut(&th) {
                thread.stack = Some(t);
            }
        } else {
            self.free_transaction(t);
        }
        // One transaction per read: the thread handles it before it reads again.
        Ok(true)
    }
}
