//! The driver's state as bytes, for a checkpoint, and back.
//!
//! Everything is kept: devices and context managers, processes, threads with their lists and
//! call stacks, nodes, references, death notices, calls in flight with the descriptors they
//! carry, and each area's buffers. A thread blocked in a read is not state of the driver's: it
//! runs its ioctl again after a restore, finds its commands consumed, and waits or reads.
//!
//! Files and areas are the embedder's: the bytes name them by index into the lists
//! [`Saved`] gives, and [`Binder::load`] takes them back in the same order. The encoding is
//! little-endian with counts before lists; ordered maps make it the same for the same state.
//! A version leads it: bytes of another version are refused.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::alloc::{Alloc, Buffer};
use crate::{Area, Binder, Context, Death, DeathKind, Node, Proc, Queue, Ref, Thread, Txn, Work};

/// The version of the encoding.
const VERSION: u32 = 1;

/// The driver's state, ready to be written.
pub struct Saved<'a, F, A> {
    /// The encoding.
    pub bytes: Vec<u8>,
    /// The files it names, in order.
    pub files: Vec<&'a F>,
    /// The areas it names, in order.
    pub areas: Vec<&'a A>,
}

/// Why bytes are not a driver's state.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LoadError {
    /// Another version of the encoding.
    Version(u32),
    /// They end early, or say something no state says.
    Malformed(&'static str),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Version(v) => write!(f, "binder state of version {v}, not {VERSION}"),
            Self::Malformed(what) => write!(f, "binder state malformed: {what}"),
        }
    }
}

impl std::error::Error for LoadError {}

struct W(Vec<u8>);

impl W {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn len(&mut self, n: usize) {
        self.u64(n as u64);
    }
    fn bytes(&mut self, b: &[u8]) {
        self.len(b.len());
        self.0.extend_from_slice(b);
    }
    fn opt_u64(&mut self, v: Option<u64>) {
        self.bool(v.is_some());
        self.u64(v.unwrap_or(0));
    }
    fn queue(&mut self, q: Option<Queue>) {
        match q {
            None => self.u8(0),
            Some(Queue::Proc(p)) => {
                self.u8(1);
                self.u64(p);
            }
            Some(Queue::Thread(t)) => {
                self.u8(2);
                self.u64(t);
            }
            Some(Queue::Delivered(p)) => {
                self.u8(3);
                self.u64(p);
            }
        }
    }
    fn work(&mut self, w: &Work) {
        match *w {
            Work::Txn(t) => {
                self.u8(0);
                self.u64(t);
            }
            Work::Error { reply } => {
                self.u8(1);
                self.bool(reply);
            }
            Work::Complete { spam } => {
                self.u8(2);
                self.bool(spam);
            }
            Work::Node(n) => {
                self.u8(3);
                self.u64(n);
            }
            Work::Death(d) => {
                self.u8(4);
                self.u64(d);
            }
        }
    }
    fn works<'w>(&mut self, l: impl ExactSizeIterator<Item = &'w Work>) {
        self.len(l.len());
        for w in l {
            self.work(w);
        }
    }
    fn ids<'i>(&mut self, l: impl ExactSizeIterator<Item = &'i u64>) {
        self.len(l.len());
        for &i in l {
            self.u64(i);
        }
    }
}

struct Rd<'b>(&'b [u8]);

type Lr<T> = Result<T, LoadError>;

impl Rd<'_> {
    fn take(&mut self, n: usize) -> Lr<&[u8]> {
        if self.0.len() < n {
            return Err(LoadError::Malformed("ends early"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Lr<u8> {
        Ok(self.take(1)?[0])
    }
    fn bool(&mut self) -> Lr<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(LoadError::Malformed("a flag")),
        }
    }
    fn u32(&mut self) -> Lr<u32> {
        let mut b = [0u8; 4];
        b.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(b))
    }
    fn u64(&mut self) -> Lr<u64> {
        let mut b = [0u8; 8];
        b.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(b))
    }
    /// A count of items of at least `min` bytes each: no more than the bytes left allow.
    fn len(&mut self, min: usize) -> Lr<usize> {
        let n = usize::try_from(self.u64()?).map_err(|_| LoadError::Malformed("a count"))?;
        if n.saturating_mul(min.max(1)) > self.0.len() {
            return Err(LoadError::Malformed("a count"));
        }
        Ok(n)
    }
    fn bytes(&mut self) -> Lr<Vec<u8>> {
        let n = self.len(1)?;
        Ok(self.take(n)?.to_vec())
    }
    fn opt_u64(&mut self) -> Lr<Option<u64>> {
        let some = self.bool()?;
        let v = self.u64()?;
        Ok(some.then_some(v))
    }
    fn queue(&mut self) -> Lr<Option<Queue>> {
        Ok(match self.u8()? {
            0 => None,
            1 => Some(Queue::Proc(self.u64()?)),
            2 => Some(Queue::Thread(self.u64()?)),
            3 => Some(Queue::Delivered(self.u64()?)),
            _ => return Err(LoadError::Malformed("a list")),
        })
    }
    fn work(&mut self) -> Lr<Work> {
        Ok(match self.u8()? {
            0 => Work::Txn(self.u64()?),
            1 => Work::Error {
                reply: self.bool()?,
            },
            2 => Work::Complete { spam: self.bool()? },
            3 => Work::Node(self.u64()?),
            4 => Work::Death(self.u64()?),
            _ => return Err(LoadError::Malformed("a piece of work")),
        })
    }
    fn works(&mut self) -> Lr<VecDeque<Work>> {
        let n = self.len(2)?;
        (0..n).map(|_| self.work()).collect()
    }
    fn ids(&mut self) -> Lr<Vec<u64>> {
        let n = self.len(8)?;
        (0..n).map(|_| self.u64()).collect()
    }
}

impl<F, A: Area> Binder<F, A> {
    /// The state, between calls (no call is half done).
    pub fn save(&self) -> Saved<'_, F, A> {
        let mut w = W(Vec::new());
        let mut files = Vec::new();
        let mut areas = Vec::new();
        w.u32(VERSION);
        w.bytes(&self.security_context);
        w.u64(self.next_id);
        w.u32(self.next_minor);
        w.len(self.contexts.len());
        for (&minor, c) in &self.contexts {
            w.u32(minor);
            w.bytes(&c.name);
            w.opt_u64(c.mgr);
            w.bool(c.mgr_uid.is_some());
            w.u32(c.mgr_uid.unwrap_or(0));
        }
        w.len(self.procs.len());
        for (&id, p) in &self.procs {
            w.u64(id);
            w.u32(p.ctx);
            w.u32(p.pid);
            w.u32(p.euid);
            w.len(p.threads.len());
            for (&tid, &th) in &p.threads {
                w.u32(tid);
                w.u64(th);
            }
            w.len(p.nodes.len());
            for (&ptr, &n) in &p.nodes {
                w.u64(ptr);
                w.u64(n);
            }
            w.len(p.refs.len());
            for (&desc, r) in &p.refs {
                w.u32(desc);
                w.u64(r.node);
                w.u32(r.strong);
                w.u32(r.weak);
                w.opt_u64(r.death);
            }
            w.works(p.todo.iter());
            w.works(p.delivered_death.iter());
            w.ids(p.waiting.iter());
            w.u32(p.max_threads);
            w.u32(p.requested_threads);
            w.u32(p.requested_threads_started);
            w.bool(p.spam_detection);
            w.bool(p.alloc.is_some());
            if let Some(a) = &p.alloc {
                w.len(areas.len());
                areas.push(&a.area);
                w.u64(a.base);
                w.u64(a.size);
                w.u64(a.free_async_space);
                w.bool(a.spam_detected);
                w.len(a.buffers.len());
                for (&off, b) in &a.buffers {
                    w.u64(off);
                    w.bool(b.free);
                    w.u64(b.data_size);
                    w.u64(b.offsets_size);
                    w.u64(b.extra_size);
                    w.opt_u64(b.txn);
                    w.opt_u64(b.target_node);
                    w.bool(b.async_txn);
                    w.bool(b.allow_user_free);
                    w.bool(b.clear_on_free);
                    w.bool(b.spam_suspect);
                    w.u32(b.pid);
                }
            }
        }
        w.len(self.threads.len());
        for (&id, t) in &self.threads {
            w.u64(id);
            w.u64(t.proc);
            w.u32(t.tid);
            w.works(t.todo.iter());
            w.bool(t.process_todo);
            w.u32(t.looper);
            w.bool(t.need_return);
            w.opt_u64(t.stack);
            w.u32(t.return_error);
            w.u32(t.reply_error);
            w.u32(t.ee.0);
            w.u32(t.ee.1);
            w.u32(t.ee.2 as u32);
        }
        w.len(self.nodes.len());
        for (&id, n) in &self.nodes {
            w.u64(id);
            w.opt_u64(n.proc);
            w.u64(n.ptr);
            w.u64(n.cookie);
            w.u32(n.internal_strong);
            w.u32(n.local_strong);
            w.u32(n.local_weak);
            w.len(n.refs.len());
            for &(p, d) in &n.refs {
                w.u64(p);
                w.u32(d);
            }
            for f in [
                n.has_strong_ref,
                n.pending_strong_ref,
                n.has_weak_ref,
                n.pending_weak_ref,
                n.accept_fds,
                n.txn_security_ctx,
                n.has_async_transaction,
            ] {
                w.bool(f);
            }
            w.u32(n.min_priority);
            w.ids(n.async_todo.iter());
            w.queue(n.queued);
        }
        w.len(self.txns.len());
        for (&id, x) in &self.txns {
            w.u64(id);
            w.opt_u64(x.from);
            w.opt_u64(x.from_parent);
            w.opt_u64(x.to_parent);
            w.opt_u64(x.to_proc);
            w.opt_u64(x.to_thread);
            w.u64(x.buffer_proc);
            w.opt_u64(x.buffer);
            w.opt_u64(x.target_node);
            w.u32(x.code);
            w.u32(x.flags);
            w.u32(x.sender_euid);
            w.bool(x.need_reply);
            w.len(x.fd_fixups.len());
            for (f, at) in &x.fd_fixups {
                w.len(files.len());
                files.push(f);
                w.u64(*at);
            }
            w.u64(x.security_ctx);
        }
        w.len(self.deaths.len());
        for (&id, d) in &self.deaths {
            w.u64(id);
            w.u64(d.cookie);
            w.u8(match d.kind {
                DeathKind::Dead => 0,
                DeathKind::DeadAndClear => 1,
                DeathKind::Clear => 2,
            });
            w.queue(d.queued);
        }
        w.ids(self.wakes.iter());
        Saved {
            bytes: w.0,
            files,
            areas,
        }
    }

    /// The state [`Binder::save`] wrote, with its files and areas in the order it named them.
    pub fn load(bytes: &[u8], files: Vec<F>, areas: Vec<A>) -> Result<Self, LoadError> {
        let mut files: Vec<Option<F>> = files.into_iter().map(Some).collect();
        let mut areas: Vec<Option<A>> = areas.into_iter().map(Some).collect();
        let mut r = Rd(bytes);
        let v = r.u32()?;
        if v != VERSION {
            return Err(LoadError::Version(v));
        }
        let security_context = r.bytes()?;
        let next_id = r.u64()?;
        let next_minor = r.u32()?;
        let mut contexts = BTreeMap::new();
        for _ in 0..r.len(18)? {
            let minor = r.u32()?;
            let name = r.bytes()?;
            let mgr = r.opt_u64()?;
            let has_uid = r.bool()?;
            let uid = r.u32()?;
            contexts.insert(
                minor,
                Context {
                    name,
                    mgr,
                    mgr_uid: has_uid.then_some(uid),
                },
            );
        }
        let mut procs = BTreeMap::new();
        for _ in 0..r.len(8)? {
            let id = r.u64()?;
            let (ctx, pid, euid) = (r.u32()?, r.u32()?, r.u32()?);
            let mut threads = BTreeMap::new();
            for _ in 0..r.len(12)? {
                let tid = r.u32()?;
                threads.insert(tid, r.u64()?);
            }
            let mut nodes = BTreeMap::new();
            for _ in 0..r.len(16)? {
                let ptr = r.u64()?;
                nodes.insert(ptr, r.u64()?);
            }
            let mut refs = BTreeMap::new();
            let mut refs_by_node = BTreeMap::new();
            for _ in 0..r.len(20)? {
                let desc = r.u32()?;
                let node = r.u64()?;
                let (strong, weak) = (r.u32()?, r.u32()?);
                let death = r.opt_u64()?;
                refs.insert(
                    desc,
                    Ref {
                        node,
                        strong,
                        weak,
                        death,
                    },
                );
                refs_by_node.insert(node, desc);
            }
            let todo = r.works()?;
            let delivered_death = r.works()?;
            let waiting: BTreeSet<u64> = r.ids()?.into_iter().collect();
            let (max_threads, requested_threads, requested_threads_started) =
                (r.u32()?, r.u32()?, r.u32()?);
            let spam_detection = r.bool()?;
            let alloc = if r.bool()? {
                let i = usize::try_from(r.u64()?).map_err(|_| LoadError::Malformed("an area"))?;
                let area = areas
                    .get_mut(i)
                    .and_then(Option::take)
                    .ok_or(LoadError::Malformed("an area"))?;
                let (base, size, free_async_space) = (r.u64()?, r.u64()?, r.u64()?);
                let spam_detected = r.bool()?;
                let mut buffers = BTreeMap::new();
                for _ in 0..r.len(8)? {
                    let off = r.u64()?;
                    let b = Buffer {
                        free: r.bool()?,
                        data_size: r.u64()?,
                        offsets_size: r.u64()?,
                        extra_size: r.u64()?,
                        txn: r.opt_u64()?,
                        target_node: r.opt_u64()?,
                        async_txn: r.bool()?,
                        allow_user_free: r.bool()?,
                        clear_on_free: r.bool()?,
                        spam_suspect: r.bool()?,
                        pid: r.u32()?,
                    };
                    buffers.insert(off, b);
                }
                if size > crate::alloc::MAX_AREA
                    || buffers.keys().next() != Some(&0)
                    || buffers.keys().any(|&o| o >= size)
                {
                    return Err(LoadError::Malformed("an area's buffers"));
                }
                Some(Alloc {
                    area,
                    base,
                    size,
                    free_async_space,
                    spam_detected,
                    buffers,
                })
            } else {
                None
            };
            procs.insert(
                id,
                Proc {
                    ctx,
                    pid,
                    euid,
                    threads,
                    nodes,
                    refs,
                    refs_by_node,
                    todo,
                    delivered_death,
                    waiting,
                    max_threads,
                    requested_threads,
                    requested_threads_started,
                    spam_detection,
                    alloc,
                },
            );
        }
        let mut threads = BTreeMap::new();
        for _ in 0..r.len(8)? {
            let id = r.u64()?;
            let t = Thread {
                proc: r.u64()?,
                tid: r.u32()?,
                todo: r.works()?,
                process_todo: r.bool()?,
                looper: r.u32()?,
                need_return: r.bool()?,
                stack: r.opt_u64()?,
                return_error: r.u32()?,
                reply_error: r.u32()?,
                ee: (r.u32()?, r.u32()?, r.u32()? as i32),
            };
            threads.insert(id, t);
        }
        let mut nodes = BTreeMap::new();
        for _ in 0..r.len(8)? {
            let id = r.u64()?;
            let proc = r.opt_u64()?;
            let (ptr, cookie) = (r.u64()?, r.u64()?);
            let (internal_strong, local_strong, local_weak) = (r.u32()?, r.u32()?, r.u32()?);
            let mut refs = BTreeSet::new();
            for _ in 0..r.len(12)? {
                let p = r.u64()?;
                refs.insert((p, r.u32()?));
            }
            let n = Node {
                proc,
                ptr,
                cookie,
                internal_strong,
                local_strong,
                local_weak,
                refs,
                has_strong_ref: r.bool()?,
                pending_strong_ref: r.bool()?,
                has_weak_ref: r.bool()?,
                pending_weak_ref: r.bool()?,
                accept_fds: r.bool()?,
                txn_security_ctx: r.bool()?,
                has_async_transaction: r.bool()?,
                min_priority: r.u32()?,
                async_todo: r.ids()?.into_iter().collect(),
                queued: r.queue()?,
            };
            nodes.insert(id, n);
        }
        let mut txns = BTreeMap::new();
        for _ in 0..r.len(8)? {
            let id = r.u64()?;
            let from = r.opt_u64()?;
            let from_parent = r.opt_u64()?;
            let to_parent = r.opt_u64()?;
            let to_proc = r.opt_u64()?;
            let to_thread = r.opt_u64()?;
            let buffer_proc = r.u64()?;
            let buffer = r.opt_u64()?;
            let target_node = r.opt_u64()?;
            let (code, flags, sender_euid) = (r.u32()?, r.u32()?, r.u32()?);
            let need_reply = r.bool()?;
            let mut fd_fixups = Vec::new();
            for _ in 0..r.len(16)? {
                let i = usize::try_from(r.u64()?).map_err(|_| LoadError::Malformed("a file"))?;
                let f = files
                    .get_mut(i)
                    .and_then(Option::take)
                    .ok_or(LoadError::Malformed("a file"))?;
                fd_fixups.push((f, r.u64()?));
            }
            let security_ctx = r.u64()?;
            txns.insert(
                id,
                Txn {
                    from,
                    from_parent,
                    to_parent,
                    to_proc,
                    to_thread,
                    buffer_proc,
                    buffer,
                    target_node,
                    code,
                    flags,
                    sender_euid,
                    need_reply,
                    fd_fixups,
                    security_ctx,
                },
            );
        }
        let mut deaths = BTreeMap::new();
        for _ in 0..r.len(17)? {
            let id = r.u64()?;
            let cookie = r.u64()?;
            let kind = match r.u8()? {
                0 => DeathKind::Dead,
                1 => DeathKind::DeadAndClear,
                2 => DeathKind::Clear,
                _ => return Err(LoadError::Malformed("a death notice")),
            };
            deaths.insert(
                id,
                Death {
                    cookie,
                    kind,
                    queued: r.queue()?,
                },
            );
        }
        let wakes = r.ids()?.into_iter().collect();
        if !r.0.is_empty() {
            return Err(LoadError::Malformed("bytes after the end"));
        }
        if files.iter().any(Option::is_some) || areas.iter().any(Option::is_some) {
            return Err(LoadError::Malformed("files or areas no state names"));
        }
        Ok(Self {
            contexts,
            next_minor,
            procs,
            threads,
            nodes,
            txns,
            deaths,
            next_id,
            security_context,
            wakes,
            dropped: Vec::new(),
        })
    }
}
