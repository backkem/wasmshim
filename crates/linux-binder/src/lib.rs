//! Linux's binder driver (`drivers/android/binder.c`, `binder_alloc.c`, Linux 6.6) as a state
//! machine over the processes that open it: the inter-process call mechanism of
//! `include/uapi/linux/android/binder.h`, behind the ioctls of a binder device.
//!
//! The kernel that embeds it owns everything else: the device files and binderfs, the
//! mapping a process makes of its buffer area, blocking, and waking. It hands each call the
//! caller ([`Caller`]), the bytes the caller pointed at and its descriptor table through an
//! [`Env`], and each process's area as an [`Area`] it can write and read. Nothing here blocks:
//! a `BINDER_WRITE_READ` that would wait says so ([`Outcome::Block`]) after writing back what
//! it consumed, as Linux does before it sleeps, and the kernel runs it again when the process's
//! wait key ([`Binder::take_wakes`]) is woken. A second run finds the commands consumed and
//! only reads, so the restart does what Linux's `-ERESTARTSYS` does.
//!
//! What a process sends is untrusted: every count, size, offset and address is checked, and
//! no input panics or overflows.
//!
//! # What is modelled
//!
//! * Devices and contexts: each device (a binderfs instance's `binder`, `hwbinder`,
//!   `vndbinder`, and any `BINDER_CTL_ADD` makes) is its own context with its own context
//!   manager. An open is a process (`struct binder_proc`); a thread is made at its first
//!   ioctl or poll.
//! * `BINDER_WRITE_READ`: every `BC_*` command but the two Linux refuses itself
//!   (`BC_ATTEMPT_ACQUIRE`, `BC_ACQUIRE_RESULT`: `EINVAL`); calls, replies and one-way calls;
//!   nested calls back into a waiting thread; nodes, references and their four counts, with
//!   `BR_INCREFS`/`BR_ACQUIRE`/`BR_RELEASE`/`BR_DECREFS` asked of the owner; objects
//!   translated between processes (`BINDER_TYPE_BINDER`, `_HANDLE`, their weak forms, and
//!   `BINDER_TYPE_FD`, installed in the receiver when it reads the call); buffers freed;
//!   death notices; the thread pool (`BR_SPAWN_LOOPER`); the one-way spam check; the
//!   security context of a call to a node that asks for one.
//! * The other ioctls: `BINDER_SET_MAX_THREADS`, `BINDER_SET_CONTEXT_MGR` and its `_EXT`
//!   form, `BINDER_THREAD_EXIT`, `BINDER_VERSION`, `BINDER_GET_NODE_DEBUG_INFO`,
//!   `BINDER_GET_NODE_INFO_FOR_REF`, `BINDER_ENABLE_ONEWAY_SPAM_DETECTION`,
//!   `BINDER_GET_EXTENDED_ERROR`; poll; flush (a close of any descriptor of it); release
//!   (the last close), which fails the calls in flight and sends death notices.
//!
//! # Where it is not Linux's
//!
//! * The security context is fixed: every sender's is the one the embedder gives
//!   ([`Binder::new`]). It stands where a security module's label of the sender would, until
//!   there is a security module; the driver asks no module anything (`security_binder_*`
//!   allow everything).
//! * Scatter-gather objects (`BINDER_TYPE_PTR`, `BINDER_TYPE_FDA`, used by HIDL's
//!   `hwbinder`) are refused as objects of no type (`BR_FAILED_REPLY`, `EINVAL`).
//!   `BC_TRANSACTION_SG` and `BC_REPLY_SG` are taken, their extra space allocated.
//! * Freezing (`BINDER_FREEZE`, `BINDER_GET_FROZEN_INFO`) is not modelled: `EINVAL`, as for
//!   a request Linux does not know.
//! * Which thread takes work for the process: Linux hands it to the first thread waiting and
//!   wakes that one; here it waits on the process's list, every waiting thread is woken, and
//!   the first to run takes it. The same work is done; the scheduler picks the thread. A
//!   thread about to wait wakes no one ([`Binder::wait_ended`] says when a wait ends another
//!   way).
//! * Priorities (`min_priority`, the caller's nice) are kept and reported, never applied.
//! * Unmapping the area does not make the process unreachable: its buffers stay where they
//!   were until it closes the device.
//! * Debugging output (`binder_logs`, the transaction logs, `BINDER_DEBUG_*`) is not kept.

mod alloc;
mod node;
mod read;
mod release;
mod save;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;
mod txn;
pub mod uapi;
mod write;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub use save::{LoadError, Saved};
use wasmshim_linux_abi::Errno;

use crate::alloc::Alloc;
use crate::uapi::{br, ioctl, looper};

/// A process's buffer area as the driver writes it: the bytes the process maps read-only.
pub trait Area {
    /// Reads `buf.len()` bytes at `offset`; `false` if they are not there.
    fn read(&self, offset: u64, buf: &mut [u8]) -> bool;
    /// Writes `data` at `offset`; `false` if it does not fit.
    fn write(&self, offset: u64, data: &[u8]) -> bool;
}

/// A fault: the process's memory has no such bytes, or does not let the kernel at them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault;

/// The calling thread's side of a call: its memory and its descriptor table.
pub trait Env {
    /// An open file description, as the kernel holds one.
    type File;
    /// Reads the caller's memory (`copy_from_user`).
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Fault>;
    /// Writes the caller's memory (`copy_to_user`).
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Fault>;
    /// The description behind descriptor `fd` of the caller (`fget`), or `None`.
    fn file(&mut self, fd: u32) -> Option<Self::File>;
    /// Installs `file` at the caller's lowest free descriptor, close-on-exec, or says why not
    /// (dropping the file through [`Env::release`] itself).
    fn install(&mut self, file: Self::File) -> Result<u32, Errno>;
    /// Closes descriptor `fd` of the caller: one [`Env::install`] made that the call undoes.
    fn close(&mut self, fd: u32);
    /// Drops a reference to a description the driver held (`fput`).
    fn release(&mut self, file: Self::File);

    // Linux's security hooks for binder (`security_binder_*`, include/linux/lsm_hook_defs.h).
    // A process is named by the id it was opened with ([`Binder::open`]); its credentials are
    // those of the opener. Without a security module each allows and adds nothing, as here.

    /// May the caller make `mgr` its device's context manager?
    fn may_set_context_mgr(&mut self, mgr: u64) -> Result<(), Errno> {
        let _ = mgr;
        Ok(())
    }
    /// May the caller, for process `from`, call into process `to`?
    fn may_transact(&mut self, from: u64, to: u64) -> Result<(), Errno> {
        let _ = (from, to);
        Ok(())
    }
    /// May process `from` pass an object or a handle to process `to`?
    fn may_transfer_binder(&mut self, from: u64, to: u64) -> Result<(), Errno> {
        let _ = (from, to);
        Ok(())
    }
    /// May process `from` pass `file` to process `to`?
    fn may_transfer_file(&mut self, from: u64, to: u64, file: &Self::File) -> Result<(), Errno> {
        let _ = (from, to, file);
        Ok(())
    }
    /// Process `from`'s security context, with its NUL, for a node that asks for it; `None`
    /// for the one the driver was made with ([`Binder::new`]).
    fn security_context(&mut self, from: u64) -> Option<Vec<u8>> {
        let _ = from;
        None
    }
}

/// Who calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caller {
    /// The thread group (`current->tgid`).
    pub pid: u32,
    /// The thread (`current->pid`).
    pub tid: u32,
    /// Its effective user id.
    pub euid: u32,
}

/// How an ioctl ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// It returned this value.
    Done(u64),
    /// It would wait: block the thread on its process's wait key and run the ioctl again when
    /// that is woken. What it consumed is written back already.
    Block,
}

/// One binder device's context: its name and its context manager.
#[derive(Clone, Debug, Default)]
pub(crate) struct Context {
    pub name: Vec<u8>,
    pub mgr: Option<u64>,
    pub mgr_uid: Option<u32>,
}

/// A list a piece of work can be on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Queue {
    /// A process's `todo`.
    Proc(u64),
    /// A thread's `todo`.
    Thread(u64),
    /// A process's `delivered_death`.
    Delivered(u64),
}

/// A piece of work (`struct binder_work`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Work {
    /// `BINDER_WORK_TRANSACTION`.
    Txn(u64),
    /// `BINDER_WORK_RETURN_ERROR`: the thread's `return_error` (`false`) or `reply_error`.
    Error { reply: bool },
    /// `BINDER_WORK_TRANSACTION_COMPLETE` or `_ONEWAY_SPAM_SUSPECT` (`true`).
    Complete { spam: bool },
    /// `BINDER_WORK_NODE`.
    Node(u64),
    /// A death notice's work (its kind is the notice's).
    Death(u64),
}

/// What a death notice says when it is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DeathKind {
    /// `BINDER_WORK_DEAD_BINDER`.
    Dead,
    /// `BINDER_WORK_DEAD_BINDER_AND_CLEAR`.
    DeadAndClear,
    /// `BINDER_WORK_CLEAR_DEATH_NOTIFICATION`.
    Clear,
}

/// `struct binder_ref_death`.
#[derive(Clone, Debug)]
pub(crate) struct Death {
    pub cookie: u64,
    pub kind: DeathKind,
    pub queued: Option<Queue>,
}

/// `struct binder_ref`: a process's handle on a node.
#[derive(Clone, Debug)]
pub(crate) struct Ref {
    pub node: u64,
    pub strong: u32,
    pub weak: u32,
    pub death: Option<u64>,
}

/// `struct binder_node`: an object a process offers.
#[derive(Clone, Debug, Default)]
pub(crate) struct Node {
    /// Its process, while that lives.
    pub proc: Option<u64>,
    pub ptr: u64,
    pub cookie: u64,
    pub internal_strong: u32,
    pub local_strong: u32,
    pub local_weak: u32,
    /// The references to it: (process, handle).
    pub refs: BTreeSet<(u64, u32)>,
    pub has_strong_ref: bool,
    pub pending_strong_ref: bool,
    pub has_weak_ref: bool,
    pub pending_weak_ref: bool,
    pub accept_fds: bool,
    pub txn_security_ctx: bool,
    pub min_priority: u32,
    pub has_async_transaction: bool,
    pub async_todo: VecDeque<u64>,
    pub queued: Option<Queue>,
}

/// `struct binder_transaction`.
#[derive(Debug)]
pub(crate) struct Txn<F> {
    /// The sending thread of a call that wants a reply, while it lives.
    pub from: Option<u64>,
    pub from_parent: Option<u64>,
    pub to_parent: Option<u64>,
    pub to_proc: Option<u64>,
    pub to_thread: Option<u64>,
    /// The process whose area holds the buffer, and the buffer's offset while it has one.
    pub buffer_proc: u64,
    pub buffer: Option<u64>,
    /// The node a call goes to (none for a reply).
    pub target_node: Option<u64>,
    pub code: u32,
    pub flags: u32,
    pub sender_euid: u32,
    pub need_reply: bool,
    /// Descriptors to install in the receiver: the file and where its number goes.
    pub fd_fixups: Vec<(F, u64)>,
    /// The user address of the security context in the buffer (0: none).
    pub security_ctx: u64,
}

/// `struct binder_thread`.
#[derive(Clone, Debug)]
pub(crate) struct Thread {
    pub proc: u64,
    pub tid: u32,
    pub todo: VecDeque<Work>,
    pub process_todo: bool,
    pub looper: u32,
    pub need_return: bool,
    pub stack: Option<u64>,
    pub return_error: u32,
    pub reply_error: u32,
    /// `struct binder_extended_error`: id, command, param.
    pub ee: (u32, u32, i32),
}

/// `struct binder_proc`.
pub(crate) struct Proc<A> {
    pub ctx: u32,
    pub pid: u32,
    pub euid: u32,
    pub threads: BTreeMap<u32, u64>,
    pub nodes: BTreeMap<u64, u64>,
    pub refs: BTreeMap<u32, Ref>,
    pub refs_by_node: BTreeMap<u64, u32>,
    pub todo: VecDeque<Work>,
    pub delivered_death: VecDeque<Work>,
    /// Threads blocked waiting for the process's work.
    pub waiting: BTreeSet<u64>,
    pub max_threads: u32,
    pub requested_threads: u32,
    pub requested_threads_started: u32,
    pub spam_detection: bool,
    pub alloc: Option<Alloc<A>>,
}

/// The driver: every device, process, thread, node and call.
pub struct Binder<F, A> {
    pub(crate) contexts: BTreeMap<u32, Context>,
    pub(crate) next_minor: u32,
    pub(crate) procs: BTreeMap<u64, Proc<A>>,
    pub(crate) threads: BTreeMap<u64, Thread>,
    pub(crate) nodes: BTreeMap<u64, Node>,
    pub(crate) txns: BTreeMap<u64, Txn<F>>,
    pub(crate) deaths: BTreeMap<u64, Death>,
    /// The next id (Linux's `binder_last_id`): nodes, transactions, threads and notices.
    pub(crate) next_id: u64,
    pub(crate) security_context: Vec<u8>,
    pub(crate) wakes: BTreeSet<u64>,
    /// Files dropped during a call, released through the caller's [`Env`] at its end.
    pub(crate) dropped: Vec<F>,
}

/// A `Result` whose error is a Linux error number.
pub(crate) type R<T> = Result<T, Errno>;

impl<F, A: Area> Binder<F, A> {
    /// A driver with no devices. `security_context` is every sender's security context, as a
    /// call to a node that asks for one carries it (without a terminating NUL: one is added).
    pub fn new(security_context: &[u8]) -> Self {
        let mut ctx = security_context.to_vec();
        ctx.push(0);
        Self {
            contexts: BTreeMap::new(),
            next_minor: 0,
            procs: BTreeMap::new(),
            threads: BTreeMap::new(),
            nodes: BTreeMap::new(),
            txns: BTreeMap::new(),
            deaths: BTreeMap::new(),
            next_id: 1,
            security_context: ctx,
            wakes: BTreeSet::new(),
            dropped: Vec::new(),
        }
    }

    /// A new minor number (binderfs's `binderfs_minors`), for a device or a `binder-control`.
    pub fn new_minor(&mut self) -> u32 {
        let m = self.next_minor;
        self.next_minor = self.next_minor.saturating_add(1);
        m
    }

    /// Adds a device `name` with its own context; returns its minor number.
    pub fn add_device(&mut self, name: &[u8]) -> u32 {
        let minor = self.new_minor();
        self.contexts.insert(
            minor,
            Context {
                name: name.to_vec(),
                ..Context::default()
            },
        );
        minor
    }

    /// Whether `minor` is a device's.
    pub fn is_device(&self, minor: u32) -> bool {
        self.contexts.contains_key(&minor)
    }

    /// `binder_open`: `id` (the kernel's, unique, also the wait key) opens device `minor`.
    pub fn open(&mut self, id: u64, minor: u32, pid: u32, euid: u32) -> R<()> {
        if !self.contexts.contains_key(&minor) || self.procs.contains_key(&id) {
            return Err(Errno::ENODEV);
        }
        self.procs.insert(
            id,
            Proc {
                ctx: minor,
                pid,
                euid,
                threads: BTreeMap::new(),
                nodes: BTreeMap::new(),
                refs: BTreeMap::new(),
                refs_by_node: BTreeMap::new(),
                todo: VecDeque::new(),
                delivered_death: VecDeque::new(),
                waiting: BTreeSet::new(),
                max_threads: 0,
                requested_threads: 0,
                requested_threads_started: 0,
                spam_detection: false,
                alloc: None,
            },
        );
        Ok(())
    }

    /// `binder_mmap`'s checks, in Linux's order: only the process that opened the device may
    /// map it (`EINVAL`), never writable (`EPERM`), and once (`EBUSY`).
    pub fn mmap_check(&self, id: u64, pid: u32, writable: bool) -> R<()> {
        let p = self.procs.get(&id).ok_or(Errno::EINVAL)?;
        if p.pid != pid {
            return Err(Errno::EINVAL);
        }
        if writable {
            return Err(Errno::EPERM);
        }
        if p.alloc.is_some() {
            return Err(Errno::EBUSY);
        }
        Ok(())
    }

    /// The process mapped `area`, `len` bytes at `base` (after [`Binder::mmap_check`]). The
    /// driver uses 4 MiB of it at most.
    pub fn mmap(&mut self, id: u64, base: u64, len: u64, area: A) {
        if let Some(p) = self.procs.get_mut(&id)
            && p.alloc.is_none()
        {
            p.alloc = Some(Alloc::new(area, base, len));
        }
    }

    /// The areas mapped, for a kernel that must find them (`VM_DONTCOPY`: a `fork` leaves
    /// them out of the child).
    pub fn areas(&self) -> impl Iterator<Item = &A> {
        self.procs
            .values()
            .filter_map(|p| p.alloc.as_ref().map(|a| &a.area))
    }

    /// The wait keys to wake: processes that got work since the last call.
    pub fn take_wakes(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.wakes).into_iter().collect()
    }

    /// Thread `tid` of process `id` stopped waiting in a `BINDER_WRITE_READ` without returning
    /// through the driver: a signal ended the wait (the call ends in `EINTR` or is restarted, as
    /// Linux's `-ERESTARTSYS`), or the thread ended. Linux takes a thread off the process's
    /// waiting threads however its wait ends (`binder_wait_for_work`); were it kept, the pool
    /// would ask for no looper while it is there. Unknown ids are ignored.
    pub fn wait_ended(&mut self, id: u64, tid: u32) {
        let Some(&th) = self.procs.get(&id).and_then(|p| p.threads.get(&tid)) else {
            return;
        };
        if let Some(p) = self.procs.get_mut(&id) {
            p.waiting.remove(&th);
        }
        if let Some(t) = self.threads.get_mut(&th) {
            t.looper &= !looper::WAITING;
        }
    }

    /// `binder_poll` for thread `tid`: whether it has work to read. `None`: no such process.
    pub fn poll(&mut self, id: u64, tid: u32) -> Option<bool> {
        let th = self.get_thread(id, tid)?;
        let t = self.threads.get_mut(&th)?;
        t.looper |= looper::POLL;
        let proc_work = self.available_for_proc_work(th);
        Some(self.has_work(th, proc_work))
    }

    /// Whether process `id` has work for a thread that polls (`binder_poll` asked for every
    /// thread at once: a poll here names no thread). `None`: no such process.
    pub fn readable(&self, id: u64) -> Option<bool> {
        let p = self.procs.get(&id)?;
        Some(
            !p.todo.is_empty()
                || p.threads
                    .values()
                    .any(|th| self.threads.get(th).is_some_and(|t| t.process_todo)),
        )
    }

    /// `binder_flush`: a descriptor of the device was closed. Every thread returns from its
    /// wait to user space.
    pub fn flush(&mut self, id: u64) {
        let Some(p) = self.procs.get(&id) else {
            return;
        };
        let ths: Vec<u64> = p.threads.values().copied().collect();
        for th in ths {
            if let Some(t) = self.threads.get_mut(&th) {
                t.need_return = true;
            }
        }
        self.wakes.insert(id);
    }

    /// An ioctl `cmd` with argument `arg` on process `id` (`binder_ioctl`). `nonblock` is the
    /// file's `O_NONBLOCK`.
    pub fn ioctl<E: Env<File = F>>(
        &mut self,
        id: u64,
        caller: Caller,
        cmd: u32,
        arg: u64,
        nonblock: bool,
        env: &mut E,
    ) -> R<Outcome> {
        let r = self.ioctl_inner(id, caller, cmd, arg, nonblock, env);
        for f in std::mem::take(&mut self.dropped) {
            env.release(f);
        }
        r
    }

    fn ioctl_inner<E: Env<File = F>>(
        &mut self,
        id: u64,
        caller: Caller,
        cmd: u32,
        arg: u64,
        nonblock: bool,
        env: &mut E,
    ) -> R<Outcome> {
        let th = self.get_thread(id, caller.tid).ok_or(Errno::EINVAL)?;
        // A thread that ran again after a wait is no longer waiting.
        if let Some(p) = self.procs.get_mut(&id) {
            p.waiting.remove(&th);
        }
        if let Some(t) = self.threads.get_mut(&th) {
            t.looper &= !looper::WAITING;
        }
        let r = match cmd {
            ioctl::BINDER_WRITE_READ => self.write_read(id, th, arg, nonblock, env),
            ioctl::BINDER_SET_MAX_THREADS => {
                let mut b = [0u8; 4];
                env.read(arg, &mut b).map_err(|_| Errno::EINVAL)?;
                if let Some(p) = self.procs.get_mut(&id) {
                    p.max_threads = u32::from_le_bytes(b);
                }
                Ok(Outcome::Done(0))
            }
            ioctl::BINDER_SET_CONTEXT_MGR_EXT => {
                let mut b = [0u8; uapi::FLAT_BINDER_OBJECT_SIZE];
                env.read(arg, &mut b).map_err(|_| Errno::EINVAL)?;
                let fbo = uapi::FlatObject::parse(&b);
                self.set_context_mgr(id, caller.euid, Some(fbo), env)
                    .map(|_| Outcome::Done(0))
            }
            ioctl::BINDER_SET_CONTEXT_MGR => self
                .set_context_mgr(id, caller.euid, None, env)
                .map(|_| Outcome::Done(0)),
            ioctl::BINDER_THREAD_EXIT => {
                self.thread_release(th);
                return Ok(Outcome::Done(0));
            }
            ioctl::BINDER_VERSION => {
                env.write(arg, &uapi::BINDER_CURRENT_PROTOCOL_VERSION.to_le_bytes())
                    .map_err(|_| Errno::EINVAL)?;
                Ok(Outcome::Done(0))
            }
            ioctl::BINDER_GET_NODE_INFO_FOR_REF => self.node_info_for_ref(id, arg, env),
            ioctl::BINDER_GET_NODE_DEBUG_INFO => self.node_debug_info(id, arg, env),
            ioctl::BINDER_ENABLE_ONEWAY_SPAM_DETECTION => {
                let mut b = [0u8; 4];
                env.read(arg, &mut b).map_err(|_| Errno::EFAULT)?;
                if let Some(p) = self.procs.get_mut(&id) {
                    p.spam_detection = u32::from_le_bytes(b) != 0;
                }
                Ok(Outcome::Done(0))
            }
            ioctl::BINDER_GET_EXTENDED_ERROR => {
                let Some(t) = self.threads.get_mut(&th) else {
                    return Err(Errno::EINVAL);
                };
                let (eid, command, param) = t.ee;
                t.ee = (0, br::OK, 0);
                let mut b = [0u8; uapi::EXTENDED_ERROR_SIZE];
                b[0..4].copy_from_slice(&eid.to_le_bytes());
                b[4..8].copy_from_slice(&command.to_le_bytes());
                b[8..12].copy_from_slice(&param.to_le_bytes());
                env.write(arg, &b).map_err(|_| Errno::EFAULT)?;
                Ok(Outcome::Done(0))
            }
            _ => Err(Errno::EINVAL),
        };
        if let Some(t) = self.threads.get_mut(&th) {
            t.need_return = false;
        }
        r
    }

    /// `binder_release`: the last reference to process `id`'s file is gone.
    pub fn release<E: Env<File = F>>(&mut self, id: u64, env: &mut E) {
        self.deferred_release(id);
        for f in std::mem::take(&mut self.dropped) {
            env.release(f);
        }
    }

    /// A new id.
    pub(crate) fn new_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    /// `binder_get_thread`: thread `tid` of process `id`, made if it is new.
    pub(crate) fn get_thread(&mut self, id: u64, tid: u32) -> Option<u64> {
        let p = self.procs.get(&id)?;
        if let Some(&th) = p.threads.get(&tid) {
            return Some(th);
        }
        let th = self.new_id();
        self.threads.insert(
            th,
            Thread {
                proc: id,
                tid,
                todo: VecDeque::new(),
                process_todo: false,
                looper: 0,
                need_return: true,
                stack: None,
                return_error: br::OK,
                reply_error: br::OK,
                ee: (0, br::OK, 0),
            },
        );
        if let Some(p) = self.procs.get_mut(&id) {
            p.threads.insert(tid, th);
        }
        Some(th)
    }

    /// `binder_available_for_proc_work_ilocked`.
    pub(crate) fn available_for_proc_work(&self, th: u64) -> bool {
        self.threads.get(&th).is_some_and(|t| {
            t.stack.is_none()
                && t.todo.is_empty()
                && t.looper & (looper::ENTERED | looper::REGISTERED) != 0
        })
    }

    /// `binder_has_work_ilocked`.
    pub(crate) fn has_work(&self, th: u64, proc_work: bool) -> bool {
        let Some(t) = self.threads.get(&th) else {
            return false;
        };
        t.process_todo
            || t.need_return
            || (proc_work && self.procs.get(&t.proc).is_some_and(|p| !p.todo.is_empty()))
    }

    /// The list `q`.
    pub(crate) fn list(&mut self, q: Queue) -> Option<&mut VecDeque<Work>> {
        match q {
            Queue::Proc(p) => self.procs.get_mut(&p).map(|p| &mut p.todo),
            Queue::Delivered(p) => self.procs.get_mut(&p).map(|p| &mut p.delivered_death),
            Queue::Thread(t) => self.threads.get_mut(&t).map(|t| &mut t.todo),
        }
    }

    /// The process a list belongs to.
    fn owner(&self, q: Queue) -> Option<u64> {
        match q {
            Queue::Proc(p) | Queue::Delivered(p) => Some(p),
            Queue::Thread(t) => self.threads.get(&t).map(|t| t.proc),
        }
    }

    /// Appends `w` to list `q` and wakes its process (`binder_enqueue_work_ilocked`). On a
    /// thread's list, `process` says whether the thread should wake for it (Linux's
    /// `process_todo`; deferred work does not).
    pub(crate) fn enqueue(&mut self, q: Queue, w: Work, process: bool) {
        match w {
            Work::Node(n) => {
                if let Some(node) = self.nodes.get_mut(&n) {
                    node.queued = Some(q);
                }
            }
            Work::Death(d) => {
                if let Some(death) = self.deaths.get_mut(&d) {
                    death.queued = Some(q);
                }
            }
            _ => {}
        }
        if let Some(l) = self.list(q) {
            l.push_back(w);
        }
        if let Queue::Thread(t) = q
            && process
            && let Some(t) = self.threads.get_mut(&t)
        {
            t.process_todo = true;
        }
        if !matches!(q, Queue::Delivered(_))
            && let Some(p) = self.owner(q)
        {
            self.wakes.insert(p);
        }
    }

    /// Takes `w` off list `q` (`binder_dequeue_work_ilocked`).
    pub(crate) fn dequeue(&mut self, q: Queue, w: Work) {
        if let Some(l) = self.list(q)
            && let Some(i) = l.iter().position(|x| *x == w)
        {
            l.remove(i);
        }
        match w {
            Work::Node(n) => {
                if let Some(node) = self.nodes.get_mut(&n) {
                    node.queued = None;
                }
            }
            Work::Death(d) => {
                if let Some(death) = self.deaths.get_mut(&d) {
                    death.queued = None;
                }
            }
            _ => {}
        }
    }

    /// Takes a node's or a notice's work off whatever list holds it.
    pub(crate) fn dequeue_anywhere(&mut self, w: Work) {
        let q = match w {
            Work::Node(n) => self.nodes.get(&n).and_then(|n| n.queued),
            Work::Death(d) => self.deaths.get(&d).and_then(|d| d.queued),
            _ => None,
        };
        if let Some(q) = q {
            self.dequeue(q, w);
        }
    }

    /// `binder_ioctl_set_ctx_mgr`.
    fn set_context_mgr<E: Env<File = F>>(
        &mut self,
        id: u64,
        euid: u32,
        fbo: Option<uapi::FlatObject>,
        env: &mut E,
    ) -> R<()> {
        let ctx = self.procs.get(&id).ok_or(Errno::EINVAL)?.ctx;
        if self.contexts.get(&ctx).ok_or(Errno::EINVAL)?.mgr.is_some() {
            return Err(Errno::EBUSY);
        }
        env.may_set_context_mgr(id)?;
        let c = self.contexts.get_mut(&ctx).ok_or(Errno::EINVAL)?;
        match c.mgr_uid {
            Some(uid) if uid != euid => return Err(Errno::EPERM),
            Some(_) => {}
            None => c.mgr_uid = Some(euid),
        }
        let node = self.new_node(id, fbo.unwrap_or_default());
        if let Some(n) = self.nodes.get_mut(&node) {
            n.local_weak = n.local_weak.saturating_add(1);
            n.local_strong = n.local_strong.saturating_add(1);
            n.has_strong_ref = true;
            n.has_weak_ref = true;
        }
        if let Some(c) = self.contexts.get_mut(&ctx) {
            c.mgr = Some(node);
        }
        Ok(())
    }

    /// `binder_ioctl_get_node_info_for_ref`: for the context manager only.
    fn node_info_for_ref<E: Env<File = F>>(
        &mut self,
        id: u64,
        arg: u64,
        env: &mut E,
    ) -> R<Outcome> {
        let mut b = [0u8; uapi::NODE_INFO_FOR_REF_SIZE];
        env.read(arg, &mut b).map_err(|_| Errno::EFAULT)?;
        let handle = uapi::u32_at(&b, 0);
        if b[4..].iter().any(|&x| x != 0) {
            return Err(Errno::EINVAL);
        }
        let ctx = self.procs.get(&id).ok_or(Errno::EINVAL)?.ctx;
        let mgr = self.contexts.get(&ctx).and_then(|c| c.mgr);
        if mgr.and_then(|m| self.nodes.get(&m)).and_then(|n| n.proc) != Some(id) {
            return Err(Errno::EPERM);
        }
        let node = self
            .procs
            .get(&id)
            .and_then(|p| p.refs.get(&handle))
            .filter(|r| r.strong > 0)
            .and_then(|r| self.nodes.get(&r.node))
            .ok_or(Errno::EINVAL)?;
        let strong = node.local_strong.saturating_add(node.internal_strong);
        b[4..8].copy_from_slice(&strong.to_le_bytes());
        b[8..12].copy_from_slice(&node.local_weak.to_le_bytes());
        env.write(arg, &b).map_err(|_| Errno::EFAULT)?;
        Ok(Outcome::Done(0))
    }

    /// `binder_ioctl_get_node_debug_info`: the process's first node past `ptr`.
    fn node_debug_info<E: Env<File = F>>(&mut self, id: u64, arg: u64, env: &mut E) -> R<Outcome> {
        let mut b = [0u8; uapi::NODE_DEBUG_INFO_SIZE];
        env.read(arg, &mut b).map_err(|_| Errno::EFAULT)?;
        let ptr = uapi::u64_at(&b, 0);
        let mut out = [0u8; uapi::NODE_DEBUG_INFO_SIZE];
        let p = self.procs.get(&id).ok_or(Errno::EINVAL)?;
        let next = ptr
            .checked_add(1)
            .and_then(|from| p.nodes.range(from..).next())
            .and_then(|(_, n)| self.nodes.get(n));
        if let Some(n) = next {
            out[0..8].copy_from_slice(&n.ptr.to_le_bytes());
            out[8..16].copy_from_slice(&n.cookie.to_le_bytes());
            out[16..20].copy_from_slice(&u32::from(n.has_strong_ref).to_le_bytes());
            out[20..24].copy_from_slice(&u32::from(n.has_weak_ref).to_le_bytes());
        }
        env.write(arg, &out).map_err(|_| Errno::EFAULT)?;
        Ok(Outcome::Done(0))
    }

    /// `binder_ioctl_write_read`.
    fn write_read<E: Env<File = F>>(
        &mut self,
        id: u64,
        th: u64,
        arg: u64,
        nonblock: bool,
        env: &mut E,
    ) -> R<Outcome> {
        let mut b = [0u8; uapi::WRITE_READ_SIZE];
        env.read(arg, &mut b).map_err(|_| Errno::EFAULT)?;
        let mut bwr = uapi::WriteRead::parse(&b);
        if bwr.write_size > 0 {
            let r = self.thread_write(
                id,
                th,
                bwr.write_buffer,
                bwr.write_size,
                &mut bwr.write_consumed,
                env,
            );
            if let Err(e) = r {
                bwr.read_consumed = 0;
                env.write(arg, &bwr.bytes()).map_err(|_| Errno::EFAULT)?;
                return Err(e);
            }
        }
        if bwr.read_size > 0 {
            let r = self.thread_read(
                id,
                th,
                bwr.read_buffer,
                bwr.read_size,
                &mut bwr.read_consumed,
                nonblock,
                env,
            );
            // Back to user space with work left for the process: wake a thread that can take
            // it, and the pollers. A thread about to wait wakes no one: it could take none of
            // that work, and every waiting thread was woken when it was queued.
            if !matches!(r, Err(read::Stop::Block))
                && self.procs.get(&id).is_some_and(|p| !p.todo.is_empty())
            {
                self.wakes.insert(id);
            }
            match r {
                Ok(()) => {}
                Err(read::Stop::Block) => {
                    env.write(arg, &bwr.bytes()).map_err(|_| Errno::EFAULT)?;
                    return Ok(Outcome::Block);
                }
                Err(read::Stop::Errno(e)) => {
                    env.write(arg, &bwr.bytes()).map_err(|_| Errno::EFAULT)?;
                    return Err(e);
                }
            }
        }
        env.write(arg, &bwr.bytes()).map_err(|_| Errno::EFAULT)?;
        Ok(Outcome::Done(0))
    }
}
