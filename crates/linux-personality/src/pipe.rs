//! Pipes: a bounded byte queue with reader and writer counts, made by `pipe2` or by opening a
//! named FIFO (fifo(7)).
//!
//! Blocking follows the restart model: a reader of an empty pipe (or a writer of a full one)
//! waits on `WaitKey::Object(id)` and re-runs its syscall when the pipe changes.
//! Writes of up to `PIPE_BUF` bytes are atomic. Larger blocking writes return the partial
//! count instead of blocking mid-way (libc and busybox loop on short writes).

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::{open, signal};

use crate::fd::{FileKind, open_file};
use crate::kernel::{Kernel, LinuxKey, Tid, WaitKey};
use crate::syscall::SysResult;
use crate::uaccess::write_bytes;
use crate::vfs::{Ino, Loc};

/// A new pipe's capacity (Linux default: 16 pages).
pub(crate) const PIPE_CAPACITY: usize = 65536;
/// The page a capacity is counted in.
const PAGE: usize = 4096;
/// `/proc/sys/fs/pipe-max-size`: the largest capacity a pipe grows to without
/// `CAP_SYS_RESOURCE`.
const PIPE_MAX_SIZE: usize = 1 << 20;
/// Writes up to this size are atomic.
pub(crate) const PIPE_BUF: usize = 4096;

/// One pipe.
#[derive(Debug)]
pub(crate) struct Pipe {
    pub id: u64,
    /// Change generation (edge-triggered epoll).
    pub generation: u64,
    pub buf: VecDeque<u8>,
    /// Open read-end descriptions.
    pub readers: u32,
    /// Open write-end descriptions.
    pub writers: u32,
    /// Bytes it holds at most: [`PIPE_CAPACITY`] until `F_SETPIPE_SZ`.
    pub capacity: usize,
}

pub(crate) type PipeRef = Rc<RefCell<Pipe>>;

/// Which ends of a pipe a description holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum End {
    /// The read end.
    Read,
    /// The write end.
    Write,
    /// Both: a FIFO opened for reading and writing (`O_RDWR`).
    Both,
}

impl End {
    /// Whether it reads.
    pub(crate) fn reads(self) -> bool {
        self != Self::Write
    }

    /// Whether it writes.
    pub(crate) fn writes(self) -> bool {
        self != Self::Read
    }
}

/// A named FIFO's pipe while one of its ends is open, or an opener waits for its partner.
#[derive(Debug)]
pub(crate) struct Fifo {
    pub pipe: PipeRef,
    /// The threads whose open waits for the other end, counted in the pipe's ends already: the
    /// end each opens, and whether its partner came meanwhile (fifo(7): the open then returns,
    /// the partner gone or not, as Linux's counters of opens make it).
    pub waiting: BTreeMap<Tid, (End, bool)>,
}

impl Kernel {
    /// `pipe2(fds, flags)`.
    pub(crate) fn sys_pipe2(&mut self, tid: Tid, fds_ptr: u64, flags: u64) -> SysResult {
        if flags & !(open::O_CLOEXEC | open::O_NONBLOCK | open::O_DIRECT) != 0 {
            return Err(Errno::EINVAL);
        }
        let id = self.new_object_id();
        let pipe = Rc::new(RefCell::new(Pipe {
            id,
            generation: 0,
            buf: VecDeque::new(),
            readers: 1,
            writers: 1,
            capacity: PIPE_CAPACITY,
        }));
        let nb = flags & open::O_NONBLOCK;
        let cloexec = flags & open::O_CLOEXEC != 0;
        let r = open_file(
            FileKind::Pipe {
                pipe: pipe.clone(),
                end: End::Read,
                fifo: None,
            },
            open::O_RDONLY | nb,
            b"pipe:",
        );
        let w = open_file(
            FileKind::Pipe {
                pipe,
                end: End::Write,
                fifo: None,
            },
            open::O_WRONLY | nb,
            b"pipe:",
        );
        let fds = self.fds(tid);
        let rfd = fds.borrow_mut().insert(r, cloexec, 0)?;
        let wfd = match fds.borrow_mut().insert(w, cloexec, 0) {
            Ok(fd) => fd,
            Err(e) => {
                let _ = fds.borrow_mut().remove(rfd);
                return Err(e);
            }
        };
        let mut out = [0u8; 8];
        out[..4].copy_from_slice(&rfd.to_le_bytes());
        out[4..].copy_from_slice(&wfd.to_le_bytes());
        if let Err(e) = write_bytes(self.mm(tid).borrow_mut().mem.as_mut(), fds_ptr, &out) {
            for fd in [rfd, wfd] {
                if let Ok(slot) = fds.borrow_mut().remove(fd) {
                    drop(slot);
                }
            }
            return Err(e);
        }
        Ok(0)
    }

    /// Reads from a pipe's read end.
    pub(crate) fn pipe_read(
        &mut self,
        pipe: &PipeRef,
        buf: &mut [u8],
        nonblock: bool,
    ) -> Result<usize, Errno> {
        let (id, n) = {
            let mut p = pipe.borrow_mut();
            if p.buf.is_empty() {
                if p.writers == 0 || buf.is_empty() {
                    return Ok(0);
                }
                if nonblock {
                    return Err(Errno::EAGAIN);
                }
                let id = p.id;
                drop(p);
                return Err(self.wait_for(WaitKey::Object(id), None, None));
            }
            let n = buf.len().min(p.buf.len());
            for (dst, src) in buf.iter_mut().zip(p.buf.drain(..n)) {
                *dst = src;
            }
            p.generation += 1;
            (p.id, n)
        };
        self.wake(WaitKey::Object(id), usize::MAX, u32::MAX);
        Ok(n)
    }

    /// `fcntl(fd, F_SETPIPE_SZ, size)` (fs/pipe.c, `pipe_set_size`): the size, an `unsigned int`,
    /// rounded up to a power of two pages and to one page at least; `EINVAL` above 2 GiB, and
    /// `EBUSY` when the pipe holds more pages than that. Growing it past
    /// `/proc/sys/fs/pipe-max-size` (1 MiB) needs `CAP_SYS_RESOURCE` (`EPERM`). The per-user
    /// bounds on pipe buffers (`pipe-user-pages-hard`, `-soft`) are not kept. Returns the size.
    pub(crate) fn pipe_set_size(&mut self, tid: Tid, pipe: &PipeRef, size: u64) -> SysResult {
        let size = size as u32 as usize;
        if size > 1 << 31 {
            return Err(Errno::EINVAL);
        }
        let size = size.max(PAGE).next_power_of_two();
        if size > pipe.borrow().capacity
            && size > PIPE_MAX_SIZE
            && !self.capable(
                tid,
                wasmshim_linux_abi::consts::capability::CAP_SYS_RESOURCE,
            )
        {
            return Err(Errno::EPERM);
        }
        let id = {
            let mut p = pipe.borrow_mut();
            if p.buf.len().div_ceil(PAGE) > size / PAGE {
                return Err(Errno::EBUSY);
            }
            p.capacity = size;
            p.generation += 1;
            p.id
        };
        // Writers waiting for room try again (Linux wakes them on every resize).
        self.wake(WaitKey::Object(id), usize::MAX, u32::MAX);
        Ok(size as u64)
    }

    /// Writes to a pipe's write end. A pipe without readers raises `SIGPIPE` and fails with
    /// `EPIPE`.
    pub(crate) fn pipe_write(
        &mut self,
        tid: Tid,
        pipe: &PipeRef,
        data: &[u8],
        nonblock: bool,
    ) -> Result<usize, Errno> {
        let (id, n) = {
            let mut p = pipe.borrow_mut();
            if p.readers == 0 {
                drop(p);
                let _ = self.send_to_thread(tid, signal::SIGPIPE);
                return Err(Errno::EPIPE);
            }
            let space = p.capacity.saturating_sub(p.buf.len());
            let fits = if data.len() <= PIPE_BUF {
                space >= data.len()
            } else {
                space > 0
            };
            if !fits {
                if nonblock {
                    return Err(Errno::EAGAIN);
                }
                let id = p.id;
                drop(p);
                return Err(self.wait_for(WaitKey::Object(id), None, None));
            }
            let n = data.len().min(space);
            p.buf.extend(&data[..n]);
            p.generation += 1;
            (p.id, n)
        };
        self.wake(WaitKey::Object(id), usize::MAX, u32::MAX);
        Ok(n)
    }

    /// A description of `end` closed (of FIFO `fifo`, if it was opened by name).
    pub(crate) fn pipe_end_closed(&mut self, pipe: &PipeRef, end: End, fifo: Option<Loc>) {
        let id = {
            let mut p = pipe.borrow_mut();
            if end.writes() {
                p.writers = p.writers.saturating_sub(1);
            }
            if end.reads() {
                p.readers = p.readers.saturating_sub(1);
            }
            p.generation += 1;
            p.id
        };
        self.wake(WaitKey::Object(id), usize::MAX, u32::MAX);
        if let Some(at) = fifo {
            self.fifo_forget_if_unused(at.ino);
        }
    }

    /// Opens FIFO `at` (fifo(7)): for reading, writing, or both (`O_RDWR`, which never waits).
    /// An open for reading waits for a writer, and one for writing for a reader; with
    /// `O_NONBLOCK` the first returns at once and the second is `ENXIO` with no reader. As in
    /// Linux, an opener counts as its end from the moment it asks, so a reader that opens while
    /// a writer's open waits reads no end of file; an open returns once its partner came, even
    /// if that one has gone again. One pipe stands behind the FIFO while an end is open or an
    /// opener waits; its bytes go with the last end.
    pub(crate) fn fifo_open(&mut self, tid: Tid, at: Loc, flags: u64) -> Result<FileKind, Errno> {
        let end = match flags & open::O_ACCMODE {
            open::O_RDONLY => End::Read,
            open::O_WRONLY => End::Write,
            _ => End::Both,
        };
        let nonblock = flags & open::O_NONBLOCK != 0;
        if !self.fifos.contains_key(&at.ino) {
            let id = self.new_object_id();
            let pipe = Rc::new(RefCell::new(Pipe {
                id,
                generation: 0,
                buf: VecDeque::new(),
                readers: 0,
                writers: 0,
                capacity: PIPE_CAPACITY,
            }));
            self.fifos.insert(
                at.ino,
                Fifo {
                    pipe,
                    waiting: BTreeMap::new(),
                },
            );
        }
        // This thread back from its wait on this FIFO: counted already.
        let resumed = match self.fifo_resuming {
            Some(r) if r.tid == tid && r.ino == at.ino && r.end == end => {
                self.fifo_resuming = None;
                Some(r.met)
            }
            _ => None,
        };
        let Some(f) = self.fifos.get_mut(&at.ino) else {
            return Err(Errno::ENXIO);
        };
        let (readers, writers) = {
            let p = f.pipe.borrow();
            (p.readers, p.writers)
        };
        let met = resumed == Some(true);
        let partner = match end {
            End::Both => true,
            End::Read => met || writers > 0,
            End::Write => met || readers > 0,
        };
        if !partner && nonblock && end == End::Write {
            self.fifo_forget_if_unused(at.ino);
            return Err(Errno::ENXIO);
        }
        if resumed.is_none() {
            let mut p = f.pipe.borrow_mut();
            if end.reads() {
                p.readers += 1;
            }
            if end.writes() {
                p.writers += 1;
            }
            p.generation += 1;
            drop(p);
            // The openers waiting for this end have met it.
            for (waiter, met) in f.waiting.values_mut() {
                if (waiter.writes() && end.reads()) || (waiter.reads() && end.writes()) {
                    *met = true;
                }
            }
            self.fifo_changed(at.ino);
        }
        let key = WaitKey::Personal(LinuxKey::Fifo(at.ino));
        if !partner && !nonblock {
            if let Some(f) = self.fifos.get_mut(&at.ino) {
                f.waiting.insert(tid, (end, false));
            }
            return Err(self.wait_for(key, None, None));
        }
        let Some(f) = self.fifos.get(&at.ino) else {
            return Err(Errno::ENXIO);
        };
        Ok(FileKind::Pipe {
            pipe: f.pipe.clone(),
            end,
            fifo: Some(at),
        })
    }

    /// An open by `tid` begins: if it comes back from a wait on a FIFO, its place there is
    /// held for [`Kernel::fifo_open`] while the path is looked up again.
    pub(crate) fn fifo_open_begins(&mut self, tid: Tid) {
        self.fifo_resuming = None;
        if self.fifos.is_empty() {
            return;
        }
        let found = self
            .fifos
            .iter_mut()
            .find_map(|(&ino, f)| f.waiting.remove(&tid).map(|(end, met)| (ino, end, met)));
        if let Some((ino, end, met)) = found {
            self.fifo_resuming = Some(Resuming { tid, ino, end, met });
        }
    }

    /// The open begun by [`Kernel::fifo_open_begins`] returned: a place it held and did not take
    /// back (its path now names something else, or it failed) is given up.
    pub(crate) fn fifo_open_ends(&mut self) {
        if let Some(r) = self.fifo_resuming.take() {
            self.fifo_uncount(r.ino, r.end);
        }
    }

    /// `tid`'s wait on `key` ended without its call coming back (a signal, its exit): an open
    /// of a FIFO it waited in no longer counts (Linux uncounts it as the wait ends).
    pub(crate) fn fifo_wait_ended(&mut self, key: WaitKey, tid: Tid) {
        let WaitKey::Personal(LinuxKey::Fifo(ino)) = key else {
            return;
        };
        let Some(end) = self
            .fifos
            .get_mut(&ino)
            .and_then(|f| f.waiting.remove(&tid))
            .map(|(end, _)| end)
        else {
            return;
        };
        self.fifo_uncount(ino, end);
    }

    /// One opener of `end` of FIFO `ino` gone before its open returned.
    fn fifo_uncount(&mut self, ino: Ino, end: End) {
        let Some(f) = self.fifos.get(&ino) else {
            return;
        };
        {
            let mut p = f.pipe.borrow_mut();
            if end.reads() {
                p.readers = p.readers.saturating_sub(1);
            }
            if end.writes() {
                p.writers = p.writers.saturating_sub(1);
            }
            p.generation += 1;
        }
        self.fifo_changed(ino);
        self.fifo_forget_if_unused(ino);
    }

    /// Wakes what waits on FIFO `ino`: its openers, and its pipe's readers, writers and pollers.
    fn fifo_changed(&mut self, ino: Ino) {
        if let Some(f) = self.fifos.get(&ino) {
            let id = f.pipe.borrow().id;
            self.wake(WaitKey::Object(id), usize::MAX, u32::MAX);
        }
        self.wake(WaitKey::Personal(LinuxKey::Fifo(ino)), usize::MAX, u32::MAX);
    }

    /// Lets FIFO `ino`'s pipe go once no end of it is open and no opener waits.
    fn fifo_forget_if_unused(&mut self, ino: Ino) {
        let unused = self.fifos.get(&ino).is_some_and(|f| {
            let p = f.pipe.borrow();
            p.readers == 0 && p.writers == 0 && f.waiting.is_empty()
        });
        if unused {
            self.fifos.remove(&ino);
        }
    }
}

/// An open coming back from its wait on a FIFO, while it looks its path up again.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Resuming {
    tid: Tid,
    ino: Ino,
    end: End,
    met: bool,
}
