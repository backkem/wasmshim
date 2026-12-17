//! A small machine for the driver's tests: processes with memory, descriptor tables and
//! mapped areas, and helpers that write commands and read returns as a process would.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use wasmshim_linux_abi::Errno;

use crate::uapi::{FlatObject, TransactionData, WriteRead, bc, br, ioctl};
use crate::{Area, Binder, Caller, Env, Fault, Outcome};

/// An area of bytes the test can look into.
#[derive(Clone, Debug)]
pub struct VecArea(pub Rc<RefCell<Vec<u8>>>);

impl VecArea {
    pub fn new(len: usize) -> Self {
        Self(Rc::new(RefCell::new(vec![0; len])))
    }
}

impl Area for VecArea {
    fn read(&self, offset: u64, buf: &mut [u8]) -> bool {
        let v = self.0.borrow();
        let Some(s) = usize::try_from(offset)
            .ok()
            .and_then(|o| v.get(o..o.checked_add(buf.len())?))
        else {
            return false;
        };
        buf.copy_from_slice(s);
        true
    }
    fn write(&self, offset: u64, data: &[u8]) -> bool {
        let mut v = self.0.borrow_mut();
        let Some(s) = usize::try_from(offset)
            .ok()
            .and_then(|o| v.get_mut(o..o.checked_add(data.len())?))
        else {
            return false;
        };
        s.copy_from_slice(data);
        true
    }
}

pub const MEM: u64 = 0x1000_0000;
pub const MEM_LEN: usize = 1 << 20;
pub const AREA: u64 = 0x2000_0000;
pub const AREA_LEN: u64 = 128 << 10;

/// A process of the machine.
pub struct Proc {
    pub id: u64,
    pub euid: u32,
    pub mem: Vec<u8>,
    pub next: u64,
    pub area: Option<VecArea>,
    pub fds: BTreeMap<u32, u32>,
}

/// The machine: a driver, processes, and files counted by references.
pub struct World {
    pub b: Binder<u32, VecArea>,
    pub procs: BTreeMap<u32, Proc>,
    /// Each file and how many references to it there are (descriptors and the driver's).
    pub files: BTreeMap<u32, u32>,
    pub next_file: u32,
    /// The security hooks that refuse (`"set_context_mgr"`, `"transact"`, `"transfer_binder"`,
    /// `"transfer_file"`), each asked recorded in `asked` with the two processes' ids.
    pub refuse: BTreeSet<&'static str>,
    pub asked: Vec<(&'static str, u64, u64)>,
    /// What the security hook says of each process's context, if anything.
    pub contexts: BTreeMap<u64, Vec<u8>>,
}

struct E<'w> {
    p: &'w mut Proc,
    files: &'w mut BTreeMap<u32, u32>,
    refuse: &'w BTreeSet<&'static str>,
    asked: &'w mut Vec<(&'static str, u64, u64)>,
    contexts: &'w BTreeMap<u64, Vec<u8>>,
}

impl E<'_> {
    fn hook(&mut self, name: &'static str, from: u64, to: u64) -> Result<(), Errno> {
        self.asked.push((name, from, to));
        if self.refuse.contains(name) {
            Err(Errno::EACCES)
        } else {
            Ok(())
        }
    }
}

impl Env for E<'_> {
    type File = u32;
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Fault> {
        if let Some(a) = &self.p.area
            && let Some(o) = addr.checked_sub(AREA)
        {
            return if a.read(o, buf) { Ok(()) } else { Err(Fault) };
        }
        let o = addr.checked_sub(MEM).ok_or(Fault)?;
        let o = usize::try_from(o).map_err(|_| Fault)?;
        let s = self
            .p
            .mem
            .get(o..o.checked_add(buf.len()).ok_or(Fault)?)
            .ok_or(Fault)?;
        buf.copy_from_slice(s);
        Ok(())
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Fault> {
        let o = addr.checked_sub(MEM).ok_or(Fault)?;
        let o = usize::try_from(o).map_err(|_| Fault)?;
        let s = self
            .p
            .mem
            .get_mut(o..o.checked_add(data.len()).ok_or(Fault)?)
            .ok_or(Fault)?;
        s.copy_from_slice(data);
        Ok(())
    }
    fn file(&mut self, fd: u32) -> Option<u32> {
        let f = *self.p.fds.get(&fd)?;
        *self.files.entry(f).or_insert(0) += 1;
        Some(f)
    }
    fn install(&mut self, file: u32) -> Result<u32, Errno> {
        let fd = (0u32..)
            .find(|fd| !self.p.fds.contains_key(fd))
            .unwrap_or(0);
        if fd >= 64 {
            self.release(file);
            return Err(Errno::EMFILE);
        }
        self.p.fds.insert(fd, file);
        Ok(fd)
    }
    fn close(&mut self, fd: u32) {
        if let Some(f) = self.p.fds.remove(&fd) {
            self.release(f);
        }
    }
    fn release(&mut self, file: u32) {
        if let Some(n) = self.files.get_mut(&file) {
            *n -= 1;
            if *n == 0 {
                self.files.remove(&file);
            }
        }
    }
    fn may_set_context_mgr(&mut self, mgr: u64) -> Result<(), Errno> {
        let me = self.p.id;
        self.hook("set_context_mgr", me, mgr)
    }
    fn may_transact(&mut self, from: u64, to: u64) -> Result<(), Errno> {
        self.hook("transact", from, to)
    }
    fn may_transfer_binder(&mut self, from: u64, to: u64) -> Result<(), Errno> {
        self.hook("transfer_binder", from, to)
    }
    fn may_transfer_file(&mut self, from: u64, to: u64, _: &u32) -> Result<(), Errno> {
        self.hook("transfer_file", from, to)
    }
    fn security_context(&mut self, from: u64) -> Option<Vec<u8>> {
        self.contexts.get(&from).cloned()
    }
}

/// A return the driver wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ret {
    Noop,
    SpawnLooper,
    Complete,
    SpamSuspect,
    Transaction(TransactionData, Option<u64>),
    Reply(TransactionData),
    Node(u32, u64, u64),
    DeadBinder(u64),
    ClearDone(u64),
    Error(u32),
}

impl Default for World {
    fn default() -> Self {
        Self::new()
    }
}

impl World {
    pub fn new() -> Self {
        let mut b = Binder::new(b"test:ctx");
        b.add_device(b"binder");
        Self {
            b,
            procs: BTreeMap::new(),
            files: BTreeMap::new(),
            next_file: 1,
            refuse: BTreeSet::new(),
            asked: Vec::new(),
            contexts: BTreeMap::new(),
        }
    }

    /// A process `pid` that opened the device and mapped its area.
    pub fn spawn(&mut self, pid: u32) {
        let id = u64::from(pid) * 1000;
        self.b.open(id, 0, pid, 1000 + pid).unwrap();
        let area = VecArea::new(AREA_LEN as usize);
        self.b.mmap_check(id, pid, false).unwrap();
        self.b.mmap(id, AREA, AREA_LEN, area.clone());
        self.procs.insert(
            pid,
            Proc {
                id,
                euid: 1000 + pid,
                mem: vec![0; MEM_LEN],
                next: MEM,
                area: Some(area),
                fds: BTreeMap::new(),
            },
        );
    }

    /// A new file, at descriptor `fd` of `pid`.
    pub fn new_file(&mut self, pid: u32, fd: u32) -> u32 {
        let f = self.next_file;
        self.next_file += 1;
        self.files.insert(f, 1);
        self.procs.get_mut(&pid).unwrap().fds.insert(fd, f);
        f
    }

    /// Puts `data` in `pid`'s memory; its address.
    pub fn put(&mut self, pid: u32, data: &[u8]) -> u64 {
        let p = self.procs.get_mut(&pid).unwrap();
        let at = p.next;
        let o = (at - MEM) as usize;
        p.mem[o..o + data.len()].copy_from_slice(data);
        p.next = (at + data.len() as u64 + 15) & !15;
        at
    }

    pub fn ioctl(&mut self, pid: u32, tid: u32, cmd: u32, arg: u64) -> Result<Outcome, Errno> {
        self.ioctl_nb(pid, tid, cmd, arg, false)
    }

    pub fn ioctl_nb(
        &mut self,
        pid: u32,
        tid: u32,
        cmd: u32,
        arg: u64,
        nonblock: bool,
    ) -> Result<Outcome, Errno> {
        let p = self.procs.get_mut(&pid).unwrap();
        let caller = Caller {
            pid,
            tid,
            euid: p.euid,
        };
        let id = p.id;
        let mut env = E {
            p,
            files: &mut self.files,
            refuse: &self.refuse,
            asked: &mut self.asked,
            contexts: &self.contexts,
        };
        self.b.ioctl(id, caller, cmd, arg, nonblock, &mut env)
    }

    /// Thread `tid` of `pid` stops waiting without a call (a signal, or its end).
    pub fn interrupt(&mut self, pid: u32, tid: u32) {
        let id = self.procs[&pid].id;
        self.b.wait_ended(id, tid);
    }

    /// Closes the device in `pid` (its last reference).
    pub fn close(&mut self, pid: u32) {
        let mut p = self.procs.remove(&pid).unwrap();
        let id = p.id;
        let mut env = E {
            p: &mut p,
            files: &mut self.files,
            refuse: &self.refuse,
            asked: &mut self.asked,
            contexts: &self.contexts,
        };
        self.b.release(id, &mut env);
        for (_, f) in std::mem::take(&mut p.fds) {
            if let Some(n) = self.files.get_mut(&f) {
                *n -= 1;
                if *n == 0 {
                    self.files.remove(&f);
                }
            }
        }
    }

    /// One `BINDER_WRITE_READ` by thread `tid` of `pid`: the commands, room for `read` bytes
    /// of returns. The ioctl's outcome, the write consumed, and the returns.
    pub fn wr_nb(
        &mut self,
        pid: u32,
        tid: u32,
        write: &[u8],
        read: u64,
        nonblock: bool,
    ) -> (Result<Outcome, Errno>, u64, Vec<Ret>) {
        let wbuf = if write.is_empty() {
            0
        } else {
            self.put(pid, write)
        };
        let rbuf = self.put(pid, &vec![0u8; read as usize]);
        let bwr = WriteRead {
            write_size: write.len() as u64,
            write_buffer: wbuf,
            read_size: read,
            read_buffer: rbuf,
            ..WriteRead::default()
        };
        let at = self.put(pid, &bwr.bytes());
        let r = self.ioctl_nb(pid, tid, ioctl::BINDER_WRITE_READ, at, nonblock);
        let p = &self.procs[&pid];
        let o = (at - MEM) as usize;
        let out = WriteRead::parse(p.mem[o..o + 48].try_into().unwrap());
        let ro = (rbuf - MEM) as usize;
        let bytes = p.mem[ro..ro + out.read_consumed as usize].to_vec();
        (r, out.write_consumed, parse_returns(&bytes))
    }

    /// As [`World::wr_nb`], blocking, and expecting the call to return.
    pub fn wr(&mut self, pid: u32, tid: u32, write: &[u8]) -> Vec<Ret> {
        let (r, _, rets) = self.wr_nb(pid, tid, write, 512, false);
        assert!(
            matches!(r, Ok(Outcome::Done(0) | Outcome::Block)),
            "{r:?} {rets:?}"
        );
        rets
    }

    /// A read that must not wait (`O_NONBLOCK`): what is there.
    pub fn poll_read(&mut self, pid: u32, tid: u32) -> Vec<Ret> {
        let (r, _, rets) = self.wr_nb(pid, tid, &[], 512, true);
        assert!(
            matches!(r, Ok(Outcome::Done(0)) | Err(Errno::EAGAIN)),
            "{r:?}"
        );
        rets
    }

    /// `BC_TRANSACTION` (or another of its shape) to `handle` with `data` and objects at
    /// `offsets`, written into `pid`'s memory.
    #[allow(clippy::too_many_arguments)]
    pub fn txn_cmd(
        &mut self,
        pid: u32,
        cmd: u32,
        handle: u32,
        code: u32,
        flags: u32,
        data: &[u8],
        offsets: &[u64],
    ) -> Vec<u8> {
        let d = self.put(pid, data);
        let ob: Vec<u8> = offsets.iter().flat_map(|o| o.to_le_bytes()).collect();
        let o = self.put(pid, &ob);
        let tr = TransactionData {
            target: u64::from(handle),
            code,
            flags,
            data_size: data.len() as u64,
            offsets_size: ob.len() as u64,
            buffer: d,
            offsets: o,
            ..TransactionData::default()
        };
        let mut v = cmd.to_le_bytes().to_vec();
        v.extend_from_slice(&tr.bytes());
        v
    }

    /// The `len` bytes at user address `addr` of `pid`'s area.
    pub fn area_bytes(&self, pid: u32, addr: u64, len: u64) -> Vec<u8> {
        let a = self.procs[&pid].area.as_ref().unwrap();
        let mut v = vec![0; len as usize];
        assert!(a.read(addr - AREA, &mut v));
        v
    }
}

/// A command with one `u32`.
pub fn cmd32(cmd: u32, v: u32) -> Vec<u8> {
    let mut b = cmd.to_le_bytes().to_vec();
    b.extend_from_slice(&v.to_le_bytes());
    b
}

/// A command with one `u64`.
pub fn cmd64(cmd: u32, v: u64) -> Vec<u8> {
    let mut b = cmd.to_le_bytes().to_vec();
    b.extend_from_slice(&v.to_le_bytes());
    b
}

/// A command with a pointer and a cookie.
pub fn cmd_ptr_cookie(cmd: u32, ptr: u64, cookie: u64) -> Vec<u8> {
    let mut b = cmd.to_le_bytes().to_vec();
    b.extend_from_slice(&ptr.to_le_bytes());
    b.extend_from_slice(&cookie.to_le_bytes());
    b
}

/// A command with a handle and a cookie (packed).
pub fn cmd_handle_cookie(cmd: u32, handle: u32, cookie: u64) -> Vec<u8> {
    let mut b = cmd.to_le_bytes().to_vec();
    b.extend_from_slice(&handle.to_le_bytes());
    b.extend_from_slice(&cookie.to_le_bytes());
    b
}

/// A local object as a flat object.
pub fn binder_obj(ptr: u64, cookie: u64, flags: u32) -> [u8; 24] {
    FlatObject {
        kind: crate::uapi::object::BINDER,
        flags,
        binder: ptr,
        cookie,
    }
    .bytes()
}

/// A handle as a flat object.
pub fn handle_obj(handle: u32) -> [u8; 24] {
    FlatObject {
        kind: crate::uapi::object::HANDLE,
        flags: 0,
        binder: u64::from(handle),
        cookie: 0,
    }
    .bytes()
}

/// A descriptor as an object.
pub fn fd_obj(fd: u32) -> [u8; 24] {
    FlatObject {
        kind: crate::uapi::object::FD,
        flags: 0,
        binder: u64::from(fd),
        cookie: 0,
    }
    .bytes()
}

/// Reads the returns in `b`.
pub fn parse_returns(mut b: &[u8]) -> Vec<Ret> {
    let mut out = Vec::new();
    let u32_ = |b: &[u8]| u32::from_le_bytes(b[..4].try_into().unwrap());
    let u64_ = |b: &[u8]| u64::from_le_bytes(b[..8].try_into().unwrap());
    while b.len() >= 4 {
        let cmd = u32_(b);
        b = &b[4..];
        let r = match cmd {
            br::NOOP => Ret::Noop,
            br::SPAWN_LOOPER => Ret::SpawnLooper,
            br::TRANSACTION_COMPLETE => Ret::Complete,
            br::ONEWAY_SPAM_SUSPECT => Ret::SpamSuspect,
            br::TRANSACTION | br::REPLY | br::TRANSACTION_SEC_CTX => {
                let tr = TransactionData::parse(b[..64].try_into().unwrap());
                b = &b[64..];
                match cmd {
                    br::REPLY => Ret::Reply(tr),
                    br::TRANSACTION => Ret::Transaction(tr, None),
                    _ => {
                        let c = u64_(b);
                        b = &b[8..];
                        Ret::Transaction(tr, Some(c))
                    }
                }
            }
            br::INCREFS | br::ACQUIRE | br::RELEASE | br::DECREFS => {
                let (p, c) = (u64_(b), u64_(&b[8..]));
                b = &b[16..];
                Ret::Node(cmd, p, c)
            }
            br::DEAD_BINDER | br::CLEAR_DEATH_NOTIFICATION_DONE => {
                let c = u64_(b);
                b = &b[8..];
                if cmd == br::DEAD_BINDER {
                    Ret::DeadBinder(c)
                } else {
                    Ret::ClearDone(c)
                }
            }
            other => Ret::Error(other),
        };
        out.push(r);
    }
    out
}

/// `BC_ENTER_LOOPER`.
pub fn enter_looper() -> Vec<u8> {
    bc::ENTER_LOOPER.to_le_bytes().to_vec()
}

impl World {
    /// Commands only, no read.
    pub fn send(&mut self, pid: u32, tid: u32, write: &[u8]) {
        let (r, consumed, _) = self.wr_nb(pid, tid, write, 0, false);
        assert_eq!((r, consumed), (Ok(Outcome::Done(0)), write.len() as u64));
    }
}
