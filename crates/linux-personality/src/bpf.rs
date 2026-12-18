//! bpf(2) and the bpf file system (the `bpf` feature): the objects are
//! [`wasmshim_linux_bpf`]'s; here are their descriptors, their pins and who asks.
//!
//! A descriptor of an object is an open file description of an anonymous inode
//! ([`FileKind::Bpf`]): one reference of the object for each description, let go at its last
//! close. A pin is an inode of a bpf file system ([`Node::Bpf`]): one reference for each, let
//! go when its last name goes ([`crate::vfs::Vfs::take_dropped_pins`]). Each mount of `bpf` is
//! an instance of its own, as Linux's are.
//!
//! A program is checked and translated at load. Programs attached to a cgroup run at the hooks of
//! the module `bpf_hooks`; what may be attached is `wasmshim_linux_bpf::attach`'s to say.

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::{capability, open};
use wasmshim_linux_bpf::{Bpf, Caller, Env, Handle, Kind, ObjId, Outcome};

use wasmshim_linux_abi::structs::Timespec;

use crate::fd::{FileKind, open_file};
use crate::host::Host;
use crate::kernel::{Kernel, Tid};
use crate::syscall::SysResult;
use crate::vfs::mounts::FsKind;
use crate::vfs::{Ino, Node};
use crate::walk::Change;

/// `CAP_NET_ADMIN`, `CAP_PERFMON`, `CAP_BPF`.
const CAP_NET_ADMIN: u32 = 12;
const CAP_PERFMON: u32 = 38;
const CAP_BPF: u32 = 39;

/// What the objects may hold: the kernel's `bpf_bytes` ([`crate::Limits`]).
pub(crate) fn limits(bytes: u64) -> wasmshim_linux_bpf::Limits {
    wasmshim_linux_bpf::Limits { bytes }
}

/// A fresh machine's objects: none.
pub(crate) fn new_bpf(bytes: u64) -> Bpf {
    // One possible CPU, as sysfs says.
    Bpf::new(limits(bytes), 1)
}

/// What a command reads and writes of its caller.
struct CallEnv<'a> {
    k: &'a mut Kernel,
    tid: Tid,
    who: Caller,
    now: u64,
}

impl Env for CallEnv<'_> {
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Errno> {
        let mm = self.k.mm(self.tid);
        let mut mm = mm.borrow_mut();
        let data = crate::uaccess::read_bytes(mm.mem.as_mut(), addr, buf.len())?;
        buf.copy_from_slice(&data);
        Ok(())
    }

    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Errno> {
        let mm = self.k.mm(self.tid);
        let mut mm = mm.borrow_mut();
        crate::uaccess::write_bytes(mm.mem.as_mut(), addr, data)
    }

    fn read_path(&mut self, addr: u64) -> Result<Vec<u8>, Errno> {
        let mm = self.k.mm(self.tid);
        let mut mm = mm.borrow_mut();
        crate::uaccess::read_path(mm.mem.as_mut(), addr)
    }

    fn object(&mut self, fd: u32) -> Result<Handle, Errno> {
        let file = self.k.file(self.tid, u64::from(fd))?;
        let f = file.borrow();
        match f.kind {
            FileKind::Bpf { obj } => {
                let acc = f.flags & open::O_ACCMODE;
                Ok(Handle {
                    obj,
                    read: acc != open::O_WRONLY,
                    write: acc != open::O_RDONLY,
                })
            }
            _ => Err(Errno::EINVAL),
        }
    }

    fn cgroup(&mut self, fd: u32) -> Result<Vec<u64>, Errno> {
        let g = self.k.bpf_group_of_fd(self.tid, fd)?;
        Ok(self.k.bpf_chain(g))
    }

    fn caller(&self) -> Caller {
        self.who
    }

    fn now(&self) -> u64 {
        self.now
    }
}

/// A ring buffer's memory, kept by the kernel for as long as its map lives.
#[derive(Clone)]
pub(crate) struct BpfRing {
    /// The pages every mapping of it shares.
    pub(crate) mem: crate::shm::MemRef,
    /// The map's Linux id when the memory was made: a handle that comes to name another object
    /// is told apart by it.
    pub(crate) id: u32,
    /// Whether the entry holds the map once, for the mappings that share its memory.
    pub(crate) held: bool,
}

impl Kernel {
    /// `bpf(cmd, attr, size)`.
    pub(crate) fn sys_bpf(
        &mut self,
        tid: Tid,
        cmd: u64,
        attr: u64,
        size: u64,
        host: &mut dyn Host,
    ) -> SysResult {
        let cmd = u32::try_from(cmd).map_err(|_| Errno::EINVAL)?;
        let size = u32::try_from(size).map_err(|_| Errno::E2BIG)?;
        self.bpf_rings_sweep();
        #[cfg(feature = "selinux")]
        self.sel_bpf_command(tid, cmd, host)?;
        let who = self.bpf_caller(tid);
        let now = host.monotonic_ns();
        let mut bpf = std::mem::replace(&mut self.bpf, Bpf::new(Default::default(), 1));
        let out = {
            let mut env = CallEnv {
                k: self,
                tid,
                who,
                now,
            };
            bpf.command(cmd, attr, size, &mut env)
        };
        self.bpf = bpf;
        for line in self.bpf.take_notes() {
            self.printk(4, line.as_bytes(), now);
        }
        match out? {
            Outcome::Value(v) => Ok(v),
            Outcome::Fd { obj, read, write } => self.bpf_fd(tid, obj, read, write),
            Outcome::Pin { obj, path } => self.bpf_pin(tid, obj, &path, host).map(|()| 0),
            Outcome::Get { path, read, write } => self.bpf_get(tid, &path, read, write),
            _ => Err(Errno::EINVAL),
        }
    }

    /// Who `tid` is, for the objects' rules.
    fn bpf_caller(&mut self, tid: Tid) -> Caller {
        let admin = self.capable_noaudit(tid, capability::CAP_SYS_ADMIN);
        Caller {
            uid: self.creds(tid).ruid,
            bpf: admin || self.capable_noaudit(tid, CAP_BPF),
            net_admin: self.capable_noaudit(tid, CAP_NET_ADMIN),
            perfmon: admin || self.capable_noaudit(tid, CAP_PERFMON),
            sys_admin: admin,
            #[cfg(feature = "selinux")]
            label: self.sel_bpf_label(tid),
            #[cfg(not(feature = "selinux"))]
            label: 0,
        }
    }

    /// A new descriptor of `obj`, close-on-exec; its reference is already counted.
    fn bpf_fd(&mut self, tid: Tid, obj: ObjId, read: bool, write: bool) -> SysResult {
        let acc = match (read, write) {
            (true, false) => open::O_RDONLY,
            (false, true) => open::O_WRONLY,
            _ => open::O_RDWR,
        };
        // Who is given it may hold it (SELinux's `bpf_map` and `bpf_prog`).
        #[cfg(feature = "selinux")]
        {
            let sid = self.sel_bpf_label(tid);
            if let Err(e) = self.sel_bpf_fd(Some(tid), sid, obj, (read, write)) {
                self.bpf.release(obj);
                return Err(e);
            }
        }
        let name = self.bpf.kind_of(obj).map_or("bpf", Kind::anon_name);
        let path = format!("anon_inode:{name}");
        let file = open_file(FileKind::Bpf { obj }, acc, path.as_bytes());
        match self.fds(tid).borrow_mut().insert(file, true, 0) {
            Ok(fd) => Ok(fd as u64),
            Err(e) => {
                self.bpf.release(obj);
                Err(e)
            }
        }
    }

    /// `BPF_OBJ_PIN`: a pin of `obj` at `path`, which must be in a bpf file system (`EPERM`
    /// else); a name there already is `EEXIST`. Its mode is 0600 less the umask.
    fn bpf_pin(
        &mut self,
        tid: Tid,
        obj: ObjId,
        path: &[u8],
        host: &mut dyn Host,
    ) -> Result<(), Errno> {
        let (parent, name) = self.parent_of(
            tid,
            wasmshim_linux_abi::consts::at::AT_FDCWD as u64,
            path,
            Change::Mknod,
        )?;
        if !self.on_bpffs(parent.ino) {
            return Err(Errno::EPERM);
        }
        let perm = 0o600 & !self.umask_of(tid);
        let now = Timespec::from_nanos(host.realtime_ns());
        #[cfg(feature = "selinux")]
        let label =
            self.sel_new_label(tid, parent.ino, &name, wasmshim_linux_selinux::Class::File)?;
        let _pin = self.vfs.mkpin(parent.ino, &name, perm, obj.0, now)?;
        self.own_new(tid, parent.ino, _pin);
        #[cfg(feature = "selinux")]
        self.sel_set_label(_pin, label, now);
        self.bpf.hold(obj);
        Ok(())
    }

    /// `BPF_OBJ_GET`: the object pinned at `path`, opened with the access asked. A file that
    /// is no pin is `EACCES` (gk: Linux's answer for an inode of another type). A pin's mode
    /// is kept and not enforced, as no file's is here.
    fn bpf_get(&mut self, tid: Tid, path: &[u8], read: bool, write: bool) -> SysResult {
        let place = self.find_at(
            tid,
            wasmshim_linux_abi::consts::at::AT_FDCWD as u64,
            path,
            true,
        )?;
        let Some(at) = self.loc_of(&place) else {
            return Err(Errno::EACCES);
        };
        let Node::Bpf(raw) = self.vfs.inode(at.ino).node else {
            return Err(Errno::EACCES);
        };
        match self.bpf.open(ObjId(raw), read, write)? {
            Outcome::Fd { obj, read, write } => self.bpf_fd(tid, obj, read, write),
            _ => Err(Errno::EINVAL),
        }
    }

    /// Whether directory `dir` is in a bpf file system.
    pub(crate) fn on_bpffs(&self, dir: Ino) -> bool {
        let sb = self.vfs.inode(dir).sb;
        self.vfs
            .mounts
            .sbs
            .get(&sb)
            .is_some_and(|s| s.kind == FsKind::Bpf)
    }

    /// A bpf file system takes directories, symbolic links and pins, and no other file: a
    /// regular file made by `open(O_CREAT)` or a node made by `mknod` is `EACCES` (as Linux 6.12
    /// answers). A name that exists is the caller's to answer for.
    pub(crate) fn bpffs_may_create(&self, dir: Ino, name: &[u8]) -> Result<(), Errno> {
        if !self.on_bpffs(dir) || self.vfs.lookup(dir, name).is_ok() {
            return Ok(());
        }
        Err(Errno::EACCES)
    }

    /// Lets go of the objects of pins whose last name went.
    pub(crate) fn bpf_drop_pins(&mut self) {
        for raw in self.vfs.take_dropped_pins() {
            self.bpf.release(ObjId(raw));
        }
        self.bpf_rings_sweep();
    }

    /// A description of an object closed for the last time.
    pub(crate) fn bpf_closed(&mut self, obj: ObjId) {
        self.bpf.release(obj);
        self.bpf_rings_sweep();
    }

    /// Settles the ring buffers' table. A mapping holds its ring buffer, as Linux's does: an
    /// entry's hold is let go of once no mapping shares its memory (no reference to it besides
    /// the table's). An entry goes with its map: once the object is freed, or its handle names
    /// another object (its Linux id differs). No mapping says when it goes, so this is asked
    /// where whether a map still lives can be seen: when a description or a pin of an object
    /// goes, before each bpf(2) command and before a checkpoint.
    pub(crate) fn bpf_rings_sweep(&mut self) {
        let unmapped: Vec<ObjId> = self
            .bpf_rings
            .iter()
            .filter(|(_, r)| r.held && std::rc::Rc::strong_count(&r.mem) == 1)
            .map(|(obj, _)| *obj)
            .collect();
        for obj in unmapped {
            if let Some(r) = self.bpf_rings.get_mut(&obj) {
                r.held = false;
            }
            self.bpf.release(obj);
        }
        let bpf = &self.bpf;
        self.bpf_rings
            .retain(|obj, r| bpf.id_of(*obj) == Some(r.id));
    }

    /// The memory of ring buffer `obj`, made at its first mapping: `bytes` of zeros, an empty
    /// ring. It is kept as long as the map lives; while a mapping shares it, it holds the map
    /// ([`Kernel::bpf_rings_sweep`]). Charged once, at the map's creation (its declared size);
    /// the substrate holds a page only once it is touched.
    pub(crate) fn bpf_ring_memory(
        &mut self,
        obj: ObjId,
        bytes: u64,
    ) -> Result<crate::shm::MemRef, Errno> {
        let id = self.bpf.id_of(obj).ok_or(Errno::ENODEV)?;
        if self.bpf_rings.get(&obj).is_some_and(|r| r.id != id) {
            self.bpf_rings.remove(&obj);
        }
        if let Some(r) = self.bpf_rings.get(&obj) {
            let (mem, held) = (r.mem.clone(), r.held);
            if !held
                && self.bpf.hold(obj)
                && let Some(r) = self.bpf_rings.get_mut(&obj)
            {
                r.held = true;
            }
            return Ok(mem);
        }
        let mem = self.new_mem_object(None, Some(bytes))?;
        if !self.bpf.hold(obj) {
            return Err(Errno::ENODEV);
        }
        self.bpf_rings.insert(
            obj,
            BpfRing {
                mem: mem.clone(),
                id,
                held: true,
            },
        );
        Ok(mem)
    }

    /// The consumer and producer positions ring buffer `obj`'s memory holds, as words anyone
    /// with a mapping may have written: zeros before its first mapping.
    pub(crate) fn bpf_ring_positions(&self, obj: ObjId) -> (u64, u64) {
        let Some(m) = self.bpf_rings.get(&obj).map(|r| &r.mem) else {
            return (0, 0);
        };
        let word = |at: u64| {
            let mut b = [0u8; 8];
            m.pages
                .read(at, &mut b)
                .map_or(0, |()| u64::from_le_bytes(b))
        };
        (
            word(wasmshim_linux_bpf::CONSUMER_POS),
            word(wasmshim_linux_bpf::PRODUCER_POS),
        )
    }

    /// `SO_ATTACH_BPF` and `SO_ATTACH_REUSEPORT_EBPF` with the program behind `fd`: asks the
    /// one attach place, which refuses.
    pub(crate) fn bpf_attach_socket(&mut self, tid: Tid, fd: u32, reuseport: bool) -> Errno {
        let obj = match self.file(tid, u64::from(fd)) {
            Ok(file) => match file.borrow().kind {
                FileKind::Bpf { obj } => obj,
                _ => return Errno::EINVAL,
            },
            Err(e) => return e,
        };
        self.bpf.attach_socket(obj, reuseport)
    }

    /// `kernel.unprivileged_bpf_disabled`, `net.core.bpf_jit_enable`,
    /// `net.core.bpf_jit_kallsyms` as read.
    pub(crate) fn bpf_ctl_text(&self, which: BpfCtl) -> String {
        let v = match which {
            BpfCtl::UnprivilegedDisabled => self.bpf.unprivileged_disabled(),
            BpfCtl::JitEnable => self.bpf.jit_enable(),
            BpfCtl::JitKallsyms => self.bpf.jit_kallsyms(),
        };
        format!("{v}\n")
    }

    /// A write of one of them: by a writer with `CAP_SYS_ADMIN` only (`EPERM`, gk), a decimal
    /// integer the setting takes (`EINVAL` else).
    pub(crate) fn bpf_ctl_write(
        &mut self,
        tid: Tid,
        which: BpfCtl,
        data: &[u8],
    ) -> Result<(), Errno> {
        if !self.capable(tid, capability::CAP_SYS_ADMIN) {
            return Err(Errno::EPERM);
        }
        let text = std::str::from_utf8(data).map_err(|_| Errno::EINVAL)?;
        let v: u64 = text.trim().parse().map_err(|_| Errno::EINVAL)?;
        match which {
            BpfCtl::UnprivilegedDisabled => self.bpf.set_unprivileged_disabled(v),
            BpfCtl::JitEnable => self.bpf.set_jit_enable(v),
            BpfCtl::JitKallsyms => self.bpf.set_jit_kallsyms(v),
        }
    }
}

/// The settings of bpf(2) under `/proc/sys`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BpfCtl {
    /// `/proc/sys/kernel/unprivileged_bpf_disabled`.
    UnprivilegedDisabled,
    /// `/proc/sys/net/core/bpf_jit_enable`.
    JitEnable,
    /// `/proc/sys/net/core/bpf_jit_kallsyms`.
    JitKallsyms,
}

impl BpfCtl {
    pub(crate) fn code(self) -> u8 {
        match self {
            Self::UnprivilegedDisabled => 0,
            Self::JitEnable => 1,
            Self::JitKallsyms => 2,
        }
    }

    pub(crate) fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            0 => Self::UnprivilegedDisabled,
            1 => Self::JitEnable,
            2 => Self::JitKallsyms,
            _ => return None,
        })
    }

    /// The setting at `key`, if it is one.
    pub(crate) fn of(key: &[u8]) -> Option<Self> {
        Some(match key {
            b"/proc/sys/kernel/unprivileged_bpf_disabled" => Self::UnprivilegedDisabled,
            b"/proc/sys/net/core/bpf_jit_enable" => Self::JitEnable,
            b"/proc/sys/net/core/bpf_jit_kallsyms" => Self::JitKallsyms,
            _ => return None,
        })
    }
}
