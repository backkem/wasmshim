//! Capabilities: each thread's sets ([`wasmshim_linux_capability::Caps`]) wired to the system
//! calls that read and change them, to the calls that ask for one, and to `execve`.
//!
//! The rules are the capability crate's; this module reads the guest's arguments, finds the
//! thread, and stores what comes back. User ids are kept per process here (a C library's
//! `setuid` changes every thread's), so a change of them moves the sets of every thread of the
//! process, each by its own securebits.

use wasmshim_kernel::checkpoint::{Ckpt, CkptError, Reader, Writer};
use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::capability::{
    CAP_FSETID, CAP_SETFCAP, CAP_SETPCAP, CAP_SYS_ADMIN, VERSION_1, VERSION_2, VERSION_3,
    XATTR_NAME_CAPS,
};
use wasmshim_linux_abi::consts::mode::{S_ISGID, S_ISUID};
use wasmshim_linux_abi::consts::prctl;
pub(crate) use wasmshim_linux_capability::Caps;
use wasmshim_linux_capability::{ExecFile, Ids};

use crate::kernel::{Kernel, Pid, Tid};
use crate::syscall::{Creds, SysResult};
use crate::uaccess::{read_bytes, write_bytes, write_u32};
use crate::vfs::{Ino, Node};
use wasmshim_linux_abi::structs::Timespec;

/// Writes a thread's sets to a checkpoint.
pub(crate) fn save_caps(c: &Caps, w: &mut Writer) {
    let (sets, bits) = c.parts();
    sets.save(w);
    bits.save(w);
}

/// Reads a thread's sets from a checkpoint, refusing sets no thread can hold.
pub(crate) fn load_caps(r: &mut Reader<'_>) -> Result<Caps, CkptError> {
    let sets = Ckpt::load(r)?;
    let bits = Ckpt::load(r)?;
    Caps::from_parts(sets, bits)
        .ok_or_else(|| CkptError::new("capability sets that no thread can hold"))
}

fn ids(c: &Creds) -> Ids {
    Ids {
        uid: [c.ruid, c.euid, c.suid, c.fsuid],
        gid: [c.rgid, c.egid, c.sgid, c.fsgid],
    }
}

/// What `execve` changes: the process's ids, the caller's sets, and `AT_SECURE`.
pub(crate) struct ExecCreds {
    pub creds: Creds,
    pub caps: Caps,
    pub secure: bool,
    /// Whether the process is dumpable after the `execve`: its effective ids are its real ones
    /// and it gained no permitted capability (prctl(2); measured on Linux 6.18 for set-user-ID
    /// programs and for root's own capabilities given back).
    pub dumpable: bool,
}

impl Kernel {
    /// Whether thread `tid` has `cap` in its effective set (Linux's `capable`).
    pub(crate) fn capable(&mut self, tid: Tid, cap: u32) -> bool {
        self.thread_caps(tid).has(cap)
    }

    /// [`Kernel::capable`] where a refusal changes what is shown rather than failing a call
    /// (`ns_capable_noaudit`).
    pub(crate) fn capable_noaudit(&mut self, tid: Tid, cap: u32) -> bool {
        self.thread_caps(tid).has(cap)
    }

    /// Thread `tid`'s sets (none for a thread that is gone).
    pub(crate) fn thread_caps(&self, tid: Tid) -> Caps {
        self.core.tasks.get(&tid).map_or(Caps::NONE, |t| t.caps)
    }

    fn set_thread_caps(&mut self, tid: Tid, caps: Caps) {
        if let Some(t) = self.core.tasks.get_mut(&tid) {
            t.caps = caps;
        }
    }

    /// Each thread of process `pid`, with `f` applied to its sets.
    fn each_thread_caps(&mut self, pid: Pid, f: impl Fn(&mut Caps)) {
        let threads: Vec<Tid> = self
            .procs
            .get(&pid)
            .map(|p| p.threads.iter().copied().collect())
            .unwrap_or_default();
        for tid in threads {
            if let Some(t) = self.core.tasks.get_mut(&tid) {
                f(&mut t.caps);
            }
        }
    }

    /// After `setuid`, `setreuid` or `setresuid` changed process `pid`'s user ids from `old`.
    pub(crate) fn caps_after_setuid(&mut self, pid: Pid, old: &Creds) {
        let Some(new) = self.procs.get(&pid).map(|p| p.creds.clone()) else {
            return;
        };
        let (o, n) = (
            [old.ruid, old.euid, old.suid],
            [new.ruid, new.euid, new.suid],
        );
        self.each_thread_caps(pid, |c| c.fix_setuid(o, n));
    }

    /// After `setfsuid` changed process `pid`'s file system user id from `old`.
    pub(crate) fn caps_after_setfsuid(&mut self, pid: Pid, old: u32) {
        let Some(new) = self.procs.get(&pid).map(|p| p.creds.fsuid) else {
            return;
        };
        self.each_thread_caps(pid, |c| c.fix_setfsuid(old, new));
    }

    /// What an `execve` of inode `ino` by thread `caller` of process `pid` runs with (the first
    /// program, `caller` `None`, starts from the first thread's sets); `nosuid`: the file's
    /// mount is `nosuid`.
    pub(crate) fn exec_creds(
        &self,
        caller: Option<Tid>,
        pid: Pid,
        ino: Ino,
        nosuid: bool,
    ) -> Result<ExecCreds, Errno> {
        let (old_caps, nnp) = match caller.and_then(|t| self.core.tasks.get(&t)) {
            Some(t) => (t.caps, t.no_new_privs),
            None => (Caps::INIT, false),
        };
        let old = self
            .procs
            .get(&pid)
            .map(|p| p.creds.clone())
            .unwrap_or_default();
        let inode = self.vfs.inode(ino);
        // On a `nosuid` mount neither the set-ID bits nor the file's capabilities count
        // (`mnt_may_suid`).
        let file = ExecFile {
            mode: if nosuid {
                inode.mode & !(S_ISUID | S_ISGID)
            } else {
                inode.mode
            },
            uid: inode.uid,
            gid: inode.gid,
            caps: if nosuid {
                None
            } else {
                inode.xattrs.get(XATTR_NAME_CAPS).map(Vec::as_slice)
            },
        };
        let e = wasmshim_linux_capability::exec(&old_caps, &ids(&old), nnp, &file)?;
        let [ruid, euid, suid, fsuid] = e.ids.uid;
        let [rgid, egid, sgid, fsgid] = e.ids.gid;
        let gained = e.caps.permitted() & !old_caps.permitted() != 0;
        Ok(ExecCreds {
            dumpable: euid == ruid && egid == rgid && !gained,
            creds: Creds {
                ruid,
                euid,
                suid,
                fsuid,
                rgid,
                egid,
                sgid,
                fsgid,
                groups: old.groups,
            },
            caps: e.caps,
            secure: e.secure,
        })
    }

    /// The words per set a `capget`/`capset` header's version has, or `EINVAL` after the
    /// kernel's version is written back.
    fn cap_words(&mut self, tid: Tid, hdr: u64) -> Result<usize, Errno> {
        let mm = self.mm(tid);
        let mut mm = mm.borrow_mut();
        match mm.mem.read_u32(hdr).map_err(|_| Errno::EFAULT)? {
            VERSION_1 => Ok(1),
            VERSION_2 | VERSION_3 => Ok(2),
            _ => {
                write_u32(mm.mem.as_mut(), hdr, VERSION_3)?;
                Err(Errno::EINVAL)
            }
        }
    }

    fn cap_pid(&mut self, tid: Tid, hdr: u64) -> Result<i32, Errno> {
        let mm = self.mm(tid);
        let mm = mm.borrow();
        mm.mem
            .read_u32(hdr + 4)
            .map(|p| p as i32)
            .map_err(|_| Errno::EFAULT)
    }

    /// `capget(hdr, data)`: the effective, permitted and inheritable sets of the caller, or of
    /// the thread the header names (`ESRCH` for none, `EINVAL` for a negative id); for an
    /// unknown version the kernel's is written back and the call is `EINVAL`, but 0 when no
    /// data was asked for.
    pub(crate) fn sys_capget(&mut self, tid: Tid, hdr: u64, data: u64) -> SysResult {
        let words = match self.cap_words(tid, hdr) {
            Err(Errno::EINVAL) if data == 0 => return Ok(0),
            r => r?,
        };
        if data == 0 {
            return Ok(0);
        }
        let target = match u32::try_from(self.cap_pid(tid, hdr)?) {
            Err(_) => return Err(Errno::EINVAL),
            Ok(0) => tid,
            Ok(t) if self.core.tasks.contains_key(&t) => t,
            Ok(_) => return Err(Errno::ESRCH),
        };
        let c = self.thread_caps(target);
        let mut out = Vec::with_capacity(24);
        for k in 0..words {
            for set in [c.effective(), c.permitted(), c.inheritable()] {
                out.extend_from_slice(&((set >> (32 * k)) as u32).to_le_bytes());
            }
        }
        write_bytes(self.mm(tid).borrow_mut().mem.as_mut(), data, &out)?;
        Ok(0)
    }

    /// `capset(hdr, data)`: the caller's own sets only (`EPERM` for another thread). Version 1
    /// gives one word per set: the capabilities from 32 up are cleared.
    pub(crate) fn sys_capset(&mut self, tid: Tid, hdr: u64, data: u64) -> SysResult {
        let words = self.cap_words(tid, hdr)?;
        let pid = self.cap_pid(tid, hdr)?;
        if pid != 0 && u32::try_from(pid) != Ok(tid) {
            return Err(Errno::EPERM);
        }
        let raw = read_bytes(self.mm(tid).borrow_mut().mem.as_mut(), data, 12 * words)?;
        let word = |i: usize| -> u64 {
            raw.get(4 * i..4 * i + 4)
                .and_then(|b| b.try_into().ok())
                .map_or(0, |b| u64::from(u32::from_le_bytes(b)))
        };
        let set = |s: usize| (0..words).fold(0, |v, k| v | word(3 * k + s) << (32 * k));
        let new = self.thread_caps(tid).capset(set(0), set(1), set(2))?;
        self.set_thread_caps(tid, new);
        Ok(0)
    }

    /// The `prctl` options of capabilities, and `no_new_privs`.
    pub(crate) fn prctl_caps(&mut self, tid: Tid, option: u64, args: [u64; 4]) -> SysResult {
        match option {
            prctl::PR_GET_NO_NEW_PRIVS => {
                if args != [0; 4] {
                    return Err(Errno::EINVAL);
                }
                let t = self.core.tasks.get(&tid).ok_or(Errno::ESRCH)?;
                Ok(u64::from(t.no_new_privs))
            }
            prctl::PR_SET_NO_NEW_PRIVS => {
                if args != [1, 0, 0, 0] {
                    return Err(Errno::EINVAL);
                }
                let t = self.core.tasks.get_mut(&tid).ok_or(Errno::ESRCH)?;
                t.no_new_privs = true;
                Ok(0)
            }
            _ => {
                let mut c = self.thread_caps(tid);
                let r = c.prctl(option, args, &mut |cap| {
                    cap == CAP_SETPCAP && self.capable(tid, CAP_SETPCAP)
                });
                self.set_thread_caps(tid, c);
                r
            }
        }
    }

    /// What a write or a truncate by `tid` takes away from a regular file, as Linux's
    /// `file_remove_privs` does: its `security.capability` attribute, and unless the writer has
    /// `CAP_FSETID`, its set-user-ID bit and its set-group-ID bit if group execute is set (without
    /// it, the bit marks mandatory locking and stays).
    pub(crate) fn remove_privs(&mut self, tid: Tid, ino: Ino, now: Timespec) {
        let i = self.vfs.inode(ino);
        if !matches!(i.node, Node::File(_)) {
            return;
        }
        let caps = !i.xattrs.is_empty() && i.xattrs.contains_key(XATTR_NAME_CAPS);
        let mut kill = i.mode & S_ISUID;
        const S_IXGRP: u32 = 0o010;
        if i.mode & (S_ISGID | S_IXGRP) == S_ISGID | S_IXGRP {
            kill |= S_ISGID;
        }
        let perm = i.mode & 0o7777;
        if caps {
            self.vfs.set_xattr(ino, XATTR_NAME_CAPS, None, now);
        }
        if kill != 0 && !self.capable(tid, CAP_FSETID) {
            self.vfs.chmod(ino, perm & !kill, now);
        }
    }

    /// Who may set or remove an attribute of the `security.` namespace: `security.capability`
    /// takes only a value of revision 2 or 3 (`EINVAL`) and needs `CAP_SETFCAP`; the others
    /// need `CAP_SYS_ADMIN`, but SELinux's label, which SELinux decides on when the feature is
    /// built. `value` is `None` for a removal. `Some` is the value to store in the place of the
    /// one given: a revision 3 `security.capability` for root id 0 is stored as revision 2. An
    /// empty value is passed on as given, as Linux converts only a value with bytes.
    pub(crate) fn security_xattr_write(
        &mut self,
        tid: Tid,
        name: &[u8],
        value: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>, Errno> {
        if !name.starts_with(b"security.") {
            return Ok(None);
        }
        if name == XATTR_NAME_CAPS {
            let stored = match value {
                Some(v) if !v.is_empty() => Some(
                    wasmshim_linux_capability::writable_file_caps(v)
                        .ok_or(Errno::EINVAL)?
                        .as_bytes()
                        .to_vec(),
                ),
                _ => None,
            };
            if !self.capable(tid, CAP_SETFCAP) {
                return Err(Errno::EPERM);
            }
            return Ok(stored);
        }
        if cfg!(feature = "selinux") && name == b"security.selinux" {
            return Ok(None);
        }
        if !self.capable(tid, CAP_SYS_ADMIN) {
            return Err(Errno::EPERM);
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(sets: [u64; 5], bits: u32) -> Vec<u8> {
        let mut w = Writer::new();
        sets.save(&mut w);
        bits.save(&mut w);
        w.into_bytes()
    }

    #[test]
    fn checkpoints_keep_the_sets_and_refuse_what_no_thread_holds() {
        let c = Caps::from_parts([0xff, 0x0f, 0x30, 0x1ff, 0x10], 0x15).unwrap();
        let mut w = Writer::new();
        save_caps(&c, &mut w);
        let b = w.into_bytes();
        assert_eq!(load_caps(&mut Reader::new(&b)).ok(), Some(c));
        for (sets, bits) in [
            ([0x0f, 0xff, 0, 0, 0], 0),
            ([0xff, 0, 0, 0, 1], 0),
            ([1 << 41, 0, 0, 0, 0], 0),
            ([0, 0, 0, 0, 0], 1 << 10),
        ] {
            assert!(load_caps(&mut Reader::new(&bytes(sets, bits))).is_err());
        }
        assert!(load_caps(&mut Reader::new(&b[..b.len() - 1])).is_err());
    }
}
