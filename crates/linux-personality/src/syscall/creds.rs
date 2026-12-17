//! Credentials: real/effective/saved/filesystem user and group ids and supplementary groups.
//!
//! Tracked per process (musl and glibc apply `setuid` and friends to every thread anyway) and
//! reported faithfully (`getuid`, `/proc/<pid>/status`), but **not enforced on files**: file
//! permissions are never checked, so a process that drops root (nginx's workers
//! run as `nginx`) keeps working on the in-memory overlay. Changing ids follows Linux's rules:
//! beyond its own ids a caller needs `CAP_SETUID` (`CAP_SETGID` for group ids), and a change of
//! user ids moves the capability sets of the process's threads (`caps`).

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::capability::{CAP_SETGID, CAP_SETUID};

use super::SysResult;
use crate::kernel::{Kernel, Tid};
use crate::uaccess::{write_bytes, write_u32};

/// `NGROUPS_MAX`.
const NGROUPS_MAX: u64 = 65536;

/// One process's ids.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Creds {
    pub ruid: u32,
    pub euid: u32,
    pub suid: u32,
    pub fsuid: u32,
    pub rgid: u32,
    pub egid: u32,
    pub sgid: u32,
    pub fsgid: u32,
    pub groups: Vec<u32>,
}

/// `-1` (as `u32`) leaves an id unchanged in the `setre*`/`setres*` calls.
const KEEP: u32 = u32::MAX;

/// The capability that changing user (`group` false) or group ids beyond one's own needs.
fn setid_cap(group: bool) -> u32 {
    if group { CAP_SETGID } else { CAP_SETUID }
}

impl Kernel {
    fn creds_mut(&mut self, tid: Tid) -> &mut Creds {
        let pid = self.pid_of(tid);
        &mut self.procs.get_mut(&pid).expect("caller's process").creds
    }

    /// The caller's credentials.
    pub(crate) fn creds(&self, tid: Tid) -> &Creds {
        &self.procs[&self.pid_of(tid)].creds
    }

    /// After the caller's process changed its ids from `old`: a change of user ids moves its
    /// threads' capability sets.
    fn after_setid(&mut self, tid: Tid, old: &Creds, group: bool) {
        self.undump_on_change(tid, old);
        if !group {
            let pid = self.pid_of(tid);
            self.caps_after_setuid(pid, old);
        }
    }

    /// A change of the effective or file system ids from `old` makes the caller's process no
    /// longer dumpable; a change of the real or saved ids alone does not (prctl(2), measured on
    /// Linux 6.18).
    fn undump_on_change(&mut self, tid: Tid, old: &Creds) {
        let new = self.creds(tid);
        if (new.euid, new.egid, new.fsuid, new.fsgid) != (old.euid, old.egid, old.fsuid, old.fsgid)
        {
            let pid = self.pid_of(tid);
            if let Some(p) = self.procs.get_mut(&pid) {
                p.dumpable = false;
            }
        }
    }

    pub(super) fn sys_getid(&mut self, tid: Tid, which: wasmshim_linux_abi::Sysno) -> SysResult {
        use wasmshim_linux_abi::Sysno;
        let c = self.creds(tid);
        Ok(u64::from(match which {
            Sysno::getuid => c.ruid,
            Sysno::geteuid => c.euid,
            Sysno::getgid => c.rgid,
            _ => c.egid,
        }))
    }

    pub(super) fn sys_getresid(
        &mut self,
        tid: Tid,
        a: u64,
        b: u64,
        c: u64,
        group: bool,
    ) -> SysResult {
        let cr = self.creds(tid).clone();
        let ids = if group {
            [cr.rgid, cr.egid, cr.sgid]
        } else {
            [cr.ruid, cr.euid, cr.suid]
        };
        let mm = self.mm(tid);
        let mut mm = mm.borrow_mut();
        for (p, id) in [a, b, c].into_iter().zip(ids) {
            write_u32(mm.mem.as_mut(), p, id)?;
        }
        Ok(0)
    }

    /// `setuid`/`setgid`: with `CAP_SETUID` (`CAP_SETGID`) all three ids, otherwise only the
    /// effective one, and only to the real or saved id.
    pub(super) fn sys_setid(&mut self, tid: Tid, id: u64, group: bool) -> SysResult {
        let id = id as u32;
        if id == KEEP {
            return Err(Errno::EINVAL);
        }
        let privileged = self.capable(tid, setid_cap(group));
        let old = self.creds(tid).clone();
        let c = self.creds_mut(tid);
        let (r, e, s, fs) = if group {
            (&mut c.rgid, &mut c.egid, &mut c.sgid, &mut c.fsgid)
        } else {
            (&mut c.ruid, &mut c.euid, &mut c.suid, &mut c.fsuid)
        };
        if privileged {
            (*r, *e, *s) = (id, id, id);
        } else if id == *r || id == *s {
            *e = id;
        } else {
            return Err(Errno::EPERM);
        }
        *fs = *e;
        self.after_setid(tid, &old, group);
        Ok(0)
    }

    /// `setreuid`/`setregid`.
    pub(super) fn sys_setreid(&mut self, tid: Tid, ruid: u64, euid: u64, group: bool) -> SysResult {
        let (nr, ne) = (ruid as u32, euid as u32);
        let old = self.creds(tid).clone();
        let (r, e, s) = if group {
            (old.rgid, old.egid, old.sgid)
        } else {
            (old.ruid, old.euid, old.suid)
        };
        let beyond =
            (nr != KEEP && nr != r && nr != e) || (ne != KEEP && ne != r && ne != e && ne != s);
        if beyond && !self.capable(tid, setid_cap(group)) {
            return Err(Errno::EPERM);
        }
        let c = self.creds_mut(tid);
        let (r, e, s, fs) = if group {
            (&mut c.rgid, &mut c.egid, &mut c.sgid, &mut c.fsgid)
        } else {
            (&mut c.ruid, &mut c.euid, &mut c.suid, &mut c.fsuid)
        };
        let old_r = *r;
        if nr != KEEP {
            *r = nr;
        }
        if ne != KEEP {
            *e = ne;
        }
        // The saved id follows the new effective id when the real id is set, or the effective
        // id changes to something other than the old real id.
        if nr != KEEP || (ne != KEEP && ne != old_r) {
            *s = *e;
        }
        *fs = *e;
        self.after_setid(tid, &old, group);
        Ok(0)
    }

    /// `setresuid`/`setresgid`.
    pub(super) fn sys_setresid(
        &mut self,
        tid: Tid,
        nr: u64,
        ne: u64,
        ns: u64,
        group: bool,
    ) -> SysResult {
        let new = [nr as u32, ne as u32, ns as u32];
        let old = self.creds(tid).clone();
        let allowed = if group {
            [old.rgid, old.egid, old.sgid]
        } else {
            [old.ruid, old.euid, old.suid]
        };
        let beyond = new.iter().any(|&id| id != KEEP && !allowed.contains(&id));
        if beyond && !self.capable(tid, setid_cap(group)) {
            return Err(Errno::EPERM);
        }
        let c = self.creds_mut(tid);
        let (r, e, s, fs) = if group {
            (&mut c.rgid, &mut c.egid, &mut c.sgid, &mut c.fsgid)
        } else {
            (&mut c.ruid, &mut c.euid, &mut c.suid, &mut c.fsuid)
        };
        if new[0] != KEEP {
            *r = new[0];
        }
        if new[1] != KEEP {
            *e = new[1];
        }
        if new[2] != KEEP {
            *s = new[2];
        }
        *fs = *e;
        self.after_setid(tid, &old, group);
        Ok(0)
    }

    /// `setfsuid`/`setfsgid`: always returns the previous value.
    pub(super) fn sys_setfsid(&mut self, tid: Tid, id: u64, group: bool) -> SysResult {
        let id = id as u32;
        let c = self.creds(tid);
        let (r, e, s, old) = if group {
            (c.rgid, c.egid, c.sgid, c.fsgid)
        } else {
            (c.ruid, c.euid, c.suid, c.fsuid)
        };
        if id == KEEP
            || !([r, e, s, old].contains(&id) || self.capable(tid, setid_cap(group)))
            || id == old
        {
            return Ok(u64::from(old));
        }
        let before = self.creds(tid).clone();
        let c = self.creds_mut(tid);
        if group {
            c.fsgid = id;
        } else {
            c.fsuid = id;
            let pid = self.pid_of(tid);
            self.caps_after_setfsuid(pid, old);
        }
        self.undump_on_change(tid, &before);
        Ok(u64::from(old))
    }

    pub(super) fn sys_getgroups(&mut self, tid: Tid, size: u64, list: u64) -> SysResult {
        let groups = self.creds(tid).groups.clone();
        if size == 0 {
            return Ok(groups.len() as u64);
        }
        if (size as usize) < groups.len() {
            return Err(Errno::EINVAL);
        }
        let bytes: Vec<u8> = groups.iter().flat_map(|g| g.to_le_bytes()).collect();
        write_bytes(self.mm(tid).borrow_mut().mem.as_mut(), list, &bytes)?;
        Ok(groups.len() as u64)
    }

    /// `setgroups`: `CAP_SETGID` first, then the size.
    pub(super) fn sys_setgroups(&mut self, tid: Tid, size: u64, list: u64) -> SysResult {
        if !self.capable(tid, CAP_SETGID) {
            return Err(Errno::EPERM);
        }
        if size > NGROUPS_MAX {
            return Err(Errno::EINVAL);
        }
        let bytes = crate::uaccess::read_bytes(
            self.mm(tid).borrow_mut().mem.as_mut(),
            list,
            size as usize * 4,
        )?;
        let groups = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|b| u32::from_le_bytes(*b))
            .collect();
        self.creds_mut(tid).groups = groups;
        Ok(0)
    }
}
