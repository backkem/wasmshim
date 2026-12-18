//! Linux's capabilities (capabilities(7)) as pure functions over one thread's state: the five
//! capability sets, the securebits, and the rules that change them.
//!
//! A Linux personality keeps a [`Caps`] per thread and calls this crate where Linux changes
//! one: `capset` ([`Caps::capset`]), the capability options of `prctl` ([`Caps::prctl`]), a
//! change of user ids ([`Caps::fix_setuid`], [`Caps::fix_setfsuid`]) and `execve`
//! ([`exec`], which also gives the new user and group ids from the program's set-user-ID
//! and set-group-ID bits and its file capabilities, [`file_caps`]). A call that needs a
//! privilege asks [`Caps::has`] for one capability. The crate knows nothing of processes,
//! memory or files: the personality reads the guest's arguments and the program's attribute,
//! and stores what comes back.
//!
//! # What is modelled
//!
//! * The permitted, effective, inheritable, bounding and ambient sets, capabilities 0 to
//!   [`CAP_LAST_CAP`] (40, `CAP_CHECKPOINT_RESTORE`); bits above it are no capability and are
//!   dropped where Linux drops them.
//! * The securebits `SECBIT_NOROOT`, `SECBIT_NO_SETUID_FIXUP`, `SECBIT_KEEP_CAPS` and
//!   `SECBIT_NO_CAP_AMBIENT_RAISE`, each with its lock.
//! * `execve`'s transformation with root's special case, file capabilities of revisions 1 to
//!   3 (a revision 3 attribute counts only for root id 0: there is one user namespace), and
//!   `no_new_privs`.
//!
//! Every function keeps the invariants a thread's state has on Linux: the effective set within
//! the permitted set, the ambient set within the permitted and inheritable sets, no bit past
//! the last capability. [`Caps::from_parts`] refuses state that breaks them, for a state read
//! back from untrusted bytes. Nothing here allocates or panics.
//!
//! Written from capabilities(7), capget(2), prctl(2), execve(2) and `<linux/capability.h>`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::capability::{
    CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_FOWNER, CAP_FSETID, CAP_LINUX_IMMUTABLE,
    CAP_MAC_OVERRIDE, CAP_MKNOD, CAP_SETPCAP, SECBIT_KEEP_CAPS, SECBIT_KEEP_CAPS_LOCKED,
    SECBIT_NO_CAP_AMBIENT_RAISE, SECBIT_NO_SETUID_FIXUP, SECBIT_NOROOT, SECURE_ALL_BITS,
    SECURE_ALL_LOCKS, VFS_CAP_FLAGS_EFFECTIVE, VFS_CAP_REVISION_1, VFS_CAP_REVISION_2,
    VFS_CAP_REVISION_3, VFS_CAP_REVISION_MASK,
};
use wasmshim_linux_abi::consts::{mode, prctl};

pub use wasmshim_linux_abi::consts::capability::CAP_LAST_CAP;

/// Every capability there is (`CAP_VALID_MASK`).
pub const CAP_VALID: u64 = (1 << (CAP_LAST_CAP + 1)) - 1;

const fn bit(cap: u32) -> u64 {
    1 << cap
}

/// The capabilities a change of the file system user id moves (capabilities(7), "Effect of
/// user ID changes on capabilities").
const CAP_FS_SET: u64 = bit(CAP_CHOWN)
    | bit(CAP_DAC_OVERRIDE)
    | bit(CAP_DAC_READ_SEARCH)
    | bit(CAP_FOWNER)
    | bit(CAP_FSETID)
    | bit(CAP_LINUX_IMMUTABLE)
    | bit(CAP_MKNOD)
    | bit(CAP_MAC_OVERRIDE);

/// One thread's capability sets and securebits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    permitted: u64,
    effective: u64,
    inheritable: u64,
    bounding: u64,
    ambient: u64,
    securebits: u32,
}

/// A thread's user ids: real, effective, saved (the three a change of id compares).
pub type Uids = [u32; 3];

impl Caps {
    /// The first thread's (Linux's `init_cred`): every capability permitted, effective and in
    /// the bounding set; none inheritable or ambient; no securebits.
    pub const INIT: Self = Self {
        permitted: CAP_VALID,
        effective: CAP_VALID,
        inheritable: 0,
        bounding: CAP_VALID,
        ambient: 0,
        securebits: 0,
    };

    /// No capability in any set: what a thread that does not exist has.
    pub const NONE: Self = Self {
        permitted: 0,
        effective: 0,
        inheritable: 0,
        bounding: 0,
        ambient: 0,
        securebits: 0,
    };

    /// A state from its parts (permitted, effective, inheritable, bounding, ambient, securebits),
    /// or `None` if no thread can hold it.
    pub fn from_parts(sets: [u64; 5], securebits: u32) -> Option<Self> {
        let [permitted, effective, inheritable, bounding, ambient] = sets;
        let caps = Self {
            permitted,
            effective,
            inheritable,
            bounding,
            ambient,
            securebits,
        };
        let all = permitted | effective | inheritable | bounding | ambient;
        let valid = all & !CAP_VALID == 0
            && effective & !permitted == 0
            && ambient & !(permitted & inheritable) == 0
            && securebits & !(SECURE_ALL_BITS | SECURE_ALL_LOCKS) == 0;
        valid.then_some(caps)
    }

    /// The parts [`Caps::from_parts`] takes: the five sets, and the securebits.
    pub fn parts(&self) -> ([u64; 5], u32) {
        (
            [
                self.permitted,
                self.effective,
                self.inheritable,
                self.bounding,
                self.ambient,
            ],
            self.securebits,
        )
    }

    /// The permitted set.
    pub fn permitted(&self) -> u64 {
        self.permitted
    }

    /// The effective set.
    pub fn effective(&self) -> u64 {
        self.effective
    }

    /// The inheritable set.
    pub fn inheritable(&self) -> u64 {
        self.inheritable
    }

    /// The bounding set.
    pub fn bounding(&self) -> u64 {
        self.bounding
    }

    /// The ambient set.
    pub fn ambient(&self) -> u64 {
        self.ambient
    }

    /// Whether `cap` is in the effective set: what a call that needs it asks.
    pub fn has(&self, cap: u32) -> bool {
        cap <= CAP_LAST_CAP && self.effective & bit(cap) != 0
    }

    fn secure(&self, flag: u32) -> bool {
        self.securebits & flag != 0
    }

    /// The sets `access(2)` checks with when it checks as the real user id `ruid` (without
    /// `AT_EACCESS`): a real id of 0 has its permitted set effective, any other an empty set
    /// (access(2), NOTES: "for the root user, the check uses the set of permitted capabilities
    /// rather than the set of effective capabilities; and for non-root users, the check uses an
    /// empty set of capabilities"). With `SECBIT_NO_SETUID_FIXUP` the sets stay as they are (gk:
    /// the fixup a change of user id makes, which access's change of ids skips likewise).
    pub fn for_access(&self, ruid: u32) -> Self {
        let mut c = *self;
        if !self.secure(SECBIT_NO_SETUID_FIXUP) {
            c.effective = if ruid == 0 { self.permitted } else { 0 };
        }
        c
    }

    /// What `capset` makes of these sets (capset(2)): the permitted set only shrinks; the
    /// effective set stays within the new permitted set; the inheritable set within the old
    /// inheritable and bounding sets, and without `CAP_SETPCAP` within the old inheritable and
    /// permitted sets; the ambient set keeps what is still both permitted and inheritable.
    /// Bits past the last capability are dropped. `EPERM` for anything else.
    pub fn capset(&self, effective: u64, permitted: u64, inheritable: u64) -> Result<Self, Errno> {
        let (e, p, i) = (
            effective & CAP_VALID,
            permitted & CAP_VALID,
            inheritable & CAP_VALID,
        );
        if !self.has(CAP_SETPCAP) && i & !(self.inheritable | self.permitted) != 0 {
            return Err(Errno::EPERM);
        }
        if i & !(self.inheritable | self.bounding) != 0 || p & !self.permitted != 0 || e & !p != 0 {
            return Err(Errno::EPERM);
        }
        Ok(Self {
            effective: e,
            permitted: p,
            inheritable: i,
            ambient: self.ambient & p & i,
            ..*self
        })
    }

    /// After the user ids changed from `old` to `new` (`setuid`, `setreuid`, `setresuid`):
    /// leaving user id 0 in all three clears the permitted and effective sets (only the
    /// effective set with `SECBIT_KEEP_CAPS`) and the ambient set; an effective id leaving 0
    /// clears the effective set, one becoming 0 fills it from the permitted set. Nothing moves
    /// with `SECBIT_NO_SETUID_FIXUP`.
    pub fn fix_setuid(&mut self, old: Uids, new: Uids) {
        if self.secure(SECBIT_NO_SETUID_FIXUP) {
            return;
        }
        if old.contains(&0) && !new.contains(&0) {
            if !self.secure(SECBIT_KEEP_CAPS) {
                self.permitted = 0;
                self.effective = 0;
            }
            self.ambient = 0;
        }
        if old[1] == 0 && new[1] != 0 {
            self.effective = 0;
        }
        if old[1] != 0 && new[1] == 0 {
            self.effective = self.permitted;
        }
    }

    /// After `setfsuid` changed the file system user id from `old` to `new`: the file
    /// system's capabilities (`CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`,
    /// `CAP_FOWNER`, `CAP_FSETID`, `CAP_LINUX_IMMUTABLE`, `CAP_MAC_OVERRIDE`, `CAP_MKNOD`)
    /// leave the effective set as the id leaves 0, and come back from the permitted set as it
    /// returns. Nothing moves with `SECBIT_NO_SETUID_FIXUP`.
    pub fn fix_setfsuid(&mut self, old: u32, new: u32) {
        if self.secure(SECBIT_NO_SETUID_FIXUP) {
            return;
        }
        if old == 0 && new != 0 {
            self.effective &= !CAP_FS_SET;
        }
        if old != 0 && new == 0 {
            self.effective |= self.permitted & CAP_FS_SET;
        }
    }

    /// The `prctl` options of capabilities (prctl(2)): `PR_CAPBSET_READ`, `PR_CAPBSET_DROP`,
    /// `PR_GET_KEEPCAPS`, `PR_SET_KEEPCAPS`, `PR_GET_SECUREBITS`, `PR_SET_SECUREBITS` and
    /// `PR_CAP_AMBIENT`, with the four arguments after the option. `capable` answers whether
    /// the thread may drop from its bounding set (`CAP_SETPCAP`, which a security module may
    /// also be asked for); it is asked only where Linux asks. Any other option is `EINVAL`.
    pub fn prctl(
        &mut self,
        option: u64,
        args: [u64; 4],
        capable: &mut dyn FnMut(u32) -> bool,
    ) -> Result<u64, Errno> {
        let arg = args[0];
        let valid = |cap: u64| u32::try_from(cap).ok().filter(|&c| c <= CAP_LAST_CAP);
        match option {
            prctl::PR_CAPBSET_READ => {
                let cap = valid(arg).ok_or(Errno::EINVAL)?;
                Ok(self.bounding >> cap & 1)
            }
            prctl::PR_CAPBSET_DROP => {
                if !capable(CAP_SETPCAP) {
                    return Err(Errno::EPERM);
                }
                let cap = valid(arg).ok_or(Errno::EINVAL)?;
                self.bounding &= !bit(cap);
                Ok(0)
            }
            prctl::PR_GET_KEEPCAPS => Ok(u64::from(self.secure(SECBIT_KEEP_CAPS))),
            prctl::PR_SET_KEEPCAPS => {
                if arg > 1 {
                    return Err(Errno::EINVAL);
                }
                if self.secure(SECBIT_KEEP_CAPS_LOCKED) {
                    return Err(Errno::EPERM);
                }
                self.securebits &= !SECBIT_KEEP_CAPS;
                if arg == 1 {
                    self.securebits |= SECBIT_KEEP_CAPS;
                }
                Ok(0)
            }
            prctl::PR_GET_SECUREBITS => Ok(u64::from(self.securebits)),
            prctl::PR_SET_SECUREBITS => {
                // A locked flag may not change, a lock may not be lifted, no unknown bit, and
                // only with CAP_SETPCAP in the effective set.
                let old = u64::from(self.securebits);
                let locks = u64::from(SECURE_ALL_LOCKS);
                if ((old & locks) >> 1) & (old ^ arg) != 0
                    || old & locks & !arg != 0
                    || arg & !u64::from(SECURE_ALL_BITS | SECURE_ALL_LOCKS) != 0
                    || !self.has(CAP_SETPCAP)
                {
                    return Err(Errno::EPERM);
                }
                self.securebits = arg as u32;
                Ok(0)
            }
            prctl::PR_CAP_AMBIENT => self.ambient_op(arg, [args[1], args[2], args[3]]),
            _ => Err(Errno::EINVAL),
        }
    }

    /// `PR_CAP_AMBIENT`: raise a capability that is permitted and inheritable (not with
    /// `SECBIT_NO_CAP_AMBIENT_RAISE`), lower one, ask for one, or clear them all.
    fn ambient_op(&mut self, op: u64, args: [u64; 3]) -> Result<u64, Errno> {
        if op == prctl::PR_CAP_AMBIENT_CLEAR_ALL {
            if args != [0; 3] {
                return Err(Errno::EINVAL);
            }
            self.ambient = 0;
            return Ok(0);
        }
        let cap = u32::try_from(args[0])
            .ok()
            .filter(|&c| c <= CAP_LAST_CAP)
            .ok_or(Errno::EINVAL)?;
        if args[1..] != [0; 2] {
            return Err(Errno::EINVAL);
        }
        match op {
            prctl::PR_CAP_AMBIENT_IS_SET => Ok(self.ambient >> cap & 1),
            prctl::PR_CAP_AMBIENT_RAISE => {
                if self.permitted & self.inheritable & bit(cap) == 0
                    || self.secure(SECBIT_NO_CAP_AMBIENT_RAISE)
                {
                    return Err(Errno::EPERM);
                }
                self.ambient |= bit(cap);
                Ok(0)
            }
            prctl::PR_CAP_AMBIENT_LOWER => {
                self.ambient &= !bit(cap);
                Ok(0)
            }
            _ => Err(Errno::EINVAL),
        }
    }
}

/// A program's file capabilities: its `security.capability` attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileCaps {
    /// The file's permitted set (forced on the program, within the bounding set).
    pub permitted: u64,
    /// The file's inheritable set (taken from the thread's inheritable set).
    pub inheritable: u64,
    /// The effective bit: the program starts with its permitted set effective.
    pub effective: bool,
}

fn le32(v: &[u8], i: usize) -> u32 {
    v.get(4 * i..4 * i + 4)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u32::from_le_bytes)
}

/// Reads a `security.capability` value as `execve` does: revision 1 (one word of each set),
/// 2 (two words) or 3 (two words, then the root user id of the namespace it is for), each of
/// exactly its size, else `EINVAL`. A revision 3 value for a root other than user id 0 is for
/// another user namespace: no capabilities here (`None`).
pub fn file_caps(v: &[u8]) -> Result<Option<FileCaps>, Errno> {
    if v.len() < 4 {
        return Err(Errno::EINVAL);
    }
    let magic = le32(v, 0);
    let (words, size) = match magic & VFS_CAP_REVISION_MASK {
        VFS_CAP_REVISION_1 => (1, 12),
        VFS_CAP_REVISION_2 => (2, 20),
        VFS_CAP_REVISION_3 => (2, 24),
        _ => return Err(Errno::EINVAL),
    };
    if v.len() != size {
        return Err(Errno::EINVAL);
    }
    if size == 24 && le32(v, 5) != 0 {
        return Ok(None);
    }
    let (mut permitted, mut inheritable) = (0u64, 0u64);
    for k in 0..words {
        permitted |= u64::from(le32(v, 1 + 2 * k)) << (32 * k);
        inheritable |= u64::from(le32(v, 2 + 2 * k)) << (32 * k);
    }
    Ok(Some(FileCaps {
        permitted: permitted & CAP_VALID,
        inheritable: inheritable & CAP_VALID,
        effective: magic & VFS_CAP_FLAGS_EFFECTIVE != 0,
    }))
}

/// What `setxattr` stores for `v` as a `security.capability` value, or `None` for a value it
/// refuses: only revisions 2 and 3, each of its size, are written (revision 1 is read but never
/// written). A revision 3 value whose root id is 0 names this user namespace's own root, the only
/// one there is, and is stored as revision 2, as Linux stores it.
pub fn writable_file_caps(v: &[u8]) -> Option<FileCapsValue> {
    let magic = le32(v, 0);
    let rev = magic & VFS_CAP_REVISION_MASK;
    let mut bytes = [0; 24];
    let len = match (rev, v.len()) {
        (VFS_CAP_REVISION_2, 20) => 20,
        (VFS_CAP_REVISION_3, 24) if le32(v, 5) == 0 => {
            let flags = magic & !VFS_CAP_REVISION_MASK;
            bytes[..4].copy_from_slice(&(VFS_CAP_REVISION_2 | flags).to_le_bytes());
            bytes[4..20].copy_from_slice(v.get(4..20)?);
            return Some(FileCapsValue { bytes, len: 20 });
        }
        (VFS_CAP_REVISION_3, 24) => 24,
        _ => return None,
    };
    bytes[..len].copy_from_slice(v.get(..len)?);
    Some(FileCapsValue { bytes, len })
}

/// A `security.capability` value as `setxattr` stores it ([`writable_file_caps`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileCapsValue {
    bytes: [u8; 24],
    len: usize,
}

impl FileCapsValue {
    /// The value's bytes: 20 for revision 2, 24 for revision 3.
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&self.bytes)
    }
}

/// A process's user and group ids as `execve` reads and changes them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ids {
    /// Real, effective, saved and file system user ids.
    pub uid: [u32; 4],
    /// Real, effective, saved and file system group ids.
    pub gid: [u32; 4],
}

/// The program file `execve` runs: its mode, owner and group, and its `security.capability`
/// attribute, if it has one.
#[derive(Clone, Copy, Debug)]
pub struct ExecFile<'a> {
    /// `st_mode`: the set-user-ID, set-group-ID and group execute bits count.
    pub mode: u32,
    /// The owner, the effective user id of a set-user-ID program.
    pub uid: u32,
    /// The group, the effective group id of a set-group-ID program.
    pub gid: u32,
    /// The attribute's bytes, read by [`file_caps`].
    pub caps: Option<&'a [u8]>,
}

/// What a program runs with after [`exec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exec {
    /// The process's new ids.
    pub ids: Ids,
    /// The calling thread's new sets.
    pub caps: Caps,
    /// Whether the run is secure (`AT_SECURE`): its ids changed, or it gained capabilities
    /// that a user other than root did not have as ambient ones.
    pub secure: bool,
}

/// The ids and sets after `execve` of `file` (execve(2), capabilities(7), "Transformation of
/// capabilities during execve()"):
///
/// - the set-user-ID bit makes the file's owner the effective user id, the set-group-ID bit
///   (with group execute) its group the effective group id; neither under `no_new_privs`;
/// - the new permitted set is `(inheritable & file inheritable) | (file permitted &
///   bounding) | ambient`, where a real or effective user id of 0 counts the file's sets as
///   full (not with `SECBIT_NOROOT`, nor for a set-user-ID-root program with file capabilities
///   run by another user); the effective set is the permitted set if the file's effective bit
///   is set (or the effective user id is 0), else the ambient set;
/// - file capabilities or a change of id clear the ambient set; under `no_new_privs` a program
///   gains nothing: its effective ids fall back to the real ones and its permitted set stays
///   within the old one;
/// - a file whose effective bit is set must get all of its permitted set (`EPERM`), and a
///   malformed attribute fails the call (`EINVAL`);
/// - the saved and file system ids follow the effective ones; `SECBIT_KEEP_CAPS` is cleared.
pub fn exec(
    old_caps: &Caps,
    old: &Ids,
    no_new_privs: bool,
    file: &ExecFile<'_>,
) -> Result<Exec, Errno> {
    let mut new = *old;
    if !no_new_privs {
        if file.mode & mode::S_ISUID != 0 {
            new.uid[1] = file.uid;
        }
        if file.mode & mode::S_ISGID != 0 && file.mode & 0o010 != 0 {
            new.gid[1] = file.gid;
        }
    }
    let mut caps = *old_caps;
    caps.permitted = 0;
    let (mut effective, mut has_fcap) = (false, false);
    if let Some(fc) = file.caps.map(file_caps).transpose()?.flatten() {
        effective = fc.effective;
        has_fcap = true;
        caps.permitted = (caps.bounding & fc.permitted) | (caps.inheritable & fc.inheritable);
        if effective && fc.permitted & !caps.permitted != 0 {
            return Err(Errno::EPERM);
        }
    }
    let (ruid, euid) = (new.uid[0], new.uid[1]);
    let setuid_root_with_fcaps = has_fcap && ruid != 0 && euid == 0;
    if !old_caps.secure(SECBIT_NOROOT) && !setuid_root_with_fcaps {
        if euid == 0 || ruid == 0 {
            caps.permitted = old_caps.bounding | old_caps.inheritable;
        }
        if euid == 0 {
            effective = true;
        }
    }
    let is_setid = new.uid[1] != old.uid[0] || new.gid[1] != old.gid[0];
    if no_new_privs && (is_setid || caps.permitted & !old_caps.permitted != 0) {
        new.uid[1] = new.uid[0];
        new.gid[1] = new.gid[0];
        caps.permitted &= old_caps.permitted;
    }
    new.uid[2] = new.uid[1];
    new.uid[3] = new.uid[1];
    new.gid[2] = new.gid[1];
    new.gid[3] = new.gid[1];
    if has_fcap || is_setid {
        caps.ambient = 0;
    }
    caps.permitted |= caps.ambient;
    caps.effective = if effective {
        caps.permitted
    } else {
        caps.ambient
    };
    caps.securebits &= !SECBIT_KEEP_CAPS;
    let secure = is_setid || (new.uid[0] != 0 && (effective || caps.permitted != caps.ambient));
    Ok(Exec {
        ids: new,
        caps,
        secure,
    })
}

#[cfg(test)]
mod tests;
