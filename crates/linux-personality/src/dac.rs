//! Discretionary access control: whether a caller may read, write or execute (search) an inode
//! by its permission bits, its owner and group, its access list, and the capabilities that
//! override them (path_resolution(7), "Permission checking"; capabilities(7); acl(5)).
//!
//! `access(2)` and its walk ask it (search permission on each directory the walk looks a name
//! up in). Nothing else does yet: `open(2)`, `execve(2)`, the calls that change a directory and
//! the rest check no permission bits (`docs/design/personality.md`, "Permissions");
//! with reporting on they ask it and report what it would refuse (`refusals.rs`).

use wasmshim_linux_abi::consts::capability::{CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH};

use crate::kernel::{Kernel, Tid};
use crate::vfs::{Ino, acl};

/// Read permission (and listing, for a directory).
pub(crate) const MAY_READ: u32 = 4;
/// Write permission.
pub(crate) const MAY_WRITE: u32 = 2;
/// Execute permission (search, for a directory).
pub(crate) const MAY_EXEC: u32 = 1;

/// Which of the caller's ids a check is made as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum As {
    /// The file system ids and the effective capabilities: every call but `access(2)`, and
    /// `faccessat2(2)` with `AT_EACCESS`.
    Fs,
    /// The real ids, and the capabilities `access(2)` checks with ([`Caps::for_access`]).
    ///
    /// [`Caps::for_access`]: wasmshim_linux_capability::Caps::for_access
    Real,
}

/// Who asks: the ids it is checked as, its supplementary groups, and what its capabilities
/// override.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Subject {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    /// `CAP_DAC_OVERRIDE`: read and write anything, execute a file with an execute bit, search
    /// any directory.
    pub dac_override: bool,
    /// `CAP_DAC_READ_SEARCH`: read anything, read and search any directory.
    pub read_search: bool,
}

impl Subject {
    fn in_group(&self, gid: u32) -> bool {
        self.gid == gid || self.groups.contains(&gid)
    }

    /// Whether this subject may do `want` (bits of [`MAY_READ`], [`MAY_WRITE`] and
    /// [`MAY_EXEC`]) to an inode of mode `mode` (with its type), owner `uid`, group `gid` and
    /// access list `acl` (the attribute's bytes). Nothing asked is granted.
    pub(crate) fn permits(
        &self,
        (mode, uid, gid): (u32, u32, u32),
        acl: Option<&[u8]>,
        want: u32,
    ) -> bool {
        let want = want & (MAY_READ | MAY_WRITE | MAY_EXEC);
        if want == 0 || self.by_bits((mode, uid, gid), acl, want) {
            return true;
        }
        // capabilities(7) and path_resolution(7): a directory is read and searched with
        // `CAP_DAC_READ_SEARCH`, and anything done to it with `CAP_DAC_OVERRIDE`; a file is read
        // and written with `CAP_DAC_OVERRIDE`, executed with it only if an execute bit is set,
        // and read with `CAP_DAC_READ_SEARCH`.
        if mode & 0o170_000 == 0o040_000 {
            return (want & MAY_WRITE == 0 && self.read_search) || self.dac_override;
        }
        if self.dac_override && (want & MAY_EXEC == 0 || mode & 0o111 != 0) {
            return true;
        }
        want == MAY_READ && self.read_search
    }

    /// The check by the bits and the list alone: the owner's bits for the owner, the list's
    /// answer for anyone else where there is one, else the group's bits for a member of the
    /// file's group and the others' for the rest. The class that matches decides, even if a
    /// later one would grant more. A list is not read where the group bits (the list's mask) grant
    /// nothing: the group's and the others' bits decide, as a reference machine (Linux 6.12)
    /// answered for a named user and a named group under a mask of `---`.
    fn by_bits(&self, (mode, uid, gid): (u32, u32, u32), acl: Option<&[u8]>, want: u32) -> bool {
        if self.uid == uid {
            return want & !(mode >> 6) & 7 == 0;
        }
        if let Some(granted) = acl
            .filter(|_| mode & 0o070 != 0)
            .and_then(|a| acl::permits(a, self.uid, self.in_group(gid), |g| self.in_group(g), want))
        {
            return granted;
        }
        let bits = if self.in_group(gid) { mode >> 3 } else { mode };
        want & !bits & 7 == 0
    }
}

impl Kernel {
    /// Thread `tid` as a check of discretionary access sees it, by its file system or its real
    /// ids.
    pub(crate) fn dac_subject(&self, tid: Tid, ids: As) -> Subject {
        let c = self.creds(tid);
        let caps = self.thread_caps(tid);
        let (uid, gid, caps) = match ids {
            As::Fs => (c.fsuid, c.fsgid, caps),
            As::Real => (c.ruid, c.rgid, caps.for_access(c.ruid)),
        };
        Subject {
            uid,
            gid,
            groups: c.groups.clone(),
            dac_override: caps.has(CAP_DAC_OVERRIDE),
            read_search: caps.has(CAP_DAC_READ_SEARCH),
        }
    }

    /// Gives inode `ino`, just made in directory `dir` by thread `tid`, its owner as Linux does
    /// (open(2), mkdir(2)): the maker's file system user id; the directory's group if the
    /// directory is set-group-ID (and the set-group-ID bit too, for a directory made there),
    /// else the maker's file system group id.
    pub(crate) fn own_new(&mut self, tid: Tid, dir: Ino, ino: Ino) {
        let (uid, fsgid) = {
            let c = self.creds(tid);
            (c.fsuid, c.fsgid)
        };
        let d = self.vfs.inode(dir);
        let inherit = d.mode & 0o2000 != 0;
        let gid = if inherit { d.gid } else { fsgid };
        let setgid = inherit && self.vfs.inode(ino).is_dir();
        self.vfs.init_owner(ino, uid, gid, setgid);
    }

    /// Whether `subject` may do `want` to inode `ino` of the VFS ([`Subject::permits`]).
    pub(crate) fn dac_permits(&self, subject: &Subject, ino: Ino, want: u32) -> bool {
        let i = self.vfs.inode(ino);
        subject.permits(
            (i.mode, i.uid, i.gid),
            self.vfs.get_xattr(ino, acl::ACCESS),
            want,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: u32 = 0o100_000;
    const DIR: u32 = 0o040_000;

    fn user(uid: u32, gid: u32, groups: &[u32]) -> Subject {
        Subject {
            uid,
            gid,
            groups: groups.to_vec(),
            dac_override: false,
            read_search: false,
        }
    }

    /// Every combination of owner, group and other bits, for the owner, a member of the group
    /// and anyone else: each is answered by its own class's bits alone.
    #[test]
    fn the_class_that_matches_decides() {
        let owner = user(10, 99, &[]);
        let member = user(11, 20, &[]);
        let supplementary = user(11, 99, &[20]);
        let other = user(12, 99, &[]);
        for mode in 0..0o1000u32 {
            for want in 1..8 {
                let f = (FILE | mode, 10, 20);
                let ok = |bits: u32| want & !bits == 0;
                assert_eq!(
                    owner.permits(f, None, want),
                    ok(mode >> 6 & 7),
                    "{mode:o} {want}"
                );
                assert_eq!(member.permits(f, None, want), ok(mode >> 3 & 7));
                assert_eq!(supplementary.permits(f, None, want), ok(mode >> 3 & 7));
                assert_eq!(other.permits(f, None, want), ok(mode & 7));
            }
        }
    }

    #[test]
    fn capabilities_override_as_linux_says() {
        let root = Subject {
            dac_override: true,
            read_search: true,
            ..user(0, 0, &[])
        };
        let rs = Subject {
            read_search: true,
            ..user(5, 5, &[])
        };
        let f0000 = (FILE, 1, 1);
        let f0001 = (FILE | 0o001, 1, 1);
        let d0000 = (DIR, 1, 1);
        // Root reads and writes a file of no bits, and executes it only with an execute bit.
        assert!(root.permits(f0000, None, MAY_READ | MAY_WRITE));
        assert!(!root.permits(f0000, None, MAY_EXEC));
        assert!(root.permits(f0001, None, MAY_EXEC | MAY_READ));
        // Any directory, for anything.
        assert!(root.permits(d0000, None, MAY_READ | MAY_WRITE | MAY_EXEC));
        // CAP_DAC_READ_SEARCH: reads files, reads and searches directories, nothing more.
        assert!(rs.permits(f0000, None, MAY_READ));
        assert!(!rs.permits(f0000, None, MAY_READ | MAY_WRITE));
        assert!(!rs.permits((FILE | 0o100, 1, 1), None, MAY_EXEC));
        assert!(rs.permits(d0000, None, MAY_READ | MAY_EXEC));
        assert!(!rs.permits(d0000, None, MAY_WRITE));
        // Nothing asked is granted.
        assert!(user(5, 5, &[]).permits(f0000, None, 0));
    }

    /// A list (entries of tag, permissions, id): a named user within the mask; the groups that
    /// match, any of which may grant within the mask, else refused; the others unmasked.
    #[test]
    fn an_access_list_decides_for_anyone_but_the_owner() {
        let list = |e: &[(u16, u16, u32)]| {
            let mut v = 2u32.to_le_bytes().to_vec();
            for &(t, p, i) in e {
                v.extend(t.to_le_bytes());
                v.extend(p.to_le_bytes());
                v.extend(i.to_le_bytes());
            }
            v
        };
        // user::rw- user:1000:rwx group::r-- group:3000:-w- mask::rw- other::r--
        let a = list(&[
            (1, 6, u32::MAX),
            (2, 7, 1000),
            (4, 4, u32::MAX),
            (8, 2, 3000),
            (0x10, 6, u32::MAX),
            (0x20, 4, u32::MAX),
        ]);
        let f = (FILE | 0o664, 0, 0);
        let named = user(1000, 1000, &[]);
        assert!(named.permits(f, Some(&a), MAY_READ | MAY_WRITE));
        assert!(!named.permits(f, Some(&a), MAY_EXEC), "masked");
        let in_both = user(7, 0, &[3000]);
        assert!(in_both.permits(f, Some(&a), MAY_READ));
        assert!(in_both.permits(f, Some(&a), MAY_WRITE));
        assert!(
            !in_both.permits(f, Some(&a), MAY_READ | MAY_WRITE),
            "no one entry grants both"
        );
        let other = user(8, 8, &[]);
        assert!(other.permits(f, Some(&a), MAY_READ));
        assert!(!other.permits(f, Some(&a), MAY_WRITE));
        // The owner's bits decide for the owner, whatever the list names.
        let owner_named = list(&[
            (1, 0, u32::MAX),
            (2, 6, 1000),
            (4, 0, u32::MAX),
            (0x10, 6, u32::MAX),
            (0x20, 4, u32::MAX),
        ]);
        assert!(!named.permits((FILE | 0o064, 1000, 0), Some(&owner_named), MAY_READ));
    }
}
