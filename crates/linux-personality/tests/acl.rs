//! POSIX ACLs as extended attributes (acl(5)): a default list kept on a directory and read
//! back, an access list setting the permission bits and kept only when it says more than they
//! can, `chmod` rewriting it, the lists a symbolic link or a file may not have, and lists out
//! of order refused. `access(2)`'s answers by them are in `access.rs`.

mod support;

use support::*;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::open::{O_CREAT, O_WRONLY};

const ACCESS: &str = "system.posix_acl_access";
const DEFAULT: &str = "system.posix_acl_default";
const ENODATA: i64 = 61;
const USER_OBJ: u16 = 1;
const USER: u16 = 2;
const GROUP_OBJ: u16 = 4;
const GROUP: u16 = 8;
const MASK: u16 = 0x10;
const OTHER: u16 = 0x20;

/// A list's bytes, entries that name no one with the undefined id as Linux writes them.
fn list(entries: &[(u16, u16, u32)]) -> Vec<u8> {
    let mut out = 2u32.to_le_bytes().to_vec();
    for &(tag, perm, id) in entries {
        let id = if matches!(tag, USER | GROUP) {
            id
        } else {
            u32::MAX
        };
        out.extend(tag.to_le_bytes());
        out.extend(perm.to_le_bytes());
        out.extend(id.to_le_bytes());
    }
    out
}

fn set(g: &mut Guest, sys: Sysno, path: &str, name: &str, value: &[u8]) -> i64 {
    let (p, n, v) = (g.cstr(path), g.cstr(name), g.put(value));
    g.syscall(sys, &[p, n, v, value.len() as u64, 0])
}

fn get(g: &mut Guest, path: &str, name: &str) -> Result<Vec<u8>, i64> {
    let (p, n, buf) = (g.cstr(path), g.cstr(name), g.alloc(256));
    let r = g.syscall(Sysno::getxattr, &[p, n, buf, 256]);
    if r < 0 { Err(r) } else { Ok(g.bytes(buf, r)) }
}

fn perm(g: &mut Guest, path: &str) -> u32 {
    let (r, st) = g.stat(path);
    assert_eq!(r, 0, "{path}");
    st.mode & 0o7777
}

#[test]
fn lists_are_kept_and_set_the_mode() {
    run(|g| {
        assert_eq!(g.mkdir("/data/media", 0o770), 0);
        // A default list, as a storage daemon sets one: kept, read back, listed.
        let default = list(&[
            (USER_OBJ, 7, 0),
            (GROUP_OBJ, 7, 0),
            (GROUP, 7, 1077),
            (MASK, 7, 0),
            (OTHER, 0, 0),
        ]);
        assert_eq!(set(g, Sysno::setxattr, "/data/media", DEFAULT, &default), 0);
        assert_eq!(get(g, "/data/media", DEFAULT), Ok(default));
        assert_eq!(
            perm(g, "/data/media"),
            0o750,
            "a default list leaves the mode"
        );
        let (p, buf) = (g.cstr("/data/media"), g.alloc(256));
        let n = g.syscall(Sysno::listxattr, &[p, buf, 256]);
        assert!(n > 0, "{n}");
        assert!(
            g.bytes(buf, n)
                .split(|&b| b == 0)
                .any(|s| s == DEFAULT.as_bytes())
        );
        // An access list with a named user: kept, the group bits the mask's.
        let fd = g.open("/data/media/f", O_CREAT | O_WRONLY);
        assert!(fd >= 0);
        g.close(fd);
        let named = list(&[
            (USER_OBJ, 6, 0),
            (USER, 4, 1000),
            (GROUP_OBJ, 4, 0),
            (MASK, 4, 0),
            (OTHER, 0, 0),
        ]);
        assert_eq!(set(g, Sysno::setxattr, "/data/media/f", ACCESS, &named), 0);
        assert_eq!(perm(g, "/data/media/f"), 0o640);
        assert_eq!(get(g, "/data/media/f", ACCESS), Ok(named));
        // chmod rewrites the owner, the mask and the others.
        let p = g.cstr("/data/media/f");
        assert_eq!(g.syscall(Sysno::fchmodat, &[AT_FDCWD as u64, p, 0o604]), 0);
        let after = list(&[
            (USER_OBJ, 6, 0),
            (USER, 4, 1000),
            (GROUP_OBJ, 4, 0),
            (MASK, 0, 0),
            (OTHER, 4, 0),
        ]);
        assert_eq!(get(g, "/data/media/f", ACCESS), Ok(after));
        // A list the bits say all of: the bits, and no list.
        let plain = list(&[(USER_OBJ, 7, 0), (GROUP_OBJ, 5, 0), (OTHER, 1, 0)]);
        assert_eq!(set(g, Sysno::setxattr, "/data/media/f", ACCESS, &plain), 0);
        assert_eq!(perm(g, "/data/media/f"), 0o751);
        assert_eq!(get(g, "/data/media/f", ACCESS), Err(-ENODATA));
        // Removing one that is not there is no error (gk).
        let (p, n) = (g.cstr("/data/media/f"), g.cstr(ACCESS));
        assert_eq!(g.syscall(Sysno::removexattr, &[p, n]), 0);
    });
}

#[test]
fn lists_that_cannot_be_are_refused() {
    run(|g| {
        let fd = g.open("/data/f", O_CREAT | O_WRONLY);
        assert!(fd >= 0);
        g.close(fd);
        let ok = list(&[(USER_OBJ, 7, 0), (GROUP_OBJ, 7, 0), (OTHER, 0, 0)]);
        // A default list on a file; a list on a symbolic link; another `system.` name.
        assert_eq!(set(g, Sysno::setxattr, "/data/f", DEFAULT, &ok), -EACCES);
        assert_eq!(g.symlink("/data/f", "/data/l"), 0);
        assert_eq!(
            set(g, Sysno::lsetxattr, "/data/l", ACCESS, &ok),
            -EOPNOTSUPP
        );
        assert_eq!(
            set(g, Sysno::setxattr, "/data/f", "system.other", &ok),
            -EOPNOTSUPP
        );
        // Named entries without a mask, out of order, another version.
        let no_mask = list(&[
            (USER_OBJ, 7, 0),
            (USER, 7, 5),
            (GROUP_OBJ, 7, 0),
            (OTHER, 0, 0),
        ]);
        assert_eq!(
            set(g, Sysno::setxattr, "/data/f", ACCESS, &no_mask),
            -EINVAL
        );
        let order = list(&[(GROUP_OBJ, 7, 0), (USER_OBJ, 7, 0), (OTHER, 0, 0)]);
        assert_eq!(set(g, Sysno::setxattr, "/data/f", ACCESS, &order), -EINVAL);
        let mut v1 = ok.clone();
        v1[0] = 1;
        assert_eq!(set(g, Sysno::setxattr, "/data/f", ACCESS, &v1), -EOPNOTSUPP);
        assert_eq!(get(g, "/data/f", ACCESS), Err(-ENODATA));
    });
}

/// Named users and groups in any order of their ids, and an id named twice, are kept as given,
/// as a reference arm64 machine (Linux 6.12) keeps them.
#[test]
fn named_entries_are_kept_in_the_order_given() {
    run(|g| {
        let fd = g.open("/data/f", O_CREAT | O_WRONLY);
        assert!(fd >= 0);
        g.close(fd);
        let lists = [
            list(&[
                (USER_OBJ, 6, 0),
                (USER, 4, 1001),
                (USER, 4, 1000),
                (GROUP_OBJ, 4, 0),
                (MASK, 4, 0),
                (OTHER, 4, 0),
            ]),
            list(&[
                (USER_OBJ, 6, 0),
                (USER, 4, 1000),
                (USER, 2, 1000),
                (GROUP_OBJ, 4, 0),
                (MASK, 4, 0),
                (OTHER, 4, 0),
            ]),
            list(&[
                (USER_OBJ, 6, 0),
                (GROUP_OBJ, 4, 0),
                (GROUP, 4, 2001),
                (GROUP, 4, 2000),
                (MASK, 4, 0),
                (OTHER, 4, 0),
            ]),
        ];
        for l in lists {
            assert_eq!(set(g, Sysno::setxattr, "/data/f", ACCESS, &l), 0);
            assert_eq!(get(g, "/data/f", ACCESS), Ok(l));
        }
    });
}
