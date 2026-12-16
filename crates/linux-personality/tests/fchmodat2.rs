//! `fchmodat2(dirfd, path, mode, flags)`: `fchmodat` with flags (fs/open.c, Linux 6.6):
//! `AT_SYMLINK_NOFOLLOW` changes the file named, not what a link points to, and a link itself
//! has no mode to change (`EOPNOTSUPP`); `AT_EMPTY_PATH` changes `dirfd`'s file; other flags are
//! `EINVAL`.

mod support;

use support::*;
use wasmshim_linux_abi::consts::at::{AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW};
use wasmshim_linux_abi::consts::open::{O_CREAT, O_RDONLY};

fn fchmodat2(g: &mut Guest, dirfd: i64, path: &str, mode: u64, flags: u64) -> i64 {
    let p = g.cstr(path);
    g.syscall(Sysno::fchmodat2, &[dirfd as u64, p, mode, flags])
}

fn perm(g: &mut Guest, path: &str) -> u32 {
    let (r, st) = g.stat_at(AT_FDCWD, path, 0);
    assert_eq!(r, 0);
    st.mode & 0o7777
}

#[test]
fn modes_change_as_flags_say() {
    run(|g| {
        let fd = g.open("/tmp/f", O_CREAT);
        assert!(fd >= 0);
        g.close(fd);
        let cwd = AT_FDCWD.into();
        assert_eq!(fchmodat2(g, cwd, "/tmp/f", 0o640, 0), 0);
        assert_eq!(perm(g, "/tmp/f"), 0o640);
        assert_eq!(fchmodat2(g, cwd, "/tmp/f", 0o600, AT_SYMLINK_NOFOLLOW), 0);
        assert_eq!(perm(g, "/tmp/f"), 0o600, "not a link: changed");

        assert_eq!(g.symlink("/tmp/f", "/tmp/l"), 0);
        assert_eq!(fchmodat2(g, cwd, "/tmp/l", 0o644, 0), 0, "through the link");
        assert_eq!(perm(g, "/tmp/f"), 0o644);
        let nofollow = fchmodat2(g, cwd, "/tmp/l", 0o600, AT_SYMLINK_NOFOLLOW);
        assert_eq!(nofollow, -EOPNOTSUPP, "a link itself");
        assert_eq!(perm(g, "/tmp/f"), 0o644, "left as it was");

        let fd = g.open("/tmp/f", O_RDONLY);
        assert_eq!(
            fchmodat2(g, fd, "", 0o400, AT_EMPTY_PATH),
            0,
            "the descriptor's file"
        );
        assert_eq!(perm(g, "/tmp/f"), 0o400);
        assert_eq!(
            fchmodat2(g, fd, "", 0o600, 0),
            -ENOENT,
            "an empty path without the flag"
        );
        assert_eq!(
            fchmodat2(g, cwd, "/tmp/f", 0o600, 0x400),
            -EINVAL,
            "another flag"
        );
        assert_eq!(fchmodat2(g, cwd, "/tmp/none", 0o600, 0), -ENOENT);
    });
}
