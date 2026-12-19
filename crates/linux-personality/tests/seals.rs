//! File seals beyond what `memfd_create`'s own flags give: a memfd sealed against changing its
//! execute bits, the seals of a tmpfs file and of another file, and `vm.memfd_noexec`. Each
//! answer is what a reference arm64 machine (Linux 6.12) gave.

mod support;

use support::*;
use wasmshim_linux_abi::consts::fcntl::{F_ADD_SEALS, F_GET_SEALS};
use wasmshim_linux_abi::consts::memfd::{MFD_ALLOW_SEALING, MFD_NOEXEC_SEAL};
use wasmshim_linux_abi::consts::open::*;
use wasmshim_linux_abi::consts::seal::*;

const EPERM: i64 = -1;
const EINVAL: i64 = -22;

fn memfd(g: &mut Guest, flags: u64) -> i64 {
    let name = g.cstr("x");
    let fd = g.syscall(Sysno::memfd_create, &[name, flags]);
    assert!(fd >= 0, "{fd}");
    fd
}

fn fchmod(g: &mut Guest, fd: i64, mode: u64) -> i64 {
    g.syscall(Sysno::fchmod, &[fd as u64, mode])
}

fn fcntl(g: &mut Guest, fd: i64, cmd: u64, arg: u32) -> i64 {
    g.syscall(Sysno::fcntl, &[fd as u64, cmd, u64::from(arg)])
}

/// `MFD_NOEXEC_SEAL` (or `F_SEAL_EXEC` added later) keeps the execute bits as they are: a
/// change to them is `EPERM`, a change to the others is made.
#[test]
fn the_exec_seal_keeps_the_execute_bits() {
    run(|g| {
        let fd = memfd(g, MFD_NOEXEC_SEAL);
        assert_eq!(fcntl(g, fd, F_GET_SEALS, 0), i64::from(F_SEAL_EXEC));
        assert_eq!(g.fstat(fd).1.mode & 0o7777, 0o666);
        assert_eq!(fchmod(g, fd, 0o755), EPERM);
        assert_eq!(g.fstat(fd).1.mode & 0o7777, 0o666);
        assert_eq!(fchmod(g, fd, 0o644), 0);
        assert_eq!(g.fstat(fd).1.mode & 0o7777, 0o644);
        let fd = memfd(g, MFD_ALLOW_SEALING);
        assert_eq!(fcntl(g, fd, F_ADD_SEALS, F_SEAL_EXEC), 0);
        assert_eq!(fchmod(g, fd, 0o777), 0, "the bits it has");
        assert_eq!(fchmod(g, fd, 0o666), EPERM);
    });
}

/// A tmpfs file not made by `memfd_create` says it is sealed against seals; another file has
/// none to give.
#[test]
fn a_tmpfs_file_is_sealed_against_seals() {
    run(|g| {
        assert_eq!(g.mkdir("/shm", 0o777), 0);
        let (src, target, ty) = (g.cstr("tmpfs"), g.cstr("/shm"), g.cstr("tmpfs"));
        assert_eq!(g.syscall(Sysno::mount, &[src, target, ty, 0, 0]), 0);
        let fd = g.open("/shm/f", O_RDWR | O_CREAT);
        assert!(fd >= 0);
        assert_eq!(fcntl(g, fd, F_GET_SEALS, 0), i64::from(F_SEAL_SEAL));
        assert_eq!(fcntl(g, fd, F_ADD_SEALS, F_SEAL_GROW), EPERM);
        assert_eq!(fcntl(g, fd, F_GET_SEALS, 0), i64::from(F_SEAL_SEAL));
        let fd = g.open("/empty/f", O_RDWR | O_CREAT);
        assert!(fd >= 0);
        assert_eq!(fcntl(g, fd, F_GET_SEALS, 0), EINVAL);
        assert_eq!(fcntl(g, fd, F_ADD_SEALS, F_SEAL_GROW), EINVAL);
        let (_, r, _) = g.pipe2(0);
        assert_eq!(fcntl(g, r, F_GET_SEALS, 0), EINVAL);
    });
}

/// `vm.memfd_noexec` is 0: a memfd is executable unless it asks otherwise.
#[test]
fn memfd_noexec_reads_zero() {
    run(|g| {
        let fd = g.open("/proc/sys/vm/memfd_noexec", O_RDONLY);
        assert!(fd >= 0);
        assert_eq!(g.read_vec(fd, 64), b"0\n");
    });
}
