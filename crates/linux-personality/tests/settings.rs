//! Settings a process writes under `/proc` and reads back: `/proc/<pid>/oom_score_adj` (proc(5)),
//! and two of `/proc/sys`, `vm.mmap_rnd_bits` and `kernel.kptr_restrict`
//! (Documentation/admin-guide/sysctl/), each kept within its bounds.

mod support;

use support::*;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::open::{O_RDONLY, O_WRONLY};

const V3: u32 = 0x2008_0522;
const CAP_SYS_ADMIN: u32 = 21;
const CAP_SYS_RESOURCE: u32 = 24;

fn read(g: &mut Guest, path: &str) -> Result<String, i64> {
    let fd = g.openat(-100, path, O_RDONLY, 0);
    if fd < 0 {
        return Err(fd);
    }
    let text = String::from_utf8(g.read_vec(fd, 4096)).unwrap();
    g.close(fd);
    Ok(text)
}

/// Opens `path` to write, writes `text` and closes it: the write's result, or the open's error.
fn write(g: &mut Guest, path: &str, text: &str) -> i64 {
    let fd = g.openat(-100, path, O_WRONLY, 0);
    if fd < 0 {
        return fd;
    }
    let r = g.write_all(fd, text.as_bytes());
    g.close(fd);
    r
}

/// Takes `cap` out of the caller's effective set (`capget`, then `capset`, version 3).
fn lower(g: &mut Guest, cap: u32) {
    let mut h = [0u8; 8];
    h[..4].copy_from_slice(&V3.to_le_bytes());
    let hdr = g.put(&h);
    let data = g.alloc(24);
    assert_eq!(g.syscall(Sysno::capget, &[hdr, data]), 0);
    let mut d: Vec<u32> = (0..6).map(|i| g.u32_at(data + 4 * i)).collect();
    d[3 * (cap as usize / 32)] &= !(1 << (cap % 32));
    let bytes: Vec<u8> = d.iter().flat_map(|w| w.to_le_bytes()).collect();
    let data = g.put(&bytes);
    let hdr = g.put(&h);
    assert_eq!(g.syscall(Sysno::capset, &[hdr, data]), 0);
}

/// `vm.mmap_rnd_bits` starts at the architecture's least and takes what lies between its least
/// and most (`EINVAL` else); only root opens it, to read or to write (mode 0600).
#[test]
fn mmap_rnd_bits_is_kept_within_its_bounds() {
    const PATH: &str = "/proc/sys/vm/mmap_rnd_bits";
    run(|g| {
        assert_eq!(read(g, PATH), Ok("18\n".to_owned()));
        assert_eq!(g.stat(PATH).1.mode, 0o100600);
        for bad in ["17\n", "34\n", "-1", "many\n"] {
            assert_eq!(write(g, PATH, bad), -EINVAL, "{bad:?}");
        }
        assert_eq!(read(g, PATH), Ok("18\n".to_owned()));
        assert_eq!(write(g, PATH, "33\n"), 3);
        assert_eq!(read(g, PATH), Ok("33\n".to_owned()));
        assert_eq!(write(g, PATH, " 24 \n"), 5);
        assert_eq!(read(g, PATH), Ok("24\n".to_owned()));
        assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
        assert_eq!(read(g, PATH), Err(-EACCES));
        g.exit(0);
    });
}

/// `kernel.kptr_restrict` is 0, 1 or 2 (`EINVAL` else), and a writer without `CAP_SYS_ADMIN`
/// is refused (`EPERM`) whatever it writes.
#[test]
fn kptr_restrict_is_kept_within_its_bounds() {
    const PATH: &str = "/proc/sys/kernel/kptr_restrict";
    run(|g| {
        assert_eq!(read(g, PATH), Ok("0\n".to_owned()));
        assert_eq!(g.stat(PATH).1.mode, 0o100644);
        assert_eq!(write(g, PATH, "3\n"), -EINVAL);
        assert_eq!(write(g, PATH, "-1\n"), -EINVAL);
        assert_eq!(write(g, PATH, "2\n"), 2);
        assert_eq!(read(g, PATH), Ok("2\n".to_owned()));
        lower(g, CAP_SYS_ADMIN);
        assert_eq!(write(g, PATH, "1\n"), -EPERM);
        assert_eq!(read(g, PATH), Ok("2\n".to_owned()));
        g.exit(0);
    });
}

/// `oom_score_adj` is from -1000 to 1000 (`EINVAL` else) and the same under each thread's
/// directory. Without `CAP_SYS_RESOURCE` a process may not set it below the last value a
/// writer holding it set (`EACCES`), and may raise it and lower it again to there. `fork`
/// keeps the value and that floor. Another user's process's file is not opened to write, nor its
/// own once it is no longer dumpable.
#[test]
fn oom_score_adj_has_a_range_and_a_floor() {
    run(|g| {
        let tid = g.syscall(Sysno::gettid, &[]);
        assert_eq!(read(g, "/proc/self/oom_score_adj"), Ok("0\n".to_owned()));
        assert_eq!(g.stat("/proc/self/oom_score_adj").1.mode, 0o100644);
        assert_eq!(write(g, "/proc/self/oom_score_adj", "1001\n"), -EINVAL);
        assert_eq!(write(g, "/proc/self/oom_score_adj", "-1001\n"), -EINVAL);
        assert_eq!(write(g, "/proc/self/oom_score_adj", "x\n"), -EINVAL);
        assert_eq!(write(g, "/proc/self/oom_score_adj", "100\n"), 4);
        lower(g, CAP_SYS_RESOURCE);
        assert_eq!(write(g, "/proc/self/oom_score_adj", "50\n"), -EACCES);
        assert_eq!(write(g, "/proc/self/oom_score_adj", "700\n"), 4);
        let task = format!("/proc/self/task/{tid}/oom_score_adj");
        assert_eq!(read(g, &task), Ok("700\n".to_owned()));
        assert_eq!(write(g, &task, "100"), 3);
        assert_eq!(read(g, "/proc/self/oom_score_adj"), Ok("100\n".to_owned()));
        let parent = g.syscall(Sysno::getpid, &[]);
        let child = g.fork(move |c| {
            assert_eq!(read(c, "/proc/self/oom_score_adj"), Ok("100\n".to_owned()));
            assert_eq!(write(c, "/proc/self/oom_score_adj", "99\n"), -EACCES);
            assert_eq!(write(c, "/proc/self/oom_score_adj", "1000\n"), 5);
            // The parent's file, as the same user: written.
            let theirs = format!("/proc/{parent}/oom_score_adj");
            assert_eq!(write(c, &theirs, "200\n"), 4);
            assert_eq!(c.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
            assert_eq!(c.openat(-100, &theirs, O_WRONLY, 0), -EACCES);
            // No longer dumpable, its own file is root's (Linux 6.12 seen).
            assert_eq!(write(c, "/proc/self/oom_score_adj", "500\n"), -EACCES);
            c.exit(0);
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
        assert_eq!(read(g, "/proc/self/oom_score_adj"), Ok("200\n".to_owned()));
        g.exit(0);
    });
}

/// Sets the caller's effective capabilities to exactly `caps`, its permitted set kept.
fn effective(g: &mut Guest, caps: &[u32]) {
    let mut h = [0u8; 8];
    h[..4].copy_from_slice(&V3.to_le_bytes());
    let hdr = g.put(&h);
    let data = g.alloc(24);
    assert_eq!(g.syscall(Sysno::capget, &[hdr, data]), 0);
    let mut d: Vec<u32> = (0..6).map(|i| g.u32_at(data + 4 * i)).collect();
    d[0] = 0;
    d[3] = 0;
    for &c in caps {
        d[3 * (c as usize / 32)] |= 1 << (c % 32);
    }
    let bytes: Vec<u8> = d.iter().flat_map(|w| w.to_le_bytes()).collect();
    let data = g.put(&bytes);
    let hdr = g.put(&h);
    assert_eq!(g.syscall(Sysno::capset, &[hdr, data]), 0);
}

/// A process of another user that kept its capabilities writes root's process's
/// `oom_score_adj` with `CAP_DAC_OVERRIDE` effective, as a memory manager does, and with neither
/// `CAP_DAC_READ_SEARCH` nor `CAP_FOWNER`; lowering it below its floor also asks
/// `CAP_SYS_RESOURCE`. `CAP_DAC_OVERRIDE` opens no setting of `/proc/sys`, which stays root's.
/// Each answer as Linux 6.12 gave it.
#[test]
fn another_users_oom_score_adj_is_written_with_dac_override() {
    const CAP_DAC_OVERRIDE: u32 = 1;
    const CAP_DAC_READ_SEARCH: u32 = 2;
    const CAP_FOWNER: u32 = 3;
    const PR_SET_KEEPCAPS: u64 = 8;
    run(|g| {
        let parent = g.syscall(Sysno::getpid, &[]);
        let child = g.fork(move |c| {
            let theirs = format!("/proc/{parent}/oom_score_adj");
            assert_eq!(c.syscall(Sysno::prctl, &[PR_SET_KEEPCAPS, 1]), 0);
            assert_eq!(c.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
            for caps in [&[][..], &[CAP_DAC_READ_SEARCH], &[CAP_FOWNER]] {
                effective(c, caps);
                assert_eq!(c.openat(-100, &theirs, O_WRONLY, 0), -EACCES, "{caps:?}");
            }
            effective(c, &[CAP_DAC_OVERRIDE]);
            assert_eq!(write(c, &theirs, "300\n"), 4);
            assert_eq!(write(c, &theirs, "-100\n"), -EACCES);
            assert_eq!(write(c, "/proc/self/oom_score_adj", "400\n"), 4);
            assert_eq!(read(c, "/proc/sys/vm/mmap_rnd_bits"), Err(-EACCES));
            assert_eq!(
                c.openat(-100, "/proc/sys/kernel/kptr_restrict", O_WRONLY, 0),
                -EACCES
            );
            effective(c, &[CAP_DAC_OVERRIDE, CAP_SYS_RESOURCE]);
            assert_eq!(write(c, &theirs, "-100\n"), 5);
            c.exit(0);
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
        assert_eq!(read(g, "/proc/self/oom_score_adj"), Ok("-100\n".to_owned()));
        g.exit(0);
    });
}

/// A setting is read afresh from a description's start: a write through another description
/// is seen by one opened before it, and a read past the start sees the bytes it had (a write and
/// a read back through two descriptions, as a program checks what the kernel took).
#[test]
fn a_setting_is_read_afresh_from_its_start() {
    run(|g| {
        for (path, value) in [
            ("/proc/sys/vm/mmap_rnd_bits", "24\n"),
            ("/proc/sys/kernel/kptr_restrict", "2\n"),
            ("/proc/self/oom_score_adj", "-300\n"),
            ("/proc/sys/fs/mount-max", "5000\n"),
        ] {
            let before = read(g, path).unwrap();
            let fd = g.openat(-100, path, O_RDONLY, 0);
            assert!(fd >= 0, "{path}");
            assert_eq!(write(g, path, value), value.len() as i64, "{path}");
            assert_eq!(
                String::from_utf8(g.read_vec(fd, 4096)).unwrap(),
                value,
                "{path}"
            );
            assert_eq!(g.read_vec(fd, 4096), b"", "{path}: past its end");
            assert_eq!(write(g, path, &before), before.len() as i64, "{path}");
            assert_eq!(g.lseek(fd, 0, 0), 0);
            assert_eq!(
                String::from_utf8(g.read_vec(fd, 4096)).unwrap(),
                before,
                "{path}"
            );
            g.close(fd);
        }
    });
}
