//! A generated file is made again at each read from a description's start, as Linux's handlers
//! make their text: what a description opened before a change reads after it, `/proc/self` as
//! it was at the open, a process that has gone, and `uuid`.

mod support;

use support::*;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::open::O_RDONLY;

const ESRCH: i64 = 3;

/// Reads `fd` from its start: the bytes, or the error.
fn from_start(g: &mut Guest, fd: i64) -> Result<Vec<u8>, i64> {
    assert_eq!(g.lseek(fd, 0, 0), 0);
    let buf = g.alloc(65536);
    let n = g.read(fd, buf, 65536);
    if n < 0 {
        return Err(n);
    }
    Ok(g.bytes(buf, n))
}

fn open(g: &mut Guest, path: &str) -> i64 {
    let fd = g.open(path, O_RDONLY);
    assert!(fd >= 0, "{path}: {fd}");
    fd
}

fn mount(g: &mut Guest, source: &str, target: &str, ty: &str) -> i64 {
    let (s, t, ty) = (g.cstr(source), g.cstr(target), g.cstr(ty));
    g.syscall(Sysno::mount, &[s, t, ty, 0, 0])
}

/// `mountinfo` read again from its start shows a mount made after the open, and `uptime` the
/// time as it is then; a read past the start goes on in what the last read from the start made.
#[test]
fn a_file_is_made_again_from_its_start() {
    run(|g| {
        let info = open(g, "/proc/self/mountinfo");
        let before = String::from_utf8(from_start(g, info).unwrap()).unwrap();
        assert!(!before.contains(" /data/m "), "{before}");
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        assert_eq!(mount(g, "none", "/data/m", "tmpfs"), 0);
        let after = String::from_utf8(from_start(g, info).unwrap()).unwrap();
        assert!(after.contains(" /data/m "), "{after}");
        g.close(info);

        let uptime = open(g, "/proc/uptime");
        let first = from_start(g, uptime).unwrap();
        assert_eq!(g.nanosleep(2_000_000_000), 0);
        let head = g.alloc(2);
        assert_eq!(g.lseek(uptime, 0, 0), 0);
        assert_eq!(g.read(uptime, head, 2), 2);
        let rest = g.read_vec(uptime, 64);
        let second = [g.bytes(head, 2), rest].concat();
        assert_ne!(first, second, "uptime the same after two seconds");
        g.close(uptime);
    });
}

/// `/proc/self` is the process that opened the description: a child that inherits it reads its
/// parent's `stat`.
#[test]
fn self_is_the_opener() {
    run(|g| {
        let me = g.syscall(Sysno::getpid, &[]);
        let fd = open(g, "/proc/self/stat");
        let child = g.fork(move |g| {
            let stat = String::from_utf8(from_start(g, fd).unwrap()).unwrap();
            let pid: i64 = stat.split(' ').next().unwrap().parse().unwrap();
            g.exit(if pid == me { 0 } else { 1 });
        });
        assert!(child > 0);
        let (r, status) = g.wait4(child, 0);
        assert_eq!(
            (r, status),
            (child, 0),
            "the child read another process's stat"
        );
        g.close(fd);
    });
}

/// A process reaped after the open: every file of its directory reads `ESRCH` but `mountinfo`
/// (the table), `auxv` (its bytes) and `environ` (nothing), as Linux was seen to.
#[test]
fn a_process_that_has_gone() {
    run(|g| {
        let (r, rd, wr) = g.pipe2(0);
        assert_eq!(r, 0);
        let child = g.fork(move |g| {
            g.close(wr);
            let buf = g.alloc(1);
            g.read(rd, buf, 1);
        });
        assert!(child > 0);
        g.close(rd);
        let files = [
            "stat",
            "status",
            "maps",
            "oom_score_adj",
            "cmdline",
            "comm",
            "mountinfo",
            "auxv",
            "environ",
        ];
        let mut fds = Vec::new();
        for f in files {
            let fd = open(g, &format!("/proc/{child}/{f}"));
            let first = from_start(g, fd).unwrap();
            fds.push((f, fd, first));
        }
        g.close(wr);
        assert_eq!(g.wait4(child, 0).0, child);
        for (f, fd, first) in fds {
            let again = from_start(g, fd);
            match f {
                "mountinfo" | "auxv" => assert_eq!(again, Ok(first), "{f}"),
                "environ" => assert_eq!(again, Ok(Vec::new()), "{f}"),
                _ => assert_eq!(again, Err(-ESRCH), "{f}"),
            }
            g.close(fd);
        }
    });
}

/// `uuid` is a new UUID at each read, wherever it starts; `boot_id` the same at each.
#[test]
fn uuid_is_new_at_each_read() {
    run(|g| {
        let uuid = open(g, "/proc/sys/kernel/random/uuid");
        assert_ne!(from_start(g, uuid), from_start(g, uuid));
        let mut tails = Vec::new();
        for _ in 0..2 {
            assert_eq!(g.lseek(uuid, 5, 0), 5);
            tails.push(g.read_vec(uuid, 64));
        }
        assert_ne!(tails[0], tails[1]);
        g.close(uuid);
        let boot = open(g, "/proc/sys/kernel/random/boot_id");
        assert_eq!(from_start(g, boot), from_start(g, boot));
        g.close(boot);
    });
}
