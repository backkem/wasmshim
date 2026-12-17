//! seccomp as Linux has it (seccomp(2), prctl(2)): strict mode, filters checked before they are
//! taken and run before every system call, their actions and the order among them, `TSYNC`,
//! and filters kept by `fork`, `clone` and `execve`.

mod support;

use support::*;
use wasmshim_linux_abi::consts::open::O_RDONLY;

const PR_GET_SECCOMP: u64 = 21;
const PR_SET_SECCOMP: u64 = 22;
const PR_SET_NO_NEW_PRIVS: u64 = 38;
const PR_GET_NO_NEW_PRIVS: u64 = 39;

const SET_MODE_FILTER: u64 = 1;
const GET_ACTION_AVAIL: u64 = 2;
const GET_NOTIF_SIZES: u64 = 3;
const FLAG_TSYNC: u64 = 1;
const FLAG_NEW_LISTENER: u64 = 8;
const FLAG_TSYNC_ESRCH: u64 = 16;

const KILL_PROCESS: u32 = 0x8000_0000;
const KILL_THREAD: u32 = 0;
const TRAP: u32 = 0x0003_0000;
const ERRNO: u32 = 0x0005_0000;
const TRACE: u32 = 0x7ff0_0000;
const LOG: u32 = 0x7ffc_0000;
const ALLOW: u32 = 0x7fff_0000;

const AUDIT_ARCH_AARCH64: u64 = 0xc000_00b7;
const GETPPID: u32 = 173;
const GETPID: u32 = 172;
const SIGSYS: u32 = 31;
const SIGKILL: u32 = 9;
const SA_SIGINFO: u64 = 4;

/// `(code, jt, jf, k)`.
type Insn = (u16, u8, u8, u32);

/// `action` for system call `nr`, the rest allowed.
fn on(nr: u32, action: u32) -> Vec<Insn> {
    vec![
        (0x20, 0, 0, 0),
        (0x15, 0, 1, nr),
        (0x06, 0, 0, action),
        (0x06, 0, 0, ALLOW),
    ]
}

fn prog(g: &mut Guest, f: &[Insn]) -> u64 {
    let insns: Vec<u8> = f
        .iter()
        .flat_map(|&(c, jt, jf, k)| {
            let mut b = c.to_le_bytes().to_vec();
            b.extend([jt, jf]);
            b.extend(k.to_le_bytes());
            b
        })
        .collect();
    let at = g.put(&insns);
    let mut head = (f.len() as u16).to_le_bytes().to_vec();
    head.extend([0; 6]);
    head.extend(at.to_le_bytes());
    g.put(&head)
}

fn install_flags(g: &mut Guest, flags: u64, f: &[Insn]) -> i64 {
    let p = prog(g, f);
    g.syscall(Sysno::seccomp, &[SET_MODE_FILTER, flags, p])
}

fn install(g: &mut Guest, f: &[Insn]) -> i64 {
    install_flags(g, 0, f)
}

fn prctl(g: &mut Guest, opt: u64, a: &[u64]) -> i64 {
    let mut args = vec![opt];
    args.extend(a);
    args.resize(5, 0);
    g.syscall(Sysno::prctl, &args)
}

fn nnp(g: &mut Guest) {
    assert_eq!(prctl(g, PR_SET_NO_NEW_PRIVS, &[1]), 0);
}

fn getppid(g: &mut Guest) -> i64 {
    g.syscall(Sysno::getppid, &[0x1234])
}

fn status(g: &mut Guest, path: &str, name: &str) -> String {
    let fd = g.open(path, O_RDONLY);
    let s = String::from_utf8(g.read_vec(fd, 4096)).unwrap();
    g.close(fd);
    s.lines()
        .find_map(|l| l.strip_prefix(name).and_then(|r| r.strip_prefix(':')))
        .map(|v| v.trim().to_owned())
        .unwrap_or_default()
}

/// Runs `f` in a child and gives its wait status.
fn in_child(g: &mut Guest, f: impl FnOnce(&mut Guest) + Send + 'static) -> u32 {
    let pid = g.fork(f);
    assert!(pid > 0);
    let (r, st) = g.wait4(pid, 0);
    assert_eq!(r, pid);
    st
}

#[test]
fn strict_mode_allows_four_calls() {
    run(|g| {
        assert_eq!(prctl(g, PR_GET_SECCOMP, &[]), 0);
        let st = in_child(g, |g| {
            assert_eq!(prctl(g, PR_SET_SECCOMP, &[1]), 0);
            let b = g.put(b"x");
            assert_eq!(g.write(1, b, 1), 1);
            g.syscall(Sysno::exit, &[3]);
        });
        assert_eq!(st, 3 << 8, "write and exit are allowed");
        let st = in_child(g, |g| {
            prctl(g, PR_SET_SECCOMP, &[1]);
            g.syscall(Sysno::getpid, &[]);
            unreachable!("getpid in strict mode");
        });
        assert_eq!(st, SIGKILL);
        let st = in_child(g, |g| {
            prctl(g, PR_SET_SECCOMP, &[1]);
            g.syscall(Sysno::exit_group, &[4]);
        });
        assert_eq!(st, SIGKILL, "exit_group is not one of them");
        let st = in_child(g, |g| {
            nnp(g);
            assert_eq!(install(g, &on(GETPID, ALLOW)), 0);
            assert_eq!(
                prctl(g, PR_SET_SECCOMP, &[1]),
                -EINVAL,
                "a mode is not changed"
            );
        });
        assert_eq!(st, 0);
    });
}

#[test]
fn a_filter_needs_no_new_privs_or_cap_sys_admin() {
    run(|g| {
        let st = in_child(g, |g| assert_eq!(install(g, &on(GETPPID, ERRNO | 1)), 0));
        assert_eq!(st, 0, "root has CAP_SYS_ADMIN");
        let st = in_child(g, |g| {
            // Lower CAP_SYS_ADMIN from the effective set.
            let hdr = g.put(&[0x2008_0522u32.to_le_bytes(), [0; 4]].concat());
            let full: u64 = (1 << 41) - 1;
            let e = full & !(1 << 21);
            let words = [
                e as u32,
                full as u32,
                0,
                (e >> 32) as u32,
                (full >> 32) as u32,
                0,
            ];
            let data = g.put(
                &words
                    .iter()
                    .flat_map(|w| w.to_le_bytes())
                    .collect::<Vec<u8>>(),
            );
            assert_eq!(g.syscall(Sysno::capset, &[hdr, data]), 0);
            assert_eq!(install(g, &on(GETPPID, ERRNO | 1)), -EACCES);
            nnp(g);
            assert_eq!(install(g, &on(GETPPID, ERRNO | 1)), 0);
            assert_eq!(getppid(g), -1);
        });
        assert_eq!(st, 0);
    });
}

#[test]
fn a_filter_answers_before_the_call() {
    run(|g| {
        let st = in_child(g, |g| {
            nnp(g);
            let ppid = g.syscall(Sysno::getppid, &[]);
            assert_eq!(install(g, &on(GETPPID, ERRNO | 13)), 0);
            assert_eq!(getppid(g), -13);
            assert!(g.syscall(Sysno::getpid, &[]) > 0);
            assert_eq!(prctl(g, PR_GET_SECCOMP, &[]), 2);
            assert_eq!(status(g, "/proc/self/status", "Seccomp"), "2");
            assert_eq!(status(g, "/proc/self/status", "Seccomp_filters"), "1");
            // ERRNO 0 returns 0; data past 4095 is 4095.
            install(g, &on(GETPPID, ERRNO));
            assert_eq!(getppid(g), 0, "the newest of equals, and ERRNO 0 returns 0");
            assert!(ppid > 0);
        });
        assert_eq!(st, 0);
        // Arguments and arch: a write to fd 99 refused, other writes not.
        let st = in_child(g, |g| {
            nnp(g);
            let f = vec![
                (0x20, 0, 0, 4),
                (0x15, 1, 0, AUDIT_ARCH_AARCH64 as u32),
                (0x06, 0, 0, KILL_PROCESS),
                (0x20, 0, 0, 0),
                (0x15, 0, 4, 64),
                (0x20, 0, 0, 16),
                (0x15, 0, 2, 99),
                (0x20, 0, 0, 20),
                (0x15, 1, 0, 0),
                (0x06, 0, 0, ALLOW),
                (0x06, 0, 0, ERRNO | 21),
            ];
            assert_eq!(install(g, &f), 0);
            assert_eq!(g.syscall(Sysno::write, &[99, 0, 0]), -21);
            assert_eq!(g.syscall(Sysno::write, &[99 | 1 << 32, 0, 0]), -EBADF);
            assert_eq!(g.syscall(Sysno::write, &[98, 0, 0]), -EBADF);
        });
        assert_eq!(st, 0);
    });
}

#[test]
fn the_lowest_action_wins() {
    run(|g| {
        let pair = |g: &mut Guest, a: u32, b: u32| -> (u32, i64) {
            let r = std::sync::Arc::new(std::sync::Mutex::new(0i64));
            let out = r.clone();
            let st = in_child(g, move |g| {
                nnp(g);
                g.handle(SIGSYS, SA_SIGINFO);
                install(g, &on(GETPPID, a));
                install(g, &on(GETPPID, b));
                *out.lock().unwrap() = getppid(g);
            });
            let v = *r.lock().unwrap();
            (st, v)
        };
        assert_eq!(pair(g, ERRNO | 1, ERRNO | 2), (0, -2));
        assert_eq!(pair(g, ERRNO | 3, ALLOW), (0, -3));
        assert_eq!(pair(g, ALLOW, ERRNO | 4), (0, -4));
        assert_eq!(
            pair(g, ERRNO | 5, TRAP | 6),
            (0, 0x1234),
            "trapped: x0 is left"
        );
        assert_eq!(pair(g, TRAP, KILL_PROCESS).0, SIGSYS);
        assert_eq!(pair(g, LOG, ERRNO | 7), (0, -7));
        assert_eq!(pair(g, TRACE, ERRNO | 8), (0, -8));
        assert_eq!(pair(g, ERRNO | 5000, ALLOW), (0, -4095));
        assert_eq!(pair(g, ERRNO, ALLOW), (0, 0));
        assert_eq!(pair(g, LOG, ALLOW).1, 1, "allowed: the parent's pid");
        assert_eq!(pair(g, TRACE | 3, ALLOW), (0, -ENOSYS), "no tracer");
        assert_eq!(pair(g, 0x7fc0_0000, ALLOW), (0, -ENOSYS), "no listener");
        assert_eq!(
            pair(g, 0x0001_0000, ALLOW).0,
            SIGSYS,
            "unknown: kill the process"
        );
        assert_eq!(pair(g, KILL_THREAD, ALLOW).0, SIGSYS, "the last thread");
    });
}

#[test]
fn trap_sends_sigsys_with_the_call() {
    run(|g| {
        let st = in_child(g, |g| {
            nnp(g);
            assert_eq!(g.handle(SIGSYS, SA_SIGINFO), 0);
            install(g, &on(GETPPID, TRAP | 0x42));
            assert_eq!(getppid(g), 0x1234);
            assert_eq!(g.signals(), [SIGSYS]);
            let (call_addr, code) = g.fault_codes()[0];
            assert_eq!(code, 1, "SYS_SECCOMP");
            assert!(call_addr != 0);
            install(g, &on(GETPPID, TRAP));
            getppid(g);
            let (_, word) = g.fault_addresses()[0];
            assert_eq!(word, u64::from(GETPPID) | AUDIT_ARCH_AARCH64 << 32);
        });
        assert_eq!(st, 0);
        // Blocked or ignored, it kills.
        let st = in_child(g, |g| {
            nnp(g);
            g.handle(SIGSYS, SA_SIGINFO);
            let m = g.put(&(1u64 << 30).to_le_bytes());
            g.syscall(Sysno::rt_sigprocmask, &[0, m, 0, 8]);
            install(g, &on(GETPPID, TRAP));
            getppid(g);
            unreachable!("a blocked SIGSYS");
        });
        assert_eq!(st, SIGSYS);
    });
}

/// Strict mode is the calling thread's: a call it forbids ends that thread, and the process
/// (killed by `SIGKILL`) only when it is the last.
#[test]
fn strict_mode_ends_the_thread() {
    run(|g| {
        let st = in_child(g, |g| {
            g.spawn_thread(|g| {
                assert_eq!(prctl(g, PR_SET_SECCOMP, &[1]), 0);
                g.syscall(Sysno::getpid, &[]);
                unreachable!("the thread was killed");
            });
            g.nanosleep(100_000_000);
            assert_eq!(status(g, "/proc/self/status", "Threads"), "1");
            assert_eq!(prctl(g, PR_GET_SECCOMP, &[]), 0, "the other thread's mode");
        });
        assert_eq!(st, 0);
    });
}

#[test]
fn kill_thread_ends_one_thread() {
    run(|g| {
        let st = in_child(g, |g| {
            nnp(g);
            install(g, &on(GETPPID, KILL_THREAD));
            g.spawn_thread(|g| {
                g.syscall(Sysno::getppid, &[]);
                unreachable!("the thread was killed");
            });
            g.nanosleep(100_000_000);
            assert_eq!(status(g, "/proc/self/status", "Threads"), "1");
        });
        assert_eq!(st, 0);
        let st = in_child(g, |g| {
            nnp(g);
            install(g, &on(GETPPID, KILL_PROCESS));
            g.spawn_thread(|g| {
                g.syscall(Sysno::getppid, &[]);
                unreachable!("the process was killed");
            });
            g.nanosleep(100_000_000);
            unreachable!("the process was killed");
        });
        assert_eq!(st, SIGSYS);
    });
}

#[test]
fn filters_are_kept_by_fork_and_execve() {
    run(|g| {
        let st = in_child(g, |g| {
            nnp(g);
            install(g, &on(GETPPID, ERRNO | 13));
            let st = in_child(g, |g| {
                assert_eq!(getppid(g), -13);
                assert_eq!(status(g, "/proc/self/status", "Seccomp_filters"), "1");
            });
            assert_eq!(st, 0);
            g.execve(PROGRAM, &[PROGRAM], |g| {
                assert_eq!(getppid(g), -13);
                assert_eq!(prctl(g, PR_GET_SECCOMP, &[]), 2);
                assert_eq!(prctl(g, PR_GET_NO_NEW_PRIVS, &[]), 1);
                g.exit(0);
            });
        });
        assert_eq!(st, 0);
    });
}

#[test]
fn tsync_gives_every_thread_the_filter() {
    run(|g| {
        let st = in_child(g, |g| {
            let tid = g.spawn_thread(|g| {
                // Waits, then finds the filter it was given.
                g.nanosleep(50_000_000);
                assert_eq!(getppid(g), -22);
                assert_eq!(prctl(g, PR_GET_NO_NEW_PRIVS, &[]), 1);
                g.nanosleep(10_000_000_000);
            });
            nnp(g);
            assert_eq!(install_flags(g, FLAG_TSYNC, &on(GETPPID, ERRNO | 22)), 0);
            g.nanosleep(100_000_000);
            let me = g.syscall(Sysno::getpid, &[]);
            let path = format!("/proc/{me}/task/{tid}/status");
            assert_eq!(status(g, &path, "Seccomp_filters"), "1");
        });
        assert_eq!(st, 0);
        // A thread whose filters went another way: TSYNC names it, or says ESRCH.
        let st = in_child(g, |g| {
            nnp(g);
            let tid = g.spawn_thread(|g| {
                assert_eq!(install(g, &on(GETPID, ERRNO | 30)), 0);
                g.nanosleep(10_000_000_000);
            });
            g.nanosleep(50_000_000);
            assert_eq!(install_flags(g, FLAG_TSYNC, &on(GETPPID, ERRNO | 23)), tid);
            assert_eq!(
                install_flags(g, FLAG_TSYNC | FLAG_TSYNC_ESRCH, &on(GETPPID, ERRNO | 24)),
                -ESRCH
            );
            assert!(getppid(g) > 0, "nothing was taken");
            // Without TSYNC, only the caller.
            assert_eq!(install(g, &on(GETPPID, ERRNO | 25)), 0);
            assert_eq!(getppid(g), -25);
        });
        assert_eq!(st, 0);
    });
}

#[test]
fn programs_are_checked_before_they_are_taken() {
    run(|g| {
        let st = in_child(g, |g| {
            nnp(g);
            let allow = (0x06, 0, 0, ALLOW);
            for (name, f) in [
                ("empty", vec![]),
                ("ld abs 64", vec![(0x20, 0, 0, 64), allow]),
                ("ld abs 2", vec![(0x20, 0, 0, 2), allow]),
                ("ld h abs", vec![(0x28, 0, 0, 0), allow]),
                ("div k 0", vec![(0x34, 0, 0, 0), allow]),
                ("ja out", vec![(0x05, 0, 0, 1), allow]),
                ("jeq out", vec![(0x15, 1, 0, 0), allow]),
                ("last not ret", vec![(0x00, 0, 0, 0)]),
                ("ld mem unset", vec![(0x60, 0, 0, 0), allow]),
            ] {
                assert_eq!(install(g, &f), -EINVAL, "{name}");
            }
            assert_eq!(status(g, "/proc/self/status", "Seccomp_filters"), "0");
            assert_eq!(install_flags(g, 1 << 6, &[allow]), -EINVAL);
            assert_eq!(
                install_flags(g, FLAG_TSYNC | FLAG_NEW_LISTENER, &[allow]),
                -EINVAL
            );
            assert_eq!(g.syscall(Sysno::seccomp, &[SET_MODE_FILTER, 0, 0]), -EFAULT);
            assert_eq!(g.syscall(Sysno::seccomp, &[99, 0, 0]), -EINVAL);
            assert_eq!(g.syscall(Sysno::seccomp, &[0, 1, 0]), -EINVAL);
            let log = g.put(&LOG.to_le_bytes());
            assert_eq!(g.syscall(Sysno::seccomp, &[GET_ACTION_AVAIL, 0, log]), 0);
            let odd = g.put(&0x0001_0000u32.to_le_bytes());
            assert_eq!(
                g.syscall(Sysno::seccomp, &[GET_ACTION_AVAIL, 0, odd]),
                -EOPNOTSUPP
            );
            let sizes = g.alloc(6);
            assert_eq!(g.syscall(Sysno::seccomp, &[GET_NOTIF_SIZES, 0, sizes]), 0);
            assert_eq!(g.bytes(sizes, 6), [80, 0, 24, 0, 64, 0]);
            assert_eq!(prctl(g, PR_SET_SECCOMP, &[3]), -EINVAL);
            // Filters of 4096 instructions: the eighth is past 32768 with 4 for each.
            let mut long = vec![(0x05, 0, 0, 0); 4095];
            long.push(allow);
            for _ in 0..7 {
                assert_eq!(install(g, &long), 0);
            }
            assert_eq!(install(g, &long), -ENOMEM);
            assert_eq!(status(g, "/proc/self/status", "Seccomp_filters"), "7");
        });
        assert_eq!(st, 0);
    });
}
