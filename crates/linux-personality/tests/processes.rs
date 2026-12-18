//! Processes, threads and signals: `fork` (as `clone(SIGCHLD)`), `wait4` and its status words,
//! `execve` (close-on-exec, a fresh address space, its errors), threads and `exit` versus
//! `exit_group`, and signal handlers interrupting or restarting a blocked call.

mod support;

use support::*;
use wasmshim_linux::ExitStatus;
use wasmshim_linux_abi::consts::open::*;
use wasmshim_linux_abi::consts::prctl::*;
use wasmshim_linux_abi::consts::signal::*;

const WNOHANG: u64 = 1;

/// `kill(pid, sig)`.
fn kill(g: &mut Guest, pid: i64, sig: u32) -> i64 {
    g.syscall(Sysno::kill, &[pid as u64, u64::from(sig)])
}

/// `rt_sigprocmask(how, &set, NULL, 8)`.
fn sigprocmask(g: &mut Guest, how: u64, set: u64) -> i64 {
    let p = g.put(&set.to_le_bytes());
    g.syscall(Sysno::rt_sigprocmask, &[how, p, 0, 8])
}

#[test]
fn fork_and_wait_for_the_exit_status() {
    run(|g| {
        let child = g.fork(|c| {
            assert_eq!(c.syscall(Sysno::getppid, &[]), 1);
            c.exit(3);
        });
        assert_eq!(child, 2);
        // wait(2): the status word holds the exit code in bits 8..16.
        let (r, status) = g.wait4(child, 0);
        assert_eq!((r, status), (2, 3 << 8));
        // No children left: ECHILD.
        assert_eq!(g.wait4(-1, 0).0, -ECHILD);
    });
}

#[test]
fn the_child_sees_its_own_pid() {
    run(|g| {
        let (_, rd, wr) = g.pipe2(0);
        let child = g.fork(move |c| {
            let pid = c.syscall(Sysno::getpid, &[]);
            c.write_all(wr, &pid.to_le_bytes());
        });
        let got = g.read_vec(rd, 8);
        assert_eq!(i64::from_le_bytes(got.try_into().unwrap()), child);
        g.wait4(child, 0);
    });
}

#[test]
fn wnohang_and_a_child_killed_by_a_signal() {
    run(|g| {
        let (_, rd, _wr) = g.pipe2(0);
        let child = g.fork(move |c| {
            // Blocks forever: nothing writes.
            c.read_vec(rd, 1);
        });
        // Let the child run and block.
        g.nanosleep(1_000);
        assert_eq!(g.wait4(child, WNOHANG).0, 0, "still running");
        assert_eq!(kill(g, child, SIGKILL), 0);
        let (r, status) = g.wait4(child, 0);
        // The low 7 bits hold the terminating signal (wait(2)).
        assert_eq!((r, status), (child, SIGKILL));
        // kill(2): ESRCH once it is reaped.
        assert_eq!(kill(g, child, SIGKILL), -ESRCH);
    });
}

#[test]
fn kill_with_an_invalid_signal_is_einval() {
    // kill(2): EINVAL "An invalid signal was specified."
    run(|g| {
        assert_eq!(kill(g, 1, 99), -EINVAL);
        assert_eq!(kill(g, 1, 65), -EINVAL);
    });
}

#[test]
fn a_zombie_can_still_be_signalled() {
    // A child that exited stays a process (a zombie) until it is waited for; kill(2) with
    // signal 0 checks that the pid exists, so it succeeds (as does any signal, which is
    // discarded).
    run(|g| {
        let child = g.fork(|_| {});
        g.nanosleep(1_000);
        assert_eq!(kill(g, child, 0), 0);
        assert_eq!(g.wait4(child, 0).0, child);
        assert_eq!(kill(g, child, 0), -ESRCH);
    });
}

#[test]
fn execve_replaces_the_image_and_closes_cloexec_descriptors() {
    let out = Machine::default().run(|g| {
        let kept = g.open("/etc/hostname", O_RDONLY);
        let closed = g.open("/etc/hostname", O_RDONLY | O_CLOEXEC);
        let old = g.put(b"old image");
        let r = g.execve(PROGRAM, &["prog", "again"], move |n| {
            assert_eq!(n.syscall(Sysno::getpid, &[]), 1, "the same process");
            assert_eq!(n.read_vec(kept, 64), b"testhost\n");
            let buf = n.alloc(8);
            assert_eq!(n.read(closed, buf, 8), -EBADF);
            assert!(
                n.try_bytes(old, 1).is_none_or(|b| b != b"o"),
                "the old memory is gone"
            );
            n.exit(9);
        });
        unreachable!("execve returned {r}");
    });
    assert_eq!(out.status, ExitStatus::Code(9));
}

#[test]
fn execve_errors_leave_the_caller_running() {
    run(|g| {
        let never = |_: &mut Guest| unreachable!("the exec failed");
        // execve(2): ENOENT, EACCES (not executable), ENOEXEC (an executable that is not a
        // known format).
        assert_eq!(g.execve("/bin/missing", &["x"], never), -ENOENT);
        assert_eq!(g.execve("/etc/hostname", &["x"], never), -EACCES);
        let fd = g.openat(AT_FDCWD, "/tmp/junk", O_CREAT | O_WRONLY, 0o755);
        g.write_all(fd, b"not an executable at all");
        g.close(fd);
        assert_eq!(g.execve("/tmp/junk", &["x"], never), -ENOEXEC);
        let p = g.cstr(PROGRAM);
        assert_eq!(g.syscall(Sysno::execve, &[p, 8, 0]), -EFAULT);
        assert_eq!(g.syscall(Sysno::getpid, &[]), 1);
    });
}

#[test]
fn execve_of_a_directory_is_eacces() {
    // execve(2): EACCES "The file or a script interpreter is not a regular file" (may_open
    // refuses MAY_EXEC on a directory with EACCES).
    run(|g| {
        assert_eq!(g.execve("/bin", &["x"], |_| unreachable!()), -EACCES);
    });
}

#[test]
fn a_thread_exit_leaves_the_process_running() {
    run(|g| {
        let (_, rd, wr) = g.pipe2(0);
        let tid = g.spawn_thread(move |t| {
            assert_eq!(t.syscall(Sysno::getpid, &[]), 1, "a thread of pid 1");
            let me = t.syscall(Sysno::gettid, &[]);
            t.write_all(wr, &me.to_le_bytes());
            // Returning ends only this thread (exit, not exit_group).
        });
        let got = g.read_vec(rd, 8);
        assert_eq!(i64::from_le_bytes(got.try_into().unwrap()), tid);
        g.nanosleep(1_000);
        assert_eq!(g.syscall(Sysno::getpid, &[]), 1);
    });
}

#[test]
fn exit_group_from_a_thread_ends_the_process() {
    let out = Machine::default().run(|g| {
        let (_, rd, _wr) = g.pipe2(0);
        g.spawn_thread(|t| {
            t.syscall(Sysno::exit_group, &[5]);
            unreachable!();
        });
        // Blocks until the whole process ends.
        g.read_vec(rd, 1);
        unreachable!("the process ended");
    });
    assert_eq!(out.status, ExitStatus::Code(5));
}

#[test]
fn a_signal_to_oneself_is_handled_before_kill_returns() {
    run(|g| {
        assert_eq!(g.handle(SIGUSR1, 0), 0);
        assert_eq!(kill(g, 1, SIGUSR1), 0);
        assert_eq!(g.signals(), [SIGUSR1]);
        // A blocked signal waits until it is unblocked (sigprocmask(2)).
        assert_eq!(sigprocmask(g, SIG_BLOCK, 1 << (SIGUSR1 - 1)), 0);
        assert_eq!(kill(g, 1, SIGUSR1), 0);
        assert_eq!(g.signals(), []);
        assert_eq!(sigprocmask(g, SIG_UNBLOCK, 1 << (SIGUSR1 - 1)), 0);
        assert_eq!(g.signals(), [SIGUSR1]);
        // Ignored signals are discarded.
        let act = g.put(
            &[SIG_IGN, 0, 0, 0]
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect::<Vec<u8>>(),
        );
        assert_eq!(
            g.syscall(Sysno::rt_sigaction, &[u64::from(SIGUSR2), act, 0, 8]),
            0
        );
        assert_eq!(kill(g, 1, SIGUSR2), 0);
        assert_eq!(g.signals(), []);
        // rt_sigaction(2): SIGKILL's action cannot change.
        assert_eq!(g.handle(SIGKILL, 0), -EINVAL);
    });
}

#[test]
fn a_handled_signal_interrupts_a_blocking_read() {
    // signal(7): without SA_RESTART, a read on a pipe interrupted by a handler fails with EINTR.
    run(|g| {
        assert_eq!(g.handle(SIGUSR1, 0), 0);
        let (_, rd, _wr) = g.pipe2(0);
        let child = g.fork(|c| {
            c.nanosleep(1_000_000);
            assert_eq!(c.syscall(Sysno::kill, &[1, u64::from(SIGUSR1)]), 0);
        });
        let buf = g.alloc(8);
        assert_eq!(g.read(rd, buf, 8), -EINTR);
        assert_eq!(g.signals(), [SIGUSR1]);
        g.wait4(child, 0);
    });
}

#[test]
fn sa_restart_restarts_a_blocking_read() {
    // signal(7): with SA_RESTART, read(2) on a pipe is restarted after the handler.
    run(|g| {
        assert_eq!(g.handle(SIGUSR1, SA_RESTART), 0);
        let (_, rd, wr) = g.pipe2(0);
        let child = g.fork(move |c| {
            c.nanosleep(1_000_000);
            c.syscall(Sysno::kill, &[1, u64::from(SIGUSR1)]);
            c.nanosleep(1_000_000);
            c.write_all(wr, b"late");
        });
        assert_eq!(g.read_vec(rd, 8), b"late");
        assert_eq!(g.signals(), [SIGUSR1]);
        g.wait4(child, 0);
    });
}

#[test]
fn a_handled_signal_cuts_a_sleep_short() {
    run(|g| {
        assert_eq!(g.handle(SIGUSR1, SA_RESTART), 0);
        let child = g.fork(|c| {
            c.nanosleep(2_000_000);
            c.syscall(Sysno::kill, &[1, u64::from(SIGUSR1)]);
        });
        // nanosleep(2): EINTR, with the time left in *rem; never restarted (signal(7)).
        let req = g.put(&timespec(10_000_000));
        let rem = g.alloc(16);
        assert_eq!(g.syscall(Sysno::nanosleep, &[req, rem]), -EINTR);
        assert_eq!(g.signals(), [SIGUSR1]);
        let left = g.u64_at(rem) * 1_000_000_000 + g.u64_at(rem + 8);
        assert_eq!(left, 8_000_000);
        g.wait4(child, 0);
    });
}

/// The whole of the file at `path`, as text.
fn text(g: &mut Guest, path: &str) -> String {
    let fd = g.open(path, O_RDONLY);
    assert!(fd >= 0, "open {path}: {fd}");
    let mut all = Vec::new();
    loop {
        let part = g.read_vec(fd, 4096);
        if part.is_empty() {
            break;
        }
        all.extend(part);
    }
    g.close(fd);
    String::from_utf8(all).unwrap()
}

#[test]
fn a_thread_names_itself_and_not_the_process() {
    fn name(g: &mut Guest) -> String {
        let buf = g.alloc(16);
        assert_eq!(g.syscall(Sysno::prctl, &[PR_GET_NAME, buf]), 0);
        let b = g.bytes(buf, 16);
        let len = b.iter().position(|&c| c == 0).unwrap();
        String::from_utf8(b[..len].to_vec()).unwrap()
    }
    fn set_name(g: &mut Guest, name: &str) {
        let s = g.cstr(name);
        assert_eq!(g.syscall(Sysno::prctl, &[PR_SET_NAME, s]), 0);
    }
    run(|g| {
        set_name(g, "first");
        let (_, rd, wr) = g.pipe2(0);
        let (_, go_rd, go_wr) = g.pipe2(0);
        let tid = g.spawn_thread(move |t| {
            assert_eq!(name(t), "first", "a thread starts with its creator's name");
            set_name(t, "second");
            assert_eq!(name(t), "second");
            t.write_all(wr, b"x");
            t.read_vec(go_rd, 1);
        });
        g.read_vec(rd, 1);
        assert_eq!(name(g), "first");
        assert_eq!(text(g, "/proc/self/comm"), "first\n");
        assert_eq!(text(g, "/proc/self/task/1/comm"), "first\n");
        let task = format!("/proc/self/task/{tid}");
        assert_eq!(text(g, &format!("{task}/comm")), "second\n");
        assert!(text(g, &format!("{task}/status")).starts_with("Name:\tsecond\n"));
        assert!(text(g, &format!("{task}/stat")).starts_with(&format!("{tid} (second) ")));
        g.write_all(go_wr, b"x");
    });
}

/// A thread names another of its process by writing its `comm` (proc(5)): the first 15 bytes, a newline kept, an
/// empty write emptying it; the first thread's name is the process's. Another process's threads
/// are `EINVAL`, its own user's or not, and a process that is not dumpable has its files root's.
/// Each answer as Linux 6.12 gave it.
#[test]
fn a_thread_names_another_through_its_comm() {
    fn write(g: &mut Guest, path: &str, data: &[u8]) -> i64 {
        let fd = g.openat(-100, path, O_WRONLY, 0);
        if fd < 0 {
            return fd;
        }
        let buf = g.put(data);
        let r = g.write(fd, buf, data.len() as u64);
        g.close(fd);
        r
    }
    run(|g| {
        let me = g.syscall(Sysno::getpid, &[]);
        let (_, go_rd, go_wr) = g.pipe2(0);
        let tid = g.spawn_thread(move |t| {
            t.read_vec(go_rd, 1);
        });
        let task = format!("/proc/self/task/{tid}/comm");
        let before = text(g, "/proc/self/comm");
        assert_eq!(write(g, &task, b"reaper1"), 7);
        assert_eq!(text(g, &task), "reaper1\n");
        assert_eq!(text(g, "/proc/self/comm"), before);
        assert_eq!(write(g, &task, b"abcdefghijklmnopqrstuvwxyz"), 26);
        assert_eq!(text(g, &task), "abcdefghijklmno\n");
        assert_eq!(write(g, &task, b"name\n"), 5);
        assert_eq!(text(g, &task), "name\n\n");
        assert_eq!(write(g, &task, b""), 0);
        assert_eq!(text(g, &task), "\n");
        assert_eq!(
            write(g, &format!("/proc/{me}/task/{me}/comm"), b"mainname"),
            8
        );
        assert_eq!(text(g, "/proc/self/comm"), "mainname\n");
        let child = g.fork(move |c| {
            assert_eq!(write(c, &format!("/proc/{me}/comm"), b"x"), -EINVAL);
            assert_eq!(
                write(c, &format!("/proc/{me}/task/{tid}/comm"), b"x"),
                -EINVAL
            );
            assert_eq!(c.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
            assert_eq!(write(c, "/proc/self/comm", b"x"), -EACCES);
            c.exit(0);
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
        assert_eq!(text(g, "/proc/self/comm"), "mainname\n");
        g.write_all(go_wr, b"x");
    });
}

#[test]
fn startstack_lies_in_the_stack_mapping_after_its_guard_is_split_off() {
    run(|g| {
        let stack = |g: &mut Guest| {
            let stat = text(g, "/proc/self/stat");
            // Field 28 of proc(5); the name, field 2, may hold spaces.
            let rest = stat.rsplit_once(") ").unwrap().1;
            let fields: Vec<&str> = rest.split_whitespace().collect();
            assert_eq!(fields.len(), 50, "fields 3 to 52");
            let at: u64 = fields[25].parse().unwrap();
            text(g, "/proc/self/maps")
                .lines()
                .find_map(|l| {
                    let (lo, hi) = l.split_whitespace().next()?.split_once('-')?;
                    let lo = u64::from_str_radix(lo, 16).ok()?;
                    let hi = u64::from_str_radix(hi, 16).ok()?;
                    (lo <= at && at < hi).then(|| (lo, hi, l.ends_with("[stack]")))
                })
                .expect("a mapping holds startstack")
        };
        let (lo, hi, named) = stack(g);
        assert!(named);
        // A runtime protects the lowest page: the mapping splits, the stack is the upper part.
        assert_eq!(g.syscall(Sysno::mprotect, &[lo, 4096, 0]), 0);
        assert_eq!(stack(g), (lo + 4096, hi, true));
    });
}

const WALL: u64 = 0x4000_0000;

/// Field `n` (1-based) of `/proc/<pid>/stat`, or `None` where there is no such process.
fn stat_of(g: &mut Guest, pid: i64, n: usize) -> Option<String> {
    let fd = g.open(&format!("/proc/{pid}/stat"), O_RDONLY);
    if fd < 0 {
        return None;
    }
    let text = String::from_utf8(g.read_vec(fd, 1024)).unwrap();
    g.close(fd);
    let rest = &text[text.rfind(')').unwrap() + 2..];
    rest.split(' ').nth(n - 3).map(|f| f.trim().to_owned())
}

/// The signals pending for the caller.
fn pending(g: &mut Guest) -> Vec<u32> {
    let set = g.alloc(8);
    assert_eq!(g.syscall(Sysno::rt_sigpending, &[set, 8]), 0);
    let bits = g.u64_at(set);
    (1..=64).filter(|s| bits & (1 << (s - 1)) != 0).collect()
}

/// Init makes A (exit signal `a_sig`), A makes B (exit signal `b_sig`), B exits 5 and A, not
/// waiting for it, exits 0 a little later. Returns (A, B) while A still runs, B a zombie.
fn orphan(g: &mut Guest, a_sig: u64, b_sig: u64) -> (i64, i64) {
    let (_, rd, wr) = g.pipe2(0);
    let a = g.clone_with(a_sig, move |c| {
        let b = c.clone_with(b_sig, |d| d.exit(5));
        c.write_all(wr, &b.to_le_bytes());
        c.nanosleep(20_000_000);
        c.exit(0);
    });
    let b = i64::from_le_bytes(g.read_vec(rd, 8).try_into().unwrap());
    assert!(g.nanosleep(5_000_000) >= 0);
    assert_eq!(stat_of(g, b, 3).as_deref(), Some("Z"));
    assert_eq!(stat_of(g, b, 4), Some(a.to_string()), "B is A's");
    (a, b)
}

/// A zombie whose parent exits goes to init, which is sent `SIGCHLD` for it whatever its own
/// exit signal was (and its exit signal becomes `SIGCHLD`), and waits for it. As a reference
/// machine (Linux 6.12) answered, a subreaper in init's place.
#[test]
fn an_orphaned_zombie_is_inits_and_init_is_told() {
    run(|g| {
        assert_eq!(
            sigprocmask(g, SIG_BLOCK, (1 << 16) | (1 << 39) | (1 << 40)),
            0
        );
        let (a, b) = orphan(g, 41, 40);
        assert!(g.nanosleep(40_000_000) >= 0);
        assert_eq!(pending(g), [17, 41]);
        assert_eq!(stat_of(g, b, 4).as_deref(), Some("1"));
        assert_eq!(stat_of(g, b, 38).as_deref(), Some("17"));
        assert_eq!(g.wait4(a, WALL).0, a);
        let (r, status) = g.wait4(b, 0);
        assert_eq!((r, status >> 8), (b, 5));
    });
}

/// Where init ignores `SIGCHLD`, a zombie given to it is reaped at once, though its own exit
/// signal (40) kept it a zombie under its first parent, which inherited the same action; where
/// init set `SA_NOCLDWAIT` with a handler, the same, and `SIGCHLD` is still sent.
#[test]
fn an_orphaned_zombie_is_reaped_where_init_reaps_its_children() {
    for nocldwait in [false, true] {
        run(move |g| {
            assert_eq!(sigprocmask(g, SIG_BLOCK, (1 << 16) | (1 << 39)), 0);
            let (handler, flags) = if nocldwait {
                (2, SA_NOCLDWAIT)
            } else {
                (SIG_IGN, 0)
            };
            let act = g.put(
                &[handler, flags, 0, 0]
                    .iter()
                    .flat_map(|v| v.to_le_bytes())
                    .collect::<Vec<u8>>(),
            );
            assert_eq!(
                g.syscall(Sysno::rt_sigaction, &[u64::from(SIGCHLD), act, 0, 8]),
                0
            );
            let (_, b) = orphan(g, u64::from(SIGCHLD), 40);
            assert!(g.nanosleep(40_000_000) >= 0);
            assert_eq!(stat_of(g, b, 3), None, "B was reaped");
            assert_eq!(g.wait4(-1, WNOHANG | WALL).0, -ECHILD);
            let want: &[u32] = if nocldwait { &[17] } else { &[] };
            assert_eq!(pending(g), want);
        });
    }
}
