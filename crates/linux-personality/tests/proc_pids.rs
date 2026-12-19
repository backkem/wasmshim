//! What `/proc/<n>` is for a number that is not a live process's: a thread's own id (its view
//! of its process, though the listing shows processes only), and a zombie (until it is waited
//! for); and `stat`'s state and resident size. Each answer is what a reference arm64 machine
//! (Linux 6.12) gave.

mod support;

use support::*;
use wasmshim_linux_abi::consts::open::*;

/// The whole of file `path`, or the error opening it.
fn text(g: &mut Guest, path: &str) -> Result<String, i64> {
    let fd = g.open(path, O_RDONLY);
    if fd < 0 {
        return Err(fd);
    }
    let bytes = g.read_vec(fd, 8192);
    g.close(fd);
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The names in directory `path`, or the error opening it.
fn names(g: &mut Guest, path: &str) -> Result<Vec<String>, i64> {
    let fd = g.open(path, O_RDONLY | O_DIRECTORY);
    if fd < 0 {
        return Err(fd);
    }
    let mut v: Vec<String> = g
        .list_dir(fd)
        .into_iter()
        .map(|(n, _)| n)
        .filter(|n| n != "." && n != "..")
        .collect();
    g.close(fd);
    v.sort();
    Ok(v)
}

fn field(status: &str, key: &str) -> String {
    status
        .lines()
        .find_map(|l| l.strip_prefix(key))
        .map(|v| v.trim().to_string())
        .unwrap_or_default()
}

/// Field `n` of a stat line (3 onwards: past the name's parentheses).
fn stat_field(stat: &str, n: usize) -> String {
    if n == 1 {
        return stat.split(' ').next().unwrap_or("").into();
    }
    let rest = &stat[stat.rfind(')').map_or(0, |i| i + 2)..];
    rest.split(' ').nth(n - 3).unwrap_or("").into()
}

/// `/proc/<tid>` of a thread that is not its process's first: its own `stat` and `status`, the
/// process's `fd` and `task`, absent from the listing; as a crash reporter reads a crashing
/// thread's process by the thread's id.
#[test]
fn a_threads_id_names_its_view_of_its_process() {
    run(|g| {
        let tgid = g.syscall(Sysno::getpid, &[]);
        let tid = g.spawn_thread(|t| {
            t.nanosleep(10_000_000_000);
        });
        assert!(g.nanosleep(1_000_000) >= 0);
        let p = format!("/proc/{tid}");
        let (r, st) = g.stat(&p);
        assert_eq!(r, 0);
        assert_eq!(st.mode & 0o170000, 0o040000);
        let status = text(g, &format!("{p}/status")).unwrap();
        assert_eq!(field(&status, "Tgid:"), tgid.to_string());
        assert_eq!(field(&status, "Pid:"), tid.to_string());
        let stat = text(g, &format!("{p}/stat")).unwrap();
        assert_eq!(stat_field(&stat, 1), tid.to_string());
        assert_eq!(names(g, &format!("{p}/fd")), names(g, "/proc/self/fd"));
        let task = names(g, &format!("{p}/task")).unwrap();
        assert!(
            task.contains(&tgid.to_string()) && task.contains(&tid.to_string()),
            "{task:?}"
        );
        let all = names(g, "/proc").unwrap();
        assert!(all.contains(&tgid.to_string()));
        assert!(!all.contains(&tid.to_string()));
        assert!(g.stat(&format!("/proc/self/task/{tid}")).0 == 0);
        // A number that is no thread is none of these.
        assert!(g.stat("/proc/999999").0 < 0);
    });
}

/// A child that exited and was not waited for keeps `/proc/<pid>`: in the listing, `stat` and
/// `status` in state `Z` with its parent and name, empty `cmdline`, `maps` and `fd`, `task`
/// holding itself, no `exe` or `cwd`; gone once it is waited for.
#[test]
fn a_zombie_keeps_its_directory_until_it_is_waited_for() {
    run(|g| {
        let me = g.syscall(Sysno::getpid, &[]);
        let pid = g.fork(|c| {
            c.exit(9);
        });
        assert!(pid > 0);
        assert!(g.nanosleep(1_000_000) >= 0);
        let z = format!("/proc/{pid}");
        assert_eq!(g.stat(&z).0, 0);
        assert!(names(g, "/proc").unwrap().contains(&pid.to_string()));
        let stat = text(g, &format!("{z}/stat")).unwrap();
        assert_eq!(stat_field(&stat, 3), "Z");
        assert_eq!(stat_field(&stat, 4), me.to_string());
        let comm = text(g, &format!("{z}/comm")).unwrap();
        assert!(stat.contains(&format!("({})", comm.trim())), "{stat}");
        let status = text(g, &format!("{z}/status")).unwrap();
        assert_eq!(field(&status, "State:"), "Z (zombie)");
        assert_eq!(field(&status, "PPid:"), me.to_string());
        assert_eq!(field(&status, "Threads:"), "1");
        assert!(!status.contains("VmRSS"));
        assert_eq!(text(g, &format!("{z}/cmdline")).unwrap(), "");
        assert_eq!(text(g, &format!("{z}/maps")).unwrap(), "");
        assert_eq!(names(g, &format!("{z}/fd")).unwrap(), Vec::<String>::new());
        assert_eq!(
            names(g, &format!("{z}/task")).unwrap(),
            vec![pid.to_string()]
        );
        let tstat = text(g, &format!("{z}/task/{pid}/stat")).unwrap();
        assert_eq!(stat_field(&tstat, 3), "Z");
        assert!(g.readlink(&format!("{z}/exe")).0 < 0);
        assert!(g.readlink(&format!("{z}/cwd")).0 < 0);
        let (r, status) = g.wait4(pid, 0);
        assert_eq!((r, (status >> 8) & 0xff), (pid, 9));
        assert!(g.stat(&z).0 < 0);
    });
}

/// Through a thread's own id: its process's `oom_score_adj` written by root, a descriptor of a
/// pipe opened again through `fd/<n>` (and through `task/<tid>/fd/<n>`).
#[test]
fn a_threads_id_reaches_its_processs_settings_and_descriptors() {
    run(|g| {
        let tgid = g.syscall(Sysno::getpid, &[]);
        let tid = g.spawn_thread(|t| {
            t.nanosleep(10_000_000_000);
        });
        assert!(g.nanosleep(1_000_000) >= 0);
        let fd = g.open(&format!("/proc/{tid}/oom_score_adj"), O_WRONLY);
        assert!(fd >= 0, "{fd}");
        assert_eq!(g.write_all(fd, b"100"), 3);
        g.close(fd);
        assert_eq!(
            text(g, &format!("/proc/{tgid}/oom_score_adj")).unwrap(),
            "100\n"
        );
        let fds = g.alloc(8);
        assert_eq!(g.syscall(Sysno::pipe2, &[fds, 0]), 0);
        let (r, w) = (i64::from(g.u32_at(fds)), i64::from(g.u32_at(fds + 4)));
        assert_eq!(g.write_all(w, b"x"), 1);
        for path in [
            format!("/proc/{tid}/fd/{r}"),
            format!("/proc/{tgid}/task/{tid}/fd/{r}"),
        ] {
            let again = g.open(&path, O_RDONLY | O_NONBLOCK);
            assert!(again >= 0, "{path}: {again}");
            g.close(again);
        }
    });
}

/// A zombie's `task/<pid>` has no `task` beneath it, and `/proc` names a process only by its
/// number as `/proc` lists it (no sign, no leading zero).
#[test]
fn a_zombies_task_is_one_level_and_names_are_plain_numbers() {
    run(|g| {
        let pid = g.fork(|c| {
            c.exit(0);
        });
        assert!(g.nanosleep(1_000_000) >= 0);
        assert_eq!(g.stat(&format!("/proc/{pid}/task/{pid}/stat")).0, 0);
        assert!(g.stat(&format!("/proc/{pid}/task/{pid}/task")).0 < 0);
        assert!(g.stat(&format!("/proc/{pid}/task/{pid}/task/{pid}/stat")).0 < 0);
        assert_eq!(
            names(g, &format!("/proc/{pid}/task/{pid}")).unwrap(),
            [
                "auxv", "cmdline", "comm", "environ", "fd", "maps", "stat", "status"
            ]
        );
        let me = g.syscall(Sysno::getpid, &[]);
        assert!(g.stat(&format!("/proc/+{me}")).0 < 0);
        assert!(g.stat(&format!("/proc/0{me}")).0 < 0);
        assert_eq!(g.stat(&format!("/proc/{me}")).0, 0);
        assert_eq!(g.wait4(pid, 0).0, pid);
    });
}

/// A zombie that set `no_new_privs`, put itself under a filter that allows everything and
/// dropped `CAP_SYS_ADMIN` from its bounding set before it exited: its `status` and `stat`
/// keep those, its start time and its exit signal, as the reference machine's did.
#[test]
fn a_zombie_keeps_its_sets_its_filter_count_and_its_start() {
    run(|g| {
        let mine = text(g, "/proc/self/stat").unwrap();
        assert_eq!(stat_field(&mine, 38), "17", "{mine}");
        assert!(g.nanosleep(20_000_000) >= 0);
        let pid = g.fork(|c| {
            assert_eq!(c.syscall(Sysno::prctl, &[38, 1, 0, 0, 0]), 0);
            assert_eq!(c.syscall(Sysno::prctl, &[24, 21, 0, 0, 0]), 0);
            // One instruction, `ret #SECCOMP_RET_ALLOW`.
            let insn = c.put(&0x7fff_0000_0000_0006u64.to_le_bytes());
            let mut prog = 1u64.to_le_bytes().to_vec();
            prog.extend(insn.to_le_bytes());
            let prog = c.put(&prog);
            assert_eq!(c.syscall(Sysno::seccomp, &[1, 0, prog]), 0);
            c.exit(3);
        });
        assert!(g.nanosleep(1_000_000) >= 0);
        let status = text(g, &format!("/proc/{pid}/status")).unwrap();
        for (key, want) in [
            ("CapInh:", "0000000000000000"),
            ("CapPrm:", "000001ffffffffff"),
            ("CapEff:", "000001ffffffffff"),
            ("CapBnd:", "000001ffffdfffff"),
            ("CapAmb:", "0000000000000000"),
            ("NoNewPrivs:", "1"),
            ("Seccomp:", "2"),
            ("Seccomp_filters:", "1"),
        ] {
            assert_eq!(field(&status, key), want, "{key}");
        }
        let stat = text(g, &format!("/proc/{pid}/stat")).unwrap();
        assert_eq!(stat_field(&stat, 9), "4194316", "{stat}");
        assert_eq!(stat_field(&stat, 38), "17", "{stat}");
        assert_eq!(stat_field(&stat, 52).trim(), (3 << 8).to_string(), "{stat}");
        let start = |s: &str| stat_field(s, 22).parse::<u64>().unwrap();
        assert!(start(&stat) >= start(&mine) + 2, "{mine}\n{stat}");
        assert_eq!(g.wait4(pid, 0).0, pid);
    });
}

/// A write through `/proc/<tid>` of a thread that is not its process's first reaches that
/// thread's files: its `comm`, read back under `/proc/<pid>/task/<tid>`, and its process's
/// `oom_score_adj`, read back under `/proc/<pid>`.
#[test]
fn a_write_through_a_threads_own_directory_reaches_it() {
    run(|g| {
        let tgid = g.syscall(Sysno::getpid, &[]);
        let tid = g.spawn_thread(|t| {
            t.nanosleep(10_000_000_000);
        });
        assert!(g.nanosleep(1_000_000) >= 0);
        let write = |g: &mut Guest, path: &str, data: &[u8]| {
            let fd = g.open(path, O_WRONLY);
            assert!(fd >= 0, "{path}: {fd}");
            let b = g.put(data);
            let r = g.write(fd, b, data.len() as u64);
            g.close(fd);
            r
        };
        assert_eq!(write(g, &format!("/proc/{tid}/comm"), b"worker"), 6);
        assert_eq!(
            text(g, &format!("/proc/{tgid}/task/{tid}/comm")).unwrap(),
            "worker\n"
        );
        assert_ne!(text(g, &format!("/proc/{tgid}/comm")).unwrap(), "worker\n");
        assert_eq!(write(g, &format!("/proc/{tid}/oom_score_adj"), b"300\n"), 4);
        assert_eq!(
            text(g, &format!("/proc/{tgid}/oom_score_adj")).unwrap(),
            "300\n"
        );
    });
}

/// `stat`'s state as `status` says it (a child asleep `S`, the reader `R`), and the resident
/// size of `statm`, `stat` and `status` counting the pages that hold bytes: a mapping made adds
/// none, a page written adds one.
#[test]
fn stat_says_the_state_and_the_resident_pages() {
    run(|g| {
        let c = g.fork(|c| {
            c.nanosleep(1_000_000_000);
        });
        assert!(g.nanosleep(1_000_000) >= 0);
        let stat = text(g, &format!("/proc/{c}/stat")).unwrap();
        assert_eq!(stat_field(&stat, 3), "S");
        let status = text(g, &format!("/proc/{c}/status")).unwrap();
        assert_eq!(field(&status, "State:"), "S (sleeping)");
        assert_eq!(g.wait4(c, 0).0, c);
        let stat = text(g, "/proc/self/stat").unwrap();
        assert_eq!(stat_field(&stat, 3), "R");
        let statm = |g: &mut Guest| -> (u64, u64) {
            let s = text(g, "/proc/self/statm").unwrap();
            let v: Vec<u64> = s.split_whitespace().map(|x| x.parse().unwrap()).collect();
            (v[0], v[1])
        };
        let (size0, res0) = statm(g);
        assert!(res0 < size0, "{res0} {size0}");
        let len = 64u64 << 20;
        let p = g.mmap(0, len, 3, 0x22, -1, 0);
        assert!(p > 0);
        let (size1, res1) = statm(g);
        assert_eq!(size1 - size0, 16384);
        let page = [1u8; 1];
        for off in (0..len / 2).step_by(4096) {
            g.write_mem(p as u64 + off, &page);
        }
        let (_, res2) = statm(g);
        // The reads of the file add a page or two of their own.
        assert!((8192..8200).contains(&(res2 - res1)), "{res1} {res2}");
        let status = text(g, "/proc/self/status").unwrap();
        let stat = text(g, "/proc/self/stat").unwrap();
        let (_, res3) = statm(g);
        let kb: u64 = field(&status, "VmRSS:")
            .trim_end_matches(" kB")
            .parse()
            .unwrap();
        assert!(kb.abs_diff(res3 * 4) <= 16, "{kb} {res3}");
        // The reference's `stat` read 38 pages below its `statm` (gk: per-CPU counts summed
        // approximately); here both read one count.
        let rss: u64 = stat_field(&stat, 24).parse().unwrap();
        assert!(rss.abs_diff(res3) <= 4, "{rss} {res3}");
    });
}

/// A program that rewrites its argument area in place: `cmdline` reads the area as the program
/// left it (a short name over the first argument, the area cleared and a new name copied over
/// it), and once the area's last NUL is written over, the string from its start to the first
/// NUL, running on into the environment; `prctl(PR_SET_NAME)` names `comm`, `stat` and
/// `status`, cut to 15 bytes. Each as the reference machine read it.
#[test]
fn cmdline_reads_the_argument_area_as_the_program_left_it() {
    run(|g| {
        g.execve_env(
            "/bin/prog",
            &["prog", "one", "two"],
            &["USER=root", "HOME=/"],
            |g| {
                let cmd = |g: &mut Guest| -> Vec<u8> {
                    let fd = g.open("/proc/self/cmdline", O_RDONLY);
                    let b = g.read_vec(fd, 8192);
                    g.close(fd);
                    b
                };
                assert_eq!(cmd(g), b"prog\0one\0two\0");
                // `execve`'s layout: the program's name ends 9 bytes below the stack's top, the
                // environment below it and the arguments below that.
                let env_end = 0xe000_0000u64 - 9 - "/bin/prog".len() as u64;
                let start = env_end - "USER=root\0HOME=/\0".len() as u64 - 13;
                assert_eq!(g.bytes(start, 13), b"prog\0one\0two\0");
                g.write_mem(start, b"ab\0");
                assert_eq!(cmd(g), b"ab\0g\0one\0two\0");
                let mut area = [0u8; 13];
                area[..7].copy_from_slice(b"renamed");
                g.write_mem(start, &area);
                assert_eq!(cmd(g), area);
                let name = g.cstr("set-by-prctl-long-name");
                assert_eq!(g.syscall(Sysno::prctl, &[15, name]), 0);
                assert_eq!(text(g, "/proc/self/comm").unwrap(), "set-by-prctl-lo\n");
                let stat = text(g, "/proc/self/stat").unwrap();
                assert!(stat.contains(" (set-by-prctl-lo) "), "{stat}");
                let status = text(g, "/proc/self/status").unwrap();
                assert_eq!(field(&status, "Name:"), "set-by-prctl-lo");
                assert_eq!(cmd(g), area, "prctl leaves the arguments");
                g.write_mem(start, &[b'X'; 13]);
                assert_eq!(cmd(g), b"XXXXXXXXXXXXXUSER=root\0");
                let mut y = [b'Y'; 13];
                y[2] = 0;
                g.write_mem(start, &y);
                assert_eq!(cmd(g), b"YY\0");
            },
        );
    });
}
