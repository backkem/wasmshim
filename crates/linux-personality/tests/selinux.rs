//! SELinux (`security/selinux/`), with the `selinux` feature, as Linux's selinuxfs, the
//! `/proc/<pid>/attr` files and `exec` have it (Documentation/admin-guide/LSM/SELinux.rst,
//! `selinux_status_open(3)`, The SELinux Notebook's "SELinux Filesystem" and "Computing
//! Security Contexts"):
//!
//! * `/sys/fs/selinux` exists; `mount -t selinuxfs` fills it, and `statfs` there answers
//!   `SELINUX_MAGIC` (how libselinux finds it);
//! * a policy written to `load` is loaded, `enforce` turns enforcing on, and the status page,
//!   mapped read-only, follows both;
//! * `context`, `access` and `create` answer as the policy says, through a write and a read of
//!   one description;
//! * a process reads its contexts in `/proc/self/attr/` and writes its own;
//! * `exec` moves a process by the policy's transition, sets `AT_SECURE` when `noatsecure`
//!   is not allowed, and is refused when the program may not be run in the same domain, with
//!   the audit line in the kernel's log.
//!
//! The policy's own decisions, one by one and as laws, are the tests of
//! `wasmshim-linux-selinux`; these check the kernel around it.

#![cfg(feature = "selinux")]

mod support;

use support::*;
use wasmshim_linux_abi::consts::map::MAP_SHARED;
use wasmshim_linux_abi::consts::open::{O_CREAT, O_NONBLOCK, O_RDONLY, O_RDWR, O_WRONLY};
use wasmshim_linux_abi::consts::prot::{PROT_READ, PROT_WRITE};
use wasmshim_linux_selinux::testing::{base, write};

const SELINUX_MAGIC: u64 = 0xf97c_ff8c;
const SYSFS_MAGIC: u64 = 0x6265_6572;
const EACCES: i64 = -13;
const EINVAL: i64 = -22;
const EPERM: i64 = -1;
const EFBIG: i64 = -27;
const EAGAIN: i64 = -11;
const ENODATA: i64 = -61;
#[cfg(feature = "bpf")]
const EOPNOTSUPP: i64 = -95;

/// The process permissions in Linux's order (the image's policy has them so).
const PROCESS: [&str; 31] = [
    "fork",
    "transition",
    "sigchld",
    "sigkill",
    "sigstop",
    "signull",
    "signal",
    "ptrace",
    "getsched",
    "setsched",
    "getsession",
    "getpgid",
    "setpgid",
    "getcap",
    "setcap",
    "share",
    "getattr",
    "setexec",
    "setfscreate",
    "noatsecure",
    "siginh",
    "setrlimit",
    "rlimitinh",
    "dyntransition",
    "setcurrent",
    "execmem",
    "execstack",
    "execheap",
    "setkeycreate",
    "setsockcreate",
    "getrlimit",
];

/// The test policy (`wasmshim_linux_selinux::testing::base`, its types `kernel` 1, `init` 2,
/// `init_exec` 3, `sm` 4, `sm_exec` 5, `file_t` 6), with the whole `security` and `process`
/// classes, and the kernel's domain allowed what the tests do as it: everything of the
/// security server, `setexec` and `dyntransition` to `sm`, and the relabelling of a file
/// of `file_t` (the `file` initial SID) to `init_exec`.
fn policy() -> Vec<u8> {
    write(&spec())
}

/// [`policy`] before it is written.
fn spec() -> wasmshim_linux_selinux::testing::Spec {
    let mut s = base();
    s.classes[0].2 = vec![
        "compute_av",
        "compute_create",
        "compute_member",
        "check_context",
        "load_policy",
        "compute_relabel",
        "compute_user",
        "setenforce",
        "setbool",
        "setsecparam",
        "setcheckreqprot",
        "read_policy",
        "validate_trans",
    ];
    s.classes[1].2 = PROCESS.to_vec();
    // file: the common six, `execute_no_trans` 6, `entrypoint` 7, `relabelfrom` 8, `relabelto` 9.
    s.classes[2].2 = vec!["execute_no_trans", "entrypoint", "relabelfrom", "relabelto"];
    for r in &mut s.rules {
        if (r.0, r.1, r.2, r.3) == (1, 3, 3, 1) {
            r.4 |= 0b11 << 8;
        }
    }
    s.rules.push((1, 6, 3, 1, 1 << 8));
    // The kernel's new files under file_t are sm_exec, its new directories other.
    s.rules.push((1, 6, 3, 0x10, 5));
    s.rules.push((1, 6, 5, 0x10, 8));
    // The root file system's files without a label of their own, as a policy labels them.
    s.genfs.push(("rootfs", "/", 0, 1, 1, 6));
    s.genfs.push(("selinuxfs", "/", 0, 1, 1, 8));
    let bit = |n: &str| 1u32 << PROCESS.iter().position(|p| *p == n).unwrap();
    s.rules.push((1, 1, 1, 1, (1 << 13) - 1));
    s.rules.push((
        1,
        1,
        2,
        1,
        bit("setexec") | bit("setcurrent") | bit("setfscreate"),
    ));
    s.rules.push((1, 4, 2, 1, bit("dyntransition")));
    // The kernel's log, which the tests read through `/dev/kmsg` from any domain: `syslog_read`
    // of the kernel (`system`), as a policy must allow for it.
    s.classes.push((
        "system",
        0,
        vec!["ipc_info", "syslog_read", "syslog_mod", "syslog_console"],
        vec![],
    ));
    let system = s.classes.len() as u16;
    for domain in [1, 2, 3, 4, 5, 6, 8, 9, 10] {
        s.rules.push((domain, 1, system, 1, 1 << 1));
    }
    s
}

fn mount_selinuxfs(g: &mut Guest, target: &str) -> i64 {
    let src = g.cstr("selinuxfs");
    let target = g.cstr(target);
    let fstype = g.cstr("selinuxfs");
    g.syscall(Sysno::mount, &[src, target, fstype, 0, 0])
}

fn magic(g: &mut Guest, path: &str) -> u64 {
    let p = g.cstr(path);
    let buf = g.alloc(120);
    assert_eq!(g.syscall(Sysno::statfs, &[p, buf]), 0, "{path}");
    g.u64_at(buf)
}

fn read_all(g: &mut Guest, path: &str) -> Vec<u8> {
    let fd = g.open(path, O_RDONLY);
    assert!(fd >= 0, "{path}: {fd}");
    let data = g.read_vec(fd, 1 << 20);
    g.close(fd);
    data
}

/// A write of `data` to `path` on a description opened `O_RDWR`, then a read of the answer.
fn transaction(g: &mut Guest, path: &str, data: &[u8]) -> Result<Vec<u8>, i64> {
    let fd = g.open(path, O_RDWR);
    assert!(fd >= 0, "{path}: {fd}");
    let at = g.put(data);
    let n = g.write(fd, at, data.len() as u64);
    let r = if n < 0 {
        Err(n)
    } else {
        assert_eq!(n, data.len() as i64);
        Ok(g.read_vec(fd, 4096))
    };
    g.close(fd);
    r
}

/// A write of `data` to `path` alone.
fn put(g: &mut Guest, path: &str, data: &[u8]) -> i64 {
    let fd = g.open(path, O_WRONLY);
    if fd < 0 {
        return fd;
    }
    let n = g.write_all(fd, data);
    g.close(fd);
    n
}

/// selinuxfs mounted and the test policy loaded, `enforce` on.
fn loaded(g: &mut Guest) {
    assert_eq!(mount_selinuxfs(g, "/sys/fs/selinux"), 0);
    load(g);
}

/// The test policy loaded into a mounted selinuxfs, `enforce` on.
fn load(g: &mut Guest) {
    load_policy(g, &policy());
}

/// `policy` loaded into a mounted selinuxfs, `enforce` on.
fn load_policy(g: &mut Guest, policy: &[u8]) {
    assert_eq!(
        transaction(g, "/sys/fs/selinux/load", policy),
        Ok(Vec::new())
    );
    assert_eq!(
        transaction(g, "/sys/fs/selinux/enforce", b"1"),
        Ok(b"1".to_vec())
    );
}

/// The kernel's log, every record from the start.
fn kernel_log(g: &mut Guest) -> Vec<String> {
    let fd = g.open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
    let mut out = Vec::new();
    loop {
        let buf = g.alloc(2048);
        let n = g.read(fd, buf, 2048);
        if n == EAGAIN {
            break;
        }
        assert!(n > 0, "{n}");
        out.push(String::from_utf8_lossy(&g.bytes(buf, n as usize)).into_owned());
    }
    g.close(fd);
    out
}

fn label(g: &mut Guest, path: &str, context: &str) {
    let p = g.cstr(path);
    let name = g.cstr("security.selinux");
    let value = g.put(context.as_bytes());
    let len = context.len() as u64;
    assert_eq!(g.syscall(Sysno::setxattr, &[p, name, value, len, 0]), 0);
}

#[test]
/// selinuxfs is a type of the mount table: mounted anywhere, one instance whatever mounts it,
/// listed in `/proc/self/mounts`; `/sys/fs/selinux` is sysfs's empty directory until then,
/// and stays so in another sysfs mount.
fn selinuxfs_is_found_by_its_magic_once_mounted() {
    run(|g| {
        let (r, st) = g.stat("/sys/fs/selinux");
        assert_eq!((r, st.mode & 0o170_000), (0, 0o040_000));
        assert_eq!(
            magic(g, "/sys/fs/selinux"),
            SYSFS_MAGIC,
            "sysfs's, until mounted"
        );
        assert!(g.open("/sys/fs/selinux/enforce", O_RDONLY) < 0);
        assert_eq!(mount_selinuxfs(g, "/sys/fs/selinux"), 0);
        assert_eq!(g.mkdir("/data/s", 0o755), 0);
        assert_eq!(mount_selinuxfs(g, "/data/s"), 0);
        assert_eq!(read_all(g, "/data/s/policyvers"), b"33");
        let mounts = String::from_utf8(read_all(g, "/proc/self/mounts")).unwrap();
        assert!(
            mounts.contains("selinuxfs /sys/fs/selinux selinuxfs rw,relatime 0 0\n")
                && mounts.contains("selinuxfs /data/s selinuxfs rw,relatime 0 0\n"),
            "{mounts}"
        );
        assert_eq!(g.mkdir("/data/sys", 0o755), 0);
        let (sys, ty) = (g.cstr("sysfs"), g.cstr("sysfs"));
        let at = g.cstr("/data/sys");
        assert_eq!(g.syscall(Sysno::mount, &[sys, at, ty, 0, 0]), 0);
        assert!(g.open("/data/sys/fs/selinux/enforce", O_RDONLY) < 0);
        assert_eq!(magic(g, "/data/sys/fs/selinux"), SYSFS_MAGIC);
        assert_eq!(magic(g, "/sys/fs/selinux"), SELINUX_MAGIC);
        assert_eq!(magic(g, "/sys/fs/selinux/enforce"), SELINUX_MAGIC);
        assert_eq!(magic(g, "/sys"), SYSFS_MAGIC);
        // Before a policy: `enforce` 0, the version this kernel reads, MLS, no classes.
        assert_eq!(read_all(g, "/sys/fs/selinux/enforce"), b"0");
        assert_eq!(read_all(g, "/sys/fs/selinux/policyvers"), b"33");
        assert_eq!(read_all(g, "/sys/fs/selinux/mls"), b"1");
        // Before a policy the kernel's own context is named as the initial SID.
        assert_eq!(read_all(g, "/proc/self/attr/current"), b"kernel\0");
        g.exit(0);
    });
}

#[test]
fn a_policy_loads_and_the_status_page_follows() {
    run(|g| {
        assert_eq!(mount_selinuxfs(g, "/sys/fs/selinux"), 0);
        let status = g.open("/sys/fs/selinux/status", O_RDONLY);
        assert_eq!(
            g.mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, status, 0),
            EPERM
        );
        let page = g.mmap(0, 4096, PROT_READ, MAP_SHARED, status, 0) as u64;
        // version 1, sequence 0, not enforcing, no policy loaded, deny_unknown 0.
        assert_eq!(
            g.bytes(page, 20),
            [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            transaction(g, "/sys/fs/selinux/load", b"not a policy"),
            Err(EINVAL)
        );
        load(g);
        // sequence 4 (a load, then enforce), enforcing, one policy loaded, deny_unknown.
        assert_eq!(
            g.bytes(page, 20),
            [1, 0, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0]
        );
        assert_eq!(read_all(g, "/sys/fs/selinux/enforce"), b"1");
        assert_eq!(read_all(g, "/sys/fs/selinux/deny_unknown"), b"1");
        assert_eq!(read_all(g, "/sys/fs/selinux/class/binder/index"), b"4");
        assert_eq!(read_all(g, "/sys/fs/selinux/class/binder/perms/call"), b"2");
        assert_eq!(read_all(g, "/sys/fs/selinux/class/file/perms/read"), b"2");
        assert_eq!(
            read_all(g, "/sys/fs/selinux/initial_contexts/kernel"),
            b"u:r:kernel:s0\0"
        );
        assert_eq!(read_all(g, "/sys/fs/selinux/policy"), policy());
        assert_eq!(read_all(g, "/proc/self/attr/current"), b"u:r:kernel:s0\0");
        g.exit(0);
    });
}

#[test]
fn transactions_answer_as_the_policy_says() {
    run(|g| {
        loaded(g);
        let s = "/sys/fs/selinux";
        assert_eq!(
            transaction(g, &format!("{s}/context"), b"u:r:init:s0-s0\0"),
            Ok(b"u:r:init:s0\0".to_vec())
        );
        assert_eq!(
            transaction(g, &format!("{s}/context"), b"u:r:nobody:s0"),
            Err(EINVAL)
        );
        // init may call sm (audited when granted); the sequence is the policy's first.
        assert_eq!(
            transaction(g, &format!("{s}/access"), b"u:r:init:s0 u:r:sm:s0 4"),
            Ok(b"2 ffffffff 2 ffffffff 1 0".to_vec())
        );
        assert_eq!(
            transaction(
                g,
                &format!("{s}/create"),
                b"u:r:init:s0 u:object_r:file_t:s0 3"
            ),
            Ok(b"u:object_r:init_exec:s0\0".to_vec())
        );
        assert_eq!(
            transaction(
                g,
                &format!("{s}/create"),
                b"u:r:init:s0 u:object_r:file_t:s0 3 special"
            ),
            Ok(b"u:object_r:sm_exec:s0\0".to_vec())
        );
        assert_eq!(
            transaction(g, &format!("{s}/access"), &[b'x'; 5000]),
            Err(EFBIG)
        );
        // `null` takes what is written (as secilc's file contexts) and keeps nothing.
        let fd = g.open(&format!("{s}/null"), O_WRONLY);
        assert_eq!(g.write_all(fd, b"discarded"), 9);
        g.close(fd);
        g.exit(0);
    });
}

#[test]
fn a_process_writes_its_own_attributes() {
    run(|g| {
        loaded(g);
        assert_eq!(read_all(g, "/proc/self/attr/exec"), b"");
        assert_eq!(
            put(g, "/proc/self/attr/exec", b"u:r:sm:s0\n"),
            b"u:r:sm:s0\n".len() as i64
        );
        assert_eq!(read_all(g, "/proc/self/attr/exec"), b"u:r:sm:s0\0");
        assert_eq!(put(g, "/proc/self/attr/exec", b"u:r:nobody:s0"), EINVAL);
        assert_eq!(put(g, "/proc/self/attr/exec", b"\n"), b"\n".len() as i64);
        assert_eq!(read_all(g, "/proc/self/attr/exec"), b"");
        // `setcurrent` with `dyntransition`: to sm, allowed; from there `setcurrent` is not.
        assert_eq!(
            put(g, "/proc/self/attr/current", b"u:r:sm:s0"),
            b"u:r:sm:s0".len() as i64
        );
        assert_eq!(read_all(g, "/proc/self/attr/current"), b"u:r:sm:s0\0");
        assert_eq!(read_all(g, "/proc/self/attr/prev"), b"u:r:kernel:s0\0");
        assert_eq!(put(g, "/proc/self/attr/current", b"u:r:init:s0"), EACCES);
        let log = kernel_log(g);
        assert!(
            log.iter().any(|l| l.contains(
                "avc:  denied  { setcurrent } for  pid=1 comm=\"prog\" scontext=u:r:sm:s0 \
                 tcontext=u:r:sm:s0 tclass=process permissive=0"
            )),
            "{log:?}"
        );
        // Another process's attributes are not written.
        let (_, r, w) = g.pipe2(0);
        let child = g.fork(move |g| {
            g.read_vec(r, 1);
            g.exit(0);
        });
        let fd = g.open(&format!("/proc/{child}/attr/exec"), O_RDWR);
        assert_eq!(fd, EACCES);
        assert_eq!(g.write_all(w, b"x"), 1);
        g.wait4(child, 0);
        g.exit(0);
    });
}

#[test]
fn exec_moves_by_the_policys_transition() {
    run(|g| {
        loaded(g);
        label(g, "/bin/prog", "u:object_r:init_exec:s0");
        g.execve("/bin/prog", &["prog"], |g| {
            assert_eq!(read_all(g, "/proc/self/attr/current"), b"u:r:init:s0\0");
            assert_eq!(read_all(g, "/proc/self/attr/prev"), b"u:r:kernel:s0\0");
            // `noatsecure` is not allowed from kernel to init: `AT_SECURE` is 1.
            let auxv = read_all(g, "/proc/self/auxv");
            let secure = auxv
                .chunks(16)
                .map(|p| {
                    (
                        u64::from_le_bytes(p[..8].try_into().unwrap()),
                        u64::from_le_bytes(p[8..].try_into().unwrap()),
                    )
                })
                .find(|(k, _)| *k == 23)
                .map(|(_, v)| v);
            assert_eq!(secure, Some(1));
            // What passes to init is asked, and each refusal logged (the test policy allows none).
            let log = kernel_log(g);
            for p in ["noatsecure", "siginh", "rlimitinh"] {
                let want = format!("{{ {p} }} for  pid=1 comm=\"prog\" scontext=u:r:kernel:s0 tcontext=u:r:init:s0 tclass=process");
                assert!(log.iter().any(|l| l.contains(&want)), "{p}: {log:?}");
            }
            // In init, the same program has no transition and may not be run without one.
            assert_eq!(g.execve("/bin/prog", &["prog"], |g| g.exit(9)), EACCES);
            let log = kernel_log(g);
            assert!(
                log.iter().any(|l| l.contains("audit: type=1400 audit(")
                    && l.contains(
                        "avc:  denied  { execute_no_trans } for  pid=1 comm=\"prog\" \
                         path=\"/bin/prog\""
                    )
                    && l.ends_with(
                        "scontext=u:r:init:s0 tcontext=u:object_r:init_exec:s0 tclass=file \
                         permissive=0\n"
                    )),
                "{log:?}"
            );
            g.exit(0);
        });
        unreachable!();
    });
}

#[test]
fn without_enforce_a_refusal_is_logged_and_let_through_once() {
    run(|g| {
        loaded(g);
        assert_eq!(
            transaction(g, "/sys/fs/selinux/enforce", b"0"),
            Ok(b"0".to_vec())
        );
        label(g, "/bin/prog", "u:object_r:init_exec:s0");
        g.execve("/bin/prog", &["prog"], |g| {
            g.execve("/bin/prog", &["prog"], |g| {
                g.execve("/bin/prog", &["prog"], |g| {
                    let log = kernel_log(g);
                    let lines: Vec<_> = log
                        .iter()
                        .filter(|l| l.contains("{ execute_no_trans }"))
                        .collect();
                    assert_eq!(lines.len(), 1, "{log:?}");
                    assert!(lines[0].ends_with("permissive=1\n"));
                    // The kernel's own notice (facility 0, level 5), as a program cannot write one.
                    assert!(lines[0].starts_with("5,"), "{}", lines[0]);
                    assert!(
                        lines[0].contains(";audit: type=1400 audit("),
                        "{}",
                        lines[0]
                    );
                    g.exit(0);
                });
                unreachable!();
            });
            unreachable!();
        });
        unreachable!();
    });
}

/// `access(2)` asks the policy once the permission bits allow: root, in `kernel`, may read a
/// `file_t` file but not write it, refused `EACCES` with the line Linux logs; nothing is asked
/// for `F_OK`.
#[test]
fn access_asks_the_files_class_after_the_bits() {
    run(|g| {
        loaded(g);
        // An image's file without a label of its own is `file_t`.
        let p = g.cstr("/bin/prog");
        let at = |g: &mut Guest, mode: u64| g.syscall(Sysno::faccessat, &[-100i64 as u64, p, mode]);
        assert_eq!(at(g, 0), 0);
        assert_eq!(at(g, 4), 0);
        assert_eq!(at(g, 2), EACCES);
        let log = kernel_log(g);
        assert!(
            log.iter()
                .any(|l| l.contains("avc:  denied  { write } for  pid=1")
                    && l.contains("name=\"prog\" dev=\"rootfs\" ino=")
                    && l.ends_with(
                        "scontext=u:r:kernel:s0 tcontext=u:object_r:file_t:s0 tclass=file \
                     permissive=0\n"
                    )),
            "{log:?}"
        );
    });
}

#[test]
fn a_files_label_is_its_sids_context_once_a_policy_is_loaded() {
    run(|g| {
        let get = |g: &mut Guest, path: &str| {
            let p = g.cstr(path);
            let name = g.cstr("security.selinux");
            let buf = g.alloc(256);
            let n = g.syscall(Sysno::getxattr, &[p, name, buf, 256]);
            if n < 0 {
                Err(n)
            } else {
                Ok(g.bytes(buf, n as usize))
            }
        };
        let set = |g: &mut Guest, path: &str, value: &str| {
            let p = g.cstr(path);
            let name = g.cstr("security.selinux");
            let v = g.put(value.as_bytes());
            g.syscall(Sysno::setxattr, &[p, name, v, value.len() as u64, 0])
        };
        // Before a policy: what is stored, as stored; nothing is checked.
        assert_eq!(get(g, "/bin/prog"), Err(ENODATA));
        assert_eq!(set(g, "/etc/hostname", "anything at all"), 0);
        assert_eq!(get(g, "/etc/hostname"), Ok(b"anything at all".to_vec()));
        loaded(g);
        // After: the SID's context, the `file` initial SID's for an unlabelled file and the
        // `unlabeled` one's for a label the policy does not know.
        assert_eq!(get(g, "/bin/prog"), Ok(b"u:object_r:file_t:s0\0".to_vec()));
        assert_eq!(
            get(g, "/etc/hostname"),
            Ok(b"u:object_r:unlabeled:s0\0".to_vec())
        );
        assert_eq!(set(g, "/bin/prog", "u:object_r:nothing:s0"), EINVAL);
        assert_eq!(set(g, "/bin/prog", "u:object_r:init_exec:s0-s0"), 0);
        assert_eq!(
            get(g, "/bin/prog"),
            Ok(b"u:object_r:init_exec:s0\0".to_vec())
        );
        // From init_exec the kernel may not relabel to sm_exec.
        assert_eq!(set(g, "/bin/prog", "u:object_r:sm_exec:s0"), EACCES);
        let log = kernel_log(g);
        assert!(
            log.iter().any(|l| l.contains(
                "avc:  denied  { relabelto } for  pid=1 comm=\"prog\" name=\"prog\" dev=\"rootfs\""
            )),
            "{log:?}"
        );
        g.exit(0);
    });
}

fn get_label(g: &mut Guest, path: &str) -> Result<Vec<u8>, i64> {
    let p = g.cstr(path);
    let name = g.cstr("security.selinux");
    let buf = g.alloc(256);
    let n = g.syscall(Sysno::getxattr, &[p, name, buf, 256]);
    if n < 0 {
        Err(n)
    } else {
        Ok(g.bytes(buf, n as usize))
    }
}

fn set_label(g: &mut Guest, path: &str, value: &str) -> i64 {
    let p = g.cstr(path);
    let name = g.cstr("security.selinux");
    let v = g.put(value.as_bytes());
    g.syscall(Sysno::setxattr, &[p, name, v, value.len() as u64, 0])
}

#[test]
fn new_files_are_labelled_as_the_policy_says() {
    run(|g| {
        // Before a policy nothing is labelled.
        assert_eq!(g.mkdir("/data/early", 0o755), 0);
        assert_eq!(get_label(g, "/data/early"), Err(ENODATA));
        loaded(g);
        // The policy's transitions from the maker and the directory, by class.
        assert_eq!(g.mkdir("/data/new", 0o755), 0);
        assert_eq!(
            get_label(g, "/data/new"),
            Ok(b"u:object_r:other:s0\0".to_vec())
        );
        let fd = g.open("/data/f", O_WRONLY | O_CREAT);
        assert!(fd >= 0);
        g.close(fd);
        assert_eq!(
            get_label(g, "/data/f"),
            Ok(b"u:object_r:sm_exec:s0\0".to_vec())
        );
        // No rule from other: a new file takes its directory's type.
        let fd = g.open("/data/new/g", O_WRONLY | O_CREAT);
        g.close(fd);
        assert_eq!(
            get_label(g, "/data/new/g"),
            Ok(b"u:object_r:other:s0\0".to_vec())
        );
        let (t, l) = (g.cstr("f"), g.cstr("/data/ln"));
        assert_eq!(g.syscall(Sysno::symlinkat, &[t, (-100i64) as u64, l]), 0);
        let p = g.cstr("/data/ln");
        let name = g.cstr("security.selinux");
        let buf = g.alloc(256);
        let n = g.syscall(Sysno::lgetxattr, &[p, name, buf, 256]);
        assert_eq!(g.bytes(buf, n as usize), b"u:object_r:file_t:s0\0");
        // `fscreate` names the label outright.
        assert_eq!(
            put(g, "/proc/self/attr/fscreate", b"u:object_r:init_exec:s0"),
            23
        );
        let p = g.cstr("/data/fifo");
        assert_eq!(
            g.syscall(Sysno::mknodat, &[(-100i64) as u64, p, 0o010_644, 0]),
            0
        );
        assert_eq!(
            get_label(g, "/data/fifo"),
            Ok(b"u:object_r:init_exec:s0\0".to_vec())
        );
        assert_eq!(put(g, "/proc/self/attr/fscreate", b"\n"), 1);
        // A directory is relabelled as a directory. `/data/early`, unlabelled, has the `file`
        // initial SID's `file_t`: a file of `file_t` may become `init_exec`, but the test policy
        // gives `dir` no relabelling.
        assert_eq!(
            set_label(g, "/data/early", "u:object_r:init_exec:s0"),
            EACCES
        );
        assert_eq!(
            get_label(g, "/data/early"),
            Ok(b"u:object_r:file_t:s0\0".to_vec())
        );
        // No one removes a label.
        let p = g.cstr("/data/f");
        assert_eq!(g.syscall(Sysno::removexattr, &[p, name]), EACCES);
        assert_eq!(
            get_label(g, "/data/f"),
            Ok(b"u:object_r:sm_exec:s0\0".to_vec())
        );
        g.exit(0);
    });
}

/// A file system labelled by transition (the test policy's tmpfs, `fs_use_trans` to `file_t`):
/// what it held before the policy, its root among them, is labelled when the policy loads, as
/// the kernel's context made it (the kernel's rules from `file_t`: `other` for a directory,
/// `sm_exec` for a file); a tmpfs mounted after the policy has its root labelled at once, from
/// its mounter's context. A file of the root's image keeps the `file` initial SID's context.
#[test]
fn a_tmpfs_made_before_the_policy_is_labelled_when_it_loads() {
    let mount_tmpfs = |g: &mut Guest, target: &str| {
        let (src, target, fstype) = (g.cstr("tmpfs"), g.cstr(target), g.cstr("tmpfs"));
        g.syscall(Sysno::mount, &[src, target, fstype, 0, 0])
    };
    run(move |g| {
        assert_eq!(g.mkdir("/data/t", 0o755), 0);
        assert_eq!(g.mkdir("/data/u", 0o755), 0);
        assert_eq!(mount_tmpfs(g, "/data/t"), 0);
        assert_eq!(g.mkdir("/data/t/d", 0o755), 0);
        let fd = g.open("/data/t/f", O_WRONLY | O_CREAT);
        assert!(fd >= 0);
        g.close(fd);
        let ctime = |g: &mut Guest| {
            let (p, buf) = (g.cstr("/data/t/f"), g.alloc(128));
            assert_eq!(
                g.syscall(Sysno::newfstatat, &[(-100i64) as u64, p, buf, 0]),
                0
            );
            g.bytes(buf + 104, 16)
        };
        let before = ctime(g);
        assert_eq!(get_label(g, "/data/t/f"), Err(ENODATA));
        loaded(g);
        for (path, context) in [
            ("/data/t", "u:object_r:other:s0\0"),
            ("/data/t/d", "u:object_r:other:s0\0"),
            ("/data/t/f", "u:object_r:sm_exec:s0\0"),
            ("/data/u", "u:object_r:file_t:s0\0"),
        ] {
            assert_eq!(
                get_label(g, path),
                Ok(context.as_bytes().to_vec()),
                "{path}"
            );
        }
        assert_eq!(ctime(g), before, "a label the kernel gives changes no time");
        assert_eq!(mount_tmpfs(g, "/data/u"), 0);
        assert_eq!(
            get_label(g, "/data/u"),
            Ok(b"u:object_r:other:s0\0".to_vec())
        );
        g.exit(0);
    });
}

/// A memfd is labelled as tmpfs labels a file (the test policy's `fs_use_trans` to `file_t`): by
/// the transition from its maker's context, `sm_exec` from the kernel's, `file_t` itself from a
/// domain with no rule; before a policy it has no label.
#[test]
fn a_memfd_is_labelled_as_tmpfs_labels_a_file() {
    fn memfd_label(g: &mut Guest) -> Result<Vec<u8>, i64> {
        let name = g.cstr("m");
        let fd = g.syscall(Sysno::memfd_create, &[name, 0]);
        assert!(fd >= 0, "{fd}");
        let (attr, buf) = (g.cstr("security.selinux"), g.alloc(256));
        let n = g.syscall(Sysno::fgetxattr, &[fd as u64, attr, buf, 256]);
        g.close(fd);
        if n < 0 {
            Err(n)
        } else {
            Ok(g.bytes(buf, n as usize))
        }
    }
    run(|g| {
        assert_eq!(memfd_label(g), Err(ENODATA));
        loaded(g);
        assert_eq!(memfd_label(g), Ok(b"u:object_r:sm_exec:s0\0".to_vec()));
        assert_eq!(
            put(g, "/proc/self/attr/current", b"u:r:sm:s0"),
            b"u:r:sm:s0".len() as i64
        );
        assert_eq!(memfd_label(g), Ok(b"u:object_r:file_t:s0\0".to_vec()));
        g.exit(0);
    });
}

/// `getsockopt(SO_PEERSEC)` of `fd` with a buffer of `cap` bytes: the label, or the error and
/// the length `optlen` says.
fn peersec(g: &mut Guest, fd: i64, cap: u32) -> Result<Vec<u8>, (i64, u32)> {
    const SOL_SOCKET: u64 = 1;
    const SO_PEERSEC: u64 = 31;
    let (buf, len) = (g.alloc(256), g.put(&cap.to_le_bytes()));
    let r = g.syscall(
        Sysno::getsockopt,
        &[fd as u64, SOL_SOCKET, SO_PEERSEC, buf, len],
    );
    let n = g.u32_at(len);
    if r < 0 {
        Err((r, n))
    } else {
        Ok(g.bytes(buf, n as usize))
    }
}

/// A connected AF_UNIX stream socket's `SO_PEERSEC` is its peer's label, with its NUL
/// (socket(7)): a socket is labelled with its maker's context, a connection's server end with
/// its listener's; a short buffer is `ERANGE` with the length needed. A datagram socket and an
/// unconnected one have none (`ENOPROTOOPT`). A pair made before the policy carries the
/// kernel's initial SID, whose context the policy gives once loaded.
#[test]
fn a_stream_socket_knows_its_peers_label() {
    const AF_UNIX: u64 = 1;
    const SOCK_STREAM: u64 = 1;
    const SOCK_DGRAM: u64 = 2;
    let pair = |g: &mut Guest, ty: u64| {
        let sv = g.alloc(8);
        assert_eq!(g.syscall(Sysno::socketpair, &[AF_UNIX, ty, 0, sv]), 0);
        (i64::from(g.i32_at(sv)), i64::from(g.i32_at(sv + 4)))
    };
    let addr = |g: &mut Guest| {
        let mut a = vec![0u8; 110];
        a[..2].copy_from_slice(&1u16.to_le_bytes());
        a[2..9].copy_from_slice(b"/data/l");
        (g.put(&a), 10u64)
    };
    run(move |g| {
        let (early, _) = pair(g, SOCK_STREAM);
        assert_eq!(peersec(g, early, 256), Ok(b"kernel\0".to_vec()));
        loaded(g);
        assert_eq!(peersec(g, early, 256), Ok(b"u:r:kernel:s0\0".to_vec()));
        let (a, b) = pair(g, SOCK_STREAM);
        assert_eq!(peersec(g, b, 256), Ok(b"u:r:kernel:s0\0".to_vec()));
        assert_eq!(peersec(g, a, 4), Err((-ERANGE, 14)));
        let (d, _) = pair(g, SOCK_DGRAM);
        assert_eq!(peersec(g, d, 256), Err((-ENOPROTOOPT, 256)));
        let lone = g.syscall(Sysno::socket, &[AF_UNIX, SOCK_STREAM, 0]);
        assert_eq!(peersec(g, lone, 256), Err((-ENOPROTOOPT, 256)));
        let (sa, len) = addr(g);
        assert_eq!(g.syscall(Sysno::bind, &[lone as u64, sa, len]), 0);
        assert_eq!(g.syscall(Sysno::listen, &[lone as u64, 1]), 0);
        let child = g.fork(move |c| {
            assert_eq!(put(c, "/proc/self/attr/current", b"u:r:sm:s0"), 9);
            let s = c.syscall(Sysno::socket, &[AF_UNIX, SOCK_STREAM, 0]);
            let (sa, len) = addr(c);
            assert_eq!(c.syscall(Sysno::connect, &[s as u64, sa, len]), 0);
            assert_eq!(peersec(c, s, 256), Ok(b"u:r:kernel:s0\0".to_vec()));
            c.exit(0);
        });
        let conn = g.syscall(Sysno::accept4, &[lone as u64, 0, 0, 0]);
        assert!(conn >= 0, "{conn}");
        assert_eq!(peersec(g, conn, 256), Ok(b"u:r:sm:s0\0".to_vec()));
        assert_eq!(g.wait4(child, 0), (child, 0));
        g.exit(0);
    });
}

#[test]
fn generated_files_are_labelled_by_genfscon() {
    run(|g| {
        let filesystems = read_all(g, "/proc/filesystems");
        assert!(filesystems.windows(15).any(|w| w == b"nodev\tselinuxfs"));
        assert_eq!(
            get_label(g, "/proc/cpuinfo"),
            Err(-95),
            "before a policy, EOPNOTSUPP"
        );
        loaded(g);
        assert_eq!(
            get_label(g, "/proc/cpuinfo"),
            Ok(b"u:object_r:file_t:s0\0".to_vec())
        );
        assert_eq!(
            get_label(g, "/proc/sys/kernel/hostname"),
            Ok(b"u:object_r:other:s0\0".to_vec())
        );
        assert_eq!(
            get_label(g, "/proc/self/stat"),
            Ok(b"u:r:kernel:s0\0".to_vec())
        );
        assert_eq!(
            get_label(g, "/sys/fs/selinux/enforce"),
            Ok(b"u:object_r:other:s0\0".to_vec())
        );
        // No line covers sysfs: unlabeled.
        assert_eq!(
            get_label(g, "/sys/devices"),
            Ok(b"u:object_r:unlabeled:s0\0".to_vec())
        );
        // Through a descriptor too.
        let fd = g.open("/proc/sys/kernel/hostname", O_RDONLY);
        let name = g.cstr("security.selinux");
        let buf = g.alloc(64);
        let n = g.syscall(Sysno::fgetxattr, &[fd as u64, name, buf, 64]);
        assert_eq!(g.bytes(buf, n as usize), b"u:object_r:other:s0\0");
        g.exit(0);
    });
}

/// From a `nosuid` mount, `exec` changes domain only where the policy has the capability
/// `nnp_nosuid_transition` and allows `process2:nosuid_transition`. Otherwise the policy's
/// own transition falls back to the old domain, and a domain the task asked for is `EACCES`.
#[test]
fn a_nosuid_mount_holds_back_a_transition() {
    const MS_REMOUNT: u64 = 32;
    const MS_NOSUID: u64 = 2;
    let remount = |g: &mut Guest, flags: u64| {
        let (none, root) = (g.cstr(""), g.cstr("/"));
        g.syscall(Sysno::mount, &[none, root, none, MS_REMOUNT | flags, 0])
    };
    run(move |g| {
        assert_eq!(mount_selinuxfs(g, "/sys/fs/selinux"), 0);
        // The kernel's domain may also run init_exec without a transition.
        let mut s = spec();
        for r in &mut s.rules {
            if (r.0, r.1, r.2, r.3) == (1, 3, 3, 1) {
                r.4 |= 1 << 6;
            }
        }
        load_policy(g, &write(&s));
        label(g, "/bin/prog", "u:object_r:init_exec:s0");
        assert_eq!(remount(g, MS_NOSUID), 0);
        g.execve("/bin/prog", &["prog"], move |g| {
            // The policy's transition to init fell back: the program runs as the kernel.
            assert_eq!(read_all(g, "/proc/self/attr/current"), b"u:r:kernel:s0\0");
            // Asked for, the same domain is refused.
            assert_eq!(put(g, "/proc/self/attr/exec", b"u:r:init:s0"), 11);
            assert_eq!(g.execve("/bin/prog", &["prog"], |g| g.exit(9)), EACCES);
            // The capability, and the permission from kernel (1) to init (2): `process2` is
            // the policy's sixth class, `nosuid_transition` its second permission.
            s.polcaps.push(5);
            s.classes.push((
                "process2",
                0,
                vec!["nnp_transition", "nosuid_transition"],
                vec![],
            ));
            let class = s.classes.len() as u16;
            s.rules.push((1, 2, class, 1, 0b10));
            load_policy(g, &write(&s));
            g.execve("/bin/prog", &["prog"], |g| {
                assert_eq!(read_all(g, "/proc/self/attr/current"), b"u:r:init:s0\0");
                g.exit(0);
            });
            unreachable!();
        });
        unreachable!();
    });
}

/// statfs(2)'s `f_flags`, of the file system at `path`.
fn statfs_flags(g: &mut Guest, path: &str) -> u64 {
    let p = g.cstr(path);
    let buf = g.alloc(120);
    assert_eq!(g.syscall(Sysno::statfs, &[p, buf]), 0, "{path}");
    g.u64_at(buf + 80)
}

/// selinuxfs mounted on a read-only `/sys` is a mount of its own: `statfs` there has no
/// `ST_RDONLY` (libselinux takes no read-only selinuxfs as SELinux's), and `status` opens and
/// maps.
#[test]
fn selinuxfs_on_a_read_only_sys_is_writable() {
    const ST_RDONLY: u64 = 1;
    run(|g| {
        assert_ne!(
            statfs_flags(g, "/sys") & ST_RDONLY,
            0,
            "/sys is read-only here"
        );
        assert_eq!(mount_selinuxfs(g, "/sys/fs/selinux"), 0);
        assert_eq!(magic(g, "/sys/fs/selinux"), SELINUX_MAGIC);
        assert_eq!(statfs_flags(g, "/sys/fs/selinux") & ST_RDONLY, 0);
        let status = g.open("/sys/fs/selinux/status", O_RDONLY);
        assert!(status >= 0, "{status}");
        let page = g.mmap(0, 4096, PROT_READ, MAP_SHARED, status, 0);
        assert!(page > 0, "{page}");
        assert_eq!(g.bytes(page as u64, 4), [1, 0, 0, 0], "version 1");
        g.exit(0);
    });
}

/// Under `no_new_privs`, `exec` changes domain only where the policy has the capability
/// `nnp_nosuid_transition` and allows `process2:nnp_transition` (with `nosuid_transition` too
/// from a `nosuid` mount). Otherwise the policy's own transition falls back to the old domain,
/// and a domain the task asked for is `EPERM`.
#[test]
fn no_new_privs_holds_back_a_transition() {
    const PR_SET_NO_NEW_PRIVS: u64 = 38;
    const MS_REMOUNT: u64 = 32;
    const MS_NOSUID: u64 = 2;
    let remount = |g: &mut Guest, flags: u64| {
        let (none, root) = (g.cstr(""), g.cstr("/"));
        g.syscall(Sysno::mount, &[none, root, none, MS_REMOUNT | flags, 0])
    };
    run(move |g| {
        assert_eq!(mount_selinuxfs(g, "/sys/fs/selinux"), 0);
        // The kernel's domain may also run init_exec without a transition.
        let mut s = spec();
        for r in &mut s.rules {
            if (r.0, r.1, r.2, r.3) == (1, 3, 3, 1) {
                r.4 |= 1 << 6;
            }
        }
        load_policy(g, &write(&s));
        label(g, "/bin/prog", "u:object_r:init_exec:s0");
        assert_eq!(
            g.syscall(Sysno::prctl, &[PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0]),
            0
        );
        g.execve("/bin/prog", &["prog"], move |g| {
            assert_eq!(read_all(g, "/proc/self/attr/current"), b"u:r:kernel:s0\0");
            assert_eq!(put(g, "/proc/self/attr/exec", b"u:r:init:s0"), 11);
            assert_eq!(g.execve("/bin/prog", &["prog"], |g| g.exit(9)), EPERM);
            // The capability, and `nosuid_transition` alone: not enough under no_new_privs.
            s.polcaps.push(5);
            s.classes.push((
                "process2",
                0,
                vec!["nnp_transition", "nosuid_transition"],
                vec![],
            ));
            let class = s.classes.len() as u16;
            s.rules.push((1, 2, class, 1, 0b10));
            load_policy(g, &write(&s));
            assert_eq!(g.execve("/bin/prog", &["prog"], |g| g.exit(9)), EPERM);
            // `nnp_transition` too: on a plain mount, enough.
            if let Some(r) = s.rules.last_mut() {
                r.4 = 0b01;
            }
            load_policy(g, &write(&s));
            // From a nosuid mount, both are needed.
            assert_eq!(remount(g, MS_NOSUID), 0);
            assert_eq!(g.execve("/bin/prog", &["prog"], |g| g.exit(9)), EPERM);
            assert_eq!(remount(g, 0), 0);
            g.execve("/bin/prog", &["prog"], |g| {
                assert_eq!(read_all(g, "/proc/self/attr/current"), b"u:r:init:s0\0");
                g.exit(0);
            });
            unreachable!();
        });
        unreachable!();
    });
}

/// bpf(2)'s class: a map made and a program loaded are checked of the caller against itself, a
/// descriptor of a map made or got of its holder against the map's label (its maker's). The
/// test policy grants the kernel's domain `map_create`, `map_read` and `map_write` on itself,
/// and not `prog_load`.
#[cfg(feature = "bpf")]
#[test]
fn bpf_maps_and_programs_are_checked() {
    let mut s = spec();
    s.classes.push((
        "bpf",
        0,
        vec![
            "map_create",
            "map_read",
            "map_write",
            "prog_load",
            "prog_run",
        ],
        vec![],
    ));
    let bpf = s.classes.len() as u16;
    s.rules.push((1, 1, bpf, 1, 0b111));
    let policy = write(&s);
    run(move |g| {
        assert_eq!(mount_selinuxfs(g, "/sys/fs/selinux"), 0);
        load_policy(g, &policy);
        let mut a = [0u8; 72];
        for (at, v) in [(0, 2u32), (4, 4), (8, 8), (12, 1)] {
            a[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        let at = g.put(&a);
        let m = g.syscall(Sysno::bpf, &[0, at, 72]);
        assert!(m >= 0, "a map: {m}");
        let insns: Vec<u8> = [0xb7u64, 0x95]
            .iter()
            .flat_map(|i| i.to_le_bytes())
            .collect();
        let (p, lic) = (g.put(&insns), g.cstr("GPL"));
        let mut l = [0u8; 144];
        l[0..4].copy_from_slice(&1u32.to_le_bytes());
        l[4..8].copy_from_slice(&2u32.to_le_bytes());
        l[8..16].copy_from_slice(&p.to_le_bytes());
        l[16..24].copy_from_slice(&lic.to_le_bytes());
        let at = g.put(&l);
        assert_eq!(g.syscall(Sysno::bpf, &[5, at, 144]), EACCES);
        let log = kernel_log(g);
        assert!(
            log.iter()
                .any(|l| l.contains("avc:  denied  { prog_load }")),
            "{log:?}"
        );
        g.exit(0);
    });
}

/// A bpf file system is labelled by `genfscon bpf`, by path, when each file is made: its root
/// at the mount (or when the policy loads, for one mounted before), each directory and pin by the
/// path it is made at, the longest line that covers it winning, and a symbolic link as the file
/// system's root. A rename keeps the label, and the maker's `fscreate` plays no part. The file
/// system keeps no attributes: a relabel, and every other name, is `EOPNOTSUPP` (as Linux 6.12).
#[cfg(feature = "bpf")]
#[test]
fn a_bpf_file_system_is_labelled_by_path_when_each_file_is_made() {
    let mut s = spec();
    s.genfs.push(("bpf", "/", 0, 1, 1, 6));
    s.genfs.push(("bpf", "/net", 0, 1, 1, 8));
    s.genfs.push(("bpf", "/net/special", 0, 1, 1, 5));
    let policy = write(&s);
    let mount_bpf = |g: &mut Guest, target: &str| {
        let (src, target, fstype) = (g.cstr("bpf"), g.cstr(target), g.cstr("bpf"));
        g.syscall(Sysno::mount, &[src, target, fstype, 0, 0])
    };
    let map = |g: &mut Guest| {
        let mut a = [0u8; 72];
        for (at, v) in [(0, 2u32), (4, 4), (8, 8), (12, 1)] {
            a[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        let at = g.put(&a);
        g.syscall(Sysno::bpf, &[0, at, 72])
    };
    let pin = |g: &mut Guest, fd: i64, path: &str| {
        let p = g.cstr(path);
        let mut a = [0u8; 16];
        a[..8].copy_from_slice(&p.to_le_bytes());
        a[8..12].copy_from_slice(&(fd as u32).to_le_bytes());
        let at = g.put(&a);
        g.syscall(Sysno::bpf, &[6, at, 16])
    };
    run(move |g| {
        let ctx = |t: &str| Ok(format!("u:object_r:{t}:s0\0").into_bytes());
        // Mounted and filled before the policy: labelled by path when it loads.
        assert_eq!(g.mkdir("/tmp/early", 0o755), 0);
        assert_eq!(mount_bpf(g, "/tmp/early"), 0);
        assert_eq!(g.mkdir("/tmp/early/net", 0o755), 0);
        assert_eq!(get_label(g, "/tmp/early/net"), Err(EOPNOTSUPP));
        assert_eq!(mount_selinuxfs(g, "/sys/fs/selinux"), 0);
        load_policy(g, &policy);
        assert_eq!(
            transaction(g, "/sys/fs/selinux/enforce", b"0"),
            Ok(b"0".to_vec())
        );
        assert_eq!(get_label(g, "/tmp/early"), ctx("file_t"));
        assert_eq!(get_label(g, "/tmp/early/net"), ctx("other"));

        // Mounted after it: the root at the mount, each file as it is made.
        assert_eq!(g.mkdir("/tmp/b", 0o755), 0);
        assert_eq!(mount_bpf(g, "/tmp/b"), 0);
        assert_eq!(get_label(g, "/tmp/b"), ctx("file_t"));
        assert_eq!(g.mkdir("/tmp/b/net", 0o755), 0);
        assert_eq!(g.mkdir("/tmp/b/x", 0o755), 0);
        assert_eq!(get_label(g, "/tmp/b/net"), ctx("other"));
        assert_eq!(get_label(g, "/tmp/b/x"), ctx("file_t"));
        let m = map(g);
        assert!(m >= 0, "{m}");
        assert_eq!(pin(g, m, "/tmp/b/net/m"), 0);
        assert_eq!(pin(g, m, "/tmp/b/net/special"), 0);
        assert_eq!(pin(g, m, "/tmp/b/x/m"), 0);
        assert_eq!(g.symlink("m", "/tmp/b/net/l"), 0);
        assert_eq!(get_label(g, "/tmp/b/net/m"), ctx("other"));
        assert_eq!(get_label(g, "/tmp/b/net/special"), ctx("sm_exec"));
        assert_eq!(get_label(g, "/tmp/b/x/m"), ctx("file_t"));
        let p = g.cstr("/tmp/b/net/l");
        let (name, buf) = (g.cstr("security.selinux"), g.alloc(64));
        let n = g.syscall(Sysno::lgetxattr, &[p, name, buf, 64]);
        assert_eq!(Ok(g.bytes(buf, n.max(0) as usize)), ctx("file_t"));

        // A rename keeps the label it was made with, either way.
        assert_eq!(g.rename("/tmp/b/x/m", "/tmp/b/net/moved"), 0);
        assert_eq!(g.rename("/tmp/b/net/m", "/tmp/b/x/moved"), 0);
        assert_eq!(get_label(g, "/tmp/b/net/moved"), ctx("file_t"));
        assert_eq!(get_label(g, "/tmp/b/x/moved"), ctx("other"));
        // A directory moved keeps its label and what is in it theirs; what is made in it after
        // takes its new path's.
        assert_eq!(g.rename("/tmp/b/x", "/tmp/b/net/xdir"), 0);
        assert_eq!(get_label(g, "/tmp/b/net/xdir"), ctx("file_t"));
        assert_eq!(get_label(g, "/tmp/b/net/xdir/moved"), ctx("other"));
        assert_eq!(g.mkdir("/tmp/b/net/xdir/new", 0o755), 0);
        assert_eq!(get_label(g, "/tmp/b/net/xdir/new"), ctx("other"));

        // No attributes of its own: no relabel, of a pin, a directory or a link, and no other
        // name to set, get or remove.
        assert_eq!(
            set_label(g, "/tmp/b/net/moved", "u:object_r:other:s0"),
            EOPNOTSUPP
        );
        assert_eq!(
            set_label(g, "/tmp/b/net", "u:object_r:file_t:s0"),
            EOPNOTSUPP
        );
        assert_eq!(set_label(g, "/tmp/b/net/moved", "not a label"), EOPNOTSUPP);
        let v = g.put(b"u:object_r:other:s0");
        assert_eq!(
            g.syscall(Sysno::lsetxattr, &[p, name, v, 19, 0]),
            EOPNOTSUPP
        );
        assert_eq!(get_label(g, "/tmp/b/net/moved"), ctx("file_t"));
        let pinned = g.cstr("/tmp/b/net/moved");
        for n in ["user.x", "trusted.x"] {
            let n = g.cstr(n);
            let set = g.syscall(Sysno::setxattr, &[pinned, n, v, 1, 0]);
            assert_eq!(set, EOPNOTSUPP);
            assert_eq!(
                g.syscall(Sysno::getxattr, &[pinned, n, buf, 64]),
                EOPNOTSUPP
            );
        }
        assert_eq!(g.syscall(Sysno::removexattr, &[pinned, name]), EOPNOTSUPP);
        let names = g.syscall(Sysno::listxattr, &[pinned, buf, 64]);
        assert_eq!(g.bytes(buf, names.max(0) as usize), b"security.selinux\0");

        // The maker's fscreate is not consulted.
        let fscreate = g.open("/proc/self/attr/fscreate", O_WRONLY);
        assert!(fscreate >= 0);
        let c = g.put(b"u:object_r:sm_exec:s0");
        assert_eq!(g.write(fscreate, c, 21), 21);
        g.close(fscreate);
        assert_eq!(g.mkdir("/tmp/b/net/y", 0o755), 0);
        assert_eq!(get_label(g, "/tmp/b/net/y"), ctx("other"));
        g.exit(0);
    });
}

/// Report-only checks (`Kernel::report_refusals`): an open the policy would refuse is let
/// through, said with the line Linux would log, and nothing reaches the kernel's log.
#[test]
fn a_refusal_reported_only_is_said_and_not_logged() {
    let m = Machine {
        setup: Some(Box::new(|k| k.report_refusals(None))),
        ..Machine::default()
    };
    let out = m.run(|g| {
        loaded(g);
        // The kernel's domain reads `file_t` and does not write or open it.
        for _ in 0..2 {
            let fd = g.open("/bin/prog", O_WRONLY);
            assert!(fd >= 0, "{fd}");
            g.close(fd);
        }
        let log = kernel_log(g);
        assert!(
            log.iter().all(|l| !l.contains("avc:  denied  { write }")),
            "{log:?}"
        );
    });
    assert_eq!(out.status, wasmshim_linux::ExitStatus::Code(0));
    let said: Vec<&String> = out
        .diag
        .iter()
        .filter(|l| l.starts_with("selinux: would refuse openat file:write,open "))
        .collect();
    assert_eq!(said.len(), 1, "{:#?}", out.diag);
    assert!(
        said[0].contains("avc:  denied  { write open } for  pid=1 comm=")
            && said[0].contains("path=\"/bin/prog\"")
            && said[0].ends_with(
                "scontext=u:r:kernel:s0 tcontext=u:object_r:file_t:s0 tclass=file permissive=0"
            ),
        "{}",
        said[0]
    );
    let report = out.kernel.refusal_report();
    assert!(
        report.contains(&"refusals: selinux openat file:write,open 2".to_string()),
        "{report:#?}"
    );
}

/// A thread's own id names its process's attributes, as its directory does.
#[test]
fn a_threads_id_opens_its_processs_attributes() {
    run(|g| {
        loaded(g);
        let tid = g.spawn_thread(|t| {
            t.nanosleep(10_000_000_000);
        });
        assert!(g.nanosleep(1_000_000) >= 0);
        let mine = read_all(g, "/proc/self/attr/current");
        assert_eq!(read_all(g, &format!("/proc/{tid}/attr/current")), mine);
    });
}

/// A file on the root file system without a label of its own (made before the policy, or
/// never given one) has the label `genfscon rootfs` gives `/`, whatever its path: a line for a
/// path below `/` plays no part. With no line for `rootfs`, `unlabeled`. A file made after the
/// policy is labelled as it is made. As Linux 6.12 labels a file system the policy labels by
/// `genfscon` alone.
#[test]
fn the_root_file_systems_files_take_genfscons_label_for_its_root() {
    let mut with = spec();
    // Beside the file system's other line: a policy gives each file system once.
    let at = with.genfs.iter().position(|g| g.0 == "rootfs").unwrap();
    with.genfs.insert(at + 1, ("rootfs", "/e", 0, 1, 1, 8));
    let with = write(&with);
    let mut without = spec();
    without.genfs.retain(|g| g.0 != "rootfs");
    let without = write(&without);
    for (policy, root, etc) in [
        (with, "file_t", "file_t"),
        (without, "unlabeled", "unlabeled"),
    ] {
        run(move |g| {
            let ctx = |t: &str| Ok(format!("u:object_r:{t}:s0\0").into_bytes());
            assert_eq!(g.mkdir("/e", 0o755), 0);
            let fd = g.open("/e/early", O_WRONLY | O_CREAT);
            assert!(fd >= 0, "{fd}");
            g.close(fd);
            assert_eq!(mount_selinuxfs(g, "/sys/fs/selinux"), 0);
            load_policy(g, &policy);
            assert_eq!(
                transaction(g, "/sys/fs/selinux/enforce", b"0"),
                Ok(b"0".to_vec())
            );
            assert_eq!(get_label(g, "/"), ctx(root));
            assert_eq!(get_label(g, "/e"), ctx(etc));
            assert_eq!(get_label(g, "/e/early"), ctx(etc));
            // Made after: the kernel's transition under the directory's label, or none.
            assert_eq!(g.mkdir("/late", 0o755), 0);
            assert!(get_label(g, "/late").is_ok());
        });
    }
}
