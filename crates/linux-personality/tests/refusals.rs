//! Report-only permission checks (`Kernel::report_refusals`): what Linux's file permission
//! checks would refuse is said once and counted, and nothing a program sees changes.

mod support;

use support::*;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::open::{O_CREAT, O_RDONLY, O_WRONLY};

const AT_FDCWD: i64 = -100;

fn chown_mod(g: &mut Guest, path: &str, mode: u64, uid: u32) {
    let p = g.cstr(path);
    let u = u64::from(uid);
    assert_eq!(
        g.syscall(Sysno::fchownat, &[AT_FDCWD as u64, p, u, u, 0]),
        0
    );
    assert_eq!(g.syscall(Sysno::fchmodat, &[AT_FDCWD as u64, p, mode]), 0);
}

fn make(g: &mut Guest, path: &str, mode: u64, uid: u32) {
    let fd = g.open(path, O_CREAT | O_WRONLY);
    assert!(fd >= 0, "{path}: {fd}");
    g.close(fd);
    chown_mod(g, path, mode, uid);
}

fn dir(g: &mut Guest, path: &str, mode: u64, uid: u32) {
    assert_eq!(g.mkdir(path, 0o700), 0, "{path}");
    chown_mod(g, path, mode, uid);
}

fn become_user(g: &mut Guest, uid: u64) {
    assert_eq!(g.syscall(Sysno::setresgid, &[uid, uid, uid]), 0);
    assert_eq!(g.syscall(Sysno::setresuid, &[uid, uid, uid]), 0);
}

fn unlink(g: &mut Guest, path: &str) -> i64 {
    let p = g.cstr(path);
    g.syscall(Sysno::unlinkat, &[AT_FDCWD as u64, p, 0])
}

/// Root's files, then a user and a second user of a higher id doing what Linux would refuse
/// them. Each call is let through, as without reporting.
fn program(g: &mut Guest) {
    dir(g, "/tmp/closed", 0o700, 0);
    make(g, "/tmp/closed/f", 0o644, 0);
    dir(g, "/tmp/shared", 0o1777, 0);
    make(g, "/tmp/shared/roots", 0o644, 0);
    make(g, "/tmp/shared/roots2", 0o644, 0);
    make(g, "/tmp/mine", 0o644, 0);
    let child = g.fork(|c| {
        become_user(c, 1000);
        // Search on /tmp/closed, twice: one line, two counted.
        for _ in 0..2 {
            let fd = c.open("/tmp/closed/f", O_RDONLY);
            assert!(fd >= 0, "{fd}");
            c.close(fd);
        }
        // Write to root's file; a file made in root's directory; root's file removed from a
        // sticky directory.
        let fd = c.open("/tmp/mine", O_WRONLY);
        assert!(fd >= 0, "{fd}");
        c.close(fd);
        let fd = c.open("/tmp/closed/new", O_CREAT | O_WRONLY);
        assert!(fd >= 0, "{fd}");
        c.close(fd);
        assert_eq!(unlink(c, "/tmp/shared/roots"), 0);
    });
    assert_eq!(g.wait4(child, 0), (child, 0));
    let child = g.fork(|c| {
        become_user(c, 20000);
        let fd = c.open("/tmp/closed/f", O_RDONLY);
        assert!(fd >= 0, "{fd}");
        c.close(fd);
        assert_eq!(unlink(c, "/tmp/shared/roots2"), 0);
    });
    assert_eq!(g.wait4(child, 0), (child, 0));
}

fn reporting(split: Option<u32>) -> Outcome {
    let m = Machine {
        setup: Some(Box::new(move |k| k.report_refusals(split))),
        ..Machine::default()
    };
    m.run(program)
}

fn lines(out: &Outcome) -> Vec<&str> {
    out.diag
        .iter()
        .map(String::as_str)
        .filter(|l| l.contains(": would refuse "))
        .collect()
}

#[test]
fn what_would_be_refused_is_said_once_and_counted() {
    let out = reporting(Some(10000));
    assert_eq!(out.status, wasmshim_linux::ExitStatus::Code(0));
    let l = lines(&out);
    let one = |what: &str, uid: &str, path: &str| {
        let found: Vec<_> = l
            .iter()
            .filter(|x| {
                x.starts_with(&format!("dac: would refuse {what} "))
                    && x.contains(&format!(" uid={uid} "))
                    && x.contains(&format!("path=\"{path}\""))
            })
            .collect();
        assert_eq!(found.len(), 1, "{what} {uid} {path}: {l:#?}");
    };
    one("openat search", "1000", "/tmp/closed");
    one("openat write", "1000", "/tmp/mine");
    one("openat dir-write", "1000", "/tmp/closed");
    one("unlinkat sticky", "1000", "/tmp/shared/roots");
    one("openat search", "20000", "/tmp/closed");
    one("unlinkat sticky", "20000", "/tmp/shared/roots2");
    assert!(
        l.iter()
            .all(|x| x.contains(" uid<10000 ") || x.contains(" uid>=10000 "))
    );
    assert!(
        l.iter()
            .any(|x| x.contains(" uid=20000 ") && x.contains(" uid>=10000 "))
    );
    let report = out.kernel.refusal_report();
    // The search refused three times (the user twice, the second user once; the user's create
    // walks it too), split by the user id.
    assert!(
        report.contains(&"refusals: dac openat search 4 uid<10000 3 uid>=10000 1".to_string()),
        "{report:#?}"
    );
    assert!(
        report.contains(&"refusals: dac unlinkat sticky 2 uid<10000 1 uid>=10000 1".to_string()),
        "{report:#?}"
    );
    // Root is refused nothing.
    assert!(l.iter().all(|x| !x.contains(" uid=0 ")), "{l:#?}");
}

#[test]
fn without_a_split_one_count_and_without_reporting_nothing() {
    let out = reporting(None);
    let report = out.kernel.refusal_report();
    assert!(
        report.contains(&"refusals: dac openat search 4".to_string()),
        "{report:#?}"
    );
    assert!(lines(&out).iter().all(|x| !x.contains("uid>=")));
    let out = Machine::default().run(program);
    assert_eq!(out.status, wasmshim_linux::ExitStatus::Code(0));
    assert!(lines(&out).is_empty());
    assert!(out.kernel.refusal_report().is_empty());
}
