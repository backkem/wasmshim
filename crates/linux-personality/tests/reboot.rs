//! `reboot(2)` (man 2 reboot; `<linux/reboot.h>`): restart, halt and power off end the run, from
//! any process with `CAP_SYS_BOOT`, after the line Linux prints; wrong magic numbers and
//! commands this kernel lacks are `EINVAL`; Ctrl-Alt-Del's commands change nothing. And
//! `PR_CAPBSET_READ`: every capability is in the bounding set.

mod support;

use support::*;
use wasmshim_linux::{ExitStatus, Reboot};

const MAGIC1: u64 = 0xfee1_dead;
const MAGIC2: u64 = 0x2812_1969;
const MAGIC2C: u64 = 0x2011_2000;
const RESTART: u64 = 0x0123_4567;
const HALT: u64 = 0xcdef_0123;
const POWER_OFF: u64 = 0x4321_fedc;
const RESTART2: u64 = 0xa1b2_c3d4;
const CAD_ON: u64 = 0x89ab_cdef;
const SW_SUSPEND: u64 = 0xd000_fce2;
const KEXEC: u64 = 0x4558_4543;
const PR_CAPBSET_READ: u64 = 23;

fn reboot(g: &mut Guest, magic2: u64, cmd: u64, arg: u64) -> i64 {
    g.syscall(Sysno::reboot, &[MAGIC1, magic2, cmd, arg])
}

#[test]
fn refusals_leave_the_machine_running() {
    run(|g| {
        assert_eq!(
            g.syscall(Sysno::reboot, &[0, MAGIC2, POWER_OFF, 0]),
            -EINVAL
        );
        assert_eq!(reboot(g, 1, POWER_OFF, 0), -EINVAL);
        assert_eq!(reboot(g, MAGIC2, 0x1234, 0), -EINVAL);
        // Not configured: hibernation and kexec.
        assert_eq!(reboot(g, MAGIC2, SW_SUSPEND, 0), -EINVAL);
        assert_eq!(reboot(g, MAGIC2, KEXEC, 0), -EINVAL);
        // Ctrl-Alt-Del's commands succeed; nothing sends one.
        assert_eq!(reboot(g, MAGIC2, CAD_ON, 0), 0);
        assert_eq!(reboot(g, MAGIC2, 0, 0), 0);
        // Without CAP_SYS_BOOT (not root), even with good magic.
        let child = g.fork(|g| {
            assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
            let r = reboot(g, MAGIC2, POWER_OFF, 0);
            g.exit(i32::from(r != -EPERM));
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
        g.exit(0);
    });
}

#[test]
fn power_off_from_any_process_ends_the_run() {
    let out = Machine {
        console_loglevel: 1,
        ..Machine::default()
    }
    .run(|g| {
        let child = g.fork(|g| {
            reboot(g, MAGIC2C, POWER_OFF, 0);
            unreachable!("reboot(2) returned");
        });
        g.wait4(child, 0);
        unreachable!("the run went on");
    });
    assert_eq!(out.reboot, Some(Reboot::PowerOff));
    assert_eq!(out.status, ExitStatus::Code(0));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.trim_end().ends_with("] reboot: Power down"), "{err:?}");
    assert!(!err.contains("Kernel panic"), "{err:?}");
}

#[test]
fn halt_and_restart_say_which() {
    let out = Machine::default().run(|g| {
        reboot(g, MAGIC2, HALT, 0);
        unreachable!();
    });
    assert_eq!(out.reboot, Some(Reboot::Halt));
    let out = Machine::default().run(|g| {
        reboot(g, MAGIC2, RESTART, 0);
        unreachable!();
    });
    assert_eq!(out.reboot, Some(Reboot::Restart));
    assert_eq!(out.kernel.reboot_command(), None);
}

#[test]
fn restart2_keeps_its_command_cut_at_255_bytes() {
    let out = Machine {
        console_loglevel: 1,
        ..Machine::default()
    }
    .run(|g| {
        let cmd = g.cstr("bootloader");
        reboot(g, MAGIC2, RESTART2, cmd);
        unreachable!();
    });
    assert_eq!(out.reboot, Some(Reboot::Restart));
    assert_eq!(out.kernel.reboot_command(), Some(&b"bootloader"[..]));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        err.contains("] reboot: Restarting system with command 'bootloader'"),
        "{err:?}"
    );
    let out = Machine::default().run(|g| {
        let long = g.put(&[b'r'; 400]);
        reboot(g, MAGIC2, RESTART2, long);
        unreachable!();
    });
    assert_eq!(out.kernel.reboot_command(), Some(&[b'r'; 255][..]));
}

#[test]
fn every_capability_is_in_the_bounding_set() {
    run(|g| {
        // CAP_SYS_BOOT, and the last there is.
        assert_eq!(g.syscall(Sysno::prctl, &[PR_CAPBSET_READ, 22, 0, 0, 0]), 1);
        assert_eq!(g.syscall(Sysno::prctl, &[PR_CAPBSET_READ, 40, 0, 0, 0]), 1);
        assert_eq!(
            g.syscall(Sysno::prctl, &[PR_CAPBSET_READ, 41, 0, 0, 0]),
            -EINVAL
        );
        g.exit(0);
    });
}
