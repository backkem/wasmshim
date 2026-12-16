//! Tagged addresses (arm64's tagged-address ABI, `Documentation/arch/arm64/tagged-address-abi.rst`
//! and `tagged-pointers.rst`): what the kernel takes of a pointer whose top byte is not zero.
//!
//! * Address-space management (`munmap`, `mprotect`, `madvise`, `mremap`'s old address,
//!   `msync`) ignores the tag always; making a mapping (`mmap`, `brk`, `mremap`'s new address)
//!   never does.
//! * Pointers the kernel accesses (a buffer, a futex word) carry a tag only after
//!   `prctl(PR_SET_TAGGED_ADDR_CTRL, PR_TAGGED_ADDR_ENABLE)`; before it they are out of range
//!   (`EFAULT`). The setting is a thread's: kept by `clone` and `fork`, cleared by `execve`.
//! * A fault's `si_addr` loses its tag unless the handler asked for it (`SA_EXPOSE_TAGBITS`);
//!   `uc_mcontext.fault_address` never has one.
//! * No MTE: every other bit of the control is refused.

mod support;

use support::*;
use wasmshim_linux_abi::consts::map::*;
use wasmshim_linux_abi::consts::prctl::*;
use wasmshim_linux_abi::consts::prot::*;
use wasmshim_linux_abi::consts::signal::{SA_EXPOSE_TAGBITS, SA_SIGINFO, SIGSEGV};

const PAGE: u64 = 4096;

fn tag(t: u64, addr: u64) -> u64 {
    (t << 56) | addr
}

fn get(g: &mut Guest) -> i64 {
    g.syscall(Sysno::prctl, &[PR_GET_TAGGED_ADDR_CTRL, 0, 0, 0, 0])
}

fn set(g: &mut Guest, ctrl: u64) -> i64 {
    g.syscall(Sysno::prctl, &[PR_SET_TAGGED_ADDR_CTRL, ctrl, 0, 0, 0])
}

fn anon(g: &mut Guest, pages: u64) -> u64 {
    let a = g.mmap(
        0,
        pages * PAGE,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    assert!(a > 0, "{a}");
    a as u64
}

#[test]
fn the_control_takes_the_enable_bit_alone() {
    run(|g| {
        assert_eq!(get(g), 0, "off at start");
        // Without MTE: the check-fault modes and the tag mask are refused, as is anything in
        // the arguments that must be zero.
        for bad in [2, 4, 6, 1 << 3, 0xffff << 3, 1 << 19, 3, u64::MAX] {
            assert_eq!(set(g, bad), -EINVAL, "{bad:#x}");
        }
        for args in [[1, 1, 0, 0], [1, 0, 1, 0], [1, 0, 0, 1]] {
            let a = [PR_SET_TAGGED_ADDR_CTRL, args[0], args[1], args[2], args[3]];
            assert_eq!(g.syscall(Sysno::prctl, &a), -EINVAL);
        }
        for n in 1..5 {
            let mut a = [PR_GET_TAGGED_ADDR_CTRL, 0, 0, 0, 0];
            a[n] = 1;
            assert_eq!(g.syscall(Sysno::prctl, &a), -EINVAL);
        }
        assert_eq!(get(g), 0, "nothing refused took");
        assert_eq!(set(g, PR_TAGGED_ADDR_ENABLE), 0);
        assert_eq!(get(g), PR_TAGGED_ADDR_ENABLE as i64);
        assert_eq!(set(g, 0), 0);
        assert_eq!(get(g), 0);
    });
}

#[test]
fn pointers_the_kernel_accesses_take_a_tag_only_once_enabled() {
    run(|g| {
        let buf = g.alloc(64);
        let ts = g.alloc(16);
        let word = g.alloc(4);
        let (e, r, w) = g.pipe2(0);
        assert_eq!(e, 0);
        g.write_mem(buf, b"tagged");
        // Off: a tagged pointer is outside the address space.
        assert_eq!(g.write(w, tag(2, buf), 6), -EFAULT);
        assert_eq!(g.syscall(Sysno::clock_gettime, &[1, tag(2, ts)]), -EFAULT);
        assert_eq!(
            g.syscall(
                Sysno::futex,
                &[tag(2, word), 1 /* FUTEX_WAKE */, 1, 0, 0, 0]
            ),
            -EFAULT
        );
        // On: the same calls reach the untagged address.
        assert_eq!(set(g, PR_TAGGED_ADDR_ENABLE), 0);
        assert_eq!(g.write(w, tag(2, buf), 6), 6);
        assert_eq!(g.read(r, tag(0xff, buf + 32), 6), 6);
        assert_eq!(g.bytes(buf + 32, 6usize), b"tagged");
        assert_eq!(g.syscall(Sysno::clock_gettime, &[1, tag(0x80, ts)]), 0);
        assert_ne!(g.u64_at(ts) | g.u64_at(ts + 8), 0, "the time was written");
        assert_eq!(
            g.syscall(Sysno::futex, &[tag(2, word), 1, 1, 0, 0, 0]),
            0,
            "a wake of nobody"
        );
        // Bit 55 set is not a tag: a kernel address, refused whatever the setting.
        assert_eq!(g.write(w, 1 << 55 | buf, 6), -EFAULT);
        // Off again.
        assert_eq!(set(g, 0), 0);
        assert_eq!(g.write(w, tag(2, buf), 6), -EFAULT);
    });
}

#[test]
fn address_space_management_ignores_the_tag_and_mappings_are_never_made_at_one() {
    run(|g| {
        let a = anon(g, 4);
        g.write_mem(a, b"x");
        // Without the prctl: mprotect, madvise, msync, munmap and mremap's old address.
        assert_eq!(g.syscall(Sysno::mprotect, &[tag(7, a), PAGE, PROT_READ]), 0);
        assert!(!g.try_write_mem(a, b"y"), "read-only now");
        assert_eq!(g.syscall(Sysno::madvise, &[tag(7, a + PAGE), PAGE, 4]), 0);
        assert_eq!(
            g.syscall(Sysno::msync, &[tag(7, a), PAGE, 4 /* MS_SYNC */]),
            0
        );
        assert_eq!(
            g.syscall(Sysno::munmap, &[tag(0xff, a + 3 * PAGE), PAGE]),
            0
        );
        assert!(g.try_bytes(a + 3 * PAGE, 1).is_none(), "unmapped");
        let moved = g.syscall(Sysno::mremap, &[tag(2, a + 2 * PAGE), PAGE, 2 * PAGE, 1, 0]);
        assert!(moved > 0, "{moved}");
        assert_eq!(moved as u64 >> 56, 0, "the new place has no tag");
        // mmap, brk and mremap's new address are never untagged (v5.6 on).
        assert_eq!(set(g, PR_TAGGED_ADDR_ENABLE), 0);
        let fixed = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED;
        assert_eq!(
            g.mmap(tag(2, a), PAGE, PROT_READ, fixed, -1, 0),
            -ENOMEM,
            "MAP_FIXED at a tagged address"
        );
        let hint = g.mmap(
            tag(2, a + 16 * PAGE),
            PAGE,
            PROT_READ,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        assert!(
            hint > 0 && hint as u64 >> 56 == 0,
            "a tagged hint is ignored: {hint:#x}"
        );
        let brk = g.syscall(Sysno::brk, &[0]);
        assert_eq!(g.syscall(Sysno::brk, &[tag(2, brk as u64 + PAGE)]), brk);
        assert_eq!(g.syscall(Sysno::brk, &[0]), brk, "the break did not move");
        // mremap's tagged new address (MREMAP_FIXED) is EINVAL, and nothing moves.
        let b = anon(g, 1);
        let to = anon(g, 1);
        let fixed_move = 1 | 2; // MREMAP_MAYMOVE | MREMAP_FIXED
        assert_eq!(
            g.syscall(Sysno::mremap, &[b, PAGE, PAGE, fixed_move, tag(2, to)]),
            -EINVAL
        );
        assert_eq!(
            g.syscall(Sysno::mremap, &[b, PAGE, PAGE, fixed_move, to]),
            to as i64,
            "the same address untagged"
        );
    });
}

#[test]
fn fork_and_threads_keep_the_setting_and_execve_clears_it() {
    run(|g| {
        assert_eq!(set(g, PR_TAGGED_ADDR_ENABLE), 0);
        let child = g.fork(|c| {
            assert_eq!(get(c), 1, "a forked child keeps it");
            assert_eq!(set(c, 0), 0);
            c.exit(0);
        });
        assert!(child > 0);
        assert_eq!(g.wait4(child, 0).0, child);
        assert_eq!(get(g), 1, "the child's change is its own");
        let thread = g.spawn_thread(|t| {
            assert_eq!(get(t), 1, "a thread keeps it");
            assert_eq!(set(t, 0), 0);
        });
        assert!(thread > 0);
        g.nanosleep(1_000_000);
        assert_eq!(get(g), 1, "per thread");
        let r = g.execve(PROGRAM, &["prog"], |n| {
            assert_eq!(get(n), 0, "a new program starts with it off");
        });
        panic!("execve returned {r}");
    });
}

#[test]
fn a_fault_s_address_loses_its_tag_unless_the_handler_asks() {
    run(|g| {
        let far = tag(0x2a, 0x7ffe_1000_a740);
        assert_eq!(g.handle(SIGSEGV, SA_SIGINFO), 0);
        assert_eq!(g.fault(far, false), 0);
        assert_eq!(g.signals(), [SIGSEGV]);
        assert_eq!(g.fault_addresses(), [(0x7ffe_1000_a740, 0x7ffe_1000_a740)]);
        assert_eq!(g.handle(SIGSEGV, SA_SIGINFO | SA_EXPOSE_TAGBITS), 0);
        assert_eq!(g.fault(far, true), 0);
        assert_eq!(
            g.fault_addresses(),
            [(far, 0x7ffe_1000_a740)],
            "si_addr exposed, fault_address never"
        );
        // Bit 55 set: not a user pointer, kept whole.
        let kernel = 0xff80_0000_0000_1000;
        assert_eq!(g.handle(SIGSEGV, SA_SIGINFO), 0);
        assert_eq!(g.fault(kernel, false), 0);
        assert_eq!(g.fault_addresses(), [(kernel, kernel)]);
    });
}

#[test]
fn a_tagged_handler_runs_at_its_untagged_address() {
    run(|g| {
        // The kernel stores the handler as given; the exception return drops its tag.
        let act = g.put(
            &[tag(3, HANDLER), SA_SIGINFO, 0, 0]
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect::<Vec<u8>>(),
        );
        assert_eq!(
            g.syscall(Sysno::rt_sigaction, &[u64::from(SIGSEGV), act, 0, 8]),
            0
        );
        let old = g.alloc(32);
        assert_eq!(
            g.syscall(Sysno::rt_sigaction, &[u64::from(SIGSEGV), 0, old, 8]),
            0
        );
        assert_eq!(g.u64_at(old), tag(3, HANDLER), "kept as given");
        assert_eq!(g.fault(0x1000, false), 0);
        assert_eq!(g.signals(), [SIGSEGV]);
    });
}
