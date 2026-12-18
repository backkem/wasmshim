//! What the guest is told of its memory: `/proc/meminfo`, `/proc/zoneinfo` and `sysinfo` state
//! the machine's memory and what holds it, counted once however many processes share a page;
//! `/proc/pressure/memory` stalls as free memory nears the watermarks, and a trigger on it fires
//! once a window while it does.
//!
//! One test: the counts are the process's, so no other machine may run beside it.

mod support;

use support::*;
use wasmshim_linux::Config;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::map::{MAP_ANONYMOUS, MAP_PRIVATE};
use wasmshim_linux_abi::consts::open::{O_NONBLOCK, O_RDONLY, O_RDWR};
use wasmshim_linux_abi::consts::prot::{PROT_READ, PROT_WRITE};

const MIB: u64 = 1 << 20;
const POLLPRI: u16 = 0x2;

/// A field of `/proc/meminfo`, in KiB.
fn meminfo(g: &mut Guest, field: &str) -> u64 {
    let fd = g.open("/proc/meminfo", O_RDONLY);
    assert!(fd >= 0, "{fd}");
    let text = String::from_utf8(g.read_vec(fd, 8192)).unwrap();
    g.close(fd);
    let line = text
        .lines()
        .find(|l| l.starts_with(&format!("{field}:")))
        .unwrap_or_else(|| panic!("no {field} in {text}"));
    assert!(line.ends_with(" kB"), "{line}");
    line[field.len() + 1..line.len() - 3]
        .trim()
        .parse()
        .unwrap()
}

/// `ppoll` of `fd` for `events`, not waiting: the events returned.
fn poll_now(g: &mut Guest, fd: i64, events: u16) -> u16 {
    let mut e = [0u8; 8];
    e[..4].copy_from_slice(&(fd as i32).to_le_bytes());
    e[4..6].copy_from_slice(&events.to_le_bytes());
    let p = g.put(&e);
    let tmo = g.put(&[0u8; 16]);
    assert!(g.syscall(Sysno::ppoll, &[p, 1, tmo, 0, 8]) >= 0);
    let back = g.bytes(p, 8);
    u16::from_le_bytes([back[6], back[7]])
}

/// Enough syscalls that the kernel measures what is free again.
fn settle(g: &mut Guest) {
    for _ in 0..128 {
        g.syscall(Sysno::getpid, &[]);
    }
}

/// Maps `len` bytes and writes a byte to each page.
fn touch(g: &mut Guest, len: u64) -> u64 {
    let p = g.mmap(
        0,
        len,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    assert!(p > 0, "{p}");
    let p = p as u64;
    for page in 0..len / 4096 {
        g.write_mem(p + page * 4096, &[1]);
    }
    p
}

#[test]
fn the_guest_is_told_its_memory_and_feels_it_run_short() {
    let machine = Machine {
        config: Config {
            memory: 64 * MIB,
            ns_per_insn: 0,
            ..Config::default()
        },
        ..Machine::default()
    };
    machine.run(|g| {
        assert_eq!(meminfo(g, "MemTotal"), 64 * 1024);
        let free = meminfo(g, "MemFree");
        assert!(meminfo(g, "MemAvailable").abs_diff(free) <= 16);
        assert!(free < 64 * 1024 && free > 32 * 1024, "{free}");
        let info = g.alloc(112);
        assert_eq!(g.syscall(Sysno::sysinfo, &[info]), 0);
        assert_eq!(g.u64_at(info + 32), 64 * MIB, "totalram");
        // The pages the calls between write to aside.
        let freeram = g.u64_at(info + 40);
        assert!(
            (free * 1024).abs_diff(freeram) <= 4 * 4096,
            "freeram {freeram}"
        );

        // 8 MiB written: 8 MiB less free, and a page table for them.
        let p = touch(g, 8 * MIB);
        let after = meminfo(g, "MemFree");
        assert!(
            (8 * 1024..8 * 1024 + 128).contains(&(free - after)),
            "{free} -> {after}"
        );
        // A child shares them all until it writes; its copy of one page is one page more (its
        // reads of meminfo copy the pages they write to, the first time).
        let anon = meminfo(g, "AnonPages");
        let child = g.fork(move |c| {
            let shared = meminfo(c, "AnonPages");
            meminfo(c, "AnonPages");
            let before = meminfo(c, "AnonPages");
            c.write_mem(p, &[2]);
            let one = meminfo(c, "AnonPages");
            // Not 8 MiB more: a few pages the child writes to at most.
            let ok = shared < anon + 64 && (4..=12).contains(&(one - before));
            c.exit(if ok { 0 } else { 1 });
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
        assert_eq!(g.syscall(Sysno::munmap, &[p, 8 * MIB]), 0);
        assert!(meminfo(g, "MemFree").abs_diff(free) < 128);

        // The zone's watermarks, Linux's for 64 MiB: min_free_kbytes 1024.
        let fd = g.open("/proc/zoneinfo", O_RDONLY);
        let zone = String::from_utf8(g.read_vec(fd, 8192)).unwrap();
        g.close(fd);
        assert!(zone.starts_with("Node 0, zone   Normal\n"), "{zone}");
        for line in [
            "        min      256\n",
            "        low      320\n",
            "        high     384\n",
        ] {
            assert!(zone.contains(line), "{line:?} in {zone}");
        }

        // No stall yet; a trigger waits.
        let fd = g.open("/proc/pressure/memory", O_RDWR | O_NONBLOCK);
        let line = b"some 150000 1000000\0";
        assert_eq!(g.write_all(fd, line), line.len() as i64);
        settle(g);
        assert_eq!(poll_now(g, fd, POLLPRI), 0);
        // Down to 4 MiB free: some task stalls about half the time.
        let free = meminfo(g, "MemFree");
        touch(g, (free - 4 * 1024) * 1024);
        settle(g);
        assert_eq!(poll_now(g, fd, POLLPRI), POLLPRI);
        // Once a window.
        assert_eq!(poll_now(g, fd, POLLPRI), 0);
        assert_eq!(g.nanosleep(1_000_000_000), 0);
        assert_eq!(poll_now(g, fd, POLLPRI), POLLPRI);
        g.lseek(fd, 0, 0);
        let text = String::from_utf8(g.read_vec(fd, 4096)).unwrap();
        let total: u64 = text
            .lines()
            .next()
            .and_then(|l| l.rsplit("total=").next())
            .and_then(|t| t.parse().ok())
            .unwrap_or_else(|| panic!("{text}"));
        // About half of the second slept, in microseconds.
        assert!((300_000..700_000).contains(&total), "{text}");
        g.close(fd);
    });
}
