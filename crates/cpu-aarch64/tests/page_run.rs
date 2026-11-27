//! `Cpu::run_page` against `Cpu::run_raw`: a sequence of page runs retires exactly the
//! instructions one run of the interpreter does, with the same registers, events and memory,
//! whatever the budget and the page boundaries; and it stops where its contract says (a page
//! change, a branch to a marked entry).

use wasmshim_aarch64::Cpu;
use wasmshim_cpu::{CpuContext, Event, GuestCpu, GuestMemory, PAGE_SIZE, PagedMemory, Perms};

const A: u64 = 0x1_0000;
const B: u64 = 0x1_1000;
const DATA: u64 = 0x2_0000;

const ADD_X0_1: u32 = 0x9100_0400;
const SUBS_X2_1: u32 = 0xf100_0442;
const SVC: u32 = 0xd400_0001;
/// `str x0, [x3], #8`.
const STR_POST: u32 = 0xf800_8460;

fn b(from: u64, to: u64) -> u32 {
    0x1400_0000 | (((to as i64 - from as i64) / 4) as u32 & 0x03ff_ffff)
}

fn bl(from: u64, to: u64) -> u32 {
    0x9400_0000 | (((to as i64 - from as i64) / 4) as u32 & 0x03ff_ffff)
}

/// Page A: a loop that counts `x2` down, calls page B each round and stores at `x3`; then a
/// system call. Page B: two adds and a return.
fn machine() -> (Cpu, PagedMemory) {
    let mut mem = PagedMemory::new();
    mem.map(A, 2 * PAGE_SIZE, Perms::RX).unwrap();
    mem.map(DATA, PAGE_SIZE, Perms::RW).unwrap();
    let a = [
        ADD_X0_1,
        bl(A + 4, B),
        STR_POST,
        SUBS_X2_1,
        0x54ff_ff81, // b.ne A
        SVC,
    ];
    let bb = [ADD_X0_1, ADD_X0_1, 0xd65f_03c0]; // ret
    let words = |w: &[u32]| -> Vec<u8> { w.iter().flat_map(|w| w.to_le_bytes()).collect() };
    mem.poke(A, &words(&a)).unwrap();
    mem.poke(B, &words(&bb)).unwrap();
    let mut cpu = Cpu::new();
    cpu.set_pc(A);
    cpu.set_x(2, 100);
    cpu.set_x(3, DATA);
    (cpu, mem)
}

/// Page runs until an event or `budget` instructions; returns the event and the number of
/// calls.
fn by_pages(
    cpu: &mut Cpu,
    mem: &mut PagedMemory,
    budget: u64,
    entries: &[u64; 16],
) -> (Event, u64) {
    let mut left = budget;
    let mut calls = 0;
    loop {
        if left == 0 {
            return (Event::Yield, calls);
        }
        let before = cpu.retired();
        calls += 1;
        let ev = if *entries == [0; 16] {
            cpu.run_page_plain(mem, left)
        } else {
            cpu.run_page(mem, left, entries)
        };
        left -= cpu.retired() - before;
        if let Some(ev) = ev {
            return (ev, calls);
        }
    }
}

fn same(a: &Cpu, b: &Cpu, am: &PagedMemory, bm: &PagedMemory) {
    let (CpuContext::A64(x), CpuContext::A64(y)) = (a.context(), b.context());
    assert_eq!(x, y);
    assert_eq!(a.retired(), b.retired());
    let (mut p, mut q) = (vec![0; PAGE_SIZE as usize], vec![0; PAGE_SIZE as usize]);
    am.read(DATA, &mut p).unwrap();
    bm.read(DATA, &mut q).unwrap();
    assert_eq!(p, q);
}

#[test]
fn page_runs_retire_what_the_interpreter_does_for_any_budget() {
    for budget in [1, 2, 3, 5, 8, 13, 100, 599, 600, 601, 899, 900, 901, 10_000] {
        for entries in [[0; 16], {
            // An entry at the loop head.
            let mut e = [0; 16];
            e[0] = 1;
            e
        }] {
            let (mut c1, mut m1) = machine();
            let (mut c2, mut m2) = machine();
            let want = c1.run_raw(&mut m1, budget);
            let (got, _) = by_pages(&mut c2, &mut m2, budget, &entries);
            assert_eq!(got, want, "budget {budget}");
            same(&c1, &c2, &m1, &m2);
        }
    }
}

#[test]
fn a_page_run_stops_at_a_page_change_and_at_a_marked_entry() {
    // Each round leaves page A for B and comes back: two runs per round at least.
    let (mut c, mut m) = machine();
    let (ev, calls) = by_pages(&mut c, &mut m, 10_000, &[0; 16]);
    assert!(matches!(ev, Event::Syscall(_)));
    // 100 rounds: A to B, B back to A (a return lands mid-page, after the call), plus the end.
    assert_eq!(calls, 201);
    // Marking the loop head stops each round's branch back there too.
    let (mut c, mut m) = machine();
    let mut entries = [0; 16];
    entries[0] = 1;
    let (_, marked) = by_pages(&mut c, &mut m, 10_000, &entries);
    assert_eq!(marked, 300);
    // A branch to an unmarked instruction of the same page does not stop it.
    let mut c = Cpu::new();
    let mut m = PagedMemory::new();
    m.map(A, PAGE_SIZE, Perms::RX).unwrap();
    let words: Vec<u8> = [ADD_X0_1, b(A + 4, A + 8), SUBS_X2_1, 0x54ff_ffa1, SVC]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    m.poke(A, &words).unwrap();
    c.set_pc(A);
    c.set_x(2, 10);
    let (ev, calls) = by_pages(&mut c, &mut m, 10_000, &[0; 16]);
    assert!(matches!(ev, Event::Syscall(_)));
    assert_eq!(calls, 1);
}

/// Counting page runs count each block start the way one interpreter call per block would see
/// them, stop at the first block start past `stop_at` (before counting it), and retire what
/// one run of the interpreter does.
#[test]
fn counting_page_runs_count_block_starts_and_stop_where_asked() {
    // Block by block: every start (the pc each `run_block` begins at), counted per page.
    let (mut c1, mut m1) = machine();
    let mut want = [[0u16; 1024]; 2];
    loop {
        let pc = c1.pc();
        want[usize::from(pc >= B)][((pc >> 2) & 1023) as usize] += 1;
        if c1.run_block(&mut m1, 10_000).is_some() {
            break;
        }
    }
    // Counting page runs (no stop): the same counts, the same end.
    let (mut c2, mut m2) = machine();
    let mut got = [[0u16; 1024]; 2];
    loop {
        let page = usize::from(c2.pc() >= B);
        if c2
            .run_page_counting(&mut m2, 10_000, None, &mut got[page], u64::MAX)
            .is_some()
        {
            break;
        }
    }
    assert_eq!(got, want);
    same(&c1, &c2, &m1, &m2);
    // Stops: a run stops at the first block start after `stop_at` instructions, or sooner
    // where a page run stops anyway (the call leaves A, the return leaves B).
    let (mut c, mut m) = machine();
    let mut counts = [0u16; 1024];
    assert_eq!(
        c.run_page_counting(&mut m, 10_000, None, &mut counts, 1),
        None
    );
    assert_eq!(c.pc(), B, "the call left the page");
    let mut b = [0u16; 1024];
    assert_eq!(c.run_page_counting(&mut m, 10_000, None, &mut b, 1), None);
    assert_eq!(c.pc(), A + 8, "the return left B");
    assert_eq!(
        c.run_page_counting(&mut m, 10_000, None, &mut counts, 2),
        None
    );
    assert_eq!(
        c.pc(),
        A,
        "stopped at the loop head, the first block start after 2"
    );
    assert_eq!(
        counts[0], 1,
        "counted once: at the first run's start, not where it stopped"
    );
    assert_eq!(counts[2], 1);
}
