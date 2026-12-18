//! Code a JIT appends to a page that already runs, as a graphics driver's shader compiler does:
//! routines are written into a private anonymous mapping one after another, the page made
//! writable for each and executable again (write xor execute), and the routines already there
//! keep running hot between appends. Every run is exact against the interpreter; the tests
//! print what share of the instructions ran translated, and what the tier did, under the
//! harness's block trigger and under the default policy, with each routine on the page of the
//! routines before it and with each on a page of its own.

mod common;

use common::{PAGE, Pair, Tier};
use wasmshim_cpu::{CpuContext, GuestCpu, Perms};
use wasmshim_cpu_remote::config;

/// The guest's copy routine: `x4` words from `x2` to `x3`, then a system call.
const WRITER: u64 = 0xa0_0000;
/// Where the guest's "compiler" leaves the code (a data page).
const SRC: u64 = 0xa1_0000;
/// The mapping the routines are written into.
const JIT: u64 = 0xb0_0000;
/// Bytes between routines on one page.
const STRIDE: u64 = 0x40;

/// `TIER_STATS` words.
const COMPILED: usize = 1;
const CACHE_HITS: usize = 2;
const INSNS: usize = 14;
/// `CAUSES` word: regions dropped.
const DROPPED: usize = 7;

fn words(w: &[u32]) -> Vec<u8> {
    w.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn page(code: &[u8]) -> Vec<u8> {
    let mut p = code.to_vec();
    p.resize(PAGE, 0);
    p
}

/// `ldr x5, [x2], #8; str x5, [x3], #8; subs x4, x4, #1; b.ne .-12; svc #0`.
fn writer() -> Vec<u8> {
    page(&words(&[
        0xf840_8445,
        0xf800_8465,
        0xf100_0484,
        0x54ff_ffa1,
        0xd400_0001,
    ]))
}

/// Routine `k`: `mov x1, #50; add x0, x0, #k; subs x1, x1, #1; b.ne .-8; svc #0; nop`, so
/// `x0` grows by `50 * k` in 152 instructions.
fn routine(k: u32) -> Vec<u8> {
    assert!((1..4096).contains(&k));
    words(&[
        0xd280_0641,
        0x9100_0000 | k << 10,
        0xf100_0421,
        0x54ff_ffc1,
        0xd400_0001,
        0xd503_201f,
    ])
}

const INSNS_PER_RUN: u64 = 152;

fn x0(p: &Pair) -> u64 {
    let CpuContext::A64(ctx) = p.icpu.context();
    ctx.x[0]
}

/// Where routine `k` goes: after the routines before it on one page, or on a page of its own.
fn at(k: u32, own_pages: bool) -> u64 {
    if own_pages {
        JIT + u64::from(k) * PAGE as u64
    } else {
        JIT + u64::from(k) * STRIDE
    }
}

struct Outcome {
    translated: u64,
    retired: u64,
    compiled: u64,
    cache_hits: u64,
    insns_translated: u64,
    dropped: u64,
}

/// Appends `n` routines, each followed by `runs` runs of every routine so far; every run exact.
fn append(p: &mut Pair, n: u32, runs: u32, own_pages: bool) -> Outcome {
    p.map(WRITER, Perms::RX, &writer());
    p.map(SRC, Perms::RW, &[0; PAGE]);
    let pages = if own_pages { n + 1 } else { 1 };
    for i in 0..pages {
        p.map(JIT + u64::from(i) * PAGE as u64, Perms::RW, &[0; PAGE]);
    }
    let (t0, c0) = (p.tier(), p.causes());
    let (mut translated, mut retired) = (0, 0);
    for k in 1..=n {
        let to = at(k, own_pages);
        let page = to & !(PAGE as u64 - 1);
        p.protect(page, Perms::RW);
        let code = routine(k);
        p.poke(SRC, &code);
        p.set_x(2, SRC);
        p.set_x(3, to);
        p.set_x(4, (code.len() / 8) as u64);
        p.syscall(WRITER);
        p.protect(page, Perms::RX);
        for _ in 0..runs {
            for j in 1..=k {
                p.set_x(0, 0);
                translated += p.translated_insns(|p| p.syscall(at(j, own_pages)));
                assert_eq!(x0(p), 50 * u64::from(j), "routine {j} ran");
                retired += INSNS_PER_RUN;
            }
        }
    }
    let (t1, c1) = (p.tier(), p.causes());
    Outcome {
        translated,
        retired,
        compiled: t1[COMPILED] - t0[COMPILED],
        cache_hits: t1[CACHE_HITS] - t0[CACHE_HITS],
        insns_translated: t1[INSNS] - t0[INSNS],
        dropped: c1[DROPPED] - c0[DROPPED],
    }
}

fn default_policy(p: &mut Pair) {
    for (k, v) in [
        (config::THRESHOLD, 0),
        (config::PAGE_INSNS, 16_000),
        (config::RENT, 1000),
        (config::RENT_BASE, 64),
        (config::WARM, 64),
        (config::INCREMENTAL, 1),
        (config::PROBE, 1),
        (config::BUDGET, 0),
    ] {
        p.configure(k, v);
    }
}

fn report(label: &str, o: &Outcome) {
    println!(
        "appended, {label}: {:.1} % run translated ({} of {}), {} compiles, {} cache hits, {} \
         instructions translated, {} regions dropped",
        100.0 * o.translated as f64 / o.retired as f64,
        o.translated,
        o.retired,
        o.compiled,
        o.cache_hits,
        o.insns_translated,
        o.dropped
    );
}

/// Routines appended next to hot ones, each version run exactly; prints the cost.
#[test]
fn appended_routines_run_exactly() {
    const N: u32 = 24;
    for runs in [20u32, 400] {
        for (policy, default) in [("block trigger", false), ("default policy", true)] {
            for (layout, own) in [("one page", false), ("a page each", true)] {
                let mut p = Pair::new(Tier::Jit);
                if default {
                    default_policy(&mut p);
                }
                let o = append(&mut p, N, runs, own);
                report(&format!("{runs} runs per append, {policy}, {layout}"), &o);
            }
        }
    }
}
