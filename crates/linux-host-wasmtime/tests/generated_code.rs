//! Code a guest generates while it runs, as a JIT compiler's output is: the guest's own stores
//! write it into a page, the page becomes executable, the code runs hot (so the run-time tier
//! translates it), then the guest rewrites it and runs the new code. The engine (with the tier
//! compiled by the host, through `EngineInstance`) must agree with the interpreter on every
//! register and the retired count after every run, translate both versions, and never run the
//! old version's translation: each version adds a different constant, so a stale entry would
//! give another result than the interpreter.
//!
//! `churn` rewrites one page many times and prints what the tier keeps per rewrite (table
//! slots, page states, cached translations, engine memory); `caps` shows that past
//! `max_funcs` or `max_records` new code runs interpreted, still exact.

mod common;

use common::{PAGE, Pair, Tier};
use wasmshim_cpu::{CpuContext, GuestCpu, Perms};
use wasmshim_cpu_remote::config;

/// The guest's copy routine: `x4` words from `x2` to `x3`, then a system call.
const WRITER: u64 = 0xa0_0000;
/// Where the guest's "compiler" leaves the code (a data page).
const SRC: u64 = 0xa1_0000;
/// The page the guest generates code into.
const GEN: u64 = 0xa2_0000;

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

/// Version `k` of the generated code (a whole number of words): `mov x1, #50; add x0, x0, #k;
/// subs x1, x1, #1; b.ne .-8; svc #0; nop`, so `x0` grows by `50 * k`.
fn generated(k: u32) -> Vec<u8> {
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

/// The engine and the interpreter with the copy routine, the source page and the generated
/// page (with `perms`).
fn machine(perms: Perms) -> Pair {
    let mut p = Pair::new(Tier::Jit);
    p.map(WRITER, Perms::RX, &writer());
    p.map(SRC, Perms::RW, &[0; PAGE]);
    p.map(GEN, perms, &[0; PAGE]);
    p
}

/// The guest writes version `k` into the generated page with its own stores.
fn emit(p: &mut Pair, k: u32) {
    let code = generated(k);
    p.poke(SRC, &code);
    p.set_x(2, SRC);
    p.set_x(3, GEN);
    p.set_x(4, (code.len() / 8) as u64);
    p.syscall(WRITER);
    p.same_page(GEN);
}

/// Runs version `k` (both must agree, and `x0` must be `50 * k`); returns the instructions it
/// retired in translated code.
fn call(p: &mut Pair, k: u32) -> u64 {
    p.set_x(0, 0);
    let translated = p.translated_insns(|p| p.syscall(GEN));
    let CpuContext::A64(ctx) = p.icpu.context();
    assert_eq!(ctx.x[0], 50 * u64::from(k), "version {k} ran");
    translated
}

/// One rewrite of a write-xor-execute page to version `k`, run twice; returns the translated
/// instructions of the second run.
fn rewrite(p: &mut Pair, k: u32) -> u64 {
    p.protect(GEN, Perms::RW);
    emit(p, k);
    p.protect(GEN, Perms::RX);
    call(p, k);
    call(p, k)
}

/// Compiles so far (`TIER_STATS` word 1).
fn compiled(p: &Pair) -> u64 {
    p.tier()[1]
}

#[test]
fn code_rewritten_between_write_and_execute_runs_translated_in_each_version() {
    let mut p = machine(Perms::RW);
    emit(&mut p, 1);
    p.protect(GEN, Perms::RX);
    call(&mut p, 1);
    assert!(call(&mut p, 1) > 0, "version 1 runs translated");
    let before = compiled(&p);
    let states = p.tier()[7];

    // The JIT's next version: writable, rewritten, executable again.
    p.protect(GEN, Perms::RW);
    emit(&mut p, 2);
    p.protect(GEN, Perms::RX);
    assert!(call(&mut p, 2) > 0, "version 2 runs translated");
    assert!(compiled(&p) > before, "version 2 was translated anew");
    assert!(p.tier()[7] > states, "a page state per version");
    // And back to the first version's bytes: from the translation cache, or anew; either way
    // the result is version 1's.
    p.protect(GEN, Perms::RW);
    emit(&mut p, 1);
    p.protect(GEN, Perms::RX);
    assert!(call(&mut p, 1) > 0);
}

#[test]
fn code_rewritten_in_a_writable_executable_page_never_runs_stale() {
    let mut p = machine(Perms::RWX);
    for k in [1, 2, 3, 2] {
        emit(&mut p, k);
        call(&mut p, k);
        assert!(call(&mut p, k) > 0, "version {k} runs translated");
    }
}

#[test]
fn churn() {
    const N: u32 = 300;
    let mut p = machine(Perms::RW);
    // Warm up: the copy routine translated, one version of the page.
    rewrite(&mut p, 1);
    let (t0, f0) = (p.tier(), p.footprint());
    for k in 2..=N {
        assert!(rewrite(&mut p, k) > 0, "version {k} runs translated");
    }
    let (t1, f1) = (p.tier(), p.footprint());
    let n = u64::from(N - 1);
    let per = |i: usize| (t1[i] - t0[i]) as f64 / n as f64;
    println!("churn: {n} rewrites of one code page, each run hot");
    println!("  compiles per rewrite        {:.2}", per(1));
    println!(
        "  table slots per rewrite     {:.2}",
        (f1.0 - f0.0) as f64 / n as f64
    );
    println!("  wasm bytes per rewrite      {:.0}", per(6));
    println!("  page states per rewrite     {:.2}", per(7));
    println!("  cached translations/rewrite {:.2}", per(8));
    println!("  entries per rewrite         {:.2}", per(9));
    println!(
        "  engine memory: {} -> {} bytes ({:.0} per rewrite)",
        f0.1,
        f1.1,
        (f1.1 - f0.1) as f64 / n as f64
    );
    println!("  totals: {t1:?}, table {} slots", f1.0);
    // Nothing is reclaimed: every rewrite keeps its state, translation and slots.
    assert!(t1[7] - t0[7] >= n);
    assert!(t1[8] - t0[8] >= n);
    assert!(f1.0 - f0.0 >= n);
}

#[test]
fn caps() {
    for (key, room) in [(config::MAX_FUNCS, 0), (config::MAX_RECORDS, 1)] {
        let mut p = machine(Perms::RW);
        rewrite(&mut p, 1);
        // The cap: what the tier holds now (functions, or records with room for one more
        // than a plan needs, which no plan fits).
        let t = p.tier();
        let now = if key == config::MAX_FUNCS {
            t[5]
        } else {
            t[7] + t[8] + room
        };
        p.configure(key, now);
        let compiles = compiled(&p);
        for k in 2..6 {
            assert_eq!(
                rewrite(&mut p, k),
                0,
                "version {k} runs interpreted (key {key})"
            );
        }
        assert_eq!(
            compiled(&p),
            compiles,
            "nothing compiled past the cap (key {key})"
        );
        assert!(p.tier()[4] > 0, "refused (key {key})");
    }
}
