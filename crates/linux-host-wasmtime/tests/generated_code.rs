//! Code a guest generates while it runs, as a JIT compiler's output is: the guest's own stores
//! write it into a page, the page becomes executable, the code runs hot (so the run-time tier
//! translates it), then the guest rewrites it and runs the new code. The engine (with the tier
//! compiled by the host, through `EngineInstance`) must agree with the interpreter on every
//! register and the retired count after every run, translate every version, and never run an
//! old version's translation: each version adds a different constant, so a stale entry would
//! give another result than the interpreter.
//!
//! Reclaiming: the tier evicts idle translations (least recently installed first) and gives
//! their functions back; the host nulls their slots and hands them out again
//! ([`Releases::Reuse`]), or never does ([`Releases::Poison`]: a call through a released slot
//! traps). The tests chain from one page into a rewritten one whose old slots went to another
//! module, do the same across a fork, resume a thread parked inside code that was rewritten and
//! evicted under it, and churn one page past the caps with every version translated and the
//! table and memory bounded. `churn` and `churn_policies` print what each costs.

mod common;

use common::{PAGE, Pair, Tier};
use wasmshim_cpu::{CpuContext, GuestCpu, Perms};
use wasmshim_cpu_remote::config;
use wasmshim_wasmtime::Releases;

/// The guest's copy routine: `x4` words from `x2` to `x3`, then a system call.
const WRITER: u64 = 0xa0_0000;
/// Where the guest's "compiler" leaves the code (a data page).
const SRC: u64 = 0xa1_0000;
/// The page the guest generates code into.
const GEN: u64 = 0xa2_0000;
/// A page of code that branches into [`GEN`] (translated code chains from it into the other
/// page through the chain table).
const CALLER: u64 = 0xb0_0000;
/// Unrelated code, one page each: modules that take released slots.
const OTHER: u64 = 0xc0_0000;

/// `TIER_STATS` words.
const COMPILED: usize = 1;
const REFUSED: usize = 4;
const PAGES: usize = 7;
const TRANSLATIONS: usize = 8;
const EVICTED: usize = 10;
const RELEASE_ERRORS: usize = 11;
const LIVE_FUNCS: usize = 12;

fn words(w: &[u32]) -> Vec<u8> {
    w.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn page(code: &[u8]) -> Vec<u8> {
    let mut p = code.to_vec();
    p.resize(PAGE, 0);
    p
}

/// `b to` at `from`.
fn branch(from: u64, to: u64) -> u32 {
    let off = (to as i64 - from as i64) / 4;
    0x1400_0000 | (off as u32 & 0x03ff_ffff)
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

/// `add x0, x0, #k` (`k` below 4096).
fn add_x0(k: u32) -> u32 {
    assert!((1..4096).contains(&k));
    0x9100_0000 | k << 10
}

/// Version `k` of the generated code (a whole number of words): `mov x1, #50; add x0, x0, #k;
/// subs x1, x1, #1; b.ne .-8; svc #0; nop`, so `x0` grows by `50 * k`.
fn generated(k: u32) -> Vec<u8> {
    words(&[
        0xd280_0641,
        add_x0(k),
        0xf100_0421,
        0x54ff_ffc1,
        0xd400_0001,
        0xd503_201f,
    ])
}

/// Code with a system call in the middle: `add x0, x0, #k; svc #0; add x0, x0, #k; svc #0`.
fn two_steps(k: u32) -> Vec<u8> {
    words(&[add_x0(k), 0xd400_0001, add_x0(k), 0xd400_0001])
}

/// The engine and the interpreter with the copy routine, the source page, the generated page
/// (with `perms`) and a page that branches into it.
fn machine(perms: Perms) -> Pair {
    let mut p = Pair::new(Tier::Jit);
    p.map(WRITER, Perms::RX, &writer());
    p.map(SRC, Perms::RW, &[0; PAGE]);
    p.map(GEN, perms, &[0; PAGE]);
    p.map(
        CALLER,
        Perms::RX,
        &page(&words(&[add_x0(1), branch(CALLER + 4, GEN)])),
    );
    p
}

/// The guest writes `code` into the generated page with its own stores.
fn emit_code(p: &mut Pair, code: &[u8]) {
    p.poke(SRC, code);
    p.set_x(2, SRC);
    p.set_x(3, GEN);
    p.set_x(4, (code.len() / 8) as u64);
    p.syscall(WRITER);
    p.same_page(GEN);
}

fn emit(p: &mut Pair, k: u32) {
    emit_code(p, &generated(k));
}

fn x0(p: &Pair) -> u64 {
    let CpuContext::A64(ctx) = p.icpu.context();
    ctx.x[0]
}

/// Runs from `pc` with `x0 = 0`; both must agree and `x0` must be `want`. Returns the
/// instructions retired in translated code.
fn call_at(p: &mut Pair, pc: u64, want: u64) -> u64 {
    p.set_x(0, 0);
    let translated = p.translated_insns(|p| p.syscall(pc));
    assert_eq!(x0(p), want, "the code at {pc:#x} ran");
    translated
}

/// Runs version `k`; returns the instructions it retired in translated code.
fn call(p: &mut Pair, k: u32) -> u64 {
    call_at(p, GEN, 50 * u64::from(k))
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

/// Unrelated code `n` (its own page, mapped executable), run hot; returns its translated
/// instructions.
fn other(p: &mut Pair, n: u32) -> u64 {
    let at = OTHER + u64::from(n) * 0x1000;
    p.map(at, Perms::RX, &page(&generated(1000 + n)));
    call_at(p, at, 50 * u64::from(1000 + n));
    call_at(p, at, 50 * u64::from(1000 + n))
}

#[test]
fn code_rewritten_between_write_and_execute_runs_translated_in_each_version() {
    let mut p = machine(Perms::RW);
    emit(&mut p, 1);
    p.protect(GEN, Perms::RX);
    call(&mut p, 1);
    assert!(call(&mut p, 1) > 0, "version 1 runs translated");
    let before = p.tier()[COMPILED];
    // The JIT's next version: writable, rewritten, executable again.
    p.protect(GEN, Perms::RW);
    emit(&mut p, 2);
    p.protect(GEN, Perms::RX);
    assert!(call(&mut p, 2) > 0, "version 2 runs translated");
    assert!(p.tier()[COMPILED] > before, "version 2 was translated anew");
    assert_eq!(
        p.tier()[PAGES],
        2,
        "one page state per page: version 1's went"
    );
    // And back to the first version's bytes: from the translation cache.
    p.protect(GEN, Perms::RW);
    emit(&mut p, 1);
    p.protect(GEN, Perms::RX);
    assert!(call(&mut p, 1) > 0);
}

/// A JIT that frees its code memory and maps it again for new code: the page is unmapped, mapped
/// afresh at the same address, written and made executable. The new code runs translated anew,
/// and a caller chained into the old code reaches the new.
#[test]
fn code_unmapped_and_mapped_again_at_its_address_runs_the_new_version() {
    let mut p = machine(Perms::RW);
    emit(&mut p, 1);
    p.protect(GEN, Perms::RX);
    for _ in 0..3 {
        assert!(
            call_at(&mut p, CALLER, 1 + 50) > 0,
            "version 1 chained into"
        );
    }
    let before = p.tier()[COMPILED];
    for k in [2, 3] {
        p.unmap(GEN);
        p.map(GEN, Perms::RW, &[0; PAGE]);
        emit(&mut p, k);
        p.protect(GEN, Perms::RX);
        call(&mut p, k);
        assert!(call(&mut p, k) > 0, "version {k} runs translated");
        for _ in 0..3 {
            assert!(call_at(&mut p, CALLER, 1 + u64::from(k) * 50) > 0, "{k}");
        }
    }
    assert!(
        p.tier()[COMPILED] > before,
        "the new versions were translated anew"
    );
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

/// A page that chains into a rewritten one, the old translation evicted and its slots handed
/// to an unrelated module (or nulled, never handed out: then any call through them traps).
#[test]
fn a_chain_into_rewritten_code_never_reaches_released_slots() {
    for mode in [Releases::Reuse, Releases::Poison] {
        let mut p = machine(Perms::RW);
        p.releases(mode);
        emit(&mut p, 1);
        p.protect(GEN, Perms::RX);
        // The caller tail-calls into the generated page through the chain table.
        for _ in 0..3 {
            assert!(call_at(&mut p, CALLER, 1 + 50) > 0);
        }
        // Tight room: rewriting the page and then other code must evict the old translation.
        let live = p.tier()[LIVE_FUNCS];
        p.configure(config::MAX_FUNCS, live + 2);
        p.protect(GEN, Perms::RW);
        emit(&mut p, 2);
        p.protect(GEN, Perms::RX);
        call(&mut p, 2);
        for n in 0..3 {
            other(&mut p, n);
        }
        let (host, _) = p.host();
        assert!(
            host.released > 0,
            "{mode:?}: the old translation was released"
        );
        if mode == Releases::Reuse {
            assert!(host.reused > 0, "its slots went to another module");
        }
        // The caller again: it reaches version 2, never a released slot.
        for _ in 0..3 {
            assert!(call_at(&mut p, CALLER, 1 + 2 * 50) > 0, "{mode:?}");
        }
        assert_eq!(p.tier()[RELEASE_ERRORS], 0);
        assert_eq!(p.host().0.bad_releases, 0);
    }
}

/// The same across a fork: a translation the child still uses is never released while it
/// does, and goes once the child is gone.
#[test]
fn a_fork_keeps_what_its_child_uses() {
    for mode in [Releases::Reuse, Releases::Poison] {
        let mut p = machine(Perms::RW);
        p.releases(mode);
        emit(&mut p, 1);
        p.protect(GEN, Perms::RX);
        call_at(&mut p, CALLER, 51);
        // The child (current) runs version 1 too: it installs the cached translation.
        p.fork();
        assert!(call_at(&mut p, CALLER, 51) > 0);
        // The parent rewrites its copy of the page and fills the table.
        p.swap_parent();
        let live = p.tier()[LIVE_FUNCS];
        p.configure(config::MAX_FUNCS, live + 2);
        p.protect(GEN, Perms::RW);
        emit(&mut p, 2);
        p.protect(GEN, Perms::RX);
        call(&mut p, 2);
        for n in 0..3 {
            other(&mut p, n);
        }
        // The child's version 1 is in use: still translated, still exact.
        p.swap_parent();
        assert!(
            call_at(&mut p, CALLER, 51) > 0,
            "{mode:?}: the child's code stays"
        );
        // The child goes; its translation becomes idle and can go.
        p.swap_parent();
        p.drop_parent();
        let released = p.host().0.released;
        for n in 3..6 {
            other(&mut p, n);
        }
        assert!(
            p.host().0.released > released,
            "{mode:?}: released once unused"
        );
        assert!(call_at(&mut p, CALLER, 101) > 0);
        assert_eq!(p.host().0.bad_releases, 0);
    }
}

/// A thread parked in a system call inside generated code; another thread rewrites the code,
/// runs the new version hot and makes the old translation go. The parked thread resumes at its
/// pc in the new code: translated code holds no frame across a stop (it returned to the
/// dispatcher before the system call was reported), so it can only resume through a lookup.
#[test]
fn a_parked_thread_resumes_into_the_new_code() {
    for mode in [Releases::Reuse, Releases::Poison] {
        let mut p = machine(Perms::RW);
        p.releases(mode);
        emit_code(&mut p, &two_steps(3));
        p.protect(GEN, Perms::RX);
        // Thread 0 runs the first step, translated, and parks in its system call.
        p.set_x(0, 0);
        p.syscall(GEN);
        p.set_x(0, 0);
        p.syscall(GEN);
        assert_eq!(x0(&p), 3);
        let parked = p.new_thread();
        // Thread 1 rewrites the page, runs it hot, fills the table.
        p.switch(parked);
        let live = p.tier()[LIVE_FUNCS];
        p.configure(config::MAX_FUNCS, live + 2);
        p.protect(GEN, Perms::RW);
        emit_code(&mut p, &two_steps(5));
        p.protect(GEN, Perms::RX);
        for _ in 0..3 {
            p.set_x(0, 0);
            p.syscall(GEN);
            assert_eq!(x0(&p), 5);
        }
        for n in 0..3 {
            other(&mut p, n);
        }
        assert!(p.host().0.released > 0, "{mode:?}");
        // Thread 0 resumes after its system call: the second step is the new code's.
        p.switch(parked);
        p.resume();
        assert_eq!(x0(&p), 3 + 5, "{mode:?}");
    }
}

/// What the tier keeps per rewrite under the default caps (nothing evicted: idle translations
/// stay cached for reuse).
#[test]
fn churn() {
    const N: u32 = 300;
    let mut p = machine(Perms::RW);
    rewrite(&mut p, 1);
    let (t0, f0) = (p.tier(), p.footprint());
    for k in 2..=N {
        assert!(rewrite(&mut p, k) > 0, "version {k} runs translated");
    }
    let (t1, f1) = (p.tier(), p.footprint());
    let n = f64::from(N - 1);
    let per = |i: usize| (t1[i] - t0[i]) as f64 / n;
    println!(
        "churn: {} rewrites of one code page, each run hot, default caps",
        N - 1
    );
    println!("  compiles per rewrite        {:.2}", per(COMPILED));
    println!(
        "  table slots per rewrite     {:.2}",
        (f1.0 - f0.0) as f64 / n
    );
    println!(
        "  page states                 {} -> {}",
        t0[PAGES], t1[PAGES]
    );
    println!("  cached translations/rewrite {:.2}", per(TRANSLATIONS));
    println!(
        "  engine memory: {} -> {} bytes ({:.0} per rewrite)",
        f0.1,
        f1.1,
        (f1.1 - f0.1) as f64 / n
    );
    println!("  totals: {t1:?}, table {} slots", f1.0);
    assert!(t1[PAGES] <= 4, "one state per live page, not per version");
}

/// The rewrites of [`churn_reclaims`]: `CHURN_REWRITES` in the environment, else 2 000.
fn churn_rewrites() -> u32 {
    std::env::var("CHURN_REWRITES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2000)
}

/// Rewrites one page `n` times under low caps with the host reusing slots: every version runs
/// translated and exact, and the table, the tier's records and the engine's memory stay
/// bounded.
#[test]
fn churn_reclaims() {
    let n = churn_rewrites();
    let mut p = machine(Perms::RW);
    p.configure(config::MAX_FUNCS, 48);
    p.configure(config::MAX_RECORDS, 64);
    let warm = 100.min(n / 2);
    let mut at_warm = None;
    let started = std::time::Instant::now();
    for i in 1..=n {
        // Distinct content for the first 4 000 versions (`add` takes 12 bits).
        let k = (i - 1) % 4000 + 1;
        assert!(rewrite(&mut p, k) > 0, "rewrite {i} runs translated");
        if i == warm {
            at_warm = Some((p.tier(), p.footprint()));
        }
    }
    let (t0, f0) = at_warm.unwrap();
    let (t1, f1) = (p.tier(), p.footprint());
    let (host, _) = p.host();
    println!(
        "churn_reclaims: {n} rewrites, max_funcs 48, max_records 64, host reuses ({:.1} s)",
        started.elapsed().as_secs_f64()
    );
    println!(
        "  after {warm}: table {} slots, engine memory {} bytes, records {}",
        f0.0,
        f0.1,
        t0[PAGES] + t0[TRANSLATIONS]
    );
    println!(
        "  after {n}: table {} slots, engine memory {} bytes, records {}",
        f1.0,
        f1.1,
        t1[PAGES] + t1[TRANSLATIONS]
    );
    println!(
        "  compiles {}, evicted {}, host released {} reused {} live slots {}",
        t1[COMPILED], t1[EVICTED], host.released, host.reused, host.live_slots
    );
    assert!(t1[LIVE_FUNCS] <= 48 && t1[PAGES] + t1[TRANSLATIONS] <= 64);
    assert_eq!(f1.0, f0.0, "the table does not grow");
    assert!(
        f1.1 <= f0.1 + 2 * 65536,
        "the engine's memory stays within two Wasm pages of where it was"
    );
    assert_eq!((t1[RELEASE_ERRORS], host.bad_releases), (0, 0));
}

/// Content cycling over 8 versions: with room for all of them the cache serves the rewrites
/// (least recently installed eviction, what ships); with room for one, each rewrite compiles
/// again (as evicting idle translations at once would).
#[test]
fn churn_policies() {
    const N: u32 = 400;
    for (label, max_funcs) in [("room for all 8", 4096u64), ("room for 1", 14)] {
        let mut p = machine(Perms::RW);
        p.configure(config::MAX_FUNCS, max_funcs);
        rewrite(&mut p, 1);
        let t0 = p.tier();
        for i in 2..=N {
            assert!(rewrite(&mut p, (i - 1) % 8 + 1) > 0);
        }
        let t1 = p.tier();
        let (f, (host, _)) = (p.footprint(), p.host());
        println!(
            "churn_policies, {label}: {:.2} compiles and {:.2} cache hits per rewrite, table {} \
             slots, live slots {}, engine memory {} bytes",
            (t1[COMPILED] - t0[COMPILED]) as f64 / f64::from(N - 1),
            (t1[2] - t0[2]) as f64 / f64::from(N - 1),
            f.0,
            host.live_slots,
            f.1
        );
    }
}

/// The tier's work on rewritten code under candidate trigger policies (`--jit-policy`), for
/// short-lived versions (each run twice, 304 instructions) and long-lived ones (each run 2 000
/// times, 304 000 instructions): every run exact against the interpreter; prints compiles,
/// Wasm bytes and instructions translated per rewrite, and the share run translated.
#[test]
fn churn_under_trigger_policies() {
    const N: u32 = 40;
    // Every setting given, whatever `WASMSHIM_TIER_MECHANICS` set up.
    let all = |threshold, page, rent, base, warm, incremental, probe| {
        vec![
            (config::THRESHOLD, threshold),
            (config::PAGE_INSNS, page),
            (config::RENT, rent),
            (config::RENT_BASE, base),
            (config::WARM, warm),
            (config::INCREMENTAL, incremental),
            (config::PROBE, probe),
            (config::BUDGET, 0),
        ]
    };
    let policies = [
        ("blocks (block 128, warm 2)", all(128, 0, 0, 0, 2, 0, 0)),
        (
            "page 200k, warm 64, no rent",
            all(0, 200_000, 0, 0, 64, 0, 0),
        ),
        (
            "the default (page 16k, rent 1000 + 64, warm 64, incremental, probe)",
            all(0, 16_000, 1000, 64, 64, 1, 1),
        ),
    ];
    for runs in [2u32, 2000] {
        for (label, settings) in &policies {
            let mut p = machine(Perms::RW);
            for &(k, v) in settings.iter() {
                p.configure(k, v);
            }
            let t0 = p.tier();
            let (mut translated, mut retired) = (0, 0);
            for k in 1..=N {
                p.protect(GEN, Perms::RW);
                emit(&mut p, k);
                p.protect(GEN, Perms::RX);
                for _ in 0..runs {
                    translated += call(&mut p, k);
                    retired += 152;
                }
            }
            let t1 = p.tier();
            let per = |i: usize| (t1[i] - t0[i]) as f64 / f64::from(N);
            println!(
                "churn, {runs} runs per version, {label}: {:.2} compiles, {:.0} Wasm bytes, \
                 {:.0} instructions translated per rewrite; {:.1} % run translated",
                per(COMPILED),
                per(6),
                per(14),
                100.0 * translated as f64 / retired as f64
            );
        }
    }
}

/// A host that ignores releases: exact, every version translated, the engine's records
/// bounded; only the host's table grows.
#[test]
fn a_host_that_ignores_releases() {
    let mut p = machine(Perms::RW);
    p.releases(Releases::Ignore);
    p.configure(config::MAX_FUNCS, 48);
    p.configure(config::MAX_RECORDS, 64);
    rewrite(&mut p, 1);
    let table = p.footprint().0;
    for k in 2..=200 {
        assert!(rewrite(&mut p, k) > 0);
    }
    let t = p.tier();
    assert!(t[LIVE_FUNCS] <= 48 && t[PAGES] + t[TRANSLATIONS] <= 64);
    assert!(p.footprint().0 > table, "the host's table only grows");
    assert_eq!(t[RELEASE_ERRORS], 0, "ignoring is not refusing");
}

/// Two identical machines evict the same translations and report the same.
#[test]
fn eviction_is_deterministic() {
    let run = || {
        let mut p = machine(Perms::RW);
        p.configure(config::MAX_FUNCS, 24);
        for k in 1..=60 {
            rewrite(&mut p, k);
            if k % 7 == 0 {
                other(&mut p, k);
            }
        }
        (p.tier(), p.host().1, p.footprint().0)
    };
    let (a, b) = (run(), run());
    assert!(!a.1.is_empty(), "something was released");
    assert_eq!(a, b);
}

/// Past a cap with every translation in use, new code runs interpreted (still exact); once one
/// is idle, it is evicted and new code is translated again.
#[test]
fn caps() {
    for key in [config::MAX_FUNCS, config::MAX_RECORDS] {
        let mut p = machine(Perms::RW);
        emit(&mut p, 1);
        p.protect(GEN, Perms::RX);
        call(&mut p, 1);
        other(&mut p, 0);
        // Room for what is cached now (records: no room for a plan's two). Idle translations
        // (first translations a retranslation superseded) still make room; new code keeps
        // being translated until every cached translation is in use.
        let t = p.tier();
        let now = if key == config::MAX_FUNCS {
            t[LIVE_FUNCS]
        } else {
            t[PAGES] + t[TRANSLATIONS] + 1
        };
        p.configure(key, now);
        let interpreted = (1..40)
            .find(|&n| other(&mut p, n) == 0)
            .expect("new code runs interpreted once everything is in use");
        let refused = p.tier()[REFUSED];
        assert!(refused > 0);
        // The generated page becomes writable (its code may change): its translations are
        // idle and make room.
        p.protect(GEN, Perms::RW);
        let t = other(&mut p, interpreted + 1);
        assert!(t > 0, "translated again (key {key})");
    }
}
