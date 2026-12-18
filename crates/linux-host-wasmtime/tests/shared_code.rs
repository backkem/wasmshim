//! Code in a memory object mapped twice, as a JIT's code cache is: written through a writable
//! view, run through an executable one at another address (in the same address space, or in
//! another that shares the object). The run-time tier translates the executable view's page
//! once it is hot, keyed by its code version; a store through the writable view moves the
//! version of the page it is in and of no other, so the next run never runs the old code, and
//! a store to another page of the object (its data) leaves the code's translation in place. The
//! engine must agree with the interpreter on every register and retired count throughout.

mod common;

use common::{PAGE, Pair, Tier, page_p};
use wasmshim_cpu::{CpuContext, GuestCpu, Perms};

/// The guest's copy routine: `x4` words from `x2` to `x3`, then a system call.
const WRITER: u64 = 0xa0_0000;
/// Where the guest's "compiler" leaves the code (a data page).
const SRC: u64 = 0xa1_0000;
/// The object's code page, writable.
const CODE_W: u64 = 0xa2_0000;
/// The object's code page, executable.
const CODE_X: u64 = 0xa4_0000;
/// The object's data page, writable.
const DATA_W: u64 = 0xa6_0000;

/// `TIER_STATS` words.
const COMPILED: usize = 1;
const CACHE_HITS: usize = 2;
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

/// Version `k` of the code: `mov x1, #50; add x0, x0, #k; subs x1, x1, #1; b.ne .-8; svc #0;
/// nop`, so `x0` grows by `50 * k`.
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

/// The copy routine, the source page, and the object's two pages mapped as a JIT maps its
/// cache: the code page writable at [`CODE_W`] and executable at [`CODE_X`], the data page
/// writable at [`DATA_W`].
fn machine(tier: Tier) -> Pair {
    let mut p = Pair::new(tier);
    p.map(WRITER, Perms::RX, &writer());
    p.map(SRC, Perms::RW, &[0; PAGE]);
    let o = p.object(&[0; 2 * PAGE]);
    p.map_shared_page(CODE_W, Perms::RW, o, 0);
    p.map_shared_page(CODE_X, Perms::RX, o, 0);
    p.map_shared_page(DATA_W, Perms::RW, o, 1);
    p
}

/// The guest copies `bytes` to `to` with its own stores.
fn store(p: &mut Pair, to: u64, bytes: &[u8]) {
    p.poke(SRC, bytes);
    p.set_x(2, SRC);
    p.set_x(3, to);
    p.set_x(4, (bytes.len() / 8) as u64);
    p.syscall(WRITER);
    p.same_page(to & !(PAGE as u64 - 1));
}

fn x0(p: &Pair) -> u64 {
    let CpuContext::A64(ctx) = p.icpu.context();
    ctx.x[0]
}

/// Runs the executable view with `x0 = 0`; both must agree and `x0` must be `50 * k`. Returns
/// the instructions retired in translated code.
fn call(p: &mut Pair, k: u32) -> u64 {
    p.set_x(0, 0);
    let translated = p.translated_insns(|p| p.syscall(CODE_X));
    assert_eq!(x0(p), 50 * u64::from(k), "version {k} ran");
    translated
}

#[test]
fn code_written_through_one_view_runs_translated_through_the_other() {
    let mut p = machine(Tier::Jit);
    for k in [1, 2, 3, 2] {
        store(&mut p, CODE_W, &generated(k));
        call(&mut p, k);
        assert!(call(&mut p, k) > 0, "version {k} runs translated");
    }
}

#[test]
fn a_store_to_the_data_page_keeps_the_code_translated() {
    let mut p = machine(Tier::Jit);
    store(&mut p, CODE_W, &generated(7));
    call(&mut p, 7);
    assert!(call(&mut p, 7) > 0);
    // The same stores once first, so the copy routine is as translated as it gets under either
    // trigger (the page trigger translates its page once it is hot) before anything is counted.
    for n in 0..5u64 {
        store(&mut p, DATA_W, &n.to_le_bytes());
        call(&mut p, 7);
    }
    let (tier, dropped) = (p.tier(), p.causes()[DROPPED]);
    for n in 0..5u64 {
        store(&mut p, DATA_W, &n.to_le_bytes());
        assert!(call(&mut p, 7) > 0, "still translated after data store {n}");
    }
    let after = p.tier();
    assert_eq!(after[COMPILED], tier[COMPILED], "nothing translated again");
    assert_eq!(
        after[CACHE_HITS], tier[CACHE_HITS],
        "nothing installed again"
    );
    assert_eq!(p.causes()[DROPPED], dropped, "no region dropped");
}

#[test]
fn a_store_through_the_writable_view_drops_only_the_code_page() {
    let mut p = machine(Tier::Jit);
    store(&mut p, CODE_W, &generated(4));
    call(&mut p, 4);
    assert!(call(&mut p, 4) > 0);
    let dropped = p.causes()[DROPPED];
    // A store into the code page, past the code: the bytes that run are the same, the page's
    // version moves all the same.
    store(&mut p, CODE_W + 0x800, &[0xff; 8]);
    call(&mut p, 4);
    assert!(
        p.causes()[DROPPED] > dropped,
        "the code page's regions went"
    );
    assert!(call(&mut p, 4) > 0, "and it runs translated again");
}

#[test]
fn another_address_space_sees_each_version() {
    let mut p = machine(Tier::Jit);
    store(&mut p, CODE_W, &generated(1));
    call(&mut p, 1);
    p.fork();
    // The child runs the code hot, the parent writes the next version, the child runs it.
    for k in [2, 3, 4] {
        assert!(
            call(&mut p, k - 1) > 0,
            "the child runs version {} translated",
            k - 1
        );
        p.swap_parent();
        store(&mut p, CODE_W, &generated(k));
        p.swap_parent();
        call(&mut p, k);
    }
}

/// The ahead-of-time tier alone: shared code runs, exactly, whatever it finds.
#[test]
fn the_ahead_of_time_tier_alone_runs_each_version_exactly() {
    let mut p = machine(Tier::Aot);
    for k in [1, 2, 1] {
        store(&mut p, CODE_W, &generated(k));
        call(&mut p, k);
        call(&mut p, k);
    }
}

/// What the executable view becomes in [`the_view_remapped_never_runs_its_old_code`].
#[derive(Clone, Copy, Debug)]
enum Remap {
    Anonymous,
    OtherIndex,
    OtherObject,
    Unmapped,
}

/// The code page made of version 1 before it is mapped executable, then exactly one store (of
/// its first eight bytes, giving version 2) through the writable view, run until translated;
/// then the executable view remapped or unmapped. Its next run runs what is there now (or
/// faults), never the translation of what was: the page's code version never repeats.
fn the_view_remapped_never_runs_its_old_code(remap: Remap) {
    let mut p = Pair::new(Tier::Jit);
    p.map(WRITER, Perms::RX, &writer());
    p.map(SRC, Perms::RW, &[0; PAGE]);
    let mut bytes = page(&generated(1));
    bytes.extend(page(&generated(4)));
    let o = p.object(&bytes);
    p.map_shared_page(CODE_W, Perms::RW, o, 0);
    p.map_shared_page(CODE_X, Perms::RX, o, 0);
    call(&mut p, 1);
    store(&mut p, CODE_W, &generated(2)[..8]);
    call(&mut p, 2);
    assert!(call(&mut p, 2) > 0, "version 2 runs translated");
    match remap {
        Remap::Anonymous => {
            p.map(CODE_X, Perms::RX, &page(&generated(3)));
            call(&mut p, 3);
        }
        Remap::OtherIndex => {
            p.map_shared_page(CODE_X, Perms::RX, o, 1);
            call(&mut p, 4);
        }
        Remap::OtherObject => {
            let other = p.object(&page(&generated(5)));
            p.map_shared_page(CODE_X, Perms::RX, other, 0);
            call(&mut p, 5);
        }
        Remap::Unmapped => {
            p.unmap(CODE_X);
            p.set_x(0, 0);
            let event = p.run(CODE_X);
            assert!(matches!(event, wasmshim_cpu::Event::Fault(_)), "{event:?}");
        }
    }
}

#[test]
fn the_view_remapped_to_anonymous_memory_runs_the_new_code() {
    the_view_remapped_never_runs_its_old_code(Remap::Anonymous);
}

#[test]
fn the_view_remapped_to_another_page_of_the_object_runs_that_page() {
    the_view_remapped_never_runs_its_old_code(Remap::OtherIndex);
}

#[test]
fn the_view_remapped_to_another_object_runs_that_object() {
    the_view_remapped_never_runs_its_old_code(Remap::OtherObject);
}

#[test]
fn the_view_unmapped_faults() {
    the_view_remapped_never_runs_its_old_code(Remap::Unmapped);
}

/// Code translated, rewritten through the writable view, the engine's decoded code trimmed,
/// then run again: the new version runs.
#[test]
fn a_trim_between_two_versions_runs_the_new_one() {
    let mut p = machine(Tier::Jit);
    store(&mut p, CODE_W, &generated(1));
    for k in [2, 3] {
        call(&mut p, k - 1);
        call(&mut p, k - 1);
        store(&mut p, CODE_W, &generated(k));
        p.engine_trim();
        call(&mut p, k);
    }
}

/// The first 64 bytes of a page the ahead-of-time directory holds (its code; the rest is zeros,
/// as the object's page starts), with its first instruction made a `nop` if `changed`: bytes
/// the directory does not hold.
fn directory_code(changed: bool) -> Vec<u8> {
    let mut b = page_p()[..64].to_vec();
    if changed {
        b[..4].copy_from_slice(&0xd503_201f_u32.to_le_bytes());
    }
    b
}

/// A shared page whose bytes are a page the ahead-of-time directory holds is found there and
/// runs its translation, in the address space that found it and in a copy of it (`fork`, which
/// inherits the record). A store through the writable view from either moves the page's
/// version in both: bytes the directory does not hold run interpreted in each, never the old
/// record, and the directory's bytes stored again are found again.
#[test]
fn a_shared_page_the_directory_holds_runs_translated_until_it_changes() {
    let mut p = machine(Tier::Aot);
    let run = |p: &mut Pair| p.translated_insns(|p| p.syscall(CODE_X));
    let found = |p: &mut Pair| (0..4).map(|_| run(p)).last().unwrap_or(0);
    store(&mut p, CODE_W, &directory_code(false));
    assert!(found(&mut p) > 0, "found in the directory");
    p.fork();
    assert!(run(&mut p) > 0, "the copy runs the record it inherited");
    p.swap_parent();
    store(&mut p, CODE_W, &directory_code(true));
    assert_eq!(
        found(&mut p),
        0,
        "the writer runs the new bytes interpreted"
    );
    p.swap_parent();
    assert_eq!(found(&mut p), 0, "the copy runs the new bytes interpreted");
    store(&mut p, CODE_W, &directory_code(false));
    assert!(
        found(&mut p) > 0,
        "the copy finds the directory's bytes again"
    );
    p.swap_parent();
    assert!(found(&mut p) > 0, "the writer finds them again");
}
