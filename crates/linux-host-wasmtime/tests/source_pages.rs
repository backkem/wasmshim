//! Pages mapped from a page source, which the engine asks its client for when an access first
//! wants one (the harness: `common`): a run cut short for a page runs on as one run, retiring
//! what the interpreter retires and reading the same virtual time, wherever in its budget the
//! page is wanted, for a load, for code and inside an exclusive pair; a source that fails
//! faults as the interpreter's does; and the pages list and count alike. Both tiers.

#![cfg(not(target_arch = "wasm32"))]

mod common;

use common::*;
use wasmshim_cpu::Perms;

const ANON_CODE: u64 = 0x90_0000;
const SRC_CODE: u64 = 0x91_0000;
const SRC_DATA: u64 = 0x92_0000;
const ANON_DATA: u64 = 0x93_0000;

const ADD_X5: u32 = 0x9100_04a5; // add x5, x5, #1
const LDR_X7_X3: u32 = 0xf940_0067; // ldr x7, [x3]
const MRS_X8_CNTVCT: u32 = 0xd53b_e048; // mrs x8, cntvct_el0
const LDXR_X9_X4: u32 = 0xc85f_7c89; // ldxr x9, [x4]
const STXR_W10_X9_X4: u32 = 0xc80a_7c89; // stxr w10, x9, [x4]
const SVC: u32 = 0xd400_0001; // svc #0
const STR_X5_X3: u32 = 0xf900_0065; // str x5, [x3]

fn ready(tier: Tier, code: &[u32]) -> Pair {
    let mut t = Pair::new(tier);
    t.map(ANON_CODE, Perms::RX, &words(code));
    t.map_source(
        SRC_DATA,
        Perms::RW,
        Some(&0x1122_3344_5566_7788u64.to_le_bytes()),
    );
    t.map(ANON_DATA, Perms::RW, &[0; PAGE]);
    t.set_x(3, SRC_DATA);
    t.set_x(4, ANON_DATA);
    t.set_vtime(987_654_321);
    t
}

fn a_load_wants_a_page_in_the_middle_of_a_run(tier: Tier) {
    let mut t = ready(tier, &[ADD_X5, LDR_X7_X3, ADD_X5, MRS_X8_CNTVCT, SVC]);
    // The pair compares the event, every register (x7 the page's, x8 the time) and retired.
    t.syscall(ANON_CODE);
    assert_eq!(t.pages_given().0, 1);
}

fn a_load_wants_a_page_as_the_budget_ends(tier: Tier) {
    let mut t = ready(tier, &[ADD_X5, LDR_X7_X3, ADD_X5, MRS_X8_CNTVCT, SVC]);
    // The load is the last instruction the budget allows: the run yields after it.
    t.run_with(ANON_CODE, 2);
    assert_eq!(t.pages_given().0, 1);
    t.syscall(ANON_CODE + 8);
}

fn code_on_a_source_page(tier: Tier) {
    let mut t = ready(tier, &[]);
    t.map_source(
        SRC_CODE,
        Perms::RX,
        Some(&words(&[ADD_X5, LDR_X7_X3, MRS_X8_CNTVCT, SVC])),
    );
    t.syscall(SRC_CODE);
    assert_eq!(t.pages_given().0, 2, "the code's page and the data's");
    t.syscall(SRC_CODE);
    assert_eq!(t.pages_given().0, 2, "given once");
}

fn an_exclusive_pair_holds_across_a_wanted_page(tier: Tier) {
    let mut t = ready(tier, &[LDXR_X9_X4, LDR_X7_X3, STXR_W10_X9_X4, SVC]);
    t.set_x(10, 7);
    t.syscall(ANON_CODE);
    assert_eq!(t.pages_given().0, 1);
}

fn a_failing_source_faults_alike(tier: Tier) {
    let mut t = ready(tier, &[ADD_X5, LDR_X7_X3, SVC]);
    t.map_source(SRC_DATA, Perms::RW, None);
    t.run(ANON_CODE);
    t.read_fails(SRC_DATA, 8);
}

fn reads_writes_and_listing(tier: Tier) {
    let mut t = ready(tier, &[]);
    t.map_source(SRC_DATA + PAGE as u64, Perms::R, Some(b"second"));
    let before = t.listing();
    assert!(
        before
            .iter()
            .any(|(a, _, _, v)| *a == SRC_DATA && v == "source 0")
    );
    assert_eq!(t.read(SRC_DATA, 8), 0x1122_3344_5566_7788u64.to_le_bytes());
    t.write(SRC_DATA + 8, b"written");
    assert_eq!(
        t.read_cstr(SRC_DATA + PAGE as u64, 64),
        Some(b"second".to_vec())
    );
    let after = t.listing();
    assert!(after.iter().all(|(_, _, _, v)| !v.starts_with("source")));
    let (own, shared) = t.census();
    assert!(own >= 2 && shared == 0, "{own} {shared}");
}

macro_rules! both_tiers {
    ($($name:ident),*) => {
        mod aot {
            use super::*;
            $(#[test] fn $name() { super::$name(Tier::Aot); })*
        }
        mod jit {
            use super::*;
            $(#[test] fn $name() { super::$name(Tier::Jit); })*
        }
    };
}

both_tiers!(
    a_load_wants_a_page_in_the_middle_of_a_run,
    a_load_wants_a_page_as_the_budget_ends,
    code_on_a_source_page,
    an_exclusive_pair_holds_across_a_wanted_page,
    a_failing_source_faults_alike,
    reads_writes_and_listing,
    a_source_over_an_engine_object,
    zeroing_a_range_makes_no_pages,
    pages_written_in_bulk,
    pages_written_uncounted,
    truncating_inside_a_page_never_held,
    a_load_across_two_pages_whose_sources_read_the_engine,
    loads_from_a_shared_page_a_source_holds,
    reads_of_a_shared_page_count_no_page_of_it
);

/// A source that reads one of the engine's own memory objects: the client gives the page with
/// the connection free.
fn a_source_over_an_engine_object(tier: Tier) {
    let mut t = ready(tier, &[ADD_X5, LDR_X7_X3, MRS_X8_CNTVCT, SVC]);
    let object = t.object(&0x0bad_cafe_u64.to_le_bytes());
    t.map_source_over(SRC_DATA, Perms::RW, object);
    t.syscall(ANON_CODE);
    assert_eq!(t.read(SRC_DATA, 8), 0x0bad_cafe_u64.to_le_bytes());
}

/// A range of a large object zeroed in the engine makes none of its pages; the engine's counts
/// say so.
fn zeroing_a_range_makes_no_pages(tier: Tier) {
    let mut t = Pair::new(tier);
    let object = t.object(b"kept");
    let o = t.engine_object(object);
    o.write(1 << 29, b"gone").unwrap();
    let before = t.engine_counts().1;
    o.zero_range(0, 1 << 30).unwrap();
    let after = t.engine_counts().1;
    assert!(after <= before, "{before} -> {after} pages");
    let mut b = [1; 4];
    o.read(1 << 29, &mut b).unwrap();
    assert_eq!(b, [0; 4]);
    o.read(0, &mut b).unwrap();
    assert_eq!(b, [0; 4]);
}

/// Whole pages written to an object in bulk (a restore's) read back alike, through a mapping
/// too.
fn pages_written_in_bulk(tier: Tier) {
    let mut t = ready(tier, &[ADD_X5, SVC]);
    let object = t.object(b"first");
    let pages: Vec<Vec<u8>> = (0..300u32)
        .map(|i| vec![(i % 251) as u8 + 1; PAGE])
        .collect();
    let records: Vec<(u64, &[u8])> = pages
        .iter()
        .enumerate()
        .map(|(i, p)| ((2 * i as u64 + 1) * PAGE as u64, &p[..]))
        .collect();
    t.write_pages(object, &records);
    t.map_shared_page(SRC_CODE, Perms::R, object, 1);
    assert_eq!(t.read(SRC_CODE, 4), [1; 4]);
    let mut b = [0; 4];
    let o = t.engine_object(object);
    o.read(599 * PAGE as u64, &mut b).unwrap();
    assert_eq!(b, [(299 % 251) as u8 + 1; 4]);
    o.read(0, &mut b).unwrap();
    assert_eq!(&b, b"firs");
}

/// A page written to an object as one held to be read (a restore's page that did not count) counts
/// on neither side when read through a mapping, and on both once a store writes it.
fn pages_written_uncounted(tier: Tier) {
    let mut t = ready(tier, &[LDR_X7_X3, SVC, STR_X5_X3, SVC]);
    let object = t.object(b"");
    let page = vec![0x3c; PAGE];
    t.write_uncounted(object, &[(0, &page[..])]);
    t.map_shared_page(SRC_CODE, Perms::RW, object, 0);
    t.set_x(3, SRC_CODE);
    t.syscall(ANON_CODE);
    assert_eq!(t.engine_counts().1, 0, "read: counted on neither side");
    t.syscall(ANON_CODE + 8);
    assert_eq!(t.engine_counts().1, 1, "written: counted on both");
    assert_eq!(t.read(SRC_CODE + 8, 4), [0x3c; 4]);
}

/// An object over a source truncated inside a page it never held, as a file is truncated
/// (`ftruncate`) to a size that is no page's end: the page is read, then written. Both read
/// the source page: the engine keeps what it was given until the call is done.
fn truncating_inside_a_page_never_held(tier: Tier) {
    let mut t = ready(tier, &[ADD_X5, SVC]);
    let object = t.object_over(&[0x5a; 300]);
    let o = t.engine_object(object);
    o.zero_from(100).unwrap();
    o.zero_range(10, 20).unwrap();
    let mut want = vec![0x5a; 10];
    want.extend([0; 20]);
    want.extend([0x5a; 70]);
    want.extend([0; 8]);
    let mut got = vec![1; 108];
    o.read(0, &mut got).unwrap();
    assert_eq!(got, want);
}

/// A load across two pages, each from a source that reads an engine object to give its page:
/// the first page given stays while the second is read through the engine.
fn a_load_across_two_pages_whose_sources_read_the_engine(tier: Tier) {
    let mut t = ready(tier, &[0xf85f_c067, SVC]); // ldur x7, [x3, #-4]
    let object = t.object(&0x1122_3344_5566_7788u64.to_le_bytes());
    t.map_source_over(SRC_DATA + PAGE as u64, Perms::RW, object);
    t.map_source_over(SRC_DATA + 2 * PAGE as u64, Perms::RW, object);
    t.set_x(3, SRC_DATA + 2 * PAGE as u64);
    t.syscall(ANON_CODE);
    assert_eq!(t.pages_given().0, 2);
}

/// Two loads in one run from a page of an object over a source that no store has made the
/// object's own, as a process reads a file it maps shared: the object reads the source page at
/// each load and keeps nothing (its counts stay those of a page not held), so the run wants the
/// page once and is given it until the run is done; the next run asks again. (A source that
/// handed a page out once made this run want the page again at its second load.)
fn loads_from_a_shared_page_a_source_holds(tier: Tier) {
    let mut t = ready(tier, &[LDR_X7_X3, 0xf940_0468, SVC]); // ldr x8, [x3, #8]
    let object = t.object_over(&0x0102_0304_0506_0708_1112_1314_1516_1718u128.to_le_bytes());
    t.map_shared_page(SRC_CODE, Perms::R, object, 0);
    t.set_x(3, SRC_CODE);
    t.syscall(ANON_CODE);
    assert_eq!(t.pages_given().0, 1, "wanted once in the run");
    t.syscall(ANON_CODE);
}

/// Loads from a page of a memory object that was never written, in translated code (which reads
/// it straight from the host) as in the interpreter (which reads through its object): the
/// guest's count of object pages (`/proc/meminfo`'s `Shmem` and `Cached`, `sysinfo`'s
/// `sharedram`) gains nothing, whichever ran them. A write counts the page.
fn reads_of_a_shared_page_count_no_page_of_it(tier: Tier) {
    let mut t = ready(tier, &[LDR_X7_X3, SVC]);
    let object = t.object_over(&0x0102_0304_0506_0708u64.to_le_bytes());
    t.map_shared_page(SRC_CODE, Perms::RW, object, 0);
    t.set_x(3, SRC_CODE);
    for _ in 0..4 {
        t.syscall(ANON_CODE);
    }
    assert_eq!(t.engine_counts().1, 0, "object pages after reads alone");
    t.write(SRC_CODE + 8, &[1]);
    assert_eq!(t.engine_counts().1, 1, "object pages after a write");
}
