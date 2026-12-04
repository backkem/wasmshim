//! A translated run's record of what it still interpreted (`dispatch::record_interpreted`): the
//! code pages, whole, as a profile. Natively there is no translated code, so everything a
//! two-tier CPU runs here is interpreted and recorded.

use wasmshim_aarch64::asm::assemble_bytes;
use wasmshim_aarch64_engine::dispatch;
use wasmshim_aarch64_engine::local::{DbtCpu, SharedTier};
use wasmshim_aarch64_engine::mem::EngineMem;
use wasmshim_aarch64_translate::A64;
use wasmshim_aarch64_translate::aot::page_key;
use wasmshim_cpu::{Event, GuestCpu, GuestMemory, PAGE_SIZE, PagedMemory, Perms};
use wasmshim_translate::aot::static_entries;

const CODE: u64 = 0x1_0000;

/// A loop of 100 rounds (304 instructions to the `svc`), then `exit`.
fn program() -> EngineMem {
    let mut m = EngineMem::new(PagedMemory::new());
    m.map(CODE, PAGE_SIZE, Perms::RX).unwrap();
    let code = "mov x0, #0; mov x1, #100; \
                .word 0x91000c00; .word 0xf1000421; .word 0x54ffffc1; \
                mov x8, #93; svc #0";
    m.poke(CODE, &assemble_bytes(code, CODE).unwrap()).unwrap();
    m
}

/// Runs the program to its `exit` on a two-tier CPU; answers its instructions retired.
fn run() -> u64 {
    let mut mem = program();
    let mut cpu = DbtCpu::new(SharedTier::default());
    cpu.set_pc(CODE);
    loop {
        if !matches!(cpu.run_until_event(&mut mem, 50), Event::Yield) {
            break;
        }
    }
    cpu.retired()
}

#[test]
fn a_run_records_the_pages_it_interpreted_whole() {
    assert!(
        dispatch::interpreted_profile().is_none(),
        "off unless turned on"
    );
    dispatch::record_interpreted(1);
    let retired = run();
    assert_eq!(retired, 304);
    let profile = dispatch::interpreted_profile().unwrap();
    assert_eq!(profile.pages.len(), 1);
    let (key, page) = profile.pages.iter().next().unwrap();
    assert_eq!(*key, page_key(&page.bytes));
    assert_eq!(
        &page.bytes[..4],
        &program().fetch(CODE).unwrap().to_le_bytes()
    );
    // Whole: every block start a sweep finds, not only where the run began.
    assert_eq!(page.entries, static_entries::<A64>(&page.bytes));
    // Heat: the instructions it interpreted there (all of them, natively).
    assert_eq!(profile.heat[key], retired);
}

#[test]
fn a_page_below_the_floor_is_not_recorded() {
    dispatch::record_interpreted(305);
    run();
    assert!(dispatch::interpreted_profile().unwrap().pages.is_empty());
    dispatch::record_interpreted(304);
    run();
    assert_eq!(dispatch::interpreted_profile().unwrap().pages.len(), 1);
}
