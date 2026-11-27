//! Translated code honours execute permission: the engine, hosted as a core module with real
//! translated code (ahead-of-time translations linked in, and the run-time tier compiled by
//! Cranelift), against the interpreter on the same memory operations and entries.
//!
//! Translations are found by page content, so a page whose bytes match translated code must
//! still fault where the interpreter faults: a page that was never executable, a page that lost
//! execute permission (with and without new bytes), entered by the dispatcher, by a chained
//! tail call from another region, by falling through from the page before, and through shared
//! mappings with permissions of their own. Every run compares the event, the full register
//! state and the retired count with the interpreter's, and each test checks that translated
//! code really ran (except where none may: shared pages are never translated).
//!
//! The engine module is built for `wasm32-wasip2` by a nested `cargo build` (into its own
//! target directory under `CARGO_TARGET_TMPDIR`, with this file's pages as its ahead-of-time
//! object): the engine's translated path exists only in WebAssembly.

#![cfg(not(target_arch = "wasm32"))]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::sync::OnceLock;

use wasmshim_aarch64::Cpu;
use wasmshim_aarch64::asm::assemble_bytes;
use wasmshim_aarch64_translate::aot::{PageProfile, object, translate_page};
use wasmshim_cpu::{
    Access, Event, Fault, GuestCpu, GuestMemory, MemFault, MemFaultKind, PAGE_SIZE, PagedMemory,
    Perms, SharedMemory, SharedPages,
};
use wasmshim_cpu_remote::{Remote, RemoteCpu, RemoteMemory, config};
use wasmshim_wasmtime::{EngineInstance, engine_config};
use wasmtime::{Engine, Module};

const PAGE: usize = PAGE_SIZE as usize;

/// `add x0, x0, #1` and `add x1, x1, #2` (the patch assembler has no `add`).
const ADD_X0: &str = ".word 0x91000400";
const ADD_X1: &str = ".word 0x91000821";

/// A page of position-independent code with four block entries.
fn page_p() -> Vec<u8> {
    page_at(
        0,
        &format!("{ADD_X0}; {ADD_X0}; b .+8; {ADD_X0}; {ADD_X1}; svc #0; {ADD_X0}; svc #0"),
    )
}
const P_ENTRIES: [u64; 4] = [0, 0xc, 0x10, 0x18];

/// Another page of code (different bytes, also translated).
fn page_q() -> Vec<u8> {
    page_at(0, &format!("{ADD_X1}; {ADD_X1}; svc #0; {ADD_X0}; svc #0"))
}
const Q_ENTRIES: [u64; 2] = [0, 0xc];

/// Code at [`CHAIN_A`] that branches to two entries of the page at [`CHAIN_B`].
fn page_a() -> Vec<u8> {
    let b = CHAIN_B;
    page_at(
        CHAIN_A,
        &format!("{ADD_X0}; b {b:#x}; {ADD_X0}; {ADD_X0}; b {:#x}", b + 0x10),
    )
}
const A_ENTRIES: [u64; 2] = [0, 0x8];

/// Straight-line code in the last four words of the page: it falls through into the next one.
fn page_f() -> Vec<u8> {
    let mut page = vec![0; PAGE];
    let code = assemble_bytes(&[ADD_X0; 4].join(";"), 0).unwrap();
    page[PAGE - code.len()..].copy_from_slice(&code);
    page
}
const F_ENTRIES: [u64; 2] = [0xff0, 0xff8];

fn page_at(at: u64, text: &str) -> Vec<u8> {
    let mut page = assemble_bytes(text, at).unwrap();
    page.resize(PAGE, 0);
    page
}

const CODE: u64 = 0x10_0000;
const DATA: u64 = 0x20_0000;
const CHAIN_A: u64 = 0x30_0000;
const CHAIN_B: u64 = 0x30_2000;
const FALL: u64 = 0x40_0000;
const SHARED_X: u64 = 0x50_0000;
const SHARED_W: u64 = 0x60_0000;

/// The pages linked into the engine as ahead-of-time translations (a page is found by its
/// content wherever it is mapped).
fn aot_object() -> Vec<u8> {
    let profile = |bytes: Vec<u8>, entries: &[u64]| PageProfile {
        bytes,
        entries: entries.iter().map(|&e| e as u16).collect(),
    };
    let pages = [
        profile(page_p(), &P_ENTRIES),
        profile(page_q(), &Q_ENTRIES),
        profile(page_a(), &A_ENTRIES),
        profile(page_f(), &F_ENTRIES),
    ];
    let translated: Vec<_> = pages.iter().map(translate_page).collect();
    object(&translated).0
}

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the workspace root")
        .to_path_buf()
}

/// Builds the engine core module with [`aot_object`] linked in, once per test process.
fn engine_module() -> &'static Module {
    static MODULE: OnceLock<Module> = OnceLock::new();
    MODULE.get_or_init(|| {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("engine-module");
        std::fs::create_dir_all(&dir).unwrap();
        let obj = dir.join("aot.o");
        let bytes = aot_object();
        // Rewritten only when it changed: the module's build script relinks when it does.
        if std::fs::read(&obj).ok().as_deref() != Some(&bytes[..]) {
            std::fs::write(&obj, &bytes).unwrap();
        }
        let target = dir.join("target");
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let status = Command::new(cargo)
            .current_dir(workspace())
            .args([
                "build",
                "--target",
                "wasm32-wasip2",
                "-p",
                "wasmshim-aarch64-engine-module",
            ])
            .env("CARGO_TARGET_DIR", &target)
            .env("LINUX_AOT_OBJ", &obj)
            .status()
            .expect("cargo runs");
        assert!(status.success(), "building the engine module failed");
        let wasm = target.join("wasm32-wasip2/debug/wasmshim_aarch64_engine_module.wasm");
        let wasm = std::fs::read(&wasm).expect("the engine module");
        let engine = Engine::new(&engine_config()).unwrap();
        Module::new(&engine, &wasm).unwrap()
    })
}

/// Where the engine's translations come from.
#[derive(Clone, Copy, Debug)]
enum Tier {
    /// The linked directory only (installed after two untranslated entries into a page).
    Aot,
    /// The run-time tier, at a block's first interpreted execution.
    Jit,
}

/// The interpreter and the engine, driven with the same operations.
struct Pair {
    remote: Remote<EngineInstance>,
    emem: RemoteMemory<EngineInstance>,
    ecpu: RemoteCpu<EngineInstance>,
    imem: PagedMemory,
    icpu: Cpu,
    /// Memory objects: the interpreter's and the engine's.
    objects: Vec<(Rc<SharedPages>, Rc<dyn SharedMemory>)>,
}

/// Budget of one run: far more than any run here retires.
const BUDGET: u64 = 1000;

impl Pair {
    fn new(tier: Tier) -> Self {
        let instance = EngineInstance::from_module(engine_module()).unwrap();
        let remote = Remote::new(instance);
        let threshold = match tier {
            Tier::Aot => 0,
            Tier::Jit => 1,
        };
        remote.configure(config::THRESHOLD, threshold);
        Self {
            emem: remote.new_memory(),
            ecpu: remote.new_cpu(),
            remote,
            imem: PagedMemory::new(),
            icpu: Cpu::new(),
            objects: Vec::new(),
        }
    }

    fn map(&mut self, addr: u64, perms: Perms, bytes: &[u8]) {
        self.imem.map(addr, PAGE_SIZE, perms).unwrap();
        self.emem.map(addr, PAGE_SIZE, perms).unwrap();
        self.poke(addr, bytes);
    }

    /// A memory object holding `bytes` (one page); returns its index.
    fn object(&mut self, bytes: &[u8]) -> usize {
        let mine = Rc::new(SharedPages::new(None));
        mine.write(0, bytes).unwrap();
        let theirs = Rc::new(self.remote.new_shared(None).unwrap());
        theirs.write(0, bytes).unwrap();
        self.objects.push((mine, theirs));
        self.objects.len() - 1
    }

    fn map_shared(&mut self, addr: u64, perms: Perms, object: usize) {
        let (mine, theirs) = self.objects[object].clone();
        self.imem
            .map_shared(addr, PAGE_SIZE, perms, mine, 0)
            .unwrap();
        self.emem
            .map_shared(addr, PAGE_SIZE, perms, theirs, 0)
            .unwrap();
    }

    fn poke(&mut self, addr: u64, bytes: &[u8]) {
        self.imem.poke(addr, bytes).unwrap();
        self.emem.poke(addr, bytes).unwrap();
    }

    /// A permission-checked write (as the guest's own stores are).
    fn write(&mut self, addr: u64, bytes: &[u8]) {
        self.imem.write(addr, bytes).unwrap();
        self.emem.write(addr, bytes).unwrap();
    }

    fn protect(&mut self, addr: u64, perms: Perms) {
        self.imem.protect(addr, PAGE_SIZE, perms).unwrap();
        self.emem.protect(addr, PAGE_SIZE, perms).unwrap();
    }

    /// Engine statistics: (translated calls from the dispatcher, instructions retired in
    /// translated code).
    fn translated(&self) -> (u64, u64) {
        let s = self.remote.stats();
        (s[1], s[10])
    }

    /// Runs both from `pc`; they must agree on the event, every register and the retired
    /// count.
    fn run(&mut self, pc: u64) -> Event {
        self.icpu.set_pc(pc);
        self.ecpu.set_pc(pc);
        let want = self.icpu.run_until_event(&mut self.imem, BUDGET);
        let got = self.ecpu.run_until_event(&mut self.emem, BUDGET);
        assert_eq!(got, want, "the event of a run from {pc:#x}");
        assert_eq!(
            self.ecpu.context(),
            self.icpu.context(),
            "registers after a run from {pc:#x}"
        );
        assert_eq!(
            self.ecpu.retired(),
            self.icpu.retired(),
            "retired count after a run from {pc:#x}"
        );
        want
    }

    /// Runs from `pc`, which must reach a system call.
    fn syscall(&mut self, pc: u64) {
        let ev = self.run(pc);
        assert!(matches!(ev, Event::Syscall(_)), "{pc:#x}: {ev:?}");
    }

    /// Runs from `pc`, which must fault fetching from `at` (no execute permission there).
    fn faults(&mut self, pc: u64, at: u64) {
        let ev = self.run(pc);
        let want = Event::Fault(Fault::Memory {
            pc: at,
            fault: MemFault {
                addr: at,
                access: Access::Execute,
                kind: MemFaultKind::Protection,
            },
        });
        assert_eq!(ev, want, "a run from {pc:#x}");
    }

    /// Runs `f` and returns how many instructions it retired in translated code.
    fn translated_insns(&mut self, f: impl FnOnce(&mut Self)) -> u64 {
        let before = self.translated().1;
        f(self);
        self.translated().1 - before
    }
}

fn data_page_with_translated_bytes(tier: Tier) {
    let mut t = Pair::new(tier);
    t.map(CODE, Perms::RX, &page_p());
    t.map(DATA, Perms::RW, &page_p());
    let ran = t.translated_insns(|t| {
        for _ in 0..2 {
            for e in P_ENTRIES {
                t.syscall(CODE + e);
            }
        }
    });
    assert!(ran > 0, "the code page ran translated");
    // The same bytes, never executable: every entry faults, however often it is tried.
    for _ in 0..3 {
        for e in P_ENTRIES {
            t.faults(DATA + e, DATA + e);
        }
    }
}

#[test]
fn a_data_page_with_the_bytes_of_translated_code_faults_aot() {
    data_page_with_translated_bytes(Tier::Aot);
}

#[test]
fn a_data_page_with_the_bytes_of_translated_code_faults_jit() {
    data_page_with_translated_bytes(Tier::Jit);
}

fn page_that_loses_execute_permission(tier: Tier) {
    let mut t = Pair::new(tier);
    t.map(CODE, Perms::RX, &page_p());
    let ran = t.translated_insns(|t| {
        for _ in 0..2 {
            for e in P_ENTRIES {
                t.syscall(CODE + e);
            }
        }
    });
    assert!(ran > 0, "the page ran translated");
    // Its translations are installed; the bytes stay, execute permission goes.
    t.protect(CODE, Perms::RW);
    for _ in 0..3 {
        for e in P_ENTRIES {
            t.faults(CODE + e, CODE + e);
        }
    }
    // New bytes while it is not executable: those of another translated page.
    t.write(CODE, &page_q());
    for _ in 0..3 {
        for e in Q_ENTRIES {
            t.faults(CODE + e, CODE + e);
        }
    }
    // Executable again: it runs, translated again.
    t.protect(CODE, Perms::RX);
    let ran = t.translated_insns(|t| {
        for _ in 0..2 {
            for e in Q_ENTRIES {
                t.syscall(CODE + e);
            }
        }
    });
    assert!(ran > 0, "the page runs translated again");
}

#[test]
fn a_page_that_loses_execute_permission_faults_aot() {
    page_that_loses_execute_permission(Tier::Aot);
}

#[test]
fn a_page_that_loses_execute_permission_faults_jit() {
    page_that_loses_execute_permission(Tier::Jit);
}

fn chained_entries(tier: Tier) {
    let mut t = Pair::new(tier);
    t.map(CHAIN_A, Perms::RX, &page_a());
    t.map(CHAIN_B, Perms::RX, &page_p());
    for _ in 0..3 {
        for e in A_ENTRIES {
            t.syscall(CHAIN_A + e);
        }
        for e in P_ENTRIES {
            t.syscall(CHAIN_B + e);
        }
    }
    // A run from A is now one translated call: A's branch into B is a chained tail call
    // through the chain table, which never returns to the dispatcher.
    let (calls, insns) = t.translated();
    let retired = t.icpu.retired();
    t.syscall(CHAIN_A);
    let (calls2, insns2) = t.translated();
    assert_eq!(calls2 - calls, 1, "A chains into B");
    assert_eq!(
        insns2 - insns,
        t.icpu.retired() - retired,
        "all of it translated"
    );

    // B loses execute permission: a branch from A, translated and valid, faults at B.
    t.protect(CHAIN_B, Perms::RW);
    for _ in 0..3 {
        t.faults(CHAIN_A, CHAIN_B);
        t.faults(CHAIN_A + 8, CHAIN_B + 0x10);
        // Entries of B that never ran before (the run-time tier would see them first now).
        t.faults(CHAIN_B + 0xc, CHAIN_B + 0xc);
        t.faults(CHAIN_B + 0x18, CHAIN_B + 0x18);
    }

    // A page that was never executable, entered from translated code.
    let mut t = Pair::new(tier);
    t.map(CHAIN_A, Perms::RX, &page_a());
    t.map(CHAIN_B, Perms::RW, &page_p());
    for _ in 0..3 {
        t.faults(CHAIN_A, CHAIN_B);
        t.faults(CHAIN_A + 8, CHAIN_B + 0x10);
        for e in P_ENTRIES {
            t.faults(CHAIN_B + e, CHAIN_B + e);
        }
    }
    let ran = t.translated_insns(|t| t.faults(CHAIN_A + 8, CHAIN_B + 0x10));
    assert_eq!(ran, 3, "A ran translated up to its branch");
}

#[test]
fn chained_entries_honour_execute_permission_aot() {
    chained_entries(Tier::Aot);
}

#[test]
fn chained_entries_honour_execute_permission_jit() {
    chained_entries(Tier::Jit);
}

fn falling_through(tier: Tier) {
    let next = FALL + PAGE_SIZE;
    let mut t = Pair::new(tier);
    t.map(FALL, Perms::RX, &page_f());
    t.map(next, Perms::RW, &page_p());
    let ran = t.translated_insns(|t| {
        for _ in 0..3 {
            for e in F_ENTRIES {
                t.faults(FALL + e, next);
            }
            for e in P_ENTRIES {
                t.faults(next + e, next + e);
            }
        }
    });
    assert!(ran > 0, "the first page ran translated");
    // Executable, the next page runs (translated: the fall-through chains into it).
    t.protect(next, Perms::RX);
    let ran = t.translated_insns(|t| {
        for _ in 0..3 {
            for e in F_ENTRIES {
                t.syscall(FALL + e);
            }
            for e in P_ENTRIES {
                t.syscall(next + e);
            }
        }
    });
    assert!(ran > 0);
    // And not executable again.
    t.protect(next, Perms::RW);
    for _ in 0..3 {
        for e in F_ENTRIES {
            t.faults(FALL + e, next);
        }
        for e in P_ENTRIES {
            t.faults(next + e, next + e);
        }
    }
}

#[test]
fn falling_through_into_a_page_without_execute_permission_faults_aot() {
    falling_through(Tier::Aot);
}

#[test]
fn falling_through_into_a_page_without_execute_permission_faults_jit() {
    falling_through(Tier::Jit);
}

fn shared_mappings(tier: Tier) {
    let mut t = Pair::new(tier);
    let o = t.object(&page_p());
    // One object, two views: executable and writable.
    t.map_shared(SHARED_X, Perms::RX, o);
    t.map_shared(SHARED_W, Perms::RW, o);
    let ran = t.translated_insns(|t| {
        for _ in 0..2 {
            for e in P_ENTRIES {
                t.syscall(SHARED_X + e);
            }
        }
    });
    // A shared page's bytes can change through other address spaces at any time, so they are
    // never a translation key (`PagedMemory::page_bytes`): shared code runs interpreted. Should
    // that change, the rest of this test is what must keep holding.
    assert_eq!(ran, 0, "shared pages are not translated");
    // The writable view holds the same bytes as the executable one, and may not run.
    for _ in 0..3 {
        for e in P_ENTRIES {
            t.faults(SHARED_W + e, SHARED_W + e);
        }
    }
    // The views trade permissions.
    t.protect(SHARED_X, Perms::RW);
    t.protect(SHARED_W, Perms::RX);
    for _ in 0..3 {
        for e in P_ENTRIES {
            t.faults(SHARED_X + e, SHARED_X + e);
            t.syscall(SHARED_W + e);
        }
    }
}

#[test]
fn shared_mappings_honour_their_own_execute_permission_aot() {
    shared_mappings(Tier::Aot);
}

#[test]
fn shared_mappings_honour_their_own_execute_permission_jit() {
    shared_mappings(Tier::Jit);
}
