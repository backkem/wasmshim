//! The harness of the hosted-engine tests: the engine, built as a core module with real
//! translated code (ahead-of-time translations of the pages below linked in, and the run-time
//! tier compiled by Cranelift), driven through [`EngineInstance`] next to the interpreter with
//! the same memory operations and entries.
//!
//! The engine module is built for `wasm32-wasip2` by a nested `cargo build` (into its own
//! target directory under `CARGO_TARGET_TMPDIR`, with every suite's pages as its ahead-of-time
//! object, so the suites share one build): the engine's translated path exists only in
//! WebAssembly.

// Each suite uses part of the harness.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::sync::OnceLock;

use wasmshim_aarch64::Cpu;
use wasmshim_aarch64::asm::assemble_bytes;
use wasmshim_aarch64_translate::aot::{PageProfile, object, translate_page};
use wasmshim_cpu::{
    Access, CpuContext, Event, Fault, GuestCpu, GuestMemory, MemFault, MemFaultKind, PAGE_SIZE,
    PagedMemory, Perms, SharedMemory, SharedPages,
};
use wasmshim_cpu_remote::{Remote, RemoteCpu, config};
use wasmshim_wasmtime::{EngineInstance, HostStats, Releases, engine_config};
use wasmtime::{Engine, Module};

pub const PAGE: usize = PAGE_SIZE as usize;

/// `add x0, x0, #1` and `add x1, x1, #2` (the patch assembler has no `add`).
const ADD_X0: &str = ".word 0x91000400";
const ADD_X1: &str = ".word 0x91000821";

/// A page of position-independent code with four block entries.
pub fn page_p() -> Vec<u8> {
    page_at(
        0,
        &format!("{ADD_X0}; {ADD_X0}; b .+8; {ADD_X0}; {ADD_X1}; svc #0; {ADD_X0}; svc #0"),
    )
}
pub const P_ENTRIES: [u64; 4] = [0, 0xc, 0x10, 0x18];

/// Another page of code (different bytes, also translated).
pub fn page_q() -> Vec<u8> {
    page_at(0, &format!("{ADD_X1}; {ADD_X1}; svc #0; {ADD_X0}; svc #0"))
}
pub const Q_ENTRIES: [u64; 2] = [0, 0xc];

/// Code at [`CHAIN_A`] that branches to two entries of the page at [`CHAIN_B`].
pub fn page_a() -> Vec<u8> {
    let b = CHAIN_B;
    page_at(
        CHAIN_A,
        &format!("{ADD_X0}; b {b:#x}; {ADD_X0}; {ADD_X0}; b {:#x}", b + 0x10),
    )
}
pub const A_ENTRIES: [u64; 2] = [0, 0x8];

/// Straight-line code in the last four words of the page: it falls through into the next one.
pub fn page_f() -> Vec<u8> {
    let mut page = vec![0; PAGE];
    let code = assemble_bytes(&[ADD_X0; 4].join(";"), 0).unwrap();
    page[PAGE - code.len()..].copy_from_slice(&code);
    page
}
pub const F_ENTRIES: [u64; 2] = [0xff0, 0xff8];

/// Loads and stores off `x3` (the patch assembler has none: `LDR`/`STR Xt, [Xn, #imm]`).
fn ldr(t: u32, n: u32, off: u32) -> String {
    format!(".word {:#x}", 0xf940_0000 | (off / 8) << 10 | n << 5 | t)
}
fn str_(t: u32, n: u32, off: u32) -> String {
    format!(".word {:#x}", 0xf900_0000 | (off / 8) << 10 | n << 5 | t)
}

/// Code at [`MEM_CODE`] that loads and stores at `x3`: block entries [`MEM_ENTRIES`].
///
/// * `0x00`: a store, then a load (one merged check);
/// * `0x0c`: a load, a store, a load (one merged check);
/// * `0x20`: a lone load; `0x28`: a lone store.
pub fn page_m() -> Vec<u8> {
    let add_x5 = ".word 0x910004a5"; // add x5, x5, #1
    page_at(
        MEM_CODE,
        &[
            str_(2, 3, 8),
            ldr(4, 3, 16),
            "svc #0".into(),
            ldr(5, 3, 24),
            add_x5.into(),
            str_(5, 3, 32),
            ldr(6, 3, 40),
            "svc #0".into(),
            ldr(7, 3, 48),
            "svc #0".into(),
            str_(7, 3, 56),
            "svc #0".into(),
        ]
        .join(";"),
    )
}
pub const MEM_ENTRIES: [u64; 4] = [0, 0xc, 0x20, 0x28];
/// The lone load of [`page_m`].
pub const MEM_LOAD: u64 = 0x20;

/// Code at [`MEM_CHAIN`] that stores at `x3` and branches to the lone load of [`page_m`]
/// (another page: a chained tail call): entries `0` and `8`.
pub fn page_s() -> Vec<u8> {
    let load = MEM_CODE + MEM_LOAD;
    page_at(
        MEM_CHAIN,
        &format!(
            "{}; b {load:#x}; {}; b {load:#x}",
            str_(2, 3, 64),
            str_(2, 3, 72)
        ),
    )
}
pub const S_ENTRIES: [u64; 2] = [0, 8];

/// LSE atomics off `x3` (the patch assembler has none): entries [`LSE_ENTRIES`], each to a system
/// call, and at [`LSE_LOOP`] a loop of `LDADD` that `x10` counts down.
pub fn page_lse() -> Vec<u8> {
    let w = |v: u32| format!(".word {v:#x}");
    page_at(
        0,
        &[
            w(0xc8a2_7c64), // cas x2, x4, [x3]
            "svc #0".into(),
            w(0x4826_7c68), // casp x6, x7, x8, x9, [x3]
            "svc #0".into(),
            w(0xf825_0067), // ldadd x5, x7, [x3]
            "svc #0".into(),
            w(0xf825_8067), // swp x5, x7, [x3]
            "svc #0".into(),
            w(0xf825_0067), // ldadd x5, x7, [x3]
            w(0xf100_054a), // subs x10, x10, #1
            w(0x54ff_ffc1), // b.ne .-8
            "svc #0".into(),
            w(0xb825_5067), // ldsmin w5, w7, [x3]
            "svc #0".into(),
            w(0x08a2_7c64), // casb w2, w4, [x3]
            "svc #0".into(),
        ]
        .join(";"),
    )
}
pub const LSE_ENTRIES: [u64; 7] = [0, 8, 0x10, 0x18, 0x20, 0x30, 0x38];
pub const LSE_LOOP: u64 = 0x20;

/// A loop at offset 0 that loads at `x3`, adds one, stores at `x5 + 8` (the same page when
/// `x5 == x3`: an in-place loop) and counts `x2` down; then a system call at [`INPLACE_EXIT`].
pub fn page_inplace() -> Vec<u8> {
    let w = |v: u32| format!(".word {v:#x}");
    page_at(
        0,
        &[
            w(0xf940_0064), // ldr x4, [x3]
            w(0x9100_0484), // add x4, x4, #1
            w(0xf900_04a4), // str x4, [x5, #8]
            w(0xf100_0442), // subs x2, x2, #1
            w(0x54ff_ff81), // b.ne .-16
            "svc #0".into(),
        ]
        .join(";"),
    )
}
pub const INPLACE_EXIT: u64 = 0x14;

/// Code at [`MEM_STORE`] (never translated ahead of time) that stores `x2` at `x3 + 64` and
/// branches to the lone load of [`page_m`].
pub fn page_store_then_load() -> Vec<u8> {
    let load = MEM_CODE + MEM_LOAD;
    page_at(MEM_STORE, &format!(".word 0xf9002062; b {load:#x}"))
}

/// A page translated only in part: an interpreted loop at 0 (`x2` rounds) that branches to a
/// translated loop at [`HALF_ENTRY`] (`x3` rounds), then a system call; the directory has only
/// [`H_ENTRIES`].
pub fn page_h() -> Vec<u8> {
    let w = |v: u32| format!(".word {v:#x}");
    page_at(
        0,
        &[
            w(0x9100_0400), // 0x00: add x0, x0, #1
            w(0xf100_0442), // subs x2, x2, #1
            w(0x54ff_ffc1), // b.ne 0x00
            w(0x1400_0005), // 0x0c: b 0x20
            w(0xd503_201f), // nop
            w(0xd503_201f),
            w(0xd503_201f),
            w(0xd503_201f),
            w(0x9100_0821),  // 0x20: add x1, x1, #2
            w(0xf100_0463),  // subs x3, x3, #1
            w(0x54ff_ffc1),  // b.ne 0x20
            "svc #0".into(), // 0x2c
        ]
        .join(";"),
    )
}
pub const HALF_ENTRY: u64 = 0x20;
pub const H_ENTRIES: [u64; 2] = [HALF_ENTRY, 0x2c];

fn page_at(at: u64, text: &str) -> Vec<u8> {
    let mut page = assemble_bytes(text, at).unwrap();
    page.resize(PAGE, 0);
    page
}

pub const CODE: u64 = 0x10_0000;
pub const DATA: u64 = 0x20_0000;
pub const CHAIN_A: u64 = 0x30_0000;
pub const CHAIN_B: u64 = 0x30_2000;
pub const FALL: u64 = 0x40_0000;
pub const SHARED_X: u64 = 0x50_0000;
pub const SHARED_W: u64 = 0x60_0000;
pub const MEM_CODE: u64 = 0x70_0000;
pub const MEM_CHAIN: u64 = 0x70_2000;
pub const MEM_DATA: u64 = 0x80_0000;
pub const MEM_STORE: u64 = 0x70_4000;
pub const LSE_CODE: u64 = 0x90_0000;
pub const LSE_DATA: u64 = 0xa0_0000;
pub const INPLACE_CODE: u64 = 0xb0_0000;
pub const INPLACE_DATA: u64 = 0xc0_0000;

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
        profile(page_m(), &MEM_ENTRIES),
        profile(page_s(), &S_ENTRIES),
        // The loop's exit (0x2c) is a block entry too.
        profile(page_lse(), &[0, 8, 0x10, 0x18, 0x20, 0x2c, 0x30, 0x38]),
        profile(page_inplace(), &[0, INPLACE_EXIT]),
        profile(page_h(), &H_ENTRIES),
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
pub enum Tier {
    /// The linked directory only (installed after two untranslated entries into a page).
    Aot,
    /// The run-time tier, as soon as code runs: with the block trigger at a block's first
    /// interpreted execution, or (`WASMSHIM_TIER_MECHANICS=pages`) with the page trigger, rent
    /// and the rest of the default policy's mechanics at their smallest settings (no rent:
    /// when to translate never changes what runs; `generated_code.rs` runs the default policy).
    Jit,
}

/// The engine settings ([`config`]) of `tier`. The run-time tier's mechanics come from
/// `WASMSHIM_TIER_MECHANICS`: `blocks` (the default here: the block trigger, every warm block
/// retranslated) or `pages` (the page trigger with its counting window, rent, incremental
/// retranslation, cache probes). CI runs the suites under both.
pub fn tier_settings(tier: Tier) -> Vec<(u64, u64)> {
    let pages = std::env::var("WASMSHIM_TIER_MECHANICS").is_ok_and(|m| m == "pages");
    match tier {
        Tier::Aot => vec![(config::THRESHOLD, 0), (config::PAGE_INSNS, 0)],
        Tier::Jit if pages => vec![
            (config::THRESHOLD, 0),
            (config::PAGE_INSNS, 1),
            (config::RENT, 0),
            (config::RENT_BASE, 0),
            (config::WARM, 1),
            (config::INCREMENTAL, 1),
            (config::PROBE, 1),
        ],
        Tier::Jit => vec![
            (config::THRESHOLD, 1),
            (config::PAGE_INSNS, 0),
            (config::RENT, 0),
            (config::RENT_BASE, 0),
            (config::WARM, 2),
            (config::INCREMENTAL, 0),
            (config::PROBE, 0),
        ],
    }
}

/// The interpreter and the engine, driven with the same operations.
pub struct Pair {
    remote: Remote<EngineInstance>,
    emem: Box<dyn GuestMemory>,
    ecpu: RemoteCpu<EngineInstance>,
    imem: Box<dyn GuestMemory>,
    /// The address spaces forked from, most recent last (the interpreter's, the engine's).
    parents: Vec<(Box<dyn GuestMemory>, Box<dyn GuestMemory>)>,
    pub icpu: Cpu,
    /// Memory objects: the interpreter's and the engine's.
    objects: Vec<(Rc<SharedPages>, Rc<dyn SharedMemory>)>,
    /// The debugger's watch view set around every run ([`Pair::watch`]).
    view: Vec<(u64, Perms)>,
    /// Other threads of the address space: (interpreter, engine) CPUs ([`Pair::switch`]).
    threads: Vec<(Cpu, RemoteCpu<EngineInstance>)>,
}

/// Budget of one run: far more than any run here retires.
const BUDGET: u64 = 1000;

impl Pair {
    pub fn new(tier: Tier) -> Self {
        let instance = EngineInstance::from_module(engine_module()).unwrap();
        let remote = Remote::new(instance);
        for (key, value) in tier_settings(tier) {
            remote.configure(key, value);
        }
        Self {
            emem: Box::new(remote.new_memory()),
            ecpu: remote.new_cpu(),
            remote,
            imem: Box::new(PagedMemory::new()),
            parents: Vec::new(),
            icpu: Cpu::new(),
            objects: Vec::new(),
            view: Vec::new(),
            threads: Vec::new(),
        }
    }

    /// Another thread of this address space, with the current one's registers; returns its
    /// number for [`Pair::switch`].
    pub fn new_thread(&mut self) -> usize {
        let ctx = self.icpu.context();
        let mut icpu = Cpu::new();
        icpu.set_context(&ctx);
        let mut ecpu = self.remote.new_cpu();
        ecpu.set_context(&ctx);
        self.threads.push((icpu, ecpu));
        self.threads.len() - 1
    }

    /// Makes thread `t` the current one (the current one takes its place).
    pub fn switch(&mut self, t: usize) {
        let (i, e) = &mut self.threads[t];
        std::mem::swap(&mut self.icpu, i);
        std::mem::swap(&mut self.ecpu, e);
    }

    /// Whether the current address spaces were forked from others still held.
    pub fn has_parent(&self) -> bool {
        !self.parents.is_empty()
    }

    /// Drops the address spaces last forked from (the process that forked exits).
    pub fn drop_parent(&mut self) {
        self.parents.pop().expect("a fork");
    }

    /// What the host does with the functions the engine gives back.
    pub fn releases(&self, r: Releases) {
        self.remote.with_link(|e| e.set_releases(r));
    }

    /// The host's counters, and every release it was asked for.
    pub fn host(&self) -> (HostStats, Vec<(u32, u32)>) {
        self.remote
            .with_link(|e| (e.stats(), e.release_log().to_vec()))
    }

    /// Runs the current thread on from where it stopped (it must agree, as [`Pair::run`]).
    pub fn resume(&mut self) -> Event {
        let pc = self.icpu.pc();
        self.run(pc)
    }

    pub fn map(&mut self, addr: u64, perms: Perms, bytes: &[u8]) {
        self.imem.map(addr, PAGE_SIZE, perms).unwrap();
        self.emem.map(addr, PAGE_SIZE, perms).unwrap();
        self.poke(addr, bytes);
    }

    /// A memory object holding `bytes` (one page); returns its index.
    pub fn object(&mut self, bytes: &[u8]) -> usize {
        let mine = Rc::new(SharedPages::new(None));
        mine.write(0, bytes).unwrap();
        let theirs = Rc::new(self.remote.new_shared(None).unwrap());
        theirs.write(0, bytes).unwrap();
        self.objects.push((mine, theirs));
        self.objects.len() - 1
    }

    /// Maps page `first` of memory object `object` at `addr` on both sides.
    pub fn map_shared_page(&mut self, addr: u64, perms: Perms, object: usize, first: u64) {
        let (mine, theirs) = self.objects[object].clone();
        self.imem
            .map_shared(addr, PAGE_SIZE, perms, mine, first)
            .unwrap();
        self.emem
            .map_shared(addr, PAGE_SIZE, perms, theirs, first)
            .unwrap();
    }

    /// The dispatcher's counters by cause ([`wasmshim_cpu_remote::service::CAUSES`]).
    pub fn causes(&self) -> Vec<u64> {
        self.remote.causes()
    }

    /// A memory object whose first page a page source holds (`bytes`, zeros after; a file's
    /// page cache), on both sides; returns its number.
    pub fn object_over(&mut self, bytes: &[u8]) -> usize {
        let mut page = [0u8; PAGE];
        page[..bytes.len()].copy_from_slice(bytes);
        let mine = Rc::new(SharedPages::new(Some(Rc::new(OnePage(Some(page))))));
        let source: Rc<dyn wasmshim_cpu::PageSource> = Rc::new(OnePage(Some(page)));
        let theirs = Rc::new(self.remote.new_shared(Some((source, 1))).unwrap());
        self.objects.push((mine, theirs));
        self.objects.len() - 1
    }

    pub fn map_shared(&mut self, addr: u64, perms: Perms, object: usize) {
        let (mine, theirs) = self.objects[object].clone();
        self.imem
            .map_shared(addr, PAGE_SIZE, perms, mine, 0)
            .unwrap();
        self.emem
            .map_shared(addr, PAGE_SIZE, perms, theirs, 0)
            .unwrap();
    }

    pub fn poke(&mut self, addr: u64, bytes: &[u8]) {
        self.imem.poke(addr, bytes).unwrap();
        self.emem.poke(addr, bytes).unwrap();
    }

    /// A permission-checked write (as the guest's own stores are).
    pub fn write(&mut self, addr: u64, bytes: &[u8]) {
        self.imem.write(addr, bytes).unwrap();
        self.emem.write(addr, bytes).unwrap();
    }

    /// A permission-checked write both refuse, with the same fault.
    pub fn write_fails(&mut self, addr: u64, bytes: &[u8]) {
        let want = self.imem.write(addr, bytes);
        assert!(want.is_err(), "the interpreter took a write at {addr:#x}");
        assert_eq!(self.emem.write(addr, bytes), want);
    }

    /// A check for a write of `len` bytes at `addr`, which both must answer alike.
    pub fn check_write(&self, addr: u64, len: u64) -> Result<(), wasmshim_cpu::MemFault> {
        let want = self.imem.check(addr, len, wasmshim_cpu::Access::Write);
        assert_eq!(
            self.emem.check(addr, len, wasmshim_cpu::Access::Write),
            want
        );
        want
    }

    /// Reads `len` bytes at `addr` from both; they must agree.
    pub fn read(&self, addr: u64, len: usize) -> Vec<u8> {
        let (mut i, mut e) = (vec![0; len], vec![0; len]);
        self.imem.read(addr, &mut i).unwrap();
        self.emem.read(addr, &mut e).unwrap();
        assert_eq!(e, i, "{len} bytes at {addr:#x}");
        i
    }

    /// Maps one page at `addr` with `perms` from a page source holding `bytes` (one that fails
    /// for `None`), lazily on both sides.
    pub fn map_source(&mut self, addr: u64, perms: Perms, bytes: Option<&[u8]>) {
        let page = bytes.map(|b| {
            let mut p = [0u8; PAGE];
            p[..b.len()].copy_from_slice(b);
            p
        });
        for m in [&mut self.imem, &mut self.emem] {
            let source: Rc<dyn wasmshim_cpu::PageSource> = Rc::new(OnePage(page));
            m.map_source(addr, PAGE_SIZE, perms, source, 0).unwrap();
        }
    }

    /// Maps one page at `addr` from a page source that reads memory object `object` (each side
    /// its own): the engine's client reads the engine's object to give the page.
    pub fn map_source_over(&mut self, addr: u64, perms: Perms, object: usize) {
        let (mine, theirs) = self.objects[object].clone();
        let sources: [Rc<dyn wasmshim_cpu::PageSource>; 2] =
            [Rc::new(ObjectPage(mine)), Rc::new(ObjectPage(theirs))];
        for (m, s) in [&mut self.imem, &mut self.emem].into_iter().zip(sources) {
            m.map_source(addr, PAGE_SIZE, perms, s, 0).unwrap();
        }
    }

    /// The engine's memory object `object`.
    pub fn engine_object(&self, object: usize) -> Rc<dyn SharedMemory> {
        self.objects[object].1.clone()
    }

    /// Writes whole pages of memory object `object` on both sides, the engine's in bulk.
    pub fn write_pages(&self, object: usize, pages: &[(u64, &[u8])]) {
        let (mine, theirs) = self.objects[object].clone();
        for &(offset, bytes) in pages {
            mine.write(offset, bytes).unwrap();
        }
        theirs.write_pages(pages).unwrap();
    }

    /// Writes whole pages of memory object `object` on both sides as pages held to be read, which
    /// do not count until written (a restore's, `SharedMemory::write_uncounted`).
    pub fn write_uncounted(&self, object: usize, pages: &[(u64, &[u8])]) {
        let (mine, theirs) = self.objects[object].clone();
        mine.write_uncounted(pages).unwrap();
        theirs.write_uncounted(pages).unwrap();
    }

    /// The engine's handle of the current address space.
    pub fn engine_space(&self) -> u64 {
        self.emem
            .as_any()
            .and_then(|m| m.downcast_ref::<wasmshim_cpu_remote::RemoteMemory<EngineInstance>>())
            .map(wasmshim_cpu_remote::RemoteMemory::id)
            .expect("a remote memory")
    }

    /// The engine's client, for address spaces and frames of its own.
    pub fn remote(&self) -> &Remote<EngineInstance> {
        &self.remote
    }

    /// The decoded code pages the engine holds, as its client asks the kernel's budget of them.
    pub fn engine_code_pages(&self) -> usize {
        wasmshim_cpu::GuestCpu::code_cache_pages(&self.ecpu).0
    }

    /// The engine's CPU gives back its decoded code, as the kernel asks past its budget.
    pub fn engine_trim(&mut self) {
        wasmshim_cpu::GuestCpu::trim(&mut self.ecpu);
    }

    /// The engine's memory counts.
    pub fn engine_counts(&self) -> (u64, u64, u64, u64) {
        self.remote.memory_counts()
    }

    /// Both CPUs' virtual time (`CNTVCT_EL0`) for the runs that follow.
    pub fn set_vtime(&mut self, ns: u64) {
        self.icpu.set_virtual_time(ns);
        self.ecpu.set_virtual_time(ns);
    }

    /// What both list of their pages: `(addr, pages, perms, view)`, the view `zero`, the bytes
    /// of a page of its own, `source <index>` or `shared <index>`. They must agree.
    pub fn listing(&self) -> Vec<(u64, u64, Perms, String)> {
        let list = |m: &dyn GuestMemory| {
            let mut out = Vec::new();
            m.for_each_mapped(&mut |a, n, p, v| {
                let v = match v {
                    wasmshim_cpu::PageView::Zero => "zero".to_owned(),
                    wasmshim_cpu::PageView::Data(d, _) => format!("{:x?}", &d[..16]),
                    wasmshim_cpu::PageView::Source(_, i) => format!("source {i}"),
                    wasmshim_cpu::PageView::Shared(i) => format!("shared {i}"),
                };
                out.push((a, n, p, v));
            })
            .unwrap();
            out
        };
        let want = list(&*self.imem);
        assert_eq!(list(&*self.emem), want, "the pages listed");
        want
    }

    /// Both address spaces' census: pages of their own, pages mapped shared. They must agree.
    pub fn census(&self) -> (u64, u64) {
        let count = |m: &dyn GuestMemory| {
            let mut own = 0;
            let shared = m.census(&mut |_| own += 1).unwrap();
            (own, shared)
        };
        let want = count(&*self.imem);
        assert_eq!(count(&*self.emem), want, "the census");
        want
    }

    /// Pages the engine wanted of its sources, and those it held already.
    pub fn pages_given(&self) -> (u64, u64) {
        self.remote.pages_given()
    }

    /// A read both refuse, with the same fault.
    pub fn read_fails(&self, addr: u64, len: usize) {
        let (mut i, mut e) = (vec![0; len], vec![0; len]);
        let want = self.imem.read(addr, &mut i);
        assert!(want.is_err(), "the interpreter read {addr:#x}");
        assert_eq!(self.emem.read(addr, &mut e), want);
    }

    /// Reads a C string of at most `max` bytes at `addr` from both; they must agree.
    pub fn read_cstr(&self, addr: u64, max: usize) -> Option<Vec<u8>> {
        let want = self.imem.read_cstr(addr, max).unwrap();
        assert_eq!(
            self.emem.read_cstr(addr, max).unwrap(),
            want,
            "a string at {addr:#x}"
        );
        want
    }

    /// Sets the address space's top-byte ignore on both sides.
    pub fn set_top_byte_ignore(&mut self, on: bool) {
        self.imem.set_top_byte_ignore(on);
        self.emem.set_top_byte_ignore(on);
    }

    /// Reads the engine's client answered from the bytes a run carried back so far.
    pub fn carried_reads(&self) -> u64 {
        self.remote.carried_reads()
    }

    /// Writes the engine's client has held back to send with a later call so far.
    pub fn held_writes(&self) -> u64 {
        self.remote.held_writes()
    }

    pub fn unmap(&mut self, addr: u64) {
        self.imem.unmap(addr, PAGE_SIZE).unwrap();
        self.emem.unmap(addr, PAGE_SIZE).unwrap();
    }

    pub fn protect(&mut self, addr: u64, perms: Perms) {
        self.imem.protect(addr, PAGE_SIZE, perms).unwrap();
        self.emem.protect(addr, PAGE_SIZE, perms).unwrap();
    }

    /// Forks: the address spaces become copy-on-write copies of the current ones, which are
    /// kept ([`Pair::swap_parent`]). The registers carry on.
    pub fn fork(&mut self) {
        let (i, e) = (self.imem.duplicate(), self.emem.duplicate());
        let i = std::mem::replace(&mut self.imem, i);
        let e = std::mem::replace(&mut self.emem, e);
        self.parents.push((i, e));
    }

    /// Swaps the current address spaces with those last forked from.
    pub fn swap_parent(&mut self) {
        let (i, e) = self.parents.last_mut().expect("a fork");
        std::mem::swap(&mut self.imem, i);
        std::mem::swap(&mut self.emem, e);
    }

    /// Sets general register `r` on both.
    pub fn set_x(&mut self, r: usize, value: u64) {
        let CpuContext::A64(mut ctx) = self.icpu.context();
        ctx.x[r] = value;
        let ctx = CpuContext::A64(ctx);
        self.icpu.set_context(&ctx);
        self.ecpu.set_context(&ctx);
    }

    /// The watch view of the next runs (`deny` on each page; none: no view). As a debugger
    /// does, it is set for the duration of each run and cleared after it.
    pub fn watch(&mut self, view: &[(u64, Perms)]) {
        self.view = view.to_vec();
    }

    /// Gives the page at `addr` of both a frame of `bytes`, as a restore does.
    pub fn set_frame(&mut self, addr: u64, bytes: [u8; PAGE]) {
        let page = std::rc::Rc::new(bytes);
        let frame = wasmshim_cpu::new_frame(page.clone());
        self.imem.set_frame(addr, &*frame).unwrap();
        let frame = self.remote.new_frame(page, None);
        self.emem.set_frame(addr, &*frame).unwrap();
    }

    /// Both have the same bytes in the page at `addr` (read without a watch view).
    pub fn same_page(&self, addr: u64) {
        let (mut a, mut b) = (vec![0; PAGE], vec![0; PAGE]);
        self.imem.read(addr, &mut a).unwrap();
        self.emem.read(addr, &mut b).unwrap();
        assert!(a == b, "the page at {addr:#x} differs");
    }

    /// Engine statistics: (translated calls from the dispatcher, instructions retired in
    /// translated code).
    pub fn translated(&self) -> (u64, u64) {
        let s = self.remote.stats();
        (s[1], s[10])
    }

    /// Engine statistics: instructions translated code handed to the interpreter (`jit_step`
    /// and memory side exits).
    pub fn steps(&self) -> u64 {
        self.remote.stats()[9]
    }

    /// Runs both from `pc` (under the watch view, if one is set); they must agree on the
    /// event, every register, the retired count and the pages their memory objects count
    /// ([`SharedPages::counted_pages`]: an engine's reads count none).
    pub fn run(&mut self, pc: u64) -> Event {
        self.run_with(pc, BUDGET)
    }

    /// [`Pair::run`] with a budget of `budget` instructions.
    pub fn run_with(&mut self, pc: u64, budget: u64) -> Event {
        self.icpu.set_pc(pc);
        self.ecpu.set_pc(pc);
        let viewing = !self.view.is_empty();
        if viewing {
            assert!(self.imem.set_watch(&self.view));
            assert!(self.emem.set_watch(&self.view));
        }
        let want = self.icpu.run_until_event(&mut *self.imem, budget);
        let got = self.ecpu.run_until_event(&mut *self.emem, budget);
        if viewing {
            self.imem.set_watch(&[]);
            self.emem.set_watch(&[]);
        }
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
        let counted: usize = self
            .objects
            .iter()
            .map(|(mine, _)| mine.counted_pages())
            .sum();
        assert_eq!(
            self.engine_counts().1,
            counted as u64,
            "memory objects' counted pages after a run from {pc:#x}"
        );
        want
    }

    /// Runs from `pc`, which must reach a system call.
    pub fn syscall(&mut self, pc: u64) {
        let ev = self.run(pc);
        assert!(matches!(ev, Event::Syscall(_)), "{pc:#x}: {ev:?}");
    }

    /// [`Pair::syscall`] with a budget of `budget` instructions.
    pub fn syscall_with(&mut self, pc: u64, budget: u64) {
        let ev = self.run_with(pc, budget);
        assert!(matches!(ev, Event::Syscall(_)), "{pc:#x}: {ev:?}");
    }

    /// Runs from `pc`, which must fault fetching from `at` (no execute permission there).
    pub fn faults(&mut self, pc: u64, at: u64) {
        self.faults_on(pc, at, at, Access::Execute);
    }

    /// Runs from `pc`, which must fault at the instruction at `at` on an `access` of `addr`
    /// that the page's permissions (or the watch view) deny.
    pub fn faults_on(&mut self, pc: u64, at: u64, addr: u64, access: Access) {
        let ev = self.run(pc);
        let want = Event::Fault(Fault::Memory {
            pc: at,
            fault: MemFault {
                addr,
                access,
                kind: MemFaultKind::Protection,
            },
        });
        assert_eq!(ev, want, "a run from {pc:#x}");
    }

    /// Engine tuning ([`config`]).
    pub fn configure(&self, key: u64, value: u64) {
        self.remote.configure(key, value);
    }

    /// The run-time tier's counters: `[hot, compiled, cache hits, declined, refused,
    /// functions, wasm bytes, page states, cached translations, entries]`.
    pub fn tier(&self) -> Vec<u64> {
        self.remote.tier_stats()
    }

    /// Slots in the engine's function table and bytes of its linear memory.
    pub fn footprint(&self) -> (u64, usize) {
        self.remote.with_link(|e| (e.table_len(), e.memory_bytes()))
    }

    /// Runs `f` and returns how many instructions it retired in translated code.
    /// Engine statistics: the dispatcher's interpreted runs (a block, or a page's blocks in one
    /// call).
    pub fn dispatches(&self) -> u64 {
        self.remote.stats()[2]
    }

    pub fn translated_insns(&mut self, f: impl FnOnce(&mut Self)) -> u64 {
        let before = self.translated().1;
        f(self);
        self.translated().1 - before
    }
}

/// A page source of one page (pages past it zeros), or one that fails.
struct OnePage(Option<[u8; PAGE]>);

impl wasmshim_cpu::PageSource for OnePage {
    fn page(&self, index: u64) -> Result<wasmshim_cpu::PageRef, wasmshim_cpu::PageSourceError> {
        match (self.0, index) {
            (None, _) => Err(wasmshim_cpu::PageSourceError),
            (Some(p), 0) => Ok(Rc::new(p)),
            (Some(_), _) => Ok(Rc::new([0; PAGE])),
        }
    }
}

/// A page of the words `code` at `at` (zeros after).
pub fn words(code: &[u32]) -> Vec<u8> {
    let mut page: Vec<u8> = code.iter().flat_map(|w| w.to_le_bytes()).collect();
    page.resize(PAGE, 0);
    page
}

/// A page source that reads a memory object's page (pages past the first, zeros).
struct ObjectPage<T: ?Sized>(Rc<T>);

impl<T: SharedMemory + ?Sized> wasmshim_cpu::PageSource for ObjectPage<T> {
    fn page(&self, index: u64) -> Result<wasmshim_cpu::PageRef, wasmshim_cpu::PageSourceError> {
        let mut page = [0; PAGE];
        if index == 0 {
            self.0.read(0, &mut page)?;
        }
        Ok(Rc::new(page))
    }
}
