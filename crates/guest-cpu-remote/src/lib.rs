//! A [`GuestCpu`] and [`GuestMemory`] whose state lives in an *execution engine*: a core Wasm
//! module that a host instantiates on its own memory.
//!
//! Three layers, each usable without the others:
//!
//! * [`abi`]: the **engine core ABI** between any host and any engine module. The host knows
//!   only this: how to pass a call (a service number, up to 16 `u64` arguments and an input
//!   byte string) and get its reply (up to 16 `u64` values and an output byte string), and how
//!   to serve the engine's requests to compile translated code into its function table. It
//!   never learns the guest ISA or what the services mean.
//! * [`service`]: the services of the A64 engine (`wasmshim-aarch64-engine`): address spaces,
//!   CPUs, `run`. Both the engine and this crate's client implement them.
//! * [`RemoteCpu`] / [`RemoteMemory`]: the client, over any [`Link`] (a WIT import inside a
//!   component, or direct wasmtime calls in a native embedder). One `run_until_event` is one
//!   call; the syscall frame comes back by value and the result goes out with the next run.

#![no_std]
#![deny(unsafe_code)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::any::Any;
use core::cell::{Cell, RefCell};

use wasmshim_cpu::{
    A64Context, Access, CpuContext, Event, Fault, GuestCpu, GuestMemory, MapError, MemFault,
    MemFaultKind, PAGE_SIZE, PageRef, PageSource, PageSourceError, PageView, Perms, SharedMemory,
    SyscallFrame,
};

/// The engine core ABI (host ↔ engine module). See the crate documentation.
///
/// An engine module has **no imports**. It exports:
/// * `memory` (memory 0, 32-bit): its own and the guest's memory, shared with translated code;
/// * `EXPORT_TABLE`: a growable `funcref` table where the host installs translated code;
/// * `EXPORT_IO` `() -> i32`: the address of its `Io` block (fixed for its lifetime);
/// * `EXPORT_INPUT` `(len: i32) -> i32`: the address of a buffer of at least `len` bytes for
///   the next call's input;
/// * `EXPORT_CALL` `() -> i32`: performs the call described by the `Io` block and returns
///   `STATUS_DONE` (the reply is in the block), `STATUS_COMPILE` or `STATUS_RELEASE` (see
///   below).
///
/// **Compile requests.** On `STATUS_COMPILE`, `req_ptr`/`req_len` hold a core module that
/// may import only functions and the memory that the engine exports (module name `engine`),
/// and exports `req_funcs` functions named `f0`, `f1`, …. The host compiles and instantiates it
/// against the engine instance, appends the functions to the table, writes the first index to
/// `req_slot` (or `SLOT_DECLINED`) and calls `EXPORT_CALL` again to continue the same
/// call. The engine decides what to translate and when; the host decides whether to compile.
/// Neither choice may change what the guest observes.
///
/// **Release requests.** On `STATUS_RELEASE`, `req_slot` and `req_funcs` name one module a
/// compile request installed (exactly its first index and function count): the engine is done
/// with it, nothing it runs reaches those slots any more, and it asks only between blocks, never
/// with translated code on the stack. The host may set the slots to null and hand the range out
/// again; it writes 0 to `req_slot` if it took the range back (anything else: refused, counted
/// by the engine, never retried) and calls `EXPORT_CALL` again to continue the same call. A host
/// that ignores releases writes 0 and keeps the slots. (Added with the run-time tier's
/// reclaiming; a host that predates it sees an unknown status.)
pub mod abi {
    use core::mem::offset_of;

    /// The engine's memory export.
    pub const EXPORT_MEMORY: &str = "memory";
    /// The engine's function table export.
    pub const EXPORT_TABLE: &str = "__indirect_function_table";
    /// `() -> i32`: address of the [`Io`] block.
    pub const EXPORT_IO: &str = "jit_io";
    /// `(len: i32) -> i32`: address of an input buffer.
    pub const EXPORT_INPUT: &str = "jit_input";
    /// `() -> i32`: run (or continue) the call.
    pub const EXPORT_CALL: &str = "jit_call";
    /// `() -> i32`: address of the message of the panic that trapped the engine, a little-endian
    /// `u32` length and that many bytes of UTF-8 (length 0: no panic). An engine without it
    /// traps without a message.
    pub const EXPORT_PANIC: &str = "jit_panic";
    /// Translated modules import from this module name.
    pub const IMPORT_MODULE: &str = "engine";

    /// The call completed.
    pub const STATUS_DONE: i32 = 0;
    /// The engine asks for a module to be compiled before it can continue.
    pub const STATUS_COMPILE: i32 = 1;
    /// The engine gives a module back before it continues (`req_slot`, `req_funcs`).
    pub const STATUS_RELEASE: i32 = 2;
    /// `req_slot` value: the host did not install the module.
    pub const SLOT_DECLINED: u32 = u32::MAX;

    /// The first reply value of a call that wanted a page its source has not given, then
    /// source and index: the client gives it ([`super::service::SOURCE_PUT`]) and makes the same
    /// call again (every service a page can be wanted in does the same again).
    pub const WANTED: u64 = u64::MAX - 1;

    /// The first reply value of a call to a service the engine does not know, then the service
    /// number: client and engine are of different versions ([`VERSION`]).
    pub const UNKNOWN: u64 = u64::MAX - 2;

    /// The version of the services, their arguments, replies and output as this crate states
    /// them ([`super::service::VERSION`]); it moves whenever one of them changes.
    pub const VERSION: u64 = 1;

    /// Maximum arguments and reply values per call.
    pub const MAX_WORDS: usize = 16;

    /// The call block shared by host and engine (little-endian, `#[repr(C)]`, the same
    /// layout on every target).
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Io {
        /// In: the service number.
        pub service: u32,
        /// In: number of valid `args`.
        pub nargs: u32,
        /// In: bytes of input written at `jit_input(len)`.
        pub input_len: u32,
        /// Out: number of valid `values`.
        pub nvalues: u32,
        /// Out: the output bytes (valid until the next call).
        pub output_ptr: u32,
        pub output_len: u32,
        /// Compile request: the module bytes and the number of exported functions.
        pub req_ptr: u32,
        pub req_len: u32,
        pub req_funcs: u32,
        /// Compile reply: first table index of `f0`, or [`SLOT_DECLINED`].
        pub req_slot: u32,
        pub args: [u64; MAX_WORDS],
        pub values: [u64; MAX_WORDS],
    }

    pub const IO_SERVICE: usize = offset_of!(Io, service);
    pub const IO_NARGS: usize = offset_of!(Io, nargs);
    pub const IO_INPUT_LEN: usize = offset_of!(Io, input_len);
    pub const IO_NVALUES: usize = offset_of!(Io, nvalues);
    pub const IO_OUTPUT_PTR: usize = offset_of!(Io, output_ptr);
    pub const IO_OUTPUT_LEN: usize = offset_of!(Io, output_len);
    pub const IO_REQ_PTR: usize = offset_of!(Io, req_ptr);
    pub const IO_REQ_LEN: usize = offset_of!(Io, req_len);
    pub const IO_REQ_FUNCS: usize = offset_of!(Io, req_funcs);
    pub const IO_REQ_SLOT: usize = offset_of!(Io, req_slot);
    pub const IO_ARGS: usize = offset_of!(Io, args);
    pub const IO_VALUES: usize = offset_of!(Io, values);
    pub const IO_SIZE: usize = core::mem::size_of::<Io>();

    const _: () = assert!(IO_ARGS == 40 && IO_VALUES == 168 && IO_SIZE == 296);
}

/// Services of the A64 engine. Arguments and values are `u64`s; "fault" values are
/// `[0]` (ok) or `[1, addr, access, kind]` ([`encode_fault`]).
pub mod service {
    /// `() -> [mem]`
    pub const NEW_MEM: u32 = 1;
    /// `(mem) -> [mem]`: a copy-on-write copy.
    pub const DUP_MEM: u32 = 2;
    /// `(mem)`
    pub const FREE_MEM: u32 = 3;
    /// `() -> [cpu]`
    pub const NEW_CPU: u32 = 4;
    /// `(cpu, PENDING...) -> [cpu]`: applies the pending writes, then copies.
    pub const DUP_CPU: u32 = 5;
    /// `(cpu)`
    pub const FREE_CPU: u32 = 6;
    /// `(mem, addr, len, perms) -> [map error]`
    pub const MAP: u32 = 7;
    /// `(mem, addr, len) -> [map error]`
    pub const UNMAP: u32 = 8;
    /// `(mem, addr, len, perms) -> [map error]`
    pub const PROTECT: u32 = 9;
    /// `(mem, addr, len) -> fault`, output: the bytes.
    pub const READ: u32 = 10;
    /// `(mem, addr)`, input: the bytes `-> fault`
    pub const WRITE: u32 = 11;
    /// `(mem, addr)`, input: the bytes `-> fault` (ignores permissions)
    pub const POKE: u32 = 12;
    /// `(mem, addr, len, access) -> fault`
    pub const CHECK: u32 = 13;
    /// `(mem, addr) -> [perms bits, or 255 if unmapped]`
    pub const PERMS: u32 = 14;
    /// `(mem, addr, max) -> fault ++ [found]`, output: the string without the NUL.
    pub const READ_CSTR: u32 = 15;
    /// `(mem, addr, len) -> fault`
    pub const ZERO: u32 = 16;
    /// `(mem) -> [code epoch]`
    pub const CODE_EPOCH: u32 = 17;
    /// `(mem, addr) -> [code version]`
    pub const CODE_VERSION: u32 = 18;
    /// `(mem, addr) -> fault ++ [word]`
    pub const FETCH: u32 = 19;
    /// `(cpu, mem, budget, virtual time, PENDING...) -> [kind, retired, pc, sp, tp, payload...]`
    /// (see [`super::run_kind`]); input: deferred writes ([`WRITES`]), applied before it runs.
    /// Output, when it stopped at a system call: guest memory at its second argument, as many bytes
    /// as a read there could take, up to [`super::CARRY`] and the end of its page (none if a read
    /// there faults).
    pub const RUN: u32 = 20;
    /// `(cpu, PENDING...)`, output: the context ([`super::encode_context`]).
    pub const GET_CONTEXT: u32 = 21;
    /// `(cpu)`, input: the context.
    pub const SET_CONTEXT: u32 = 22;
    /// `() -> [counter...]`: engine statistics (never guest-visible).
    pub const STATS: u32 = 23;
    /// `(key, value)`: engine tuning (never guest-visible). Keys in [`super::config`].
    pub const CONFIG: u32 = 24;
    /// `()`, output: text, the instructions translated code handed to the interpreter, by
    /// shape and count (engines built with step statistics; diagnostics only).
    pub const STEP_SHAPES: u32 = 25;
    /// `(has source, pages) -> [id, source]`, output: the sources dropped ([`MAP_SOURCE`]): a new
    /// memory object ([`wasmshim_cpu::SharedPages`] in the engine), its first `pages` pages a
    /// new source's if it has one (zeros past them).
    pub const SHARED_NEW: u32 = 26;
    /// `(id)`: drops the client's handle (mappings keep the object alive).
    pub const SHARED_FREE: u32 = 27;
    /// `(id, offset, len) -> status; output`: reads object bytes (status 0: ok).
    pub const SHARED_READ: u32 = 28;
    /// `(id, offset; input) -> status`: writes object bytes.
    pub const SHARED_WRITE: u32 = 29;
    /// `(id, offset) -> status`: zeroes the object from `offset` on.
    pub const SHARED_ZERO_FROM: u32 = 30;
    /// `(mem, addr, len, perms, id, first) -> map error code`: [`wasmshim_cpu::GuestMemory::map_shared`].
    pub const MAP_SHARED: u32 = 31;
    /// `(mem)`, input: `(page address, denied perms)` pairs of little-endian `u64`s `-> [ok]`:
    /// [`wasmshim_cpu::GuestMemory::set_watch`] (no pairs: clear the view).
    pub const SET_WATCH: u32 = 32;
    /// `() -> [hot, compiled, cache hits, declined, refused, functions, wasm bytes, page states,
    /// cached translations, entries, evicted, release errors, live functions, idle
    /// translations, instructions translated, retranslations]`: the run-time tier's counters
    /// and what it holds in the engine's memory (never guest-visible).
    pub const TIER_STATS: u32 = 33;
    /// `(mem, on) -> [was on]`: [`wasmshim_cpu::GuestMemory::set_top_byte_ignore`] (an engine
    /// without it answers nothing: off).
    pub const SET_TOP_BYTE_IGNORE: u32 = 34;
    /// `()`, input: deferred writes ([`super::deferred`]), applied in order. Each was made to
    /// pages a write had reached since the last change of mappings, so none faults; one that
    /// does is a broken client, and the engine traps.
    pub const WRITES: u32 = 35;
    /// `(mem, addr, len, perms, first) -> [map error code, source]`, output: the handles of the
    /// sources the engine dropped since it last said (little-endian `u64`s), which it may give
    /// again: [`wasmshim_cpu::GuestMemory::map_source`] over a new source whose pages the client
    /// gives when the engine wants them ([`super::abi::WANTED`], [`SOURCE_PUT`]).
    pub const MAP_SOURCE: u32 = 36;
    /// `(source, index, how, key...) -> [taken]`: page `index` of `source`, which the engine
    /// wanted. `how` 0: input the page's bytes, or none if the client's source failed (the access
    /// that wanted it then faults); 1: the same, with its key ([`wasmshim_cpu::PageSource::key`],
    /// three words); 2: only the key, `taken` 1 if the engine holds a page under it and took that.
    pub const SOURCE_PUT: u32 = 37;
    /// `(mem, start, end) -> [next, unlisted]`, output: records of `addr, pages, perms, kind,
    /// a, b` (`u64`s; kind 0: zeros, 1: bytes of its own, `a` its frame
    /// ([`wasmshim_cpu::PageView::Data`]), the page's bytes after the record, 2: page `b` of
    /// source `a`, 3: page `a` of its memory object), up to about a MiB; `next`
    /// is where to go on from (`end`: done), `unlisted` 1 if the space cannot list its pages:
    /// [`wasmshim_cpu::GuestMemory::for_each_mapped_in`].
    pub const LIST: u32 = 38;
    /// `(mem) -> [pages mapped shared]`, output: an id per page with bytes of its own:
    /// [`wasmshim_cpu::GuestMemory::census`].
    pub const CENSUS: u32 = 39;
    /// `() -> [private pages, object pages, page-table leaves, bytes per leaf, clean pages, memory]`:
    /// the engine's memory counts ([`wasmshim_cpu::private_pages`] and the others; clean pages:
    /// those held under their names, [`SOURCE_PUT`], that an address space holds; memory: the
    /// bytes of its linear memory).
    pub const COUNTS: u32 = 40;
    /// `(id, offset, len) -> status`: zeroes `len` bytes of the object from `offset`, making no
    /// page it does not hold.
    pub const SHARED_ZERO_RANGE: u32 = 41;
    /// `() -> [exit jumps, absent, absent translated, stale, current, epoch moves, TLB fills,
    /// regions dropped, last cut translated, steps by class (six)]`: the dispatcher's counters by
    /// cause (never guest-visible). Exit jumps: translated code returned to continue elsewhere,
    /// by the target's chain entry; TLB fills: translated code's misses in the software TLB;
    /// regions dropped: translations let go, most because their page's code changed; steps by
    /// class: as `wasmshim_aarch64_engine::dispatch::step_classes` (zeros without step statistics).
    pub const CAUSES: u32 = 42;
    /// `(id) -> status`, input: records of an offset (a little-endian `u64`) and the bytes of a
    /// page to write there: many pages of an object in one call (a restore); status 0: all
    /// written.
    pub const SHARED_WRITE_PAGES: u32 = 43;
    /// `()`: the call that wanted pages ([`super::abi::WANTED`]) is done: the engine lets go of
    /// the pages and failures given for it ([`SOURCE_PUT`]). Until then a call made again finds
    /// every page given since, however often it reads one.
    pub const SOURCE_SETTLE: u32 = 44;
    /// `(mem) -> [failed, error]`, input: records of `addr, frame, given` (`u64`s) and, where
    /// `given` is 1, the frame's page after the record (2: its name, three `u64`s as
    /// [`SOURCE_PUT`]'s, then its page; the engine takes the page it holds under that name, if any,
    /// else keeps this one under it): each page at `addr` holds frame `frame`
    /// ([`wasmshim_cpu::GuestMemory::set_frames`]), a frame's page sent with the first record that
    /// names it. Every address space given one frame holds one page, shared copy-on-write.
    /// `failed`: the index of the record that failed (`u64::MAX`: none) and its
    /// [`super::map_error_code`].
    pub const SET_FRAMES: u32 = 45;
    /// `()`: no frame of [`SET_FRAMES`] is named again (the restore is done); the engine lets go
    /// of them, and the pages stay with the address spaces that hold them.
    pub const FRAMES_DONE: u32 = 46;
    /// `(mem)`, output: the address space's page-table leaves, each by the first address it maps
    /// (`u64`s; [`wasmshim_cpu::GuestMemory::table_leaves`]).
    pub const TABLE_LEAVES: u32 = 47;
    /// `(mem) -> status`, input: addresses (`u64`s): the leaves that map each are made
    /// ([`wasmshim_cpu::GuestMemory::make_table_leaves`]); status a [`super::map_error_code`].
    pub const MAKE_TABLE_LEAVES: u32 = 48;
    /// `(start) -> []`, output: records of `mem, page, instructions` (`u64`s, every page counted):
    /// the instructions interpreted so far by address space and page number
    /// (`wasmshim_aarch64_engine::dispatch::interpreted_pages`), each space by its handle
    /// (`u64::MAX`: one freed since). `start` 1 starts the count afresh; until then it is off and
    /// the list empty.
    pub const INTERPRETED_PAGES: u32 = 49;
    /// `() -> [pages, bytes per page]`: the decoded code pages every CPU of the engine holds
    /// ([`wasmshim_cpu::GuestCpu::code_cache_pages`]).
    pub const CODE_CACHE: u32 = 50;
    /// `(cpu)`: the CPU gives back its share of decoded code ([`wasmshim_cpu::GuestCpu::trim`]),
    /// which changes nothing the guest sees.
    pub const TRIM: u32 = 51;
    /// `(id) -> status`, input as [`SHARED_WRITE_PAGES`]: the pages written as pages held to be
    /// read, which do not count until written (`SharedMemory::write_uncounted`); status 0: all
    /// written.
    pub const SHARED_WRITE_UNCOUNTED: u32 = 52;
    /// `() -> [version]`: the engine's [`super::abi::VERSION`]. An engine that predates it
    /// answers nothing.
    pub const VERSION: u32 = 53;

    /// The pending register writes that ride along with `RUN`, `DUP_CPU` and `GET_CONTEXT`:
    /// `mask, x0, pc, sp, tp` (bits of `mask`: 1 = x0, 2 = pc, 4 = sp, 8 = tp).
    pub const PENDING_WORDS: usize = 5;
}

/// Most bytes of guest memory a run carries back with a system call ([`service::RUN`]): a
/// system call's second argument is often what it reads (a buffer, an `iovec` array, a path).
pub const CARRY: u64 = 512;

/// Guest-memory writes a client holds back to send with the next call ([`service::WRITES`],
/// [`service::RUN`]'s input): records of `mem, addr, len` (`u64` little-endian) and then `len`
/// bytes, one after another.
pub mod deferred {
    use alloc::vec::Vec;

    /// Bytes of a record's head.
    pub const HEAD: usize = 24;

    /// Appends one record.
    pub fn push(out: &mut Vec<u8>, mem: u64, addr: u64, data: &[u8]) {
        out.extend_from_slice(&mem.to_le_bytes());
        out.extend_from_slice(&addr.to_le_bytes());
        out.extend_from_slice(&(data.len() as u64).to_le_bytes());
        out.extend_from_slice(data);
    }

    /// The records of `b`, in order: `(mem, addr, bytes)`. `None` for bytes that are no
    /// sequence of whole records.
    pub fn records(b: &[u8]) -> Option<Vec<(u64, u64, &[u8])>> {
        let mut out = Vec::new();
        let mut rest = b;
        while !rest.is_empty() {
            let word = |i: usize| -> Option<u64> {
                Some(u64::from_le_bytes(rest.get(i..i + 8)?.try_into().ok()?))
            };
            let (mem, addr, len) = (word(0)?, word(8)?, word(16)?);
            let len = usize::try_from(len).ok()?;
            let end = HEAD.checked_add(len)?;
            out.push((mem, addr, rest.get(HEAD..end)?));
            rest = &rest[end..];
        }
        Some(out)
    }
}

/// [`service::CONFIG`] keys.
pub mod config {
    /// Executions of a block before its page is translated (`0`: no block trigger; with no
    /// page trigger either, [`PAGE_INSNS`], the tier is off).
    pub const THRESHOLD: u64 = 1;
    /// Maximum blocks per region.
    pub const REGION_BLOCKS: u64 = 2;
    /// Most functions the run-time tier appends to the host's table.
    pub const MAX_FUNCS: u64 = 3;
    /// Most records the run-time tier keeps (page states plus cached translations).
    pub const MAX_RECORDS: u64 = 4;
    /// The run-time tier's policy (`wasmshim_translate::tier::Policy`): `warm`,
    /// `retranslations`, `page_insns`, `incremental` (0 or 1), `budget`, `probe` (0 or 1),
    /// `rent`, `rent_base`.
    pub const WARM: u64 = 5;
    pub const RETRANSLATIONS: u64 = 6;
    pub const PAGE_INSNS: u64 = 7;
    pub const INCREMENTAL: u64 = 8;
    pub const BUDGET: u64 = 9;
    pub const PROBE: u64 = 10;
    pub const RENT: u64 = 11;
    pub const RENT_BASE: u64 = 12;
}

/// `RUN` reply kinds.
pub mod run_kind {
    /// The budget ran out.
    pub const YIELD: u64 = 0;
    /// Payload: number, `args[6]`.
    pub const SYSCALL: u64 = 1;
    /// Payload: fault pc, addr, access, kind.
    pub const FAULT_MEMORY: u64 = 2;
    /// Payload: fault pc, insn.
    pub const FAULT_UNDEFINED: u64 = 3;
    /// Payload: fault pc, imm.
    pub const FAULT_BREAKPOINT: u64 = 4;
    /// Payload: fault pc, addr.
    pub const FAULT_ALIGNMENT: u64 = 5;
    /// The run stopped short of a memory fault, at a page its source has not given: payload
    /// source, index, the retired count when the call began. The client gives the page
    /// ([`super::service::SOURCE_PUT`]) and runs on, without pending registers and with the
    /// rest of its budget: the guest sees one run.
    pub const WANTED: u64 = 6;
}

/// Encodes an [`Event`] as `RUN` reply words (after `kind`, `retired`, `pc`, `sp`, `tp`).
pub fn encode_event(event: &Event, out: &mut Vec<u64>) -> u64 {
    match *event {
        Event::Yield => run_kind::YIELD,
        Event::Syscall(f) => {
            out.push(f.number);
            out.extend_from_slice(&f.args);
            run_kind::SYSCALL
        }
        Event::Fault(Fault::Memory { pc, fault }) => {
            out.extend_from_slice(&[
                pc,
                fault.addr,
                access_code(fault.access),
                kind_code(fault.kind),
            ]);
            run_kind::FAULT_MEMORY
        }
        Event::Fault(Fault::Undefined { pc, insn }) => {
            out.extend_from_slice(&[pc, u64::from(insn)]);
            run_kind::FAULT_UNDEFINED
        }
        Event::Fault(Fault::Breakpoint { pc, imm }) => {
            out.extend_from_slice(&[pc, u64::from(imm)]);
            run_kind::FAULT_BREAKPOINT
        }
        Event::Fault(Fault::Alignment { pc, addr }) => {
            out.extend_from_slice(&[pc, addr]);
            run_kind::FAULT_ALIGNMENT
        }
    }
}

/// Decodes [`encode_event`]'s words (`pc` is the CPU's PC after the run).
pub fn decode_event(kind: u64, pc: u64, p: &[u64]) -> Event {
    let at = |i: usize| p.get(i).copied().unwrap_or(0);
    match kind {
        run_kind::SYSCALL => Event::Syscall(SyscallFrame {
            number: at(0),
            pc,
            args: [at(1), at(2), at(3), at(4), at(5), at(6)],
        }),
        run_kind::FAULT_MEMORY => Event::Fault(Fault::Memory {
            pc: at(0),
            fault: MemFault {
                addr: at(1),
                access: access_of(at(2)),
                kind: kind_of(at(3)),
            },
        }),
        run_kind::FAULT_UNDEFINED => Event::Fault(Fault::Undefined {
            pc: at(0),
            insn: at(1) as u32,
        }),
        run_kind::FAULT_BREAKPOINT => Event::Fault(Fault::Breakpoint {
            pc: at(0),
            imm: at(1) as u16,
        }),
        run_kind::FAULT_ALIGNMENT => Event::Fault(Fault::Alignment {
            pc: at(0),
            addr: at(1),
        }),
        _ => Event::Yield,
    }
}

pub fn access_code(a: Access) -> u64 {
    match a {
        Access::Read => 0,
        Access::Write => 1,
        Access::Execute => 2,
    }
}

pub fn access_of(v: u64) -> Access {
    match v {
        1 => Access::Write,
        2 => Access::Execute,
        _ => Access::Read,
    }
}

fn kind_code(k: MemFaultKind) -> u64 {
    match k {
        MemFaultKind::Unmapped => 0,
        MemFaultKind::Protection => 1,
    }
}

fn kind_of(v: u64) -> MemFaultKind {
    if v == 1 {
        MemFaultKind::Protection
    } else {
        MemFaultKind::Unmapped
    }
}

/// `[0]` or `[1, addr, access, kind]`.
pub fn encode_fault(r: Result<(), MemFault>, out: &mut Vec<u64>) {
    match r {
        Ok(()) => out.push(0),
        Err(f) => out.extend_from_slice(&[1, f.addr, access_code(f.access), kind_code(f.kind)]),
    }
}

/// The inverse of [`encode_fault`]; returns the result and the number of words used.
pub fn decode_fault(v: &[u64]) -> (Result<(), MemFault>, usize) {
    if v.first().copied().unwrap_or(1) == 0 {
        return (Ok(()), 1);
    }
    let at = |i: usize| v.get(i).copied().unwrap_or(0);
    (
        Err(MemFault {
            addr: at(1),
            access: access_of(at(2)),
            kind: kind_of(at(3)),
        }),
        4,
    )
}

pub fn map_error_code(r: Result<(), MapError>) -> u64 {
    match r {
        Ok(()) => 0,
        Err(MapError::Unaligned) => 1,
        Err(MapError::OutOfRange) => 2,
        Err(MapError::NotMapped) => 3,
        Err(MapError::Unsupported) => 4,
    }
}

pub fn map_error_of(v: u64) -> Result<(), MapError> {
    match v {
        0 => Ok(()),
        1 => Err(MapError::Unaligned),
        2 => Err(MapError::OutOfRange),
        4 => Err(MapError::Unsupported),
        _ => Err(MapError::NotMapped),
    }
}

pub fn perms_code(p: Perms) -> u64 {
    u64::from(p.read()) | u64::from(p.write()) << 1 | u64::from(p.exec()) << 2
}

pub fn perms_of(v: u64) -> Perms {
    Perms::new(v & 1 != 0, v & 2 != 0, v & 4 != 0)
}

/// Bytes of an encoded [`CpuContext`].
pub const CONTEXT_BYTES: usize = 8 * (31 + 6) + 16 * 32;

/// Serializes a context: x0–x30, sp, pc, flags, fpsr, fpcr, tp (u64 LE), then v0–v31 (u128 LE).
pub fn encode_context(c: &CpuContext, out: &mut Vec<u8>) {
    let CpuContext::A64(c) = c;
    for x in c.x {
        out.extend_from_slice(&x.to_le_bytes());
    }
    for v in [c.sp, c.pc, c.flags, c.fpsr, c.fpcr, c.tp] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    for v in c.v {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

/// The inverse of [`encode_context`] (missing bytes read as zero).
pub fn decode_context(b: &[u8]) -> CpuContext {
    let u64_at = |i: usize| {
        let mut w = [0u8; 8];
        if let Some(s) = b.get(i..i + 8) {
            w.copy_from_slice(s);
        }
        u64::from_le_bytes(w)
    };
    let mut c = A64Context::default();
    for (i, x) in c.x.iter_mut().enumerate() {
        *x = u64_at(8 * i);
    }
    let o = 8 * 31;
    c.sp = u64_at(o);
    c.pc = u64_at(o + 8);
    c.flags = u64_at(o + 16);
    c.fpsr = u64_at(o + 24);
    c.fpcr = u64_at(o + 32);
    c.tp = u64_at(o + 40);
    let o = 8 * 37;
    for (i, v) in c.v.iter_mut().enumerate() {
        let mut w = [0u8; 16];
        if let Some(s) = b.get(o + 16 * i..o + 16 * i + 16) {
            w.copy_from_slice(s);
        }
        *v = u128::from_le_bytes(w);
    }
    CpuContext::A64(c)
}

/// A reply: values and output bytes. Reused across calls to avoid allocations.
#[derive(Clone, Debug, Default)]
pub struct Reply {
    pub values: Vec<u64>,
    pub output: Vec<u8>,
}

/// How a client reaches an engine: one call per [`abi`] call.
pub trait Link {
    /// Performs `service(args, input)` and fills `reply`. Panics (traps) if the engine is
    /// gone or broken: a CPU backend has no way to report that to its caller, and a broken
    /// engine is as fatal as a broken interpreter.
    fn call(&mut self, service: u32, args: &[u64], input: &[u8], reply: &mut Reply);
}

/// The shared connection: link plus a reusable reply, and the writes held back.
pub struct Conn<L> {
    link: L,
    reply: Reply,
    held: Held,
    carried: Carried,
    /// The page sources the engine's address spaces and objects map, by the engine's handle.
    sources: alloc::collections::BTreeMap<u64, Rc<dyn PageSource>>,
    /// Pages given to the engine when it wanted them, and those of them it held already under
    /// their key (statistics).
    given: u64,
    shared_given: u64,
    /// Calls in progress that may want pages ([`Remote::exec`], a run), nested when a source
    /// reads an engine object to give one.
    depth: u32,
    /// Pages were given since the last settle.
    unsettled: bool,
    /// The next frame's number ([`service::SET_FRAMES`]), and how many frames are alive: the
    /// engine lets go of its frames when the last is dropped.
    next_frame: u64,
    live_frames: u64,
}

/// Where a listing of every page ends: the last page's address.
const LIST_END: u64 = !(PAGE_SIZE - 1);

/// Most bytes of writes held back at once; a write past them is sent by itself.
const HELD_BYTES: usize = 64 * 1024;

/// Guest-memory writes held back until the next call ([`deferred`]), and the pages they may
/// go to: those a write reached since mappings last changed, which a write cannot fault on
/// (a fault is `Unmapped` or `Protection`, and only a change of mappings or permissions makes
/// either). Every call but `RUN` sends the held writes first, so whatever the engine does or
/// answers sees them, in their order; `RUN` carries them.
#[derive(Default)]
struct Held {
    records: Vec<u8>,
    /// `(mem, page number)` pages a write has reached.
    writable: BTreeSet<(u64, u64)>,
    /// Writes held back so far (statistics).
    count: u64,
}

/// Guest memory the last run carried back with a system call ([`service::RUN`]'s output): up
/// to [`CARRY`] bytes at its second argument, read when the run stopped. They stand until a call
/// that may change guest memory or a write through any address space; until then a read that
/// lies within them is answered here, as the engine would answer it.
#[derive(Default)]
struct Carried {
    mem: u64,
    addr: u64,
    bytes: Vec<u8>,
    /// Reads answered from them so far (statistics).
    answered: u64,
}

impl Carried {
    /// The carried bytes from `addr` on, if `addr` lies within them in `mem`.
    fn from(&self, mem: u64, addr: u64) -> Option<&[u8]> {
        let off = usize::try_from(addr.checked_sub(self.addr)?).ok()?;
        (mem == self.mem && off < self.bytes.len()).then(|| &self.bytes[off..])
    }

    /// Fills `buf` from the carried bytes if they hold all of it.
    fn read(&mut self, mem: u64, addr: u64, buf: &mut [u8]) -> bool {
        let Some(have) = self.from(mem, addr).and_then(|b| b.get(..buf.len())) else {
            return false;
        };
        buf.copy_from_slice(have);
        self.answered += 1;
        true
    }

    /// [`GuestMemory::read_cstr`] from the carried bytes, if they settle it: the NUL among
    /// the first `max` bytes, or `max` bytes without one.
    fn cstr(&mut self, mem: u64, addr: u64, max: usize) -> Option<Option<Vec<u8>>> {
        let have = self.from(mem, addr)?;
        let have = &have[..have.len().min(max)];
        let s = match have.iter().position(|&b| b == 0) {
            Some(end) => Some(have[..end].to_vec()),
            None if have.len() == max => None,
            None => return None,
        };
        self.answered += 1;
        Some(s)
    }
}

impl Held {
    /// The page numbers `[addr, addr + len)` covers (`len` > 0, no overflow).
    fn pages(addr: u64, len: usize) -> Option<core::ops::RangeInclusive<u64>> {
        let last = addr.checked_add(len.checked_sub(1)? as u64)?;
        Some(addr / PAGE_SIZE..=last / PAGE_SIZE)
    }

    /// Holds a write back if every page it covers is known writable and there is room.
    fn hold(&mut self, mem: u64, addr: u64, data: &[u8]) -> bool {
        let Some(mut pages) = Self::pages(addr, data.len()) else {
            return false;
        };
        if self.records.len() + deferred::HEAD + data.len() > HELD_BYTES
            || !pages.all(|p| self.writable.contains(&(mem, p)))
        {
            return false;
        }
        deferred::push(&mut self.records, mem, addr, data);
        self.count += 1;
        true
    }

    /// A write of `[addr, addr + len)` succeeded.
    fn reached(&mut self, mem: u64, addr: u64, len: usize) {
        if let Some(pages) = Self::pages(addr, len) {
            for p in pages {
                self.writable.insert((mem, p));
            }
        }
    }
}

/// Services that change nothing in guest memory, after which the carried bytes still stand.
fn reads_only(svc: u32) -> bool {
    matches!(
        svc,
        service::READ
            | service::READ_CSTR
            | service::CHECK
            | service::PERMS
            | service::GET_CONTEXT
            | service::STATS
            | service::TIER_STATS
            | service::CAUSES
            | service::SHARED_READ
            | service::LIST
            | service::CENSUS
            | service::COUNTS
            | service::TABLE_LEAVES
            | service::CODE_CACHE
            | service::TRIM
    )
}

/// Services after which the pages known writable stay so: none changes a mapping or its
/// permissions, or reuses an address space's handle.
fn keeps_writable(svc: u32) -> bool {
    !matches!(
        svc,
        service::FREE_MEM
            | service::MAP
            | service::UNMAP
            | service::PROTECT
            | service::MAP_SHARED
            | service::SET_WATCH
            | service::SET_TOP_BYTE_IGNORE
            | service::MAP_SOURCE
    )
}

impl<L: Link> Conn<L> {
    /// Performs a call: the held writes go first (with `RUN`, as its input).
    fn call(&mut self, svc: u32, args: &[u64], input: &[u8]) {
        if !reads_only(svc) {
            self.carried.bytes.clear();
        }
        if svc == service::RUN {
            debug_assert!(input.is_empty(), "RUN's input is the held writes");
            self.link
                .call(svc, args, &self.held.records, &mut self.reply);
            self.held.records.clear();
        } else {
            self.flush();
            self.link.call(svc, args, input, &mut self.reply);
        }
        if !keeps_writable(svc) {
            self.held.writable.clear();
        }
    }

    /// The outermost call that wanted pages is done: the engine lets go of what it was given
    /// for it ([`service::SOURCE_SETTLE`]). A call made while a source gives a page (it may read
    /// an engine object) is not the outermost.
    fn leave(&mut self) {
        self.depth -= 1;
        if self.depth == 0 && self.unsettled {
            self.unsettled = false;
            let mut reply = Reply::default();
            self.link.call(service::SOURCE_SETTLE, &[], &[], &mut reply);
        }
    }

    /// Forgets the sources the engine says it dropped (the output of `MAP_SOURCE`, `SHARED_NEW`).
    fn forget_dropped(&mut self) {
        for w in self.reply.output.as_chunks::<8>().0 {
            self.sources.remove(&u64::from_le_bytes(*w));
        }
    }

    /// Sends the held writes.
    fn flush(&mut self) {
        if !self.held.records.is_empty() {
            self.carried.bytes.clear();
            self.link
                .call(service::WRITES, &[], &self.held.records, &mut self.reply);
            self.held.records.clear();
        }
    }
}

/// A handle to an engine, shared by every CPU and address space it hosts.
pub struct Remote<L: Link> {
    conn: Rc<RefCell<Conn<L>>>,
}

impl<L: Link> Clone for Remote<L> {
    fn clone(&self) -> Self {
        Self {
            conn: self.conn.clone(),
        }
    }
}

impl<L: Link + 'static> Remote<L> {
    /// Wraps a link to a freshly created engine.
    pub fn new(link: L) -> Self {
        Self {
            conn: Rc::new(RefCell::new(Conn {
                link,
                reply: Reply::default(),
                held: Held::default(),
                carried: Carried::default(),
                sources: alloc::collections::BTreeMap::new(),
                given: 0,
                shared_given: 0,
                depth: 0,
                unsettled: false,
                next_frame: 0,
                live_frames: 0,
            })),
        }
    }

    /// Calls a service; `f` reads the reply.
    pub fn call<R>(
        &self,
        service: u32,
        args: &[u64],
        input: &[u8],
        f: impl FnOnce(&Reply) -> R,
    ) -> R {
        f(&self.exec(service, args, input).reply)
    }

    /// Whether the engine speaks this client's version of the services ([`abi::VERSION`]): a
    /// node checks once, when it opens its engine, and says what it found.
    ///
    /// # Errors
    ///
    /// The versions, in words, when they differ or the engine says none.
    pub fn check_version(&self) -> Result<(), String> {
        let found = self.call(service::VERSION, &[], &[], |r| r.values.clone());
        match found[..] {
            [v] if v == abi::VERSION => Ok(()),
            [v] => Err(format!(
                "the engine speaks version {v} of its services, this client version {}",
                abi::VERSION
            )),
            _ => Err(format!(
                "the engine predates versions of its services; this client speaks version {}",
                abi::VERSION
            )),
        }
    }

    /// Performs a call to its end: a page its source has not given ([`abi::WANTED`]) is given
    /// and the same call made again. The connection is returned borrowed, its reply the call's.
    fn exec(&self, svc: u32, args: &[u64], input: &[u8]) -> core::cell::RefMut<'_, Conn<L>> {
        self.conn.borrow_mut().depth += 1;
        let mut last = None;
        loop {
            let mut c = self.conn.borrow_mut();
            c.call(svc, args, input);
            if let [abi::UNKNOWN, s, ..] = c.reply.values[..]
                && svc != service::VERSION
            {
                panic!(
                    "the engine does not know service {s}: it is of another version than its \
                     client (see `Remote::check_version`)"
                );
            }
            let [abi::WANTED, source, index, ..] = c.reply.values[..] else {
                c.leave();
                return c;
            };
            drop(c);
            self.give_new(svc, &mut last, source, index);
        }
    }

    /// Gives a page a call wanted, which must not be the page it wanted last: the engine keeps
    /// what it was given until the call is settled, so a page wanted again means a call that
    /// can make no progress, and the node stops saying so rather than spin.
    fn give_new(&self, svc: u32, last: &mut Option<(u64, u64)>, source: u64, index: u64) {
        assert!(
            *last != Some((source, index)),
            "the engine wanted page {index} of source {source} again after it was given \
             (service {svc}): the call makes no progress"
        );
        *last = Some((source, index));
        self.give(source, index);
    }

    /// Gives the engine page `index` of `source`, which it wanted ([`abi::WANTED`]). A page with
    /// a key ([`PageSource::key`]) is named first: the engine may hold it already. The source is
    /// read with the connection free: it may read a memory object of the engine.
    fn give(&self, source: u64, index: u64) {
        let s = self
            .conn
            .borrow()
            .sources
            .get(&source)
            .expect("the engine wants a page of a source it was given")
            .clone();
        let key = s.key(index);
        let [k0, k1, k2] = key.unwrap_or_default();
        let mut reply = Reply::default();
        {
            let mut c = self.conn.borrow_mut();
            c.given += 1;
            c.unsettled = true;
            if key.is_some() {
                c.link.call(
                    service::SOURCE_PUT,
                    &[source, index, 2, k0, k1, k2],
                    &[],
                    &mut reply,
                );
                if reply.values.first() == Some(&1) {
                    c.shared_given += 1;
                    return;
                }
            }
        }
        let page = s.page(index);
        let bytes: &[u8] = match &page {
            Ok(p) => &p[..],
            Err(_) => &[],
        };
        let has = u64::from(key.is_some());
        self.conn.borrow_mut().link.call(
            service::SOURCE_PUT,
            &[source, index, has, k0, k1, k2],
            bytes,
            &mut reply,
        );
    }

    fn value(&self, service: u32, args: &[u64]) -> u64 {
        self.call(service, args, &[], |r| {
            r.values.first().copied().unwrap_or(0)
        })
    }

    /// A fresh address space.
    pub fn new_memory(&self) -> RemoteMemory<L> {
        RemoteMemory {
            remote: self.clone(),
            id: self.value(service::NEW_MEM, &[]),
            top_byte: Cell::new((false, false)),
        }
    }

    /// A fresh CPU with every register zero.
    /// A new memory object in the engine, holding `source`'s first `pages` pages (copied in
    /// now: the engine cannot call back for them).
    pub fn new_shared(
        &self,
        source: Option<(Rc<dyn PageSource>, u64)>,
    ) -> Result<RemoteShared<L>, PageSourceError> {
        let args = source.as_ref().map_or([0, 0], |(_, pages)| [1, *pages]);
        let mut c = self.exec(service::SHARED_NEW, &args, &[]);
        let (id, handle) = (
            c.reply.values.first().copied().unwrap_or(0),
            c.reply.values.get(1).copied(),
        );
        c.forget_dropped();
        if let (Some((source, _)), Some(handle)) = (source, handle) {
            c.sources.insert(handle, source);
        }
        drop(c);
        Ok(RemoteShared {
            remote: self.clone(),
            id,
        })
    }

    pub fn new_cpu(&self) -> RemoteCpu<L> {
        RemoteCpu {
            remote: self.clone(),
            id: self.value(service::NEW_CPU, &[]),
            pending: Pending::default(),
            cached: Cached::default(),
            vtime: 0,
        }
    }

    /// Guest-memory writes held back to go with a later call so far (statistics).
    pub fn held_writes(&self) -> u64 {
        self.conn.borrow().held.count
    }

    /// Pages the engine wanted of the sources it maps since it began, and those of them it held
    /// already under their key (statistics).
    pub fn pages_given(&self) -> (u64, u64) {
        let c = self.conn.borrow();
        (c.given, c.shared_given)
    }

    /// The engine's memory counts: `(private pages, object pages, page-table leaves, bytes per
    /// leaf)`, as [`wasmshim_cpu::private_pages`], [`wasmshim_cpu::shared_pages`] and
    /// [`wasmshim_cpu::page_table_leaves`] give them in the engine.
    pub fn memory_counts(&self) -> (u64, u64, u64, u64) {
        self.call(service::COUNTS, &[], &[], |r| {
            let at = |i: usize| r.values.get(i).copied().unwrap_or(0);
            (at(0), at(1), at(2), at(3))
        })
    }

    /// The clean pages of files the engine holds under their names ([`PageSource::key`]) that an
    /// address space holds ([`service::COUNTS`]' fifth value).
    pub fn clean_pages(&self) -> u64 {
        self.call(service::COUNTS, &[], &[], |r| {
            r.values.get(4).copied().unwrap_or(0)
        })
    }

    /// The engine's memory, in bytes: its linear memory, which only grows, so the most it has held
    /// ([`service::COUNTS`]' sixth value; 0 from an engine not in WebAssembly).
    pub fn engine_memory(&self) -> u64 {
        self.call(service::COUNTS, &[], &[], |r| {
            r.values.get(5).copied().unwrap_or(0)
        })
    }

    /// Reads of guest memory answered from the bytes the last run carried back (statistics).
    pub fn carried_reads(&self) -> u64 {
        self.conn.borrow().carried.answered
    }

    /// Runs `f` on the link (e.g. to read host-side statistics).
    pub fn with_link<R>(&self, f: impl FnOnce(&mut L) -> R) -> R {
        f(&mut self.conn.borrow_mut().link)
    }

    /// Engine tuning ([`config`]); never guest-visible.
    pub fn configure(&self, key: u64, value: u64) {
        self.call(service::CONFIG, &[key, value], &[], |_| ());
    }

    /// Engine statistics (implementation-defined counters).
    pub fn stats(&self) -> Vec<u64> {
        self.call(service::STATS, &[], &[], |r| r.values.clone())
    }

    /// The run-time tier's counters ([`service::TIER_STATS`]; empty from an engine without it).
    pub fn tier_stats(&self) -> Vec<u64> {
        self.call(service::TIER_STATS, &[], &[], |r| r.values.clone())
    }

    /// Instructions interpreted so far by (address space's [`RemoteMemory::id`], page number),
    /// once [`Remote::count_interpreted_pages`] started the count ([`service::INTERPRETED_PAGES`];
    /// `u64::MAX` for a space freed since).
    pub fn interpreted_pages(&self) -> Vec<((u64, u64), u64)> {
        self.call(service::INTERPRETED_PAGES, &[0], &[], |r| {
            r.output
                .as_chunks::<24>()
                .0
                .iter()
                .map(|rec| {
                    let w = |i: usize| {
                        let mut b = [0u8; 8];
                        b.copy_from_slice(&rec[i * 8..i * 8 + 8]);
                        u64::from_le_bytes(b)
                    };
                    ((w(0), w(1)), w(2))
                })
                .collect()
        })
    }

    /// Starts the engine's count of interpreted instructions by code page, afresh.
    pub fn count_interpreted_pages(&self) {
        self.call(service::INTERPRETED_PAGES, &[1], &[], |_| ());
    }

    /// The dispatcher's counters by cause ([`service::CAUSES`]; empty from an engine without it).
    pub fn causes(&self) -> Vec<u64> {
        self.call(service::CAUSES, &[], &[], |r| r.values.clone())
    }

    /// A frame of `page` for a restore into this engine's address spaces ([`RemoteFrame`]);
    /// `key` names it where it is a file's clean page ([`PageSource::key`]): the engine shares
    /// it under that name, as it shares the pages a source gives.
    pub fn new_frame(&self, page: PageRef, key: Option<[u64; 3]>) -> Rc<dyn Any> {
        let number = {
            let mut c = self.conn.borrow_mut();
            c.live_frames += 1;
            c.next_frame += 1;
            c.next_frame - 1
        };
        Rc::new(RemoteFrame {
            remote: self.clone(),
            page,
            key,
            number,
            sent: Cell::new(false),
        })
    }
}

/// A frame for a restore into an engine reached over a link ([`Remote::new_frame`];
/// [`GuestMemory::set_frame`]): its page goes to the engine with the first address space given
/// it ([`service::SET_FRAMES`]), and the engine lets go of its frames when the last of them is
/// dropped ([`service::FRAMES_DONE`]).
pub struct RemoteFrame<L: Link> {
    remote: Remote<L>,
    page: PageRef,
    key: Option<[u64; 3]>,
    number: u64,
    sent: Cell<bool>,
}

impl<L: Link> Drop for RemoteFrame<L> {
    fn drop(&mut self) {
        let mut c = self.remote.conn.borrow_mut();
        c.live_frames -= 1;
        if c.live_frames == 0 {
            c.next_frame = 0;
            let mut reply = Reply::default();
            c.link.call(service::FRAMES_DONE, &[], &[], &mut reply);
        }
    }
}

/// Bytes of [`service::SET_FRAMES`] records sent in one call, at least.
const FRAME_BYTES: usize = 1 << 20;

impl<L: Link + 'static> RemoteMemory<L> {
    /// Sends records of [`service::SET_FRAMES`], the first of them for pair `first`.
    fn send_frames(&self, input: &[u8], first: usize) -> Result<(), (usize, MapError)> {
        let (failed, code) = self
            .remote
            .call(service::SET_FRAMES, &[self.id], input, |r| {
                let v = |i: usize| r.values.get(i).copied().unwrap_or(0);
                (v(0), v(1))
            });
        match failed {
            u64::MAX => Ok(()),
            k => Err((
                first.saturating_add(usize::try_from(k).unwrap_or(usize::MAX)),
                map_error_of(code).err().unwrap_or(MapError::Unsupported),
            )),
        }
    }
}

/// An address space inside the engine.
pub struct RemoteMemory<L: Link> {
    remote: Remote<L>,
    id: u64,
    /// Whether accesses ignore the top byte of an address: as the personality last set it, and as
    /// the engine last heard it. The engine hears it before an access it changes
    /// ([`RemoteMemory::sync_top_byte`]): a kernel turns it on and off around each system call
    /// of a thread that uses tagged addresses, most of which access no memory.
    top_byte: Cell<(bool, bool)>,
}

impl<L: Link> RemoteMemory<L> {
    /// The engine-side handle.
    pub fn id(&self) -> u64 {
        self.id
    }
}

impl<L: Link> Drop for RemoteMemory<L> {
    fn drop(&mut self) {
        self.remote
            .conn
            .borrow_mut()
            .call(service::FREE_MEM, &[self.id], &[]);
    }
}

impl<L: Link + 'static> RemoteMemory<L> {
    /// Whether a read at `addr` may be answered from the bytes a run carried back: not one with
    /// a top byte while this space does not ignore it (the run read them with the top byte
    /// ignored, and the read must fault as the interpreter's does).
    fn may_carry(&self, addr: u64) -> bool {
        addr >> 56 == 0 || self.top_byte.get().0
    }

    /// Tells the engine whether accesses ignore the top byte, if that changed since it last
    /// heard: before each access that depends on it (a read, a write, a check, a zeroing).
    fn sync_top_byte(&self) {
        let (want, sent) = self.top_byte.get();
        if want != sent {
            self.remote
                .value(service::SET_TOP_BYTE_IGNORE, &[self.id, u64::from(want)]);
            self.top_byte.set((want, want));
        }
    }
}

impl<L: Link + 'static> RemoteMemory<L> {
    fn fault_call(&self, service: u32, args: &[u64], input: &[u8]) -> Result<(), MemFault> {
        self.remote
            .call(service, args, input, |r| decode_fault(&r.values).0)
    }

    fn map_call(&self, service: u32, args: &[u64]) -> Result<(), MapError> {
        map_error_of(self.remote.value(service, args))
    }
}

impl<L: Link + 'static> GuestMemory for RemoteMemory<L> {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemFault> {
        self.sync_top_byte();
        if self.may_carry(addr)
            && self
                .remote
                .conn
                .borrow_mut()
                .carried
                .read(self.id, addr, buf)
        {
            return Ok(());
        }
        self.remote.call(
            service::READ,
            &[self.id, addr, buf.len() as u64],
            &[],
            |r| {
                let (res, _) = decode_fault(&r.values);
                if res.is_ok() {
                    let n = buf.len().min(r.output.len());
                    buf[..n].copy_from_slice(&r.output[..n]);
                }
                res
            },
        )
    }

    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        self.sync_top_byte();
        let mut c = self.remote.conn.borrow_mut();
        // Any address space may share the carried bytes' pages.
        c.carried.bytes.clear();
        let held = c.held.hold(self.id, addr, data);
        drop(c);
        if held {
            return Ok(());
        }
        let r = self.fault_call(service::WRITE, &[self.id, addr], data);
        if r.is_ok() {
            self.remote
                .conn
                .borrow_mut()
                .held
                .reached(self.id, addr, data.len());
        }
        r
    }

    fn fetch(&mut self, addr: u64) -> Result<u32, MemFault> {
        self.remote
            .call(service::FETCH, &[self.id, addr], &[], |r| {
                let (res, n) = decode_fault(&r.values);
                res.map(|()| r.values.get(n).copied().unwrap_or(0) as u32)
            })
    }

    fn check(&self, addr: u64, len: u64, access: Access) -> Result<(), MemFault> {
        self.sync_top_byte();
        let r = self.fault_call(
            service::CHECK,
            &[self.id, addr, len, access_code(access)],
            &[],
        );
        // A check says the permissions allow a write, not that one would take: a first write to
        // a page may still fault (no frame to give it, a page past a file's end). Only a write
        // the engine took makes the page known writable.
        r
    }

    fn poke(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        self.fault_call(service::POKE, &[self.id, addr], data)
    }

    fn map(&mut self, addr: u64, len: u64, perms: Perms) -> Result<(), MapError> {
        self.map_call(service::MAP, &[self.id, addr, len, perms_code(perms)])
    }

    fn map_shared(
        &mut self,
        addr: u64,
        len: u64,
        perms: Perms,
        object: Rc<dyn SharedMemory>,
        first: u64,
    ) -> Result<(), MapError> {
        let object = object
            .into_any()
            .downcast::<RemoteShared<L>>()
            .map_err(|_| MapError::Unsupported)?;
        self.map_call(
            service::MAP_SHARED,
            &[self.id, addr, len, perms_code(perms), object.id, first],
        )
    }

    /// Lazy: the engine maps a source of its own whose pages it asks the client for when an
    /// access first wants them ([`service::MAP_SOURCE`]).
    fn map_source(
        &mut self,
        addr: u64,
        len: u64,
        perms: Perms,
        source: Rc<dyn PageSource>,
        first: u64,
    ) -> Result<(), MapError> {
        let mut c = self.remote.exec(
            service::MAP_SOURCE,
            &[self.id, addr, len, perms_code(perms), first],
            &[],
        );
        let (code, handle) = (
            c.reply.values.first().copied().unwrap_or(0),
            c.reply.values.get(1).copied(),
        );
        c.forget_dropped();
        let r = map_error_of(code);
        if r.is_ok()
            && let Some(handle) = handle
        {
            c.sources.insert(handle, source);
        }
        r
    }

    fn unmap(&mut self, addr: u64, len: u64) -> Result<(), MapError> {
        self.map_call(service::UNMAP, &[self.id, addr, len])
    }

    fn protect(&mut self, addr: u64, len: u64, perms: Perms) -> Result<(), MapError> {
        self.map_call(service::PROTECT, &[self.id, addr, len, perms_code(perms)])
    }

    fn perms(&self, addr: u64) -> Option<Perms> {
        match self.remote.value(service::PERMS, &[self.id, addr]) {
            255 => None,
            v => Some(perms_of(v)),
        }
    }

    fn set_watch(&mut self, pages: &[(u64, Perms)]) -> bool {
        let input: Vec<u8> = pages
            .iter()
            .flat_map(|&(addr, deny)| [addr, perms_code(deny)])
            .flat_map(u64::to_le_bytes)
            .collect();
        self.remote
            .call(service::SET_WATCH, &[self.id], &input, |r| {
                r.values.first() == Some(&1)
            })
    }

    /// Kept here, and sent before the next access that depends on it.
    fn set_top_byte_ignore(&mut self, on: bool) -> bool {
        let (was, sent) = self.top_byte.get();
        self.top_byte.set((on, sent));
        was
    }

    fn address_limit(&self) -> u64 {
        1 << 48
    }

    fn code_epoch(&self) -> u64 {
        self.remote.value(service::CODE_EPOCH, &[self.id])
    }

    fn code_version(&self, addr: u64) -> u64 {
        self.remote.value(service::CODE_VERSION, &[self.id, addr])
    }

    fn duplicate(&self) -> Box<dyn GuestMemory> {
        Box::new(RemoteMemory {
            remote: self.remote.clone(),
            id: self.remote.value(service::DUP_MEM, &[self.id]),
            top_byte: Cell::new((false, false)),
        })
    }

    fn for_each_mapped(
        &self,
        f: &mut dyn FnMut(u64, u64, Perms, PageView<'_>),
    ) -> Result<(), MapError> {
        self.for_each_mapped_in(0, LIST_END, f)
    }

    /// The engine lists the pages ([`service::LIST`]) a MiB of records at a time; a page's
    /// bytes come with its record.
    fn for_each_mapped_in(
        &self,
        start: u64,
        end: u64,
        f: &mut dyn FnMut(u64, u64, Perms, PageView<'_>),
    ) -> Result<(), MapError> {
        let mut at = start;
        while at < end {
            let (next, unlisted, records, sources) = {
                let mut c = self.remote.exec(service::LIST, &[self.id, at, end], &[]);
                let v = |i: usize| c.reply.values.get(i).copied().unwrap_or(0);
                let (next, unlisted) = (v(0), v(1));
                let records = core::mem::take(&mut c.reply.output);
                let sources = c.sources.clone();
                (next, unlisted, records, sources)
            };
            if unlisted != 0 {
                return Err(MapError::Unsupported);
            }
            let mut rest = &records[..];
            while let Some((head, tail)) = rest.split_first_chunk::<48>() {
                let w = |i: usize| {
                    u64::from_le_bytes(head[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8]))
                };
                let (addr, n, perms) = (w(0), w(1), perms_of(w(2)));
                rest = tail;
                match w(3) {
                    0 => f(addr, n, perms, PageView::Zero),
                    1 => {
                        let (page, tail) = rest
                            .split_first_chunk::<{ PAGE_SIZE as usize }>()
                            .expect("a listed page has its bytes");
                        rest = tail;
                        f(addr, n, perms, PageView::Data(page, w(4)));
                    }
                    2 => {
                        let source = sources
                            .get(&w(4))
                            .expect("a listed source is one the engine was given");
                        f(addr, n, perms, PageView::Source(source, w(5)));
                    }
                    _ => f(addr, n, perms, PageView::Shared(w(4))),
                }
            }
            if next <= at {
                break;
            }
            at = next;
        }
        Ok(())
    }

    fn set_frame(&mut self, addr: u64, frame: &dyn Any) -> Result<(), MapError> {
        self.set_frames(&[(addr, frame)]).map_err(|(_, e)| e)
    }

    /// A MiB of records a call ([`service::SET_FRAMES`]), each frame's page with the first
    /// record that names it. Frames of another frontend are refused.
    fn set_frames(&mut self, at: &[(u64, &dyn Any)]) -> Result<(), (usize, MapError)> {
        let mut input = Vec::new();
        let mut first = 0;
        for (i, &(addr, frame)) in at.iter().enumerate() {
            let Some(frame) = frame
                .downcast_ref::<RemoteFrame<L>>()
                .filter(|f| Rc::ptr_eq(&f.remote.conn, &self.remote.conn))
            else {
                if !input.is_empty() {
                    self.send_frames(&input, first)?;
                }
                return Err((i, MapError::Unsupported));
            };
            let given = !frame.sent.replace(true);
            let how = match (given, frame.key) {
                (false, _) => 0,
                (true, None) => 1,
                (true, Some(_)) => 2,
            };
            for w in [addr, frame.number, how] {
                input.extend_from_slice(&w.to_le_bytes());
            }
            if let (true, Some(key)) = (given, frame.key) {
                for w in key {
                    input.extend_from_slice(&w.to_le_bytes());
                }
            }
            if given {
                input.extend_from_slice(&frame.page[..]);
            }
            if input.len() >= FRAME_BYTES {
                self.send_frames(&input, first)?;
                input.clear();
                first = i + 1;
            }
        }
        if !input.is_empty() {
            self.send_frames(&input, first)?;
        }
        Ok(())
    }

    fn table_leaves(&self) -> Vec<u64> {
        self.remote
            .call(service::TABLE_LEAVES, &[self.id], &[], |r| {
                r.output
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .map(|w| u64::from_le_bytes(*w))
                    .collect()
            })
    }

    fn make_table_leaves(&mut self, at: &[u64]) -> Result<(), MapError> {
        let input: Vec<u8> = at.iter().flat_map(|a| a.to_le_bytes()).collect();
        map_error_of(
            self.remote
                .call(service::MAKE_TABLE_LEAVES, &[self.id], &input, |r| {
                    r.values.first().copied().unwrap_or(u64::MAX)
                }),
        )
    }

    fn census(&self, data: &mut dyn FnMut(u64)) -> Result<u64, MapError> {
        let (shared, ids) = self.remote.call(service::CENSUS, &[self.id], &[], |r| {
            (r.values.first().copied().unwrap_or(0), r.output.clone())
        });
        for id in ids.as_chunks::<8>().0 {
            data(u64::from_le_bytes(*id));
        }
        Ok(shared)
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }

    fn read_cstr(&self, addr: u64, max: usize) -> Result<Option<Vec<u8>>, MemFault> {
        self.sync_top_byte();
        if let Some(s) = self
            .may_carry(addr)
            .then(|| {
                self.remote
                    .conn
                    .borrow_mut()
                    .carried
                    .cstr(self.id, addr, max)
            })
            .flatten()
        {
            return Ok(s);
        }
        self.remote
            .call(service::READ_CSTR, &[self.id, addr, max as u64], &[], |r| {
                let (res, n) = decode_fault(&r.values);
                res.map(|()| (r.values.get(n).copied() == Some(1)).then(|| r.output.clone()))
            })
    }

    fn zero(&mut self, addr: u64, len: u64) -> Result<(), MemFault> {
        self.sync_top_byte();
        self.fault_call(service::ZERO, &[self.id, addr, len], &[])
    }
}

/// Register writes not yet sent to the engine.
#[derive(Clone, Copy, Default)]
struct Pending {
    mask: u64,
    x0: u64,
    pc: u64,
    sp: u64,
    tp: u64,
}

impl Pending {
    fn words(&self) -> [u64; service::PENDING_WORDS] {
        [self.mask, self.x0, self.pc, self.sp, self.tp]
    }
}

/// Engine state known without a call (valid after any call that returned it).
#[derive(Clone, Copy, Default)]
struct Cached {
    pc: u64,
    sp: u64,
    tp: u64,
    retired: u64,
}

/// A CPU inside the engine.
pub struct RemoteCpu<L: Link> {
    remote: Remote<L>,
    id: u64,
    pending: Pending,
    cached: Cached,
    vtime: u64,
}

impl<L: Link> Drop for RemoteCpu<L> {
    fn drop(&mut self) {
        self.remote
            .conn
            .borrow_mut()
            .call(service::FREE_CPU, &[self.id], &[]);
    }
}

impl<L: Link + 'static> RemoteCpu<L> {
    /// The engine-side handle.
    pub fn id(&self) -> u64 {
        self.id
    }

    fn take_pending(&mut self) -> [u64; service::PENDING_WORDS] {
        let w = self.pending.words();
        if self.pending.mask & 2 != 0 {
            self.cached.pc = self.pending.pc;
        }
        if self.pending.mask & 4 != 0 {
            self.cached.sp = self.pending.sp;
        }
        if self.pending.mask & 8 != 0 {
            self.cached.tp = self.pending.tp;
        }
        self.pending = Pending::default();
        w
    }
}

impl<L: Link + 'static> GuestCpu for RemoteCpu<L> {
    fn run_until_event(&mut self, mem: &mut dyn GuestMemory, budget: u64) -> Event {
        let mem_id = mem
            .as_any()
            .and_then(|a| a.downcast_ref::<RemoteMemory<L>>())
            .map(RemoteMemory::id)
            .expect("a remote CPU runs only against an address space of its own engine");
        let p = self.take_pending();
        let mut args = [
            self.id, mem_id, budget, self.vtime, p[0], p[1], p[2], p[3], p[4],
        ];
        // The retired count when the run began, once it was cut short for a page.
        let mut began = None;
        let mut last = None;
        self.remote.conn.borrow_mut().depth += 1;
        let (event, cached) = loop {
            let mut c = self.remote.conn.borrow_mut();
            c.call(service::RUN, &args, &[]);
            let v = &c.reply.values;
            let at = |i: usize| v.get(i).copied().unwrap_or(0);
            if at(0) == run_kind::WANTED {
                // The page, then the rest of the run: no pending registers (they are set), the
                // budget less what ran.
                let began = *began.get_or_insert(at(7));
                let left = budget.saturating_sub(at(1).saturating_sub(began));
                let (source, index) = (at(5), at(6));
                drop(c);
                self.remote.give_new(service::RUN, &mut last, source, index);
                args = [self.id, mem_id, left, self.vtime, 0, 0, 0, 0, 0];
                continue;
            }
            let cached = Cached {
                retired: at(1),
                pc: at(2),
                sp: at(3),
                tp: at(4),
            };
            break (
                decode_event(at(0), cached.pc, v.get(5..).unwrap_or(&[])),
                cached,
            );
        };
        self.cached = cached;
        let mut c = self.remote.conn.borrow_mut();
        let c = &mut *c;
        c.carried.bytes.clear();
        if let Event::Syscall(f) = event {
            c.carried.mem = mem_id;
            c.carried.addr = f.args[1];
            c.carried.bytes.extend_from_slice(&c.reply.output);
        }
        c.leave();
        event
    }

    fn set_syscall_result(&mut self, value: u64) {
        self.pending.mask |= 1;
        self.pending.x0 = value;
    }

    fn pc(&self) -> u64 {
        if self.pending.mask & 2 != 0 {
            self.pending.pc
        } else {
            self.cached.pc
        }
    }

    fn set_pc(&mut self, pc: u64) {
        self.pending.mask |= 2;
        self.pending.pc = pc;
    }

    fn sp(&self) -> u64 {
        if self.pending.mask & 4 != 0 {
            self.pending.sp
        } else {
            self.cached.sp
        }
    }

    fn set_sp(&mut self, sp: u64) {
        self.pending.mask |= 4;
        self.pending.sp = sp;
    }

    fn thread_pointer(&self) -> u64 {
        if self.pending.mask & 8 != 0 {
            self.pending.tp
        } else {
            self.cached.tp
        }
    }

    fn set_thread_pointer(&mut self, tp: u64) {
        self.pending.mask |= 8;
        self.pending.tp = tp;
    }

    fn retired(&self) -> u64 {
        self.cached.retired
    }

    fn set_virtual_time(&mut self, ns: u64) {
        self.vtime = ns;
    }

    fn context(&self) -> CpuContext {
        let p = self.pending.words();
        let args = [self.id, p[0], p[1], p[2], p[3], p[4]];
        self.remote.call(service::GET_CONTEXT, &args, &[], |r| {
            decode_context(&r.output)
        })
    }

    fn set_context(&mut self, ctx: &CpuContext) {
        self.pending = Pending::default();
        let mut bytes = Vec::with_capacity(CONTEXT_BYTES);
        encode_context(ctx, &mut bytes);
        self.remote
            .call(service::SET_CONTEXT, &[self.id], &bytes, |_| ());
        // The engine masks flags and FP control like the interpreter; read back what stuck.
        self.cached.pc = ctx.pc();
        self.cached.sp = ctx.sp();
        self.cached.tp = ctx.thread_pointer();
    }

    fn duplicate(&self) -> Box<dyn GuestCpu> {
        let p = self.pending.words();
        let args = [self.id, p[0], p[1], p[2], p[3], p[4]];
        let id = self.remote.value(service::DUP_CPU, &args);
        let mut cached = self.cached;
        if p[0] & 2 != 0 {
            cached.pc = p[2];
        }
        if p[0] & 4 != 0 {
            cached.sp = p[3];
        }
        if p[0] & 8 != 0 {
            cached.tp = p[4];
        }
        Box::new(RemoteCpu {
            remote: self.remote.clone(),
            id,
            pending: Pending::default(),
            cached,
            vtime: self.vtime,
        })
    }

    /// The engine's ([`service::CODE_CACHE`]), so the kernel's budget for decoded code holds
    /// for the engine's memory too.
    fn code_cache_pages(&self) -> (usize, usize) {
        self.remote.call(service::CODE_CACHE, &[], &[], |r| {
            let at = |i: usize| r.values.get(i).copied().unwrap_or(0);
            (
                usize::try_from(at(0)).unwrap_or(usize::MAX),
                usize::try_from(at(1)).unwrap_or(usize::MAX),
            )
        })
    }

    fn trim(&mut self) {
        self.remote.call(service::TRIM, &[self.id], &[], |_| ());
    }
}

/// A memory object in the engine ([`Remote::new_shared`]), mappable by its [`RemoteMemory`]s.
pub struct RemoteShared<L: Link> {
    remote: Remote<L>,
    id: u64,
}

impl<L: Link> Drop for RemoteShared<L> {
    fn drop(&mut self) {
        self.remote
            .conn
            .borrow_mut()
            .call(service::SHARED_FREE, &[self.id], &[]);
    }
}

impl<L: Link + 'static> RemoteShared<L> {
    /// A MiB of pages a call to `service` ([`service::SHARED_WRITE_PAGES`] or
    /// [`service::SHARED_WRITE_UNCOUNTED`]): a restore's pages in a few calls rather than one each.
    fn send_pages(&self, service: u32, pages: &[(u64, &[u8])]) -> Result<(), PageSourceError> {
        const CHUNK: usize = 256;
        let mut input = Vec::new();
        for chunk in pages.chunks(CHUNK) {
            input.clear();
            for &(offset, bytes) in chunk {
                if bytes.len() != PAGE_SIZE as usize {
                    return Err(PageSourceError);
                }
                input.extend_from_slice(&offset.to_le_bytes());
                input.extend_from_slice(bytes);
            }
            self.remote
                .call(service, &[self.id], &input, |r| match r.values.first() {
                    Some(0) => Ok(()),
                    _ => Err(PageSourceError),
                })?;
        }
        Ok(())
    }
}

impl<L: Link + 'static> SharedMemory for RemoteShared<L> {
    fn write_pages(&self, pages: &[(u64, &[u8])]) -> Result<(), PageSourceError> {
        self.send_pages(service::SHARED_WRITE_PAGES, pages)
    }

    fn write_uncounted(&self, pages: &[(u64, &[u8])]) -> Result<(), PageSourceError> {
        self.send_pages(service::SHARED_WRITE_UNCOUNTED, pages)
    }

    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<(), PageSourceError> {
        self.remote.call(
            service::SHARED_READ,
            &[self.id, offset, buf.len() as u64],
            &[],
            |r| {
                if r.values.first() != Some(&0) || r.output.len() < buf.len() {
                    return Err(PageSourceError);
                }
                buf.copy_from_slice(&r.output[..buf.len()]);
                Ok(())
            },
        )
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), PageSourceError> {
        self.remote.call(
            service::SHARED_WRITE,
            &[self.id, offset],
            data,
            |r| match r.values.first() {
                Some(0) => Ok(()),
                _ => Err(PageSourceError),
            },
        )
    }

    fn zero_from(&self, offset: u64) -> Result<(), PageSourceError> {
        match self
            .remote
            .value(service::SHARED_ZERO_FROM, &[self.id, offset])
        {
            0 => Ok(()),
            _ => Err(PageSourceError),
        }
    }

    fn zero_range(&self, offset: u64, len: u64) -> Result<(), PageSourceError> {
        match self
            .remote
            .value(service::SHARED_ZERO_RANGE, &[self.id, offset, len])
        {
            0 => Ok(()),
            _ => Err(PageSourceError),
        }
    }

    fn into_any(self: Rc<Self>) -> Rc<dyn Any> {
        self
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_round_trips() {
        let mut c = A64Context::default();
        for (i, x) in c.x.iter_mut().enumerate() {
            *x = 0x1111 * i as u64;
        }
        c.sp = 1;
        c.pc = 2;
        c.flags = 0xf000_0000;
        c.fpsr = 3;
        c.fpcr = 4;
        c.tp = 5;
        for (i, v) in c.v.iter_mut().enumerate() {
            *v = u128::MAX - i as u128;
        }
        let mut bytes = Vec::new();
        let c = CpuContext::A64(c);
        encode_context(&c, &mut bytes);
        assert_eq!(bytes.len(), CONTEXT_BYTES);
        assert_eq!(decode_context(&bytes), c);
    }

    #[test]
    fn events_and_faults_round_trip() {
        let events = [
            Event::Yield,
            Event::Syscall(SyscallFrame {
                number: 64,
                pc: 0x1004,
                args: [1, 2, 3, 4, 5, 6],
            }),
            Event::Fault(Fault::Memory {
                pc: 0x2000,
                fault: MemFault {
                    addr: 0xdead,
                    access: Access::Write,
                    kind: MemFaultKind::Protection,
                },
            }),
            Event::Fault(Fault::Undefined { pc: 8, insn: 0 }),
            Event::Fault(Fault::Breakpoint { pc: 12, imm: 7 }),
            Event::Fault(Fault::Alignment { pc: 16, addr: 3 }),
        ];
        for e in events {
            let mut words = Vec::new();
            let kind = encode_event(&e, &mut words);
            let pc = match e {
                Event::Syscall(f) => f.pc,
                _ => 0,
            };
            assert_eq!(decode_event(kind, pc, &words), e);
        }
        let mut v = Vec::new();
        encode_fault(Ok(()), &mut v);
        assert_eq!(decode_fault(&v), (Ok(()), 1));
        let f = MemFault {
            addr: 9,
            access: Access::Execute,
            kind: MemFaultKind::Unmapped,
        };
        v.clear();
        encode_fault(Err(f), &mut v);
        assert_eq!(decode_fault(&v), (Err(f), 4));
        for p in [Perms::NONE, Perms::R, Perms::RW, Perms::RX, Perms::RWX] {
            assert_eq!(perms_of(perms_code(p)), p);
        }
        for e in [
            Ok(()),
            Err(MapError::Unaligned),
            Err(MapError::OutOfRange),
            Err(MapError::NotMapped),
        ] {
            assert_eq!(map_error_of(map_error_code(e)), e);
        }
    }
}
