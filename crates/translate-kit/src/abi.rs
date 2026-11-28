//! The contract between translated code and the engine that runs it: the entry signature, the
//! context block, exit codes, the software TLB and the chain table. A front half decides how its
//! guest state is laid out in the engine's memory; this part is the same for every guest ISA.
//!
//! The symbol names keep the `linux_` prefix of the first engine that defined them
//! (`wasmshim-aarch64-engine`); they are names, not a dependency on Linux. Another engine may use other
//! names through [`crate::aot::Linking::prefix`].

/// The module name of every import of a translated module.
pub const IMPORT_MODULE: &str = "engine";
/// The engine's linear memory (register file, TLB, guest pages).
pub const IMPORT_MEMORY: &str = "memory";
/// `linux_jit_step: (pc: i64) -> i32`. Sets the CPU's `pc` and executes that one instruction in
/// the engine's interpreter (the registers and flags it uses are in memory when it is
/// called). `0`: it completed and nothing else happened; any other value is returned
/// unchanged by the translated function (see [`STEP_STATUS_MIN`]).
pub const IMPORT_STEP: &str = "linux_jit_step";
/// `jit_fill: (addr: i64, write: i32, size: i32) -> i32`: makes the page of `addr`
/// accessible through the TLB (read, or `write`) and returns the host address of `addr`,
/// or 0 if the access would fault, cross a page, or (for a write) reach code or a page that
/// may not also be read (a write may be a read-modify-write). It runs no
/// instruction; translated code then performs the access itself (or, on 0, `jit_step`s it).
pub const IMPORT_FILL: &str = "linux_jit_fill";
/// The exported entry of a region module:
/// `f0: (cpu: i32, tlb: i32, ctx: i32) -> i32` (an exit code).
pub const EXPORT_ENTRY: &str = "f0";

/// `ctx + 0`: the remaining instruction budget (`i64`, in and out).
pub const CTX_LEFT: u64 = 0;
/// `ctx + 8`: the index of the block to start at (`i32`, in).
pub const CTX_ENTRY: u64 = 8;
/// `ctx + 16`: the runtime address of the region's page (`i64`, in). Translated code is
/// position-independent: every PC it computes is relative to this.
pub const CTX_BASE: u64 = 16;
/// `ctx + 24`: the address of the chain table (`i32`, in): see [`CHAIN_ENTRIES`].
pub const CTX_CHAIN: u64 = 24;
/// `ctx + 32`: the code epoch the chain table's entries must carry to be used (`i64`, in).
pub const CTX_EPOCH: u64 = 32;
/// Size of the context block.
pub const CTX_SIZE: usize = 40;

/// Sets of the chain table, indexed by `(pc >> 2) & (CHAIN_ENTRIES - 1)`; each set holds
/// [`CHAIN_WAYS`] consecutive entries (the set's address is the table's plus
/// `index * CHAIN_WAYS * CHAIN_ENTRY_SIZE`). An entry is `pc: u64`, `slot: u32` (function
/// table index), `block: u32`, `epoch: u64`. On an [`EXIT_JUMP`] whose target has an entry
/// with the current epoch in its set, translated code tail-calls the target
/// (`return_call_indirect`) instead of returning: the engine fills entries for translations it
/// validated (the most recent first in its set) and clears those it drops.
pub const CHAIN_ENTRIES: u64 = 8192;
/// Entries per chain set (two-way, so that two hot targets 32 KiB apart no
/// longer evict each other).
pub const CHAIN_WAYS: u64 = 2;
/// Bytes per chain entry.
pub const CHAIN_ENTRY_SIZE: u64 = 24;
/// The table translated code tail-calls through (the module's function table).
pub const IMPORT_TABLE: &str = "__indirect_function_table";

/// Continue at the CPU's `pc` (a branch left the region, or an indirect branch).
pub const EXIT_JUMP: i32 = 1;
/// The budget does not cover the next block: the CPU's `pc` is that block's first
/// instruction and nothing of it ran. The engine finishes the budget in the interpreter.
pub const EXIT_BUDGET: i32 = 2;
/// An `SVC` retired; the CPU's `pc` is the next instruction.
pub const EXIT_SYSCALL: i32 = 3;
/// A memory instruction translated code does not do inline (a TLB miss, a page-crossing or
/// misaligned access, a store into code): nothing of it ran, the CPU's `pc` is that
/// instruction and the budget of it and the rest of its block is given back. The engine
/// executes it in the interpreter, filling the TLB, then the rest of its block, and goes on
/// (no call in the translated code; a front half may call `jit_fill` and `jit_step` instead).
pub const EXIT_MEM: i32 = 4;
/// [`EXIT_MEM`] for an access checked against the write table that is not itself a store (a
/// load in a merged group of loads and stores): the engine also fills the write entry of the
/// page the instruction read, as `jit_fill` for a write would, or the group would miss again
/// (the interpreter fills only a read entry for a load).
pub const EXIT_MEM_WRITE: i32 = 5;
/// `jit_step` statuses at or above this are returned as exit codes. The translated code
/// treats the stepped instruction as **not** retired (it gives back the budget of it and
/// of the rest of its block); an engine status meaning "it did retire" (e.g. "it wrote
/// into code") must take one more instruction off the budget itself.
pub const STEP_STATUS_MIN: i32 = 16;

/// Entries per TLB (direct mapped by [`tlb_index`]).
pub const TLB_ENTRIES: u64 = 2048;

/// The TLB entry of the page holding `addr`: the virtual page number plus the page number
/// divided by [`TLB_ENTRIES`], modulo [`TLB_ENTRIES`]. The engine fills entries here and
/// translated code computes the same index inline, so both change together (and the
/// translator's version with them).
///
/// The plain page number modulo [`TLB_ENTRIES`] gives any two pages a multiple of 8 MiB
/// apart the same entry. Address-space layouts put regions at round addresses (the Linux
/// personality's stack top and `mmap` top are 256 MiB apart), so a loop that touches the
/// top page of each would miss on every access. The added term moves each 8 MiB block one
/// entry on: pages `m × 8 MiB` apart are `m` entries apart, and share one only when `m` is a
/// multiple of 2048 (16 GiB). Neighbours keep their own entries: pages fewer than 2047 pages
/// apart never share one, and pages exactly 2047 apart do only across an 8 MiB boundary.
pub const fn tlb_index(addr: u64) -> u64 {
    let vpn = addr >> 12;
    vpn.wrapping_add(vpn >> TLB_ENTRIES.trailing_zeros()) & (TLB_ENTRIES - 1)
}
/// Bytes per TLB entry: `tag: u64` (the page's virtual address, or `u64::MAX` when
/// empty), then `addend: u32` (host address of the page minus the low 32 bits of the
/// page's virtual address, wrapping), then 4 bytes of padding.
pub const TLB_ENTRY_SIZE: u64 = 16;
/// Offset of the read TLB from the `tlb` argument (pages that may be read).
pub const TLB_READ: u64 = 0;
/// Offset of the write TLB from the `tlb` argument (pages that may be written: never
/// executable ones, so stores into code always reach the interpreter, and only ones that may
/// also be read, so that one check of the write TLB covers a merged group of loads and stores).
pub const TLB_WRITE: u64 = TLB_ENTRIES * TLB_ENTRY_SIZE;
/// Total bytes of the two TLBs.
pub const TLB_SIZE: usize = (2 * TLB_ENTRIES * TLB_ENTRY_SIZE) as usize;
/// Offset of the addend in an entry.
pub const TLB_ADDEND: u64 = 8;

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: u64 = 4096;
    /// The TLB's reach: one entry per page of it.
    const REACH: u64 = TLB_ENTRIES * PAGE;

    #[test]
    fn pages_8_mib_apart_get_their_own_entries() {
        // The Linux personality's stack top and mmap top pages, 256 MiB apart: the same
        // entry under the plain page number, different ones here.
        let (stack, mmap) = (0xe000_0000 - PAGE, 0xd000_0000 - PAGE);
        assert_eq!((stack / PAGE) % TLB_ENTRIES, (mmap / PAGE) % TLB_ENTRIES);
        assert_ne!(tlb_index(stack), tlb_index(mmap));
        // Any multiple of 8 MiB below 16 GiB, from pages anywhere.
        for base in [0, 0x40_0000, 0x7f00_1000, 0xdfff_f000, 1 << 40] {
            for m in 1..TLB_ENTRIES {
                assert_ne!(
                    tlb_index(base),
                    tlb_index(base + m * REACH),
                    "{base:#x} + {m} x 8 MiB"
                );
            }
        }
    }

    #[test]
    fn neighbouring_pages_never_share_an_entry() {
        // Runs of 2047 pages from starts on both sides of 8 MiB boundaries, low and high.
        for boundary in [REACH, 0x2000_0000, 0xd000_0000, 1 << 34, 1 << 47] {
            for start in [
                boundary - 2047 * PAGE,
                boundary - 1024 * PAGE,
                boundary - PAGE,
                boundary,
            ] {
                let mut seen = [false; TLB_ENTRIES as usize];
                for p in 0..2047 {
                    let i = tlb_index(start + p * PAGE) as usize;
                    assert!(!seen[i], "{start:#x}: page {p} shares an entry");
                    seen[i] = true;
                }
            }
        }
        // Every address of a page has its page's entry.
        assert_eq!(tlb_index(0xdfff_f000), tlb_index(0xdfff_ffff));
    }
}
