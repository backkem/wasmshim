# The A64 CPU: coverage and floating point

`wasmshim-aarch64` implements the user-mode (EL0) view of an AArch64 CPU: X0–X30, SP, PC, NZCV,
V0–V31, FPCR, FPSR, `TPIDR_EL0`, `TPIDRRO_EL0` and the virtual counter. There are no exception
levels and no MMU (the `GuestMemory` is the address space), memory is single-copy atomic (one
host thread), and the exclusive monitor is cleared whenever `run_until_event` returns. This
note is derived from [`decode.rs`](../../crates/cpu-aarch64/src/decode.rs),
[`simd.rs`](../../crates/cpu-aarch64/src/simd.rs),
[`exec.rs`](../../crates/cpu-aarch64/src/exec.rs),
[`simd_exec.rs`](../../crates/cpu-aarch64/src/simd_exec.rs) and
[`fp.rs`](../../crates/cpu-aarch64/src/fp.rs). Translated code follows the interpreter exactly
([engines-and-translation.md](engines-and-translation.md)).

**Guarantee.** An instruction that is not implemented raises `Fault::Undefined`, which the
Linux personality delivers as `SIGILL` (`ILL_ILLOPC`). It is never executed approximately.

## What the CPU reports

| Register or value | Reads as |
|---|---|
| `MIDR_EL1` | `0x410f_d083` (Arm Cortex-A72 r0p3); `/proc/cpuinfo` and `/sys/.../midr_el1` agree |
| `CTR_EL0` | `0x8444_c004` (64-byte cache lines) |
| `DCZID_EL0` | `4`: `DC ZVA` zeroes 64 bytes |
| `CNTFRQ_EL0` | 1 GHz; `CNTVCT_EL0` is virtual time in ns, fixed for the length of one run |
| `TPIDRRO_EL0` | always 0 |
| `AT_HWCAP` | `FP`, `ASIMD`, `AES`, `PMULL`, `SHA1`, `SHA2`, `CRC32`, `ATOMICS`, `JSCVT`, `SHA512`; `AT_HWCAP2` is 0; `/proc/cpuinfo` lists the same |

`MRS` reads `NZCV`, `FPCR`, `FPSR`, `TPIDR_EL0`, `TPIDRRO_EL0`, `CNTVCT_EL0`, `CNTFRQ_EL0`,
`CTR_EL0`, `DCZID_EL0` and `MIDR_EL1`. `MSR` writes `NZCV`, `FPCR`, `FPSR` and `TPIDR_EL0`.
Every other system register is `Undefined`, including the `ID_AA64*` registers (`HWCAP_CPUID`
is not advertised).

**What `AT_HWCAP` advertises** is what both tiers execute: every instruction of each feature
listed below (`crates/linux-personality/src/arch.rs`, `Arch::hwcap`; a hosted-engine test runs a
representative of each bit in both). Programs select code from it at run time: glibc's
outline atomics take LSE, OpenSSL its ARMv8 AES, GHASH and SHA code (`OPENSSL_armcap=0x7d`), Go
its AES map hashing, crypto, CRC32 and atomics, V8 `FJCVTZS`. Off until implemented: `DIT`
(`MSR` immediate is `Undefined`), `CPUID` (the `ID_AA64*` registers are `Undefined`), `BTI` in
`AT_HWCAP2` (`mprotect` refuses `PROT_BTI`), and every feature not implemented below.
`MIDR_EL1` stays Cortex-A72, which has neither LSE nor SHA-512; nothing cross-checks the two,
because programs read MIDR only through `CPUID`.

## Tagged addresses

Linux runs user code with top-byte-ignore on (`TCR_EL1.TBI0` set, `TBID0` clear), and so does
this CPU in both tiers: every data access (loads, stores, pairs, SIMD structures, exclusives,
LSE atomics, `DC ZVA`, page-crossing accesses) ignores bits 63:56 of its address, so a pointer
with a tag in its top byte reaches the untagged page. A fault names the address as the
program used it, tag included (Linux's `FAR_EL1`; the personality decides what a signal
shows); a debugger's watchpoint matches it by its untagged address. The exclusive monitor
compares the low 56 bits: a store exclusive through another tag of the reserved address
succeeds. A PC never holds a tag: a branch to a register (`BR`, `BLR`, `RET`) goes to its
value with bits 63:56 replaced by copies of bit 55 (the Arm ARM's `BranchAddr`), so a tagged
pointer to code runs at the untagged address and one with bit 55 set faults at an address
whose top byte is all ones. The setting is the memory's (`GuestMemory::set_top_byte_ignore`,
[engines-and-translation.md](engines-and-translation.md#the-wasmshim-cpu-contract)): a CPU
turns it on for each run and restores it after. There is no MTE: `AT_HWCAP2` does not
advertise it and the tag is never checked.

## Integer instructions

Implemented:

- **Immediate:** `ADR`, `ADRP`, `ADD`/`SUB`(`S`), logical immediates, `MOVN`/`MOVZ`/`MOVK`,
  `SBFM`/`BFM`/`UBFM`, `EXTR`.
- **Register:** logical (shifted, with inversion), `ADD`/`SUB` shifted and extended,
  `ADC`/`SBC`(`S`), `CCMP`/`CCMN` (register and immediate), `CSEL`/`CSINC`/`CSINV`/`CSNEG`,
  `RBIT`, `REV16`, `REV32`, `REV`, `CLZ`, `CLS`, `UDIV`, `SDIV`, `LSLV`, `LSRV`, `ASRV`, `RORV`,
  `MADD`, `MSUB`, `SMADDL`, `SMSUBL`, `UMADDL`, `UMSUBL`, `SMULH`, `UMULH`, `CRC32B/H/W/X` and
  `CRC32CB/H/W/X`.
- **Branches:** `B`, `BL`, `B.cond` (and `BC.cond`), `CBZ`/`CBNZ`, `TBZ`/`TBNZ`, and the plain
  `BR`, `BLR`, `RET`.
- **Loads and stores:** all sizes, signed and unsigned; unsigned offset, unscaled, unprivileged
  (as unscaled), pre- and post-index, register offset with extend; literal loads; `LDP`/`STP`,
  `LDNP`/`STNP`, `LDPSW`; `PRFM` (no effect); SIMD&FP registers `B`/`H`/`S`/`D`/`Q`.
- **Exclusives and atomics:** `LDXR`/`STXR`, `LDAXR`/`STLXR`, pair forms, `LDAR`/`STLR`
  (`LDLAR`/`STLLR`), `LDAPR`, `CAS*`, `CASP*`, `LDADD`, `LDCLR`, `LDEOR`, `LDSET`,
  `LD{S,U}{MAX,MIN}`, `SWP`, all orderings (ordering has no effect on one core).
  These fault with `Fault::Alignment` on an address that is not naturally aligned. A load or
  store (scalar, pair or SIMD structure) whose base is SP faults if SP is not 16-byte aligned.
- **System:** `SVC #imm` (an `Event::Syscall`), `BRK` (`Fault::Breakpoint`, `SIGTRAP`), `NOP`,
  `YIELD`, `WFE`, `WFI`, `SEV` and the hint-space `PAC*`/`AUT*`/`BTI` instructions as `NOP`,
  `DSB`/`DMB`/`ISB`/`SB` as `NOP`, `CLREX`, `DC ZVA`, and `DC CVAC`/`CVAU`/`CVAP`/`CVADP`/
  `CIVAC` and `IC IVAU` as `NOP` (memory is coherent).

`Undefined`: `PACGA`, the non-hint pointer-authentication instructions
(`BRAA`, `RETAA`, `LDRAA`, `PACIA` with a register, ...), CSSC (`ABS`, `CNT`, `CTZ`,
`SMAX` ...), `RMIF`/`SETF8`/`SETF16`, MTE (`ADDG`, `SUBG`, `STGP`, ...), `MSR` (immediate)
including `SMSTART`, `LDAPUR`/`STLUR`, LSE atomics on SIMD&FP registers, memory copy and set
(`CPY*`, `SET*`), SVE and SME, `UDF`.

## SIMD and floating point

Implemented: scalar FP in single and double precision (`FMOV`, `FABS`, `FNEG`, `FSQRT`,
`FRINT{N,P,M,Z,A,X,I}`, `FCVT` between S and D, `FADD`, `FSUB`, `FMUL`, `FNMUL`, `FDIV`,
`FMAX`/`FMIN`(`NM`), `FMADD`/`FMSUB`/`FNMADD`/`FNMSUB`, `FCMP`(`E`), `FCCMP`(`E`), `FCSEL`,
`FMOV` immediate, conversions to and from integers and fixed point, and `FJCVTZS`, JavaScript's
ToInt32 with Z set when exact); and Advanced SIMD three same, three different, two-register
miscellaneous, across lanes, scalar pairwise, copy (`DUP`, `INS`, `SMOV`, `UMOV`), modified
immediate, shift by immediate, `UZP`/`TRN`/`ZIP`, `EXT`, `TBL`/`TBX`, by-element forms, and
`LD1`–`LD4`/`ST1`–`ST4` (multiple, single lane, replicate). Within those groups, selector
combinations the interpreter does not handle are `Undefined` when executed.

The cryptographic instructions are implemented: `AESE`, `AESD`, `AESMC`, `AESIMC`; `SHA1C`,
`SHA1P`, `SHA1M`, `SHA1H`, `SHA1SU0`, `SHA1SU1`; `SHA256H`, `SHA256H2`, `SHA256SU0`,
`SHA256SU1`; `SHA512H`, `SHA512H2`, `SHA512SU0`, `SHA512SU1`; and `PMULL`/`PMULL2` on 64-bit
lanes as well as bytes ([`crypto.rs`](../../crates/cpu-aarch64/src/crypto.rs)). Their reserved
`size` and `opcode` values stay `Undefined`, as on hardware.

`Undefined`:

- **Half precision** everywhere: scalar FP with `ftype` = half, the FP16 vector forms, and
  `FCVT`, `FCVTL`, `FCVTN` to or from half. No BFloat16.
- **Crypto:** SHA-3 (`EOR3`, `RAX1`, `XAR`, `BCAX`), SM3 and SM4.
- **Estimates:** `FRECPE`, `FRSQRTE`, `FRECPS`, `FRSQRTS`, `FRECPX`, `URECPE`, `URSQRTE`.
- Dot products (`SDOT`, `UDOT`, `USDOT`), `SQRDMLAH`/`SQRDMLSH`, `FCMLA`/`FCADD`, I8MM,
  `SQDMULL`/`SQDMLAL`/`SQDMLSL`, `SUQADD`/`USQADD`, `FCVTXN`, `FRINT32*`/`FRINT64*`.

## The floating-point model

- **Rounding** is always to nearest, ties to even, whatever `FPCR.RMode` says. `FRINTX` and
  `FRINTI` round to nearest too. Instructions with their own rounding (`FRINTP`, `FCVTZS`,
  `FCVTAS`, ...) use it.
- **No flushing:** `FPCR.FZ` is ignored; denormals are computed exactly.
- **`FPCR`** keeps the bits user code may write (mask `0x07ff_9f00`) and reads them back; of
  them only `DN` (default NaN, bit 25) has an effect.
- **`FPSR`:** only `QC` (bit 27, cumulative saturation) is ever set. The exception flags
  (`IOC`, `DZC`, `OFC`, `UFC`, `IXC`, `IDC`) are never set.
- **NaNs** follow the Arm ARM explicitly, because host and Wasm NaN bit patterns are not
  deterministic: a signalling NaN operand wins over a quiet one, operands are taken in order,
  the chosen NaN is quieted, `DN` substitutes the default NaN, and an invalid operation on
  non-NaN operands gives the default NaN. Non-NaN results are IEEE 754 results computed on
  the host.
- **Fused multiply-add** rounds once (`libm::fma`/`fmaf`).
- **Conversions to integer** saturate, and a NaN converts to 0. Fixed-point `SCVTF`/`UCVTF`
  from integers above 2^53 in magnitude round twice.

## Known deviations

- A writable `FPCR.RMode` or `FZ` is accepted silently instead of taking effect.
