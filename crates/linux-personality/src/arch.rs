//! Per-architecture Linux ABI facts (the "Linux on AArch64" part, not the ISA part).

use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::hwcap;

/// The guest architecture as Linux sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    /// AArch64 (asm-generic syscall table).
    Aarch64,
}

impl Arch {
    /// Maps a raw syscall number to its identity.
    pub fn sysno(self, nr: u64) -> Option<Sysno> {
        match self {
            Self::Aarch64 => wasmshim_linux_abi::aarch64::sysno(nr),
        }
    }

    /// The ELF `e_machine` this architecture executes.
    pub fn elf_machine(self) -> u16 {
        match self {
            Self::Aarch64 => wasmshim_linux_abi::aarch64::EM_AARCH64,
        }
    }

    /// `uname -m` and `AT_PLATFORM`.
    pub fn machine(self) -> &'static str {
        match self {
            Self::Aarch64 => "aarch64",
        }
    }

    /// The instruction set (what the substrate's syscall entry needs to know about it, such
    /// as the syscall instruction's length for restarts).
    pub fn isa(self) -> wasmshim_kernel::Isa {
        match self {
            Self::Aarch64 => wasmshim_kernel::Isa::Aarch64,
        }
    }

    /// Code of the signal-return trampoline: `rt_sigreturn` (the vDSO's `__kernel_rt_sigreturn`).
    pub fn sigreturn_trampoline(self) -> &'static [u8] {
        match self {
            // mov x8, #139 (rt_sigreturn); svc #0
            Self::Aarch64 => &[0x68, 0x11, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4],
        }
    }

    /// `AT_HWCAP`: the features whose every instruction the CPU backends implement, in the
    /// interpreter and through translated code: FP and Advanced SIMD (the AArch64 ABI's
    /// baseline), the LSE atomics, AES, 64-bit `PMULL`, SHA-1, SHA-256, SHA-512, `CRC32`/
    /// `CRC32C` and `FJCVTZS`. Programs select code from these bits at run time (glibc's
    /// atomics, OpenSSL, Go, V8), so a change here changes what they execute and retire.
    ///
    /// Off until implemented, because a program that sees the bit executes what we cannot:
    /// `DIT` (a program may then set `PSTATE.DIT` with `MSR`, as Go's `crypto/subtle` does;
    /// `MSR` immediate is `Undefined` here), `CPUID` (programs then read the `ID_AA64*`
    /// registers with `MRS`; only `MIDR_EL1`, `CTR_EL0` and `DCZID_EL0` are readable), and in
    /// `AT_HWCAP2` (0), `BTI` (glibc's loader then maps code with `PROT_BTI`, which `mprotect`
    /// refuses). `MIDR_EL1` still says Cortex-A72, which has neither LSE nor SHA-512: nothing
    /// cross-checks it, because programs read it only with `CPUID`.
    pub fn hwcap(self) -> u64 {
        match self {
            Self::Aarch64 => {
                hwcap::FP
                    | hwcap::ASIMD
                    | hwcap::AES
                    | hwcap::PMULL
                    | hwcap::SHA1
                    | hwcap::SHA2
                    | hwcap::CRC32
                    | hwcap::ATOMICS
                    | hwcap::JSCVT
                    | hwcap::SHA512
            }
        }
    }

    /// The `Features` line of `/proc/cpuinfo`: the names of the [`Arch::hwcap`] bits, in the
    /// kernel's order.
    pub fn cpuinfo_features(self) -> String {
        let bits = self.hwcap();
        hwcap::NAMES
            .iter()
            .enumerate()
            .filter(|&(i, _)| bits & 1 << i != 0)
            .map(|(_, name)| *name)
            .collect::<Vec<_>>()
            .join(" ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpuinfo_lists_the_advertised_bits_by_their_kernel_names() {
        assert_eq!(
            Arch::Aarch64.cpuinfo_features(),
            "fp asimd aes pmull sha1 sha2 crc32 atomics jscvt sha512"
        );
        assert_eq!(hwcap::NAMES[13], "jscvt");
        assert_eq!(hwcap::NAMES[21], "sha512");
    }
}
