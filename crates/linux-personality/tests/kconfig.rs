//! `/proc/config.gz`: the configuration the machine behaves as, gzip of stored blocks.

mod support;

use support::*;
use wasmshim_linux_abi::consts::open::O_RDONLY;

/// Inflates a gzip member of stored blocks (all this file is), checking each block's length
/// against its complement.
fn gunzip_stored(gz: &[u8]) -> Vec<u8> {
    assert_eq!(gz[..3], [0x1f, 0x8b, 8], "a gzip member, deflated");
    let mut at = 10;
    let mut out = Vec::new();
    loop {
        let last = gz[at] & 1 == 1;
        assert_eq!(gz[at] >> 1, 0, "a stored block");
        let len = usize::from(u16::from_le_bytes([gz[at + 1], gz[at + 2]]));
        let nlen = usize::from(u16::from_le_bytes([gz[at + 3], gz[at + 4]]));
        assert_eq!(len ^ nlen, 0xffff);
        out.extend_from_slice(&gz[at + 5..at + 5 + len]);
        at += 5 + len;
        if last {
            break;
        }
    }
    let size = u32::from_le_bytes(gz[at + 4..at + 8].try_into().unwrap());
    assert_eq!(size as usize, out.len());
    assert_eq!(at + 8, gz.len());
    out
}

#[test]
fn the_configuration_is_what_the_machine_was_built_with() {
    run(|g| {
        let fd = g.open("/proc/config.gz", O_RDONLY);
        assert!(fd >= 0, "{fd}");
        let gz = g.read_vec(fd, 1 << 16);
        g.close(fd);
        let text = String::from_utf8(gunzip_stored(&gz)).unwrap();
        for line in [
            "CONFIG_IKCONFIG_PROC=y",
            "CONFIG_PSI=y",
            "# CONFIG_MODULES is not set",
        ] {
            assert!(text.lines().any(|l| l == line), "{line} in {text}");
        }
        for (line, built) in [
            ("CONFIG_ANDROID_BINDER_IPC=y", cfg!(feature = "binder")),
            ("CONFIG_BPF_SYSCALL=y", cfg!(feature = "bpf")),
            ("CONFIG_SECURITY_SELINUX=y", cfg!(feature = "selinux")),
            ("CONFIG_EROFS_FS=y", cfg!(feature = "erofs")),
        ] {
            assert_eq!(text.lines().any(|l| l == line), built, "{line}");
        }
    });
}
