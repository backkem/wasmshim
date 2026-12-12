//! `run_program` and `NodeExt::stdio`, from inside an embedding component: the test embedder
//! (`components/run-program-check`) built for wasm32-wasip2 by a nested `cargo build` (into its
//! own target directory under `CARGO_TARGET_TMPDIR`), run by `wasmshim-run` with an image whose
//! one program is written here by hand. The embedder runs its checks itself and prints a line for
//! each; this test reads them.

use std::path::Path;
use std::process::Command;

/// `/prog`: `read(0, sp - 64, 64)`, `write(1, sp - 64, n)`, `exit(n)`. A64, by hand.
const CODE: [u32; 14] = [
    0xd101_03ff, // sub  sp, sp, #64
    0xd280_0000, // mov  x0, #0
    0x9100_03e1, // mov  x1, sp
    0xd280_0802, // mov  x2, #64
    0xd280_07e8, // mov  x8, #63 (read)
    0xd400_0001, // svc  #0
    0xaa00_03e2, // mov  x2, x0
    0xd280_0020, // mov  x0, #1
    0x9100_03e1, // mov  x1, sp
    0xd280_0808, // mov  x8, #64 (write)
    0xd400_0001, // svc  #0
    0xaa02_03e0, // mov  x0, x2
    0xd280_0ba8, // mov  x8, #93 (exit)
    0xd400_0001, // svc  #0
];

/// A static AArch64 executable: one read-and-execute segment at 0x400000 holding the headers and
/// [`CODE`], entered right after them.
fn elf() -> Vec<u8> {
    const BASE: u64 = 0x40_0000;
    const CODE_AT: u64 = 64 + 56;
    let mut f = vec![0u8; CODE_AT as usize];
    f[..4].copy_from_slice(b"\x7fELF");
    f[4] = 2; // 64-bit
    f[5] = 1; // little-endian
    f[6] = 1; // version
    f[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    f[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    f[20..24].copy_from_slice(&1u32.to_le_bytes());
    f[24..32].copy_from_slice(&(BASE + CODE_AT).to_le_bytes()); // entry
    f[32..40].copy_from_slice(&64u64.to_le_bytes()); // program headers
    f[52..54].copy_from_slice(&64u16.to_le_bytes());
    f[54..56].copy_from_slice(&56u16.to_le_bytes());
    f[56..58].copy_from_slice(&1u16.to_le_bytes());
    for w in CODE {
        f.extend_from_slice(&w.to_le_bytes());
    }
    let size = f.len() as u64;
    let ph = &mut f[64..120];
    ph[0..4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    ph[4..8].copy_from_slice(&5u32.to_le_bytes()); // R + X
    ph[16..24].copy_from_slice(&BASE.to_le_bytes()); // vaddr
    ph[24..32].copy_from_slice(&BASE.to_le_bytes()); // paddr
    ph[32..40].copy_from_slice(&size.to_le_bytes()); // file size
    ph[40..48].copy_from_slice(&size.to_le_bytes()); // memory size
    ph[48..56].copy_from_slice(&0x1000u64.to_le_bytes()); // alignment
    f
}

/// A ustar archive of one executable file, `prog`.
fn image(prog: &[u8]) -> Vec<u8> {
    let mut h = [0u8; 512];
    h[..4].copy_from_slice(b"prog");
    for (at, len, v) in [
        (100, 8, 0o755),
        (108, 8, 0),
        (116, 8, 0),
        (124, 12, prog.len() as u64),
        (136, 12, 1_700_000_000),
    ] {
        h[at..at + len].copy_from_slice(format!("{v:0w$o}\0", w = len - 1).as_bytes());
    }
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut tar = h.to_vec();
    tar.extend_from_slice(prog);
    tar.resize(tar.len().div_ceil(512) * 512, 0);
    tar.extend_from_slice(&[0; 1024]);
    tar
}

#[test]
fn an_embedder_runs_programs_of_its_own() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("run-program");
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("target");
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let status = Command::new(cargo)
        .current_dir(&workspace)
        .args([
            "build",
            "--target",
            "wasm32-wasip2",
            "-p",
            "wasmshim-run-program-check",
        ])
        .env("CARGO_TARGET_DIR", &target)
        .env_remove("LINUX_AOT_OBJ")
        .status()
        .expect("cargo runs");
    assert!(status.success(), "building the test embedder failed");
    let component = target.join("wasm32-wasip2/debug/wasmshim_run_program_check.wasm");
    let tar = dir.join("image.tar");
    std::fs::write(&tar, image(&elf())).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_wasmshim-run"))
        .arg("--quiet")
        // Compiled once per target directory: a debug component of 27 MB takes a while.
        .env("LINUX_RUN_CACHE", dir.join("compiled"))
        .arg("--image")
        .arg(&tar)
        .arg(&component)
        .output()
        .expect("wasmshim-run runs");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines,
        [
            "ok first run: status and output",
            "ok second run: status and output",
            "ok no input",
            "ok a line typed later",
            "ok a terminal whose input ended",
            "ok a bad option",
            "ok no such program",
        ],
        "stderr: {stderr}"
    );
    assert!(out.status.success(), "{:?}; stderr: {stderr}", out.status);
}
