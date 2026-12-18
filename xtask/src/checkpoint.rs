//! `cargo xtask checkpoint [--no-build]`: a machine saved and restored goes on as the run that
//! saved it does, on the node and `wasmshim-run` as an embedder uses them.
//!
//! A shell on the toybox image forks for every line it prints (command substitutions, a pipe)
//! and reads `/dev/urandom` and the clock. One run saves the machine at a time on the node's
//! clock (`--checkpoint-at`, `--checkpoint-out`) and goes on to its end; fresh processes start
//! from the saved file (`--restore`). Each must hold:
//!
//! * the restored run prints what the saving run printed after the save, byte for byte, and
//!   retires the same instructions in all;
//! * a second restored run is the first, byte for byte (standard output and the node's lines);
//! * a restore on the translated node (the image's code translated ahead of time) of the file the
//!   interpreter saved prints the same and retires the same, and runs translated code;
//! * a restore with another `--memory`, and one over another image, is refused in words naming
//!   it, with the node's status 125.
//!
//! Without `--no-build` it builds what it runs: the toybox image, the node with the
//! `checkpoint` feature (`target/checkpoint/`), the translated node with it
//! (`target/aot/toybox-checkpoint/`) and `wasmshim-run`. Its files go to
//! `target/checkpoint-check/`.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, bail};

const USAGE: &str = "usage: cargo xtask checkpoint [--no-build]";

/// The guest's work: thirty lines, each from three forks, with time and randomness in them.
const SCRIPT: &str = "i=0; while [ $i -lt 30 ]; do i=$((i+1)); \
    echo $i $(toybox cat /proc/uptime) $(toybox head -c 4 /dev/urandom | toybox od -An -tx1); \
    toybox sleep 0.05; done";

/// When the saving run saves, in milliseconds of the node's clock: about a third of the way.
const SAVE_AT_MS: &str = "600";

/// Where the node sees the runner's `--checkpoint-dir`, and the file's name in it.
const SAVED: &str = "/checkpoint/saved";

/// One run: its standard output, the node's lines (the runner's own left out), its status.
struct Outcome {
    stdout: Vec<u8>,
    lines: String,
    status: Option<i32>,
}

impl Outcome {
    /// The instructions the machine retired in all (`--stats`).
    fn retired(&self) -> Result<u64> {
        let line = self
            .lines
            .lines()
            .find_map(|l| l.strip_prefix("[linux] stats: retired="))
            .context("no stats line")?;
        let n = line.split_whitespace().next().unwrap_or_default();
        n.parse().with_context(|| format!("retired={n}"))
    }

    /// Instructions run as translated code (the engine's line), zero if it has none.
    fn translated(&self) -> u64 {
        self.lines
            .lines()
            .find_map(|l| l.strip_prefix("[linux] engine: translated="))
            .and_then(|l| l.split_whitespace().next())
            .and_then(|n| n.parse().ok())
            .unwrap_or(0)
    }
}

/// The runner, the nodes and where the runs keep their files.
struct Setup {
    runner: PathBuf,
    image: PathBuf,
    interpreted: PathBuf,
    translated: PathBuf,
    dir: PathBuf,
}

impl Setup {
    /// `node` on `image` with `node_args`, `--stats` first.
    fn run(&self, node: &Path, image: &Path, node_args: &[&str]) -> Result<Outcome> {
        let out = Command::new(&self.runner)
            .arg("--image")
            .arg(image)
            .arg("--checkpoint-dir")
            .arg(self.dir.join("saved"))
            .arg(node)
            .arg("--stats")
            .args(node_args)
            .output()
            .with_context(|| self.runner.display().to_string())?;
        let lines = String::from_utf8_lossy(&out.stderr)
            .lines()
            .filter(|l| !l.starts_with("wasmshim-run:"))
            .map(|l| format!("{l}\n"))
            .collect();
        Ok(Outcome {
            stdout: out.stdout,
            lines,
            status: out.status.code(),
        })
    }
}

pub fn check(args: &[String]) -> Result<()> {
    let build = match args {
        [] => true,
        [a] if a == "--no-build" => false,
        _ => bail!(USAGE),
    };
    let root = crate::root();
    let target =
        std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| root.join("target"), PathBuf::from);
    let aot_dir = root.join("target/aot/toybox-checkpoint");
    if build {
        crate::image(&["toybox".to_owned()])?;
        let request = crate::aot::Request::parse(&[
            "toybox".to_owned(),
            "--checkpoint".to_owned(),
            "--out".to_owned(),
            aot_dir.display().to_string(),
        ])?;
        crate::aot::build(&root, &request)?;
        crate::build(&["--checkpoint".to_owned()])?;
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        crate::run(Command::new(cargo).current_dir(&root).args([
            "build",
            "--release",
            "-p",
            "wasmshim-run",
        ]))?;
    }
    let s = Setup {
        runner: target
            .join("release")
            .join(format!("wasmshim-run{}", std::env::consts::EXE_SUFFIX)),
        image: crate::aot::image_path(&root, "toybox"),
        interpreted: root.join("target/checkpoint/wasmshim_linux_node.wasm"),
        translated: aot_dir.join("wasmshim_linux_node.wasm"),
        dir: root.join("target/checkpoint-check"),
    };
    for p in [&s.runner, &s.image, &s.interpreted, &s.translated] {
        if !p.is_file() {
            bail!("{} is missing: run without --no-build", p.display());
        }
    }
    let _ = std::fs::remove_dir_all(&s.dir);
    std::fs::create_dir_all(&s.dir)?;
    let program = ["/bin/toybox", "sh", "-c", SCRIPT];
    let mut failures = Vec::new();
    let mut expect = |ok: bool, what: String| {
        if !ok {
            failures.push(what);
        }
    };

    let mut save = vec!["--checkpoint-at", SAVE_AT_MS, "--checkpoint-out", SAVED];
    save.extend(program);
    let saving = s.run(&s.interpreted, &s.image, &save)?;
    if saving.status != Some(0) || !saving.lines.contains(&format!("saved to {SAVED}")) {
        bail!(
            "the saving run failed ({:?}):\n{}",
            saving.status,
            saving.lines
        );
    }
    let restored = s.run(&s.interpreted, &s.image, &["--restore", SAVED])?;
    let again = s.run(&s.interpreted, &s.image, &["--restore", SAVED])?;
    let translated = s.run(&s.translated, &s.image, &["--restore", SAVED])?;
    let lines = |o: &Outcome| String::from_utf8_lossy(&o.stdout).lines().count();
    println!(
        "xtask checkpoint: the saving run printed {} lines, the restored runs {}, {} and {} \
         (translated)",
        lines(&saving),
        lines(&restored),
        lines(&again),
        lines(&translated)
    );

    expect(
        restored.status == Some(0),
        format!(
            "restored: status {:?}:\n{}",
            restored.status, restored.lines
        ),
    );
    expect(
        !restored.stdout.is_empty()
            && restored.stdout.len() < saving.stdout.len()
            && saving.stdout.ends_with(&restored.stdout),
        "restored: its output is not what the saving run printed after the save".into(),
    );
    expect(
        restored.retired()? == saving.retired()?,
        format!(
            "restored: retired {} instructions, the saving run {}",
            restored.retired()?,
            saving.retired()?
        ),
    );
    expect(
        again.stdout == restored.stdout && again.lines == restored.lines,
        "restored twice: the two runs differ".into(),
    );
    expect(
        translated.stdout == restored.stdout && translated.retired()? == restored.retired()?,
        "translated: its output or retired count is not the interpreter's".into(),
    );
    expect(
        translated.translated() > 0,
        "translated: no instruction ran as translated code".into(),
    );

    // Refusals: another machine, another image.
    let memory = s.run(
        &s.interpreted,
        &s.image,
        &["--memory", "5G", "--restore", SAVED],
    )?;
    expect(
        memory.status == Some(125) && memory.lines.contains("memory (the snapshot's"),
        format!("another --memory: not refused naming it:\n{}", memory.lines),
    );
    let other = s.dir.join("other.tar");
    let mut bytes = std::fs::read(&s.image)?;
    bytes.extend_from_slice(&[0; 512]);
    std::fs::write(&other, bytes)?;
    let image = s.run(&s.interpreted, &other, &["--restore", SAVED])?;
    expect(
        image.status == Some(125) && image.lines.contains("image (the snapshot's"),
        format!("another image: not refused naming it:\n{}", image.lines),
    );

    if failures.is_empty() {
        println!(
            "xtask checkpoint: ok (saved at {SAVE_AT_MS} ms; {} instructions retired)",
            saving.retired()?
        );
        Ok(())
    } else {
        for f in &failures {
            eprintln!("xtask checkpoint: {f}");
        }
        bail!("{} check(s) failed", failures.len())
    }
}
