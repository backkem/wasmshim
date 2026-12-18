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
//! * a restore on a node whose engine runs in its host (`--engine link`, `engine-link`) of that
//!   file prints the same and retires the same;
//! * a restore with another `--memory`, and one over another image, is refused in words naming
//!   it, with the node's status 125;
//! * a file cut short and a file with one byte changed are refused in words, status 125;
//! * a machine whose processes hold 960 MiB of private pages (thirty `dd`s, each with a buffer
//!   of 32 MiB read from `/dev/urandom`) saved and restored goes on as the run that saved it,
//!   its guest's memory as the restore finds it the saved one's, and the node's own memory
//!   within its bounds: a save adds at most the file's size and [`SLACK_MIB`], a restore
//!   reaches at most the saving run's memory before the save, twice the file's size and
//!   [`SLACK_MIB`];
//!   restored on the node whose engine runs in its host, it goes on likewise, its guest's memory
//!   the saved one's;
//! * a machine holding 144 MiB of a file and a buffer of its bytes, which compress to almost
//!   nothing, restored goes on as the run that saved it, and the restore reaches at most the
//!   saving run's memory before the save, twice the file's size and [`SLACK_MIB`]: it inflates
//!   the pages one at a time, never a space's worth beside the machine;
//! * a machine saved with a disk's partition `inbox` it has not read yet reads zeros there;
//!   restored with the runner's `--disk-load inbox=FILE`, it reads `FILE`'s bytes.
//! * a shell given its lines at virtual times (`--type`) reads each at its instant, and prints
//!   and retires the same on the interpreter and the translated node (several times faster on
//!   the host); restored between two lines, it types the rest and goes on as the saving run.
//! * that run saved at a time (`--checkpoint-at`), and at a text the guest writes
//!   (`--checkpoint-on`), is the same file from the interpreter and the translated node; the
//!   text's save restored, on the interpreter and on the node whose engine runs in its host (its
//!   run-time tier on), types the third line as the saving run did, retiring the same.
//! * a guest asleep for 100 s is saved at the time (`--checkpoint-at`) and at the file
//!   (`--checkpoint-when`), not when it wakes, and the run stops there (`--checkpoint-stop`);
//!   each restored prints the rest; a guest that exits in the run slice that wrote the text
//!   (`--checkpoint-on`) is not saved, and the run says so and fails with status 125.
//!
//! Without `--no-build` it builds what it runs: the toybox image, the node with the
//! `checkpoint` feature (`target/checkpoint/`), the translated node with it
//! (`target/aot/toybox-checkpoint/`), the node with its engine in its host and the `checkpoint`
//! feature (`target/engine-link-checkpoint/`) and `wasmshim-run`. Its files go to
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

/// A machine holding memory: thirty pipelines, each a `dd` holding a buffer of 32 MiB of random
/// bytes (it blocks writing them to a `sleep` that reads nothing), then what the guest's
/// `/proc/meminfo` says while they hold it, then their end (the `dd`s killed, the `sleep`s
/// waited out by a sleep: toybox's `wait` after these pipelines spins).
const HOLD: &str = "i=0; while [ $i -lt 30 ]; do i=$((i+1)); \
    toybox dd if=/dev/urandom bs=32M count=1 2>/dev/null | toybox sleep 10 & done; \
    toybox sleep 6; toybox grep -E '^(MemFree|AnonPages):' /proc/meminfo; \
    toybox killall dd; toybox sleep 6; echo done";

/// When the holding run saves: every buffer full, the `grep` not run yet.
const HOLD_SAVE_AT_MS: &str = "5000";

/// A machine that reads its disk's partition `inbox` after the save: its first 16 bytes, in hex.
const INBOX: &str = "toybox sleep 1; toybox head -c 16 /dev/vda1 | toybox od -An -tx1";

/// When the inbox run saves: before its read.
const INBOX_SAVE_AT_MS: &str = "300";

/// The inbox run's file, and the bytes the restored run is handed.
const INBOXED: &str = "/checkpoint/inboxed";
const INBOX_BYTES: &str = "handed-over-1234";

/// The holding run's file.
const HELD: &str = "/checkpoint/held";

/// A machine holding pages that compress to almost nothing: a file of 144 MiB of one short line
/// over and over (doubled 24 times), and a `dd` holding a buffer of it (it blocks writing to a
/// `sleep` that reads nothing); what the guest's `/proc/meminfo` says, `squeezed` (the save),
/// then their end.
const SQUEEZE: &str = "echo abcdefgh > /tmp/f; i=0; while [ $i -lt 24 ]; do i=$((i+1)); \
    toybox cat /tmp/f /tmp/f > /tmp/g; toybox mv /tmp/g /tmp/f; done; \
    toybox dd if=/tmp/f bs=144M count=1 2>/dev/null | toybox sleep 10 & \
    toybox sleep 4; toybox grep -E '^(MemFree|AnonPages|Shmem):' /proc/meminfo; echo squeezed; \
    toybox sleep 1; toybox killall dd; toybox sleep 6; echo done";

/// The compressible run's file.
const SQUEEZED: &str = "/checkpoint/squeezed";

/// Lines typed at a shell at virtual times (`--type`): the time each is read, and randomness.
const TYPED: [&str; 3] = [
    "200=echo one $(toybox cat /proc/uptime)",
    "500=echo two $(toybox cat /proc/uptime) $(toybox head -c 4 /dev/urandom | toybox od -An -tx1)",
    "800=echo three $(toybox cat /proc/uptime)",
];

/// When the typed run saves: after the first line, before the second.
const TYPED_SAVE_AT_MS: &str = "350";

/// The typed run's file.
const TYPED_SAVED: &str = "/checkpoint/typed";

/// The bounds on the node's own memory (its linear memory, which only grows): a save adds at
/// most the file's size and this; a restore reaches at most the saving run's memory before the
/// save, twice the file's size (the file read, and the snapshot decoded from it) and this.
const SLACK_MIB: u64 = 64;

/// How long a restore took, by the node's line (`?` without one).
fn back_ms(o: &Outcome) -> String {
    o.lines
        .lines()
        .find_map(|l| l.split("the machine is back in ").nth(1))
        .and_then(|l| l.split_whitespace().next())
        .unwrap_or("?")
        .to_owned()
}

/// The node's instant of a run's save, by its `checkpoint: t=` line, in nanoseconds.
fn saved_at_ns(o: &Outcome) -> Option<u64> {
    o.lines
        .lines()
        .find_map(|l| l.split("checkpoint: t=").nth(1))
        .and_then(|l| l.split_whitespace().next())
        .and_then(|n| n.parse().ok())
}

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
    linked: PathBuf,
    dir: PathBuf,
}

impl Setup {
    /// `node` on `image` with `node_args`, `--stats` first.
    fn run(&self, node: &Path, image: &Path, node_args: &[&str]) -> Result<Outcome> {
        self.run_with(&[], node, image, node_args)
    }

    /// [`Setup::run`] with arguments for the runner itself.
    fn run_with(
        &self,
        runner_args: &[&str],
        node: &Path,
        image: &Path,
        node_args: &[&str],
    ) -> Result<Outcome> {
        let out = Command::new(&self.runner)
            .arg("--image")
            .arg(image)
            .arg("--checkpoint-dir")
            .arg(self.dir.join("saved"))
            .args(runner_args)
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
        crate::build(&["--engine-link".to_owned(), "--checkpoint".to_owned()])?;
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
        linked: root.join("target/engine-link-checkpoint/wasmshim_linux_node.wasm"),
        dir: root.join("target/checkpoint-check"),
    };
    for p in [
        &s.runner,
        &s.image,
        &s.interpreted,
        &s.translated,
        &s.linked,
    ] {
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
    let linked = s.run(
        &s.linked,
        &s.image,
        &["--engine", "link", "--restore", SAVED],
    )?;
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
    expect(
        linked.status == Some(0)
            && linked.stdout == restored.stdout
            && linked.retired()? == restored.retired()?,
        format!(
            "over the link: its output or retired count is not the interpreter's:\n{}",
            linked.lines
        ),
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

    // A file cut short and a file with one byte changed: refused in words, status 125, the
    // machine never started.
    let whole = std::fs::read(s.dir.join("saved").join("saved"))?;
    let mut damaged = whole.clone();
    let mid = damaged.len() / 2;
    damaged[mid] ^= 0x40;
    for (name, bytes) in [
        ("short", whole[..whole.len() / 2].to_vec()),
        ("damaged", damaged),
    ] {
        std::fs::write(s.dir.join("saved").join(name), bytes)?;
        let path = format!("/checkpoint/{name}");
        let o = s.run(&s.interpreted, &s.image, &["--restore", &path])?;
        expect(
            o.status == Some(125)
                && o.lines.contains(&format!("--restore {path}: "))
                && o.stdout.is_empty(),
            format!("a {name} file: not refused in words:\n{}", o.lines),
        );
        std::fs::remove_file(s.dir.join("saved").join(name))?;
    }

    // A file handed to a restored machine on its disk: the saving run reads zeros where the
    // restored one reads the file.
    let inbox = [
        "--disk",
        "inbox=1M",
        "--checkpoint-at",
        INBOX_SAVE_AT_MS,
        "--checkpoint-out",
        INBOXED,
    ];
    let mut saving_inbox = inbox.to_vec();
    saving_inbox.extend(["/bin/toybox", "sh", "-c", INBOX]);
    let empty = s.run(&s.interpreted, &s.image, &saving_inbox)?;
    let file = s.dir.join("inbox.bin");
    std::fs::write(&file, INBOX_BYTES)?;
    let load = format!("inbox={}", file.display());
    let loaded = s.run_with(
        &["--disk-load", &load],
        &s.interpreted,
        &s.image,
        &["--disk", "inbox=1M", "--restore", INBOXED],
    )?;
    let said = |o: &Outcome| String::from_utf8_lossy(&o.stdout).into_owned();
    expect(
        empty.status == Some(0) && said(&empty).contains(" 00 00 00 00"),
        format!(
            "inbox: the saving run did not read zeros:\n{}{}",
            said(&empty),
            empty.lines
        ),
    );
    expect(
        loaded.status == Some(0)
            && said(&loaded).contains(&hex(INBOX_BYTES))
            && loaded.lines.contains("disk-load: partition inbox"),
        format!(
            "inbox: the restored run did not read the file:\n{}{}",
            said(&loaded),
            loaded.lines
        ),
    );

    // A machine holding about 1 GiB of private pages: what a save and a restore add to the
    // node's own memory.
    let mut hold = vec![
        "--checkpoint-at",
        HOLD_SAVE_AT_MS,
        "--checkpoint-out",
        HELD,
        "/bin/toybox",
        "sh",
        "-c",
    ];
    hold.push(HOLD);
    let held = s.run(&s.interpreted, &s.image, &hold)?;
    if held.status != Some(0) || !held.lines.contains(&format!("saved to {HELD}")) {
        bail!(
            "the holding run failed ({:?}):\n{}",
            held.status,
            held.lines
        );
    }
    let back = s.run(&s.interpreted, &s.image, &["--restore", HELD])?;
    let file = std::fs::metadata(s.dir.join("saved").join("held"))?.len() >> 20;
    let mib = |o: &Outcome, after: &str| -> Result<u64> {
        let l = o
            .lines
            .lines()
            .find(|l| l.contains(after))
            .context(after.to_owned())?;
        let n = l.rsplit("node memory ").next().unwrap_or_default();
        let n = n.split_whitespace().next().unwrap_or_default();
        n.parse().with_context(|| format!("{after}: {l}"))
    };
    let (before, after) = (
        mib(&held, "MiB before")?,
        mib(&held, "deflated; node memory")?,
    );
    let restored = mib(&back, "the machine is back")?;
    // The guest's memory as the save and the restore see it: up to the CPUs' decoded code, which
    // a restored machine decodes again as it runs.
    let guest = |o: &Outcome, step: &str| {
        o.lines
            .lines()
            .find(|l| l.starts_with(step) && l.contains(" memory: "))
            .and_then(|l| l.split(" memory: ").nth(1))
            .map(|l| l.split(" code=").next().unwrap_or(l).to_owned())
    };
    println!(
        "xtask checkpoint: a machine holding {}: node memory {before} MiB before the save, \
         {after} MiB after, the file {file} MiB; {restored} MiB once restored",
        held.stdout
            .split(|&b| b == b'\n')
            .find(|l| l.starts_with(b"AnonPages:"))
            .map_or("?".into(), |l| String::from_utf8_lossy(l).trim().to_owned()),
    );
    expect(
        back.status == Some(0)
            && !back.stdout.is_empty()
            && held.stdout.ends_with(&back.stdout)
            && back.retired()? == held.retired()?,
        format!(
            "holding: the restored run does not go on as the saving run:\n{}",
            back.lines
        ),
    );
    expect(
        guest(&held, "[linux] checkpoint:").is_some()
            && guest(&back, "[linux] restore:") == guest(&held, "[linux] checkpoint:"),
        format!(
            "holding: the restored guest's memory differs: {:?} restored, {:?} saved",
            guest(&back, "[linux] restore:"),
            guest(&held, "[linux] checkpoint:")
        ),
    );
    expect(
        after <= before + file + SLACK_MIB,
        format!("holding: a save took the node from {before} to {after} MiB, file {file} MiB"),
    );
    expect(
        restored <= before + 2 * file + SLACK_MIB,
        format!(
            "holding: a restore took the node to {restored} MiB, saved at {before}, file {file} MiB"
        ),
    );
    // A machine whose pages compress to almost nothing: the restore inflates them a page at a
    // time, so it holds no second copy of them beside the machine.
    let mut squeeze = vec!["--checkpoint-on", "squeezed", "--checkpoint-out", SQUEEZED];
    squeeze.extend(["/bin/toybox", "sh", "-c", SQUEEZE]);
    let squeezed = s.run(&s.interpreted, &s.image, &squeeze)?;
    if squeezed.status != Some(0) || !squeezed.lines.contains(&format!("saved to {SQUEEZED}")) {
        bail!(
            "the compressible run failed ({:?}):\n{}",
            squeezed.status,
            squeezed.lines
        );
    }
    let unsqueezed = s.run(&s.interpreted, &s.image, &["--restore", SQUEEZED])?;
    let small = std::fs::metadata(s.dir.join("saved").join("squeezed"))?.len() >> 20;
    let (s_before, s_back) = (
        mib(&squeezed, "MiB before")?,
        mib(&unsqueezed, "the machine is back")?,
    );
    println!(
        "xtask checkpoint: a machine holding {}: node memory {s_before} MiB before the save, the \
         file {small} MiB; {s_back} MiB once restored",
        squeezed
            .stdout
            .split(|&b| b == b'\n')
            .find(|l| l.starts_with(b"AnonPages:"))
            .map_or("?".into(), |l| String::from_utf8_lossy(l).trim().to_owned()),
    );
    expect(
        unsqueezed.status == Some(0)
            && squeezed.stdout.ends_with(&unsqueezed.stdout)
            && unsqueezed.stdout.ends_with(b"done\n")
            && unsqueezed.retired()? == squeezed.retired()?,
        format!(
            "compressible: the restored run does not go on as the saving run:\n{}",
            unsqueezed.lines
        ),
    );
    expect(
        s_back <= s_before + 2 * small + SLACK_MIB,
        format!(
            "compressible: a restore took the node to {s_back} MiB, saved at {s_before}, file \
             {small} MiB"
        ),
    );
    // The same machine restored on the node whose engine runs in its host: the pages go there.
    let linked_back = s.run(
        &s.linked,
        &s.image,
        &["--engine", "link", "--restore", HELD],
    )?;
    println!(
        "xtask checkpoint: the holding machine restored over the link in {} ms (the interpreted \
         node: {} ms)",
        back_ms(&linked_back),
        back_ms(&back)
    );
    expect(
        linked_back.status == Some(0)
            && linked_back.stdout == back.stdout
            && linked_back.retired()? == back.retired()?,
        format!(
            "holding over the link: the restored run does not go on as the saving run:\n{}",
            linked_back.lines
        ),
    );
    expect(
        guest(&linked_back, "[linux] restore:") == guest(&held, "[linux] checkpoint:"),
        format!(
            "holding over the link: the restored guest's memory differs: {:?} restored, {:?} \
             saved",
            guest(&linked_back, "[linux] restore:"),
            guest(&held, "[linux] checkpoint:")
        ),
    );

    // A shell reading what is typed at virtual times (`--type`): the interpreter and the
    // translated node (several times faster on the host) print the same and retire the same,
    // the first line typed at its instant; restored between two lines, the machine types the
    // rest as the saving run did.
    let mut typed_args: Vec<&str> = Vec::new();
    for t in TYPED {
        typed_args.extend(["--type", t]);
    }
    let mut typed_save = typed_args.clone();
    typed_save.extend([
        "--checkpoint-at",
        TYPED_SAVE_AT_MS,
        "--checkpoint-out",
        TYPED_SAVED,
    ]);
    typed_save.extend(["/bin/toybox", "sh"]);
    let typed = s.run(&s.interpreted, &s.image, &typed_save)?;
    let fast_save: Vec<&str> = typed_save
        .iter()
        .map(|a| {
            if *a == TYPED_SAVED {
                "/checkpoint/typed-fast"
            } else {
                a
            }
        })
        .collect();
    let typed_fast = s.run(&s.translated, &s.image, &fast_save)?;
    let typed_back = s.run(&s.interpreted, &s.image, &["--restore", TYPED_SAVED])?;
    let text = String::from_utf8_lossy(&typed.stdout).into_owned();
    println!(
        "xtask checkpoint: typed at virtual times: {:?} ({} instructions)",
        text,
        typed.retired()?
    );
    expect(
        typed.status == Some(0)
            && text.starts_with("one 0.2")
            && text.lines().count() == TYPED.len(),
        format!(
            "typed: not each line at its instant: {text:?}\n{}",
            typed.lines
        ),
    );
    expect(
        typed_fast.stdout == typed.stdout
            && typed_fast.retired()? == typed.retired()?
            && typed_fast.translated() > 0,
        format!(
            "typed, translated: {:?} and {} instructions, the interpreter {}",
            String::from_utf8_lossy(&typed_fast.stdout),
            typed_fast.retired()?,
            typed.retired()?
        ),
    );
    // The shell waits for its second line with no timer of its own: the save comes at its
    // instant all the same, not at the next thing the guest does.
    let saved_at = saved_at_ns(&typed);
    let due: u64 = TYPED_SAVE_AT_MS.parse::<u64>()? * 1_000_000;
    expect(
        saved_at.is_some_and(|t| (due..due + 50_000_000).contains(&t)),
        format!("typed: saved at {saved_at:?} ns, not at {TYPED_SAVE_AT_MS} ms"),
    );
    expect(
        typed_back.status == Some(0)
            && typed_back.stdout.starts_with(b"two ")
            && typed_back.stdout.len() < typed.stdout.len()
            && typed.stdout.ends_with(&typed_back.stdout)
            && typed_back.retired()? == typed.retired()?,
        format!(
            "typed, restored: {:?}, the saving run {text:?}\n{}",
            String::from_utf8_lossy(&typed_back.stdout),
            typed_back.lines
        ),
    );

    // The same run saved at a text the guest writes (`--checkpoint-on`, the second line's
    // output): the end of the run slice it was written in, on the interpreter and the translated
    // node, the same bytes, as is the save at a time (`--checkpoint-at`) above. The interpreter's
    // file restored, on it and on the node whose engine runs in its host (its run-time tier on;
    // that engine does not save yet), types the third line as the saving run did.
    let saved_file = |name: &str| std::fs::read(s.dir.join("saved").join(name));
    let mut on_files = Vec::new();
    for (node, name) in [
        (&s.interpreted, "typed-on"),
        (&s.translated, "typed-on-fast"),
    ] {
        let out = format!("/checkpoint/{name}");
        let mut args: Vec<&str> = typed_args.clone();
        args.extend(["--checkpoint-on", "two ", "--checkpoint-out", &out]);
        args.extend(["/bin/toybox", "sh"]);
        let run = s.run(node, &s.image, &args)?;
        expect(
            run.status == Some(0) && run.stdout == typed.stdout,
            format!(
                "typed, saved at a text ({name}): {:?}\n{}",
                String::from_utf8_lossy(&run.stdout),
                run.lines
            ),
        );
        on_files.push((name, saved_file(name).unwrap_or_default()));
    }
    let on_back = s.run(
        &s.interpreted,
        &s.image,
        &["--restore", "/checkpoint/typed-on"],
    )?;
    let on_linked = s.run(
        &s.linked,
        &s.image,
        &["--engine", "link", "--restore", "/checkpoint/typed-on"],
    )?;
    let sizes: Vec<String> = on_files
        .iter()
        .map(|(n, b)| format!("{n} {} bytes", b.len()))
        .collect();
    println!(
        "xtask checkpoint: typed, saved at a text: {}",
        sizes.join(", ")
    );
    expect(
        !on_files[0].1.is_empty() && on_files.iter().all(|(_, b)| *b == on_files[0].1),
        format!(
            "typed, saved at a text: not the same bytes on each engine ({})",
            sizes.join(", ")
        ),
    );
    let at_fast = saved_file("typed-fast").unwrap_or_default();
    expect(
        !at_fast.is_empty() && saved_file("typed").unwrap_or_default() == at_fast,
        "typed, saved at a time: not the same bytes on the interpreter and the translated node"
            .to_owned(),
    );
    let back_text = String::from_utf8_lossy(&on_back.stdout).into_owned();
    expect(
        on_back.status == Some(0)
            && back_text.starts_with("three ")
            && back_text.lines().count() == 1
            && typed.stdout.ends_with(&on_back.stdout)
            && on_back.retired()? == typed.retired()?,
        format!(
            "typed, restored from the text's save: {back_text:?}\n{}",
            on_back.lines
        ),
    );
    expect(
        on_linked.status == Some(0)
            && on_linked.stdout == on_back.stdout
            && on_linked.retired()? == on_back.retired()?,
        format!(
            "typed, restored from the text's save over the link: {:?}\n{}",
            String::from_utf8_lossy(&on_linked.stdout),
            on_linked.lines
        ),
    );

    // The triggers on a guest that sleeps, and the run that stops at its save: at a time
    // (`--checkpoint-at`) in a sleep of 100 s, at the file the embedder made
    // (`--checkpoint-when`), each restored to finish what the guest began; and a guest that
    // exits in the run slice that wrote the text (`--checkpoint-on`), which nothing saves.
    std::fs::write(s.dir.join("saved").join("go"), b"")?;
    let sleeper = [
        "/bin/toybox",
        "sh",
        "-c",
        "echo up; toybox sleep 100; echo late",
    ];
    for (name, trigger) in [
        ("stop-at", ["--checkpoint-at", "2000"]),
        ("stop-when", ["--checkpoint-when", "/checkpoint/go"]),
    ] {
        let out = format!("/checkpoint/{name}");
        let mut args = trigger.to_vec();
        args.extend(["--checkpoint-stop", "--checkpoint-out", &out]);
        args.extend(sleeper);
        let stopped = s.run(&s.interpreted, &s.image, &args)?;
        let at = saved_at_ns(&stopped);
        let instant = if name == "stop-at" {
            at.is_some_and(|t| (2_000_000_000..2_050_000_000).contains(&t))
        } else {
            at.is_some_and(|t| t < 1_000_000_000)
        };
        expect(
            stopped.status == Some(0)
                && instant
                && stopped.lines.contains("the run stops (--checkpoint-stop)")
                && !stopped.stdout.ends_with(b"late\n"),
            format!(
                "{name}: saved at {at:?} ns, status {:?}, {:?}\n{}",
                stopped.status,
                String::from_utf8_lossy(&stopped.stdout),
                stopped.lines
            ),
        );
        let resumed = s.run(&s.interpreted, &s.image, &["--restore", &out])?;
        let mut whole = stopped.stdout.clone();
        whole.extend(&resumed.stdout);
        expect(
            resumed.status == Some(0) && whole == b"up\nlate\n",
            format!(
                "{name}, restored: status {:?}, {:?}\n{}",
                resumed.status,
                String::from_utf8_lossy(&whole),
                resumed.lines
            ),
        );
    }
    let exited = s.run(
        &s.interpreted,
        &s.image,
        &[
            "--checkpoint-on",
            "READY",
            "--checkpoint-stop",
            "--checkpoint-out",
            "/checkpoint/exited",
            "/bin/toybox",
            "sh",
            "-c",
            "echo READY; exit 3",
        ],
    )?;
    expect(
        exited.status == Some(125)
            && exited
                .lines
                .contains("checkpoint: the run ended with nothing saved")
            && !s.dir.join("saved").join("exited").exists(),
        format!(
            "exited: status {:?}, the run's lines:\n{}",
            exited.status, exited.lines
        ),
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

/// `text`'s bytes as `od -An -tx1` prints them on one line: two hex digits each, a space
/// before each.
fn hex(text: &str) -> String {
    text.bytes().map(|b| format!(" {b:02x}")).collect()
}
