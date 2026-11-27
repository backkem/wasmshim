//! `cargo xtask bench`: wall-clock time of a fixed set of real programs on every node variant,
//! and a check that the variants agree exactly.
//!
//! The library promises that speed is invisible: every engine retires the same instructions
//! and gives the same output and virtual time, and only wall-clock time differs. This command
//! measures that wall-clock time on the workloads of [`workloads`] (programs of the toybox
//! image, run through `wasmshim-run`), and fails when two variants (or two runs of one
//! variant) disagree on standard output or error, exit status, retired instructions or
//! virtual time. It also fails when the ahead-of-time variant runs less of a workload
//! translated than the workload's floor ([`Workload::min_translated`]): the share is
//! deterministic for a build, and a drop means translated code stopped covering or keeps
//! leaving a hot loop. It never fails on a timing.
//!
//! A **variant** is a node file and the node options it runs with ([`Variant`]): by default
//! the plain node interpreting (`--engine interp`) and the node with the image's code
//! translated ahead of time (`cargo xtask aot toybox`); `--node NAME=PATH` adds more.
//!
//! **Method** ([`method`]): every workload runs `--first` times (default 3) per variant with
//! `wasmshim-run --no-cache` (the node is compiled from its bytes: a *first run*), then
//! `--later` times (default 5) with the compile cache warm (*later runs*); the cache is a
//! directory of the bench's own, emptied and primed with one unmeasured run per variant before
//! the later runs.
//! In every round the variants run in a rotated order. First and later runs are reported
//! separately, as medians of `wasmshim-run`'s phases (load, instantiate, run) and of the whole
//! process.
//!
//! `--check` runs each workload once per variant, with the cache, and reports no timing: the
//! exactness half alone, quick enough for CI.
//!
//! The table goes to stdout; the same data, deterministic fields first, goes to
//! `target/bench/bench.json` (`check.json` with `--check`); on a disagreement, each
//! variant's output goes to `target/bench/output/`. See `docs/benchmarks.md`.

pub(crate) mod json;
pub(crate) mod method;
pub(crate) mod parse;
mod report;
pub(crate) mod workloads;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use anyhow::{Context as _, Result, anyhow, bail};

use method::Outcome;
use parse::Load;
use workloads::{Set, Translated, Workload};

const USAGE: &str = "usage: cargo xtask bench [--check] [--no-build] [--first N] [--later N] \
                     [--node NAME=PATH]... [WORKLOAD...]";

/// A node to measure: a file and the node options it runs with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Variant {
    pub name: String,
    pub node: PathBuf,
    /// Node options before the guest's command line (`--stats` is always added).
    pub args: Vec<String>,
    /// Held to each workload's [`Workload::min_translated`] (a node built to run translated
    /// code from this tree).
    pub floor: bool,
}

impl Variant {
    fn new(name: &str, node: PathBuf, args: &[&str]) -> Self {
        Self {
            name: name.to_owned(),
            node,
            args: args.iter().map(|s| (*s).to_owned()).collect(),
            floor: false,
        }
    }
}

/// Why `engine` (the translated and interpreted instruction counts of a run) is below `w`'s
/// floor on the translated share, if it is.
fn below_floor(w: &Workload, engine: Option<(u64, u64)>) -> Option<String> {
    let Some((translated, interpreted)) = engine else {
        return Some("printed no engine counters: it does not run the two-tier engine".into());
    };
    let share = translated as f64 / (translated + interpreted).max(1) as f64;
    (share < w.min_translated).then(|| {
        format!(
            "ran {:.1}% of its instructions translated, below the floor of {:.1}%: translated \
             code is missing or keeps leaving to the interpreter (docs/benchmarks.md)",
            share * 100.0,
            w.min_translated * 100.0
        )
    })
}

/// Where things are.
struct Paths {
    root: PathBuf,
    image: PathBuf,
    plain_node: PathBuf,
    aot_node: PathBuf,
    runner: PathBuf,
    /// The bench's output and its private compile cache.
    out: PathBuf,
}

impl Paths {
    fn new(root: &Path, set: &Set) -> Self {
        let target =
            std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| root.join("target"), PathBuf::from);
        Self {
            root: root.to_path_buf(),
            image: root
                .join("target/images")
                .join(format!("{}.tar", set.recipe)),
            plain_node: target
                .join(crate::TARGET)
                .join("release")
                .join("wasmshim_linux_node.wasm"),
            // Where `cargo xtask aot` or `profile::node` puts it.
            aot_node: root
                .join("target/aot")
                .join(match set.translated {
                    Translated::Sweep => set.recipe,
                    Translated::Profile(dir) => dir,
                })
                .join("wasmshim_linux_node.wasm"),
            runner: target
                .join("release")
                .join(format!("wasmshim-run{}", std::env::consts::EXE_SUFFIX)),
            out: root.join("target/bench"),
        }
    }

    fn cache(&self) -> PathBuf {
        self.out.join("run-cache")
    }
}

/// The variants every bench runs. A new kind of node is one more entry here (or a
/// `--node NAME=PATH` on the command line).
fn default_variants(paths: &Paths) -> Vec<Variant> {
    vec![
        Variant::new("interp", paths.plain_node.clone(), &["--engine", "interp"]),
        Variant {
            floor: true,
            ..Variant::new("aot", paths.aot_node.clone(), &[])
        },
    ]
}

/// The command line.
#[derive(Debug, PartialEq, Eq)]
struct Args {
    /// The workload set (`--set`; the first of [`workloads::SETS`] by default).
    set: String,
    check: bool,
    build: bool,
    first: usize,
    later: usize,
    /// `--node NAME=PATH` variants, after the default ones.
    extra: Vec<(String, PathBuf)>,
    workloads: Vec<String>,
}

fn parse_args(args: &[String]) -> Result<Args> {
    let mut a = Args {
        set: workloads::SETS[0].name.to_owned(),
        check: false,
        build: true,
        first: 3,
        later: 5,
        extra: Vec::new(),
        workloads: Vec::new(),
    };
    let mut it = args.iter();
    let count = |v: Option<&String>, flag: &str| -> Result<usize> {
        v.ok_or_else(|| anyhow!("{flag} needs a count ({USAGE})"))?
            .parse()
            .with_context(|| flag.to_owned())
    };
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--check" => a.check = true,
            "--set" => {
                a.set = it
                    .next()
                    .ok_or_else(|| anyhow!("--set needs a name ({USAGE})"))?
                    .clone()
            }
            "--no-build" => a.build = false,
            "--first" => a.first = count(it.next(), "--first")?,
            "--later" => a.later = count(it.next(), "--later")?,
            "--node" => {
                let v = it
                    .next()
                    .ok_or_else(|| anyhow!("--node needs NAME=PATH ({USAGE})"))?;
                let (name, path) = v
                    .split_once('=')
                    .filter(|(n, p)| !n.is_empty() && !p.is_empty())
                    .ok_or_else(|| anyhow!("--node {v}: expected NAME=PATH"))?;
                a.extra.push((name.to_owned(), PathBuf::from(path)));
            }
            s if s.starts_with('-') => bail!("unknown option {s} ({USAGE})"),
            name => a.workloads.push(name.to_owned()),
        }
    }
    if !a.check && a.first + a.later == 0 {
        bail!("--first and --later are both 0: nothing to run");
    }
    Ok(a)
}

/// One run's result: what must agree, and what was measured.
#[derive(Clone, Debug)]
pub struct Sample {
    pub outcome: Outcome,
    pub timing: parse::Timing,
    /// Instructions retired translated and interpreted (two-tier engine only).
    pub engine: Option<(u64, u64)>,
    /// Wall seconds of the whole `wasmshim-run` process, as this process saw it.
    pub process: f64,
    /// A first run (compiled, no cache).
    pub first: bool,
}

/// Runs `w` once on `v`; a first run compiles the node without the cache.
fn run_once(paths: &Paths, v: &Variant, w: &Workload, first: bool) -> Result<Sample> {
    let mut cmd = Command::new(&paths.runner);
    cmd.current_dir(&paths.root)
        .env("LINUX_RUN_CACHE", paths.cache())
        .arg("--image")
        .arg(&paths.image);
    if first {
        cmd.arg("--no-cache");
    }
    cmd.arg(&v.node)
        .args(&v.args)
        .arg("--stats")
        .args(w.argv)
        .stdin(Stdio::null());
    let started = Instant::now();
    let out = cmd
        .output()
        .with_context(|| format!("running {}", paths.runner.display()))?;
    let process = started.elapsed().as_secs_f64();
    let text = String::from_utf8_lossy(&out.stderr);
    let err = parse::stderr(&text).with_context(|| {
        let tail: Vec<&str> = text.lines().rev().take(20).collect();
        let tail: Vec<&str> = tail.into_iter().rev().collect();
        format!(
            "{} on {}: {} ({}); its stderr ends:\n{}",
            w.name,
            v.name,
            out.status,
            "wasmshim-run did not finish normally",
            tail.join("\n")
        )
    })?;
    let exit = err
        .timing
        .exit
        .ok_or_else(|| anyhow!("{} on {}: the node trapped", w.name, v.name))?;
    if out.status.code() != Some(i32::from(exit)) {
        bail!(
            "{} on {}: wasmshim-run exited with {} but reported exit={exit}",
            w.name,
            v.name,
            out.status
        );
    }
    Ok(Sample {
        outcome: Outcome {
            stdout: out.stdout,
            stderr: err.guest.into_bytes(),
            exit,
            retired: err.stats.retired,
            virtual_ns: err.timing.virtual_ns,
        },
        timing: err.timing,
        engine: err.stats.engine,
        process,
        first,
    })
}

/// The samples of one workload on one variant, in the order they ran.
pub struct Cell {
    pub samples: Vec<Sample>,
}

/// Everything a bench found.
pub struct Results<'a> {
    pub check: bool,
    pub set: &'static Set,
    pub image_sha256: String,
    pub variants: Vec<Variant>,
    pub node_bytes: Vec<u64>,
    /// The plain node's size, for what translations add.
    pub plain_bytes: Option<u64>,
    pub workloads: Vec<&'a Workload>,
    /// `cells[workload][variant]`.
    pub cells: Vec<Vec<Cell>>,
    pub first: usize,
    pub later: usize,
    /// Where the JSON (and, on a disagreement, each variant's output) goes.
    pub out_dir: PathBuf,
}

/// Makes sure the image, the nodes and `wasmshim-run` are built from this tree.
fn build(paths: &Paths, set: &Set) -> Result<()> {
    match set.translated {
        Translated::Sweep => {
            crate::image(&[set.recipe.to_owned()])?;
            // The plain node too: `aot` rebuilds it after the translated one.
            crate::aot(&[set.recipe.to_owned()])?;
        }
        Translated::Profile(dir) => {
            crate::build(&[])?;
            // Builds the image, the profiling node and `wasmshim-run`, profiles every
            // workload of the set (whichever are selected) and checks the node against the
            // interpreter on each.
            let runs = set
                .workloads
                .iter()
                .map(|w| crate::profile::Run::new(w.name, w.argv))
                .collect();
            let profiled = crate::profile::Set {
                name: dir,
                recipe: set.recipe,
                runs,
                features: &[],
            };
            crate::profile::node(&paths.root, &profiled, None, true)?;
        }
    }
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    crate::run(Command::new(cargo).current_dir(&paths.root).args([
        "build",
        "--release",
        "-p",
        "wasmshim-run",
    ]))
}

/// Fails unless every variant agrees exactly with every other one and with the workload's
/// expected output, for every workload.
fn assert_exact(results: &Results<'_>, image: &[u8]) -> Result<()> {
    let mut failures = Vec::new();
    for (w, row) in results.workloads.iter().zip(&results.cells) {
        let mut runs = Vec::new();
        for (v, cell) in results.variants.iter().zip(row) {
            for (i, s) in cell.samples.iter().enumerate() {
                runs.push((format!("{} run {}", v.name, i + 1), &s.outcome));
            }
        }
        for d in method::disagreements(&runs) {
            failures.push(format!("{}: {d}", w.name));
        }
        let want = w.expect.stdout(image)?;
        for (v, cell) in results.variants.iter().zip(row) {
            let Some(s) = cell.samples.first() else {
                continue;
            };
            if s.outcome.exit != 0 {
                failures.push(format!(
                    "{}: exit status {} on {} (every workload exits 0)",
                    w.name, s.outcome.exit, v.name
                ));
            }
            if v.floor
                && let Some(problem) = below_floor(w, s.engine)
            {
                failures.push(format!("{}: {} {problem}", w.name, v.name));
            }
            if s.outcome.stdout != want.as_bytes() {
                failures.push(format!(
                    "{}: stdout on {} is {:?}, expected {want:?}",
                    w.name,
                    v.name,
                    String::from_utf8_lossy(&s.outcome.stdout)
                ));
            }
        }
    }
    if failures.is_empty() {
        return Ok(());
    }
    // Keep each variant's output for a look (only this bench's).
    let dir = results.out_dir.join("output");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    for (w, row) in results.workloads.iter().zip(&results.cells) {
        for (v, cell) in results.variants.iter().zip(row) {
            if let Some(s) = cell.samples.first() {
                let file = |stream: &str| dir.join(format!("{}.{}.{stream}", w.name, v.name));
                std::fs::write(file("stdout"), &s.outcome.stdout)?;
                std::fs::write(file("stderr"), &s.outcome.stderr)?;
            }
        }
    }
    bail!(
        "the deterministic checks failed ({} problem(s); the first run's output of each \
         variant is in {}):\n  {}",
        failures.len(),
        dir.display(),
        failures.join("\n  ")
    )
}

/// The JSON file's name: `bench.json` or `check.json` for the default set, with the set's
/// name for another (`bench-openssl.json`).
fn json_name(check: bool, set: &Set) -> String {
    let mode = if check { "check" } else { "bench" };
    if set.name == workloads::SETS[0].name {
        format!("{mode}.json")
    } else {
        format!("{mode}-{}.json", set.name)
    }
}

pub fn bench(args: &[String]) -> Result<()> {
    let a = parse_args(args)?;
    let set = workloads::set(&a.set)?;
    let paths = Paths::new(&crate::root(), set);
    let workloads = set.select(&a.workloads)?;
    let mut variants = default_variants(&paths);
    for (name, path) in &a.extra {
        if variants.iter().any(|v| &v.name == name) {
            bail!("--node {name}=...: a variant named {name} already exists");
        }
        let node = if path.is_absolute() {
            path.clone()
        } else {
            std::env::current_dir()?.join(path)
        };
        variants.push(Variant::new(name, node, &[]));
    }
    if a.build {
        build(&paths, set)?;
    }
    let need = [&paths.image, &paths.runner]
        .into_iter()
        .chain(variants.iter().map(|v| &v.node));
    for p in need {
        if !p.is_file() {
            bail!(
                "{}: missing (run `cargo xtask bench` without --no-build, or build it)",
                p.display()
            );
        }
    }
    std::fs::create_dir_all(&paths.out)?;
    let image = std::fs::read(&paths.image)?;
    let size = |p: &Path| std::fs::metadata(p).map(|m| m.len());
    let node_bytes = variants
        .iter()
        .map(|v| size(&v.node))
        .collect::<std::io::Result<Vec<_>>>()?;

    let (first, later) = if a.check { (0, 1) } else { (a.first, a.later) };
    if !a.check {
        // A cold cache: the priming runs compile, the later runs hit.
        let cache = paths.cache();
        if cache.exists() {
            std::fs::remove_dir_all(&cache)
                .with_context(|| format!("emptying {}", cache.display()))?;
        }
    }
    let mut cells: Vec<Vec<Cell>> = workloads
        .iter()
        .map(|_| {
            variants
                .iter()
                .map(|_| Cell {
                    samples: Vec::new(),
                })
                .collect()
        })
        .collect();
    let rounds = first + later;
    println!(
        "xtask bench: set {} ({}), {} workload(s) x {} variant(s) ({}), {}",
        set.name,
        set.recipe,
        workloads.len(),
        variants.len(),
        variants
            .iter()
            .map(|v| v.name.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        if a.check {
            "one run each, exactness only".to_owned()
        } else {
            format!("{first} first run(s) and {later} later run(s) each")
        }
    );
    for round in 0..rounds {
        let is_first = round < first;
        if round == first && !a.check {
            // Prime the emptied cache: one unmeasured run per variant compiles and stores it.
            for v in &variants {
                run_once(&paths, v, set.start(), false)?;
            }
        }
        for (wi, w) in workloads.iter().enumerate() {
            for vi in method::order(round, wi, variants.len()) {
                let v = &variants[vi];
                let s = run_once(&paths, v, w, is_first)?;
                if !a.check && !is_first && s.timing.how != Load::CacheHit {
                    eprintln!(
                        "xtask bench: warning: {} on {}: a later run loaded the node as `{}`, \
                         not from the compile cache",
                        w.name,
                        v.name,
                        s.timing.how.as_str()
                    );
                }
                cells[wi][vi].samples.push(s);
            }
        }
        if !a.check {
            eprintln!(
                "xtask bench: round {}/{rounds} ({}) done",
                round + 1,
                if is_first { "first runs" } else { "later runs" }
            );
        }
    }
    let plain_bytes = size(&paths.plain_node).ok();
    let results = Results {
        check: a.check,
        set,
        image_sha256: wasmshim_image_pack::sha256_hex(&image),
        variants,
        node_bytes,
        plain_bytes,
        workloads,
        cells,
        first,
        later,
        out_dir: paths.out.clone(),
    };
    let exact = assert_exact(&results, &image);
    print!("{}", report::table(&results));
    let json = paths.out.join(json_name(a.check, set));
    std::fs::write(&json, report::json(&results, &paths.root, exact.is_ok()))?;
    println!("xtask bench: {}", json.display());
    exact?;
    println!(
        "xtask bench: every variant agrees exactly on every workload, and every translated \
         share is at or above its floor"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn the_command_line() {
        let a = parse_args(&s(&[])).unwrap();
        assert_eq!((a.check, a.build, a.first, a.later), (false, true, 3, 5));
        let a = parse_args(&s(&[
            "--set",
            "openssl",
            "--check",
            "--no-build",
            "--node",
            "profile=target/x.wasm",
            "sort",
            "--first",
            "2",
            "--later",
            "0",
        ]))
        .unwrap();
        assert_eq!(
            a,
            Args {
                set: "openssl".into(),
                check: true,
                build: false,
                first: 2,
                later: 0,
                extra: vec![("profile".into(), PathBuf::from("target/x.wasm"))],
                workloads: s(&["sort"]),
            }
        );
        for bad in [
            &["--frobnicate"][..],
            &["--node"],
            &["--node", "noequals"],
            &["--node", "=x"],
            &["--first", "x"],
            &["--first", "0", "--later", "0"],
        ] {
            assert!(parse_args(&s(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_share_below_the_floor_is_a_failure() {
        let w = workloads::SETS[0].select(&["sha256sum".into()]).unwrap()[0];
        assert_eq!(w.min_translated, 0.97);
        // At and above the floor: nothing to report.
        assert_eq!(below_floor(w, Some((97, 3))), None);
        assert_eq!(below_floor(w, Some((146_413_004, 1_464_933))), None);
        // The share this workload ran at before the TLB index change.
        let e = below_floor(w, Some((49_369_095, 98_508_842))).unwrap();
        assert!(
            e.starts_with("ran 33.4% of its instructions translated, below the floor of 97.0%"),
            "{e}"
        );
        // A node without the two-tier engine prints no counters.
        assert!(below_floor(w, None).unwrap().contains("no engine counters"));
    }

    #[test]
    fn only_the_ahead_of_time_variant_is_held_to_the_floor() {
        let paths = Paths::new(Path::new("root"), &workloads::SETS[0]);
        let held: Vec<_> = default_variants(&paths)
            .into_iter()
            .map(|v| (v.name, v.floor))
            .collect();
        assert_eq!(
            held,
            [("interp".to_owned(), false), ("aot".to_owned(), true)]
        );
        assert!(!Variant::new("extra", PathBuf::from("x.wasm"), &[]).floor);
    }
}
