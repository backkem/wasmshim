//! `cargo xtask profile`: a node translated from a profile of a fixed set of runs, checked
//! against the interpreter on every one of them.
//!
//! ```text
//! cargo xtask profile (--bench [WORKLOAD...] | --web) [--max-pages N] [--no-build]
//! ```
//!
//! A **set** is a list of runs (node options and a guest command line, and what to type when
//! the guest reads a console): the bench's workloads (`--bench`, all of them or the ones
//! named), or the browser page's examples and a stand-in shell session (`--web`, see `web.rs`;
//! capped at `web::MAX_PAGES` unless `--max-pages` says otherwise: the node `cargo xtask web`
//! ships). For each set:
//!
//! 1. unless `--no-build`: the image, the plain node, the profiling node
//!    (`cargo xtask build --profiler`) and `wasmshim-run`;
//! 2. every run on the profiling node (`--engine profile`), its profile kept with
//!    `wasmshim-run --profile-out` in `target/aot/<set>/profiles/`;
//! 3. `cargo xtask aot <recipe> --profile <those files> [--max-pages N] --out target/aot/<set>/`;
//! 4. every run again, on the plain node interpreting and on the new node: standard output and
//!    error, exit status, retired instructions and virtual time must be equal, and the new node
//!    must run translated code (`engine: translated=` above 0) in every run.
//!
//! It prints each run's share of translated instructions and what the translations add to the
//! node, as bytes and gzipped (`gzip -9`), which is what a page that ships the node downloads.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context as _, Result, anyhow, bail};

use crate::aot::{self, Request, Source};
use crate::bench::method::{Outcome, disagreements};
use crate::bench::parse;

/// The usage of `cargo xtask profile`.
pub const USAGE: &str =
    "usage: cargo xtask profile (--bench [WORKLOAD...] | --web) [--max-pages N] [--no-build]";

/// One run of a set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    /// A file-name-safe name, unique in its set.
    pub name: String,
    /// Node options and the guest's command line (what follows the node on `wasmshim-run`'s
    /// command line).
    pub args: Vec<String>,
    /// Standard input (with `--console`, what is typed), all of it given at once.
    pub stdin: Vec<u8>,
}

impl Run {
    pub fn new(name: &str, args: &[&str]) -> Self {
        Self {
            name: name.to_owned(),
            args: args.iter().map(|s| (*s).to_owned()).collect(),
            stdin: Vec::new(),
        }
    }
}

/// A set of runs on one image.
#[derive(Clone, Debug)]
pub struct Set {
    /// Its name: the node goes to `target/aot/<name>/`.
    pub name: &'static str,
    pub recipe: &'static str,
    pub runs: Vec<Run>,
    /// Features of the node built from the profile (`jit` for the page).
    pub features: &'static [&'static str],
}

/// The bench's workloads (`names`, or all of them when empty).
pub fn bench_set(names: &[String]) -> Result<Set> {
    use crate::bench::workloads::{RECIPE, WORKLOADS};
    if let Some(unknown) = names
        .iter()
        .find(|n| !WORKLOADS.iter().any(|w| w.name == n.as_str()))
    {
        bail!("no bench workload {unknown}");
    }
    let runs = WORKLOADS
        .iter()
        .filter(|w| names.is_empty() || names.iter().any(|n| n == w.name))
        .map(|w| Run::new(w.name, w.argv))
        .collect();
    Ok(Set {
        name: "bench",
        recipe: RECIPE,
        features: &[],
        runs,
    })
}

/// The command line.
#[derive(Debug, PartialEq, Eq)]
struct Args {
    bench: Option<Vec<String>>,
    web: bool,
    max_pages: Option<usize>,
    build: bool,
}

fn parse_args(args: &[String]) -> Result<Args> {
    let mut a = Args {
        bench: None,
        web: false,
        max_pages: None,
        build: true,
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--bench" => a.bench = Some(Vec::new()),
            "--web" => a.web = true,
            "--no-build" => a.build = false,
            "--max-pages" => a.max_pages = Some(max_pages(it.next())?),
            s if s.starts_with('-') => bail!("unknown option {s}; {USAGE}"),
            name => match &mut a.bench {
                Some(names) => names.push(name.to_owned()),
                None => bail!("{name}: workloads follow --bench; {USAGE}"),
            },
        }
    }
    if a.bench.is_some() == a.web {
        bail!(USAGE);
    }
    Ok(a)
}

/// `--max-pages N`: a positive count.
pub fn max_pages(v: Option<&String>) -> Result<usize> {
    let v = v.ok_or_else(|| anyhow!("--max-pages needs a number"))?;
    match v.parse() {
        Ok(0) => bail!("--max-pages must be positive"),
        Ok(n) => Ok(n),
        Err(e) => Err(anyhow!("--max-pages {v}: {e}")),
    }
}

/// `cargo xtask profile ...`.
pub fn profile(args: &[String]) -> Result<()> {
    let a = parse_args(args)?;
    let root = crate::root();
    let (set, max_pages) = match &a.bench {
        Some(names) => (bench_set(names)?, a.max_pages),
        // The page's cap unless one is given: the node `cargo xtask web` ships.
        None => (
            crate::web::set(&root)?,
            Some(a.max_pages.unwrap_or(crate::web::MAX_PAGES)),
        ),
    };
    node(&root, &set, max_pages, a.build)?;
    Ok(())
}

/// Where things are.
pub struct Paths {
    pub image: PathBuf,
    pub plain: PathBuf,
    pub profiler: PathBuf,
    pub runner: PathBuf,
}

impl Paths {
    pub fn new(root: &Path, recipe: &str) -> Self {
        let target =
            std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| root.join("target"), PathBuf::from);
        Self {
            image: aot::image_path(root, recipe),
            plain: target
                .join(crate::TARGET)
                .join("release")
                .join("wasmshim_linux_node.wasm"),
            profiler: root.join("target/profiler/wasmshim_linux_node.wasm"),
            runner: target
                .join("release")
                .join(format!("wasmshim-run{}", std::env::consts::EXE_SUFFIX)),
        }
    }
}

/// What [`node`] built and found.
pub struct Report {
    /// The node, `target/aot/<set>/wasmshim_linux_node.wasm`.
    pub node: PathBuf,
    /// Per run: its name, retired instructions and the translated ones.
    pub runs: Vec<(String, u64, u64)>,
    pub stats: wasmshim_translate::aot::ObjectStats,
    /// Bytes of the node and of the plain node, as they are and gzipped.
    pub bytes: (u64, u64),
    pub gzipped: (u64, u64),
}

/// Builds (unless `!build`), profiles, translates and checks `set` (see the module docs).
pub fn node(root: &Path, set: &Set, max_pages: Option<usize>, build: bool) -> Result<Report> {
    let paths = Paths::new(root, set.recipe);
    if build {
        crate::image(&[set.recipe.to_owned()])?;
        crate::build(&["--profiler".to_owned()])?;
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        crate::run(Command::new(cargo).current_dir(root).args([
            "build",
            "--release",
            "-p",
            "wasmshim-run",
        ]))?;
    }
    for p in [&paths.image, &paths.plain, &paths.profiler, &paths.runner] {
        if !p.is_file() {
            bail!("{}: missing (run without --no-build)", p.display());
        }
    }
    let dir = root.join("target/aot").join(set.name);
    let profiles = dir.join("profiles");
    let _ = std::fs::remove_dir_all(&profiles);
    std::fs::create_dir_all(&profiles).with_context(|| profiles.display().to_string())?;

    // 2. The interpreter's results, and the profiles: a profiling run is the run it profiles.
    let mut failures = Vec::new();
    let mut files = Vec::new();
    let mut interp = Vec::new();
    for run in &set.runs {
        let want = outcome(
            root,
            &paths,
            &[],
            &paths.plain,
            &["--engine", "interp"],
            run,
        )?;
        let file = profiles.join(format!("{}.profile", run.name));
        let profile_out = ["--profile-out".to_owned(), file.display().to_string()];
        let profiled = outcome(
            root,
            &paths,
            &profile_out,
            &paths.profiler,
            &["--engine", "profile"],
            run,
        )?;
        if !file.is_file() {
            bail!("{}: the profiling run left no profile", run.name);
        }
        for d in disagreements(&[
            ("interpreter".into(), &want.0),
            ("profiling".into(), &profiled.0),
        ]) {
            failures.push(format!("{}: {d}", run.name));
        }
        files.push(file);
        interp.push(want.0);
    }
    println!(
        "xtask profile: {} runs of `{}` profiled in {}",
        set.runs.len(),
        set.name,
        profiles.display()
    );

    // 3. The node.
    let built = aot::build(
        root,
        &Request {
            recipe: set.recipe.to_owned(),
            source: Source::Profiles {
                files,
                max_pages,
                whole: false,
            },
            out: Some(dir),
            features: set.features.iter().map(|f| (*f).to_owned()).collect(),
        },
    )?;

    // 4. The check.
    let mut runs = Vec::new();
    for (run, want) in set.runs.iter().zip(&interp) {
        let got = outcome(root, &paths, &[], &built.node, &[], run)?;
        for d in disagreements(&[("interpreter".into(), want), ("translated".into(), &got.0)]) {
            failures.push(format!("{}: {d}", run.name));
        }
        let translated = got.1.map_or(0, |(t, _)| t);
        if translated == 0 {
            failures.push(format!("{}: no translated code ran", run.name));
        }
        runs.push((run.name.clone(), got.0.retired, translated));
    }
    let (node_size, plain_size) = (sizes(&built.node)?, sizes(&paths.plain)?);
    let report = Report {
        bytes: (node_size.0, plain_size.0),
        gzipped: (node_size.1, plain_size.1),
        node: built.node,
        runs,
        stats: built.stats,
    };
    print(set, &report);
    if !failures.is_empty() {
        bail!(
            "{} of the `{}` runs differ from the interpreter:\n  {}",
            failures.len(),
            set.name,
            failures.join("\n  ")
        );
    }
    println!(
        "xtask profile: every run of `{}` agrees with the interpreter and runs translated code",
        set.name
    );
    Ok(report)
}

fn print(set: &Set, r: &Report) {
    println!("xtask profile: `{}` on {}", set.name, r.node.display());
    println!("  {:<24} {:>15} {:>11}", "run", "retired", "translated");
    for (name, retired, translated) in &r.runs {
        let share = *translated as f64 * 100.0 / (*retired).max(1) as f64;
        println!("  {name:<24} {retired:>15} {share:>10.1}%");
    }
    let added = |(a, b): (u64, u64)| a as i64 - b as i64;
    println!(
        "  {} pages, {} blocks, {} KiB of Wasm; node {} bytes ({:+} over the plain node), \
         gzipped {} bytes ({:+})",
        r.stats.pages,
        r.stats.blocks,
        r.stats.code_bytes / 1024,
        r.bytes.0,
        added(r.bytes),
        r.gzipped.0,
        added(r.gzipped)
    );
}

/// The bytes of the file at `path`, as they are and gzipped (`gzip -9`): what a page that ships
/// it downloads.
pub fn sizes(path: &Path) -> Result<(u64, u64)> {
    let bytes = std::fs::read(path).with_context(|| path.display().to_string())?;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    e.write_all(&bytes)?;
    Ok((bytes.len() as u64, e.finish()?.len() as u64))
}

/// The last lines of a run's stderr, for an error.
fn tail(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(20)..].join("\n")
}

/// Runs `wasmshim-run --image <image> <args>` with `stdin`.
fn runner(
    root: &Path,
    paths: &Paths,
    args: &[String],
    stdin: &[u8],
) -> Result<std::process::Output> {
    let mut child = Command::new(&paths.runner)
        .current_dir(root)
        .arg("--image")
        .arg(&paths.image)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("running {}", paths.runner.display()))?;
    let mut input = child.stdin.take().context("stdin")?;
    let data = stdin.to_vec();
    // A thread of its own: the node reads its input only when it can do nothing else.
    let writer = std::thread::spawn(move || {
        let _ = input.write_all(&data);
    });
    let out = child.wait_with_output()?;
    let _ = writer.join();
    Ok(out)
}

/// `run` on `node` with `wasmshim-run`'s options `runner_options`, the node options `options`
/// and `--stats`: what must agree, and the engine's counts. The lines a profiling run adds
/// (`[linux] profile:`, `wasmshim-run: profile in`) are not the guest's.
fn outcome(
    root: &Path,
    paths: &Paths,
    runner_options: &[String],
    node: &Path,
    options: &[&str],
    run: &Run,
) -> Result<(Outcome, Option<(u64, u64)>)> {
    let mut args = runner_options.to_vec();
    args.push(node.display().to_string());
    args.extend(options.iter().map(|s| (*s).to_owned()));
    args.push("--stats".into());
    args.extend(run.args.iter().cloned());
    let out = runner(root, paths, &args, &run.stdin)?;
    let err = parse::stderr(&String::from_utf8_lossy(&out.stderr)).with_context(|| {
        format!(
            "{} on {}: {}; its stderr ends:\n{}",
            run.name,
            node.display(),
            out.status,
            tail(&out.stderr)
        )
    })?;
    let exit = err
        .timing
        .exit
        .ok_or_else(|| anyhow!("{} on {}: the node trapped", run.name, node.display()))?;
    let guest: String = err
        .guest
        .split_inclusive('\n')
        .filter(|l| {
            !l.starts_with("[linux] profile: ") && !l.starts_with("wasmshim-run: profile in ")
        })
        .collect();
    Ok((
        Outcome {
            stdout: out.stdout,
            stderr: guest.into_bytes(),
            exit,
            retired: err.stats.retired,
            virtual_ns: err.timing.virtual_ns,
        },
        err.stats.engine,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn the_command_line() {
        let a = parse_args(&s(&["--bench", "shell-loop", "sort", "--max-pages", "8"])).unwrap();
        assert_eq!(
            a,
            Args {
                bench: Some(s(&["shell-loop", "sort"])),
                web: false,
                max_pages: Some(8),
                build: true,
            }
        );
        let a = parse_args(&s(&["--bench", "--no-build"])).unwrap();
        assert!(!a.build && a.bench == Some(vec![]));
        let a = parse_args(&s(&["--web", "--max-pages", "3"])).unwrap();
        assert!(a.web && a.bench.is_none() && a.max_pages == Some(3));
        for (bad, why) in [
            (&[][..], USAGE),
            (&["--no-build"][..], USAGE),
            (&["--bench", "--web"][..], USAGE),
            (&["sort"][..], "workloads follow --bench"),
            (&["--bench", "--max-pages", "0"][..], "must be positive"),
            (&["--bench", "--max-pages"][..], "needs a number"),
            (&["--bench", "--bogus"][..], "unknown option --bogus"),
        ] {
            let e = parse_args(&s(bad)).unwrap_err().to_string();
            assert!(e.contains(why), "{bad:?}: {e}");
        }
    }

    #[test]
    fn the_bench_set_is_the_bench_s_workloads() {
        let all = bench_set(&[]).unwrap();
        assert_eq!(all.runs.len(), crate::bench::workloads::WORKLOADS.len());
        let two = bench_set(&s(&["sort", "shell-loop"])).unwrap();
        // In the bench's order, with the bench's command lines.
        let names: Vec<&str> = two.runs.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["shell-loop", "sort"]);
        assert_eq!(two.runs[0].args[..2], s(&["/bin/toybox", "sh"]));
        assert!(
            bench_set(&s(&["nope"]))
                .unwrap_err()
                .to_string()
                .contains("no bench workload nope")
        );
    }
}
