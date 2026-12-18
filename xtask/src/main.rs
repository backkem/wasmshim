//! `cargo xtask` for this workspace (run from its root).
//!
//! ```text
//! cargo xtask build [--jit | --jit-model | [--profiler] [--binder] [--selinux] [--drm] [--ext4]
//!                   [--bpf] [--netfilter] [--erofs] [--ashmem] [--evdev] [--checkpoint]]
//!                              build the plain node (components/linux-node, wasm32-wasip2,
//!                              release) and `wasm-tools validate` it; --jit the node with the
//!                              run-time tier (feature `jit`) into target/jit/ and prints what
//!                              the tier adds, plain and gzipped, --jit-model the tier that
//!                              counts its work and runs nothing it translates (feature
//!                              `jit-model`) into target/jit-model/; --profiler the profiling
//!                              node (feature `profile-out`), --binder with Linux's binder
//!                              driver (feature `binder`), --selinux with SELinux (feature
//!                              `selinux`), --drm with a DRM/KMS display (feature `drm`), --ext4
//!                              with ext4 from loop devices (feature `ext4`), --bpf with bpf(2)
//!                              (feature `bpf`), --netfilter with nfnetlink_log's
//!                              configuration (feature `netfilter`), --erofs with EROFS from
//!                              loop devices (feature `erofs`), --ashmem with the ashmem device
//!                              (feature `ashmem`), --evdev with input devices (feature
//!                              `evdev`), --checkpoint with saved machines (feature
//!                              `checkpoint`), in any combination and order, into
//!                              target/<profiler-binder-selinux-drm-ext4-bpf-netfilter-erofs-
//!                              ashmem-evdev-checkpoint>/, the names in that order
//!                              (target/binder/, target/profiler-selinux/, ...)
//! cargo xtask image <recipe>   fetch, verify and assemble images/<recipe>.tar from
//!                              images/<recipe>.toml into target/images/ (downloads cached in
//!                              .cache/artifacts)
//! cargo xtask aot <recipe> [PATH...] [--out DIR] [--binder] [--selinux] [--ext4]
//! cargo xtask aot <recipe> --profile FILE... [--max-pages N] [--out DIR] [--binder] [--selinux]
//!                   [--ext4]
//!                              translate the code of the image's programs (all of them, or the
//!                              files at PATH), or the hot code of profile files (the N hottest
//!                              pages), ahead of time and build a node with the translations
//!                              linked in: target/aot/<recipe>/ for the sweep,
//!                              target/aot/<recipe>-profile/ for profiles, or DIR (see `aot.rs`);
//!                              --binder, --selinux, --ext4: the node with Linux's binder driver,
//!                              with SELinux, with ext4 (as `build`'s)
//! cargo xtask census [--opts LIST] (--profile FILE... [--max-pages N] | --pages DIR)
//!                              what the Wasm bytes of a translation are made of: bytes per guest
//!                              instruction, function sizes, bytes by what they do, for profile
//!                              files or a directory of pages (see `census.rs`; xtask builds the
//!                              translator with its `census` feature, which no node has)
//! cargo xtask checkpoint [--no-build]
//!                              a machine saved by the node and restored in fresh runs goes on
//!                              as the run that saved it, on the interpreter and as translated
//!                              code, and another machine or image is refused (see
//!                              `checkpoint.rs`)
//! cargo xtask profile (--bench [WORKLOAD...] | --web) [--max-pages N] [--no-build]
//!                              profile the bench's workloads or the page's examples, build a node
//!                              from the profile into target/aot/bench/ or target/aot/web/ and
//!                              check it against the interpreter on each run (see `profile.rs`)
//! cargo xtask bench [--check] [--no-build] [--first N] [--later N] [--node NAME=PATH]...
//!                   [WORKLOAD...]
//!                              wall time of real programs (toybox) on each node variant, and a
//!                              check that they agree exactly: target/bench/ (see `bench.rs`)
//! cargo xtask check-deps       the dependency rules between the layers (see `deps.rs`)
//! cargo xtask web [--no-build] [--test] [--max-pages N]
//!                              the browser page in web/dist: the page's node (`profile --web`,
//!                              the N hottest pages, default 24, into target/aot/web/), then
//!                              `npm ci` (when the lockfile changed) and `npm run build` in web/
//!                              with that node; --no-build skips the Rust steps, --test also runs
//!                              `npm test` (headless Chromium, compared with wasmshim-run on the
//!                              same node). Needs Node 24 and npm, and a Chromium for --test
//! cargo xtask web --bench [--runs N] [--firsts N] [--loads N] [--caps N,N...] [--eager-compile]
//!                         [--jit-threshold N] [--no-build] [--dry-run]
//!                              the page measured in headless Chromium per node variant (plain,
//!                              profile, profile and tier, tier alone): bytes, cold and warm loads,
//!                              every example's wall time, each run compared with wasmshim-run;
//!                              target/bench/web.json (see `web_bench.rs`). --dry-run stops before npm
//! ```
//!
//! Every ahead-of-time translation (`aot`, `profile`, `web`, the bench's profile-built nodes)
//! uses the translator's default code shape unless `$XTASK_TRANSLATE_OPTS` sets switches of
//! `wasmshim_aarch64_translate::Options`: a comma-separated list of `name=on` or `name=off`
//! (`aot::apply_opts`). `XTASK_TRANSLATE_OPTS=miss_exits=off cargo xtask aot ...` builds a
//! node whose translated code calls the engine on a TLB miss outside loops instead of leaving
//! (larger code, for a host where leaving costs more than a call).
//!
//! A built node runs an image with `wasmshim-run`:
//! `cargo run --release -p wasmshim-run -- --image target/images/<recipe>.tar
//! target/wasm32-wasip2/release/wasmshim_linux_node.wasm /bin/busybox echo hello`.

mod aot;
mod bench;
mod census;
mod checkpoint;
mod deps;
mod profile;
mod web;
mod web_bench;

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{Context as _, Result, bail};
use wasmshim_image_pack::{NoExtension, Packer};

const TARGET: &str = "wasm32-wasip2";

/// The workspace root.
fn root() -> PathBuf {
    let xtask = Path::new(env!("CARGO_MANIFEST_DIR"));
    xtask.parent().unwrap_or(xtask).to_path_buf()
}

fn image(args: &[String]) -> Result<()> {
    let [name] = args else {
        bail!("usage: cargo xtask image <recipe>");
    };
    let root = root();
    let packer = Packer::new(
        root.join("images"),
        root.join(".cache/artifacts"),
        root.join("target/images"),
    );
    packer.build(name, &NoExtension)?;
    Ok(())
}

fn check_deps(args: &[String]) -> Result<()> {
    if !args.is_empty() {
        bail!("usage: cargo xtask check-deps");
    }
    let violations = deps::check(&root())?;
    for v in &violations {
        eprintln!("check-deps: {v}");
    }
    if !violations.is_empty() {
        bail!("{} dependency rule violation(s)", violations.len());
    }
    println!("xtask check-deps: ok");
    Ok(())
}

/// Builds the node (`wasm32-wasip2`, release), with the translations of `aot` linked in when
/// given, validates it and returns its path.
fn build_node(root: &Path, aot: Option<&Path>) -> Result<PathBuf> {
    build_node_with(root, aot, &[])
}

/// [`build_node`] with the node's `features` on.
fn build_node_with(root: &Path, aot: Option<&Path>, features: &[&str]) -> Result<PathBuf> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cmd = Command::new(cargo);
    cmd.current_dir(root).args([
        "build",
        "--release",
        "--target",
        TARGET,
        "-p",
        "wasmshim-linux-node",
    ]);
    if !features.is_empty() {
        cmd.args(["--features", &features.join(",")]);
    }
    // The node's build script links `$LINUX_AOT_OBJ` (an empty object without it) and reruns
    // when it changes.
    match aot {
        Some(object) => cmd.env("LINUX_AOT_OBJ", object),
        None => cmd.env_remove("LINUX_AOT_OBJ"),
    };
    // `engine-link`: the node carries the engine's core module, built with the same
    // translations.
    if features.contains(&"engine-link") {
        cmd.env("WASMSHIM_ENGINE_MODULE", build_engine_module(root, aot)?);
    } else {
        cmd.env_remove("WASMSHIM_ENGINE_MODULE");
    }
    let status = cmd.status()?;
    if !status.success() {
        bail!("cargo build -p wasmshim-linux-node failed: {status}");
    }
    let target =
        std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| root.join("target"), PathBuf::from);
    let node = target
        .join(TARGET)
        .join("release")
        .join("wasmshim_linux_node.wasm");
    let out = Command::new("wasm-tools")
        .arg("validate")
        .arg(&node)
        .output()
        .context("wasm-tools (on PATH) validates the node")?;
    if !out.status.success() {
        bail!(
            "{}: invalid: {}",
            node.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(node)
}

/// The usage of `cargo xtask build`.
const BUILD_USAGE: &str = "usage: cargo xtask build [--jit | --jit-model | [--profiler] \
     [--engine-link] [--binder] [--selinux] [--drm] [--ext4] [--bpf] [--netfilter] [--erofs] [--ashmem] \
     [--evdev] [--checkpoint]]";

/// The flavour of node `--profiler`, `--engine-link`, `--binder`, `--selinux`, `--drm`, `--ext4`,
/// `--bpf`, `--netfilter`, `--erofs`, `--ashmem`, `--evdev` and `--checkpoint` ask for, each at most
/// once and in any order: its directory under `target/`
/// (the names in that order, joined by `-`) and its features. `None` for anything else, or for
/// none of them.
fn node_flavour(flags: &[String]) -> Option<(String, Vec<&'static str>)> {
    const FLAVOURS: [(&str, &str); 12] = [
        ("profiler", "profile-out"),
        ("engine-link", "engine-link"),
        ("binder", "binder"),
        ("selinux", "selinux"),
        ("drm", "drm"),
        ("ext4", "ext4"),
        ("bpf", "bpf"),
        ("netfilter", "netfilter"),
        ("erofs", "erofs"),
        ("ashmem", "ashmem"),
        ("evdev", "evdev"),
        ("checkpoint", "checkpoint"),
    ];
    let mut given = [false; FLAVOURS.len()];
    for f in flags {
        let i = FLAVOURS
            .iter()
            .position(|(n, _)| f.strip_prefix("--") == Some(*n))?;
        if std::mem::replace(&mut given[i], true) {
            return None;
        }
    }
    let chosen: Vec<_> = FLAVOURS
        .iter()
        .zip(given)
        .filter(|(_, g)| *g)
        .map(|(f, _)| *f)
        .collect();
    if chosen.is_empty() {
        return None;
    }
    let name = chosen.iter().map(|(n, _)| *n).collect::<Vec<_>>().join("-");
    Some((name, chosen.iter().map(|(_, f)| *f).collect()))
}

fn build(args: &[String]) -> Result<()> {
    let root = root();
    match args {
        [] => {
            let node = build_node(&root, None)?;
            println!("xtask build: {} (valid)", node.display());
        }
        // The node with the run-time tier (`jit`: the translator inside it, and the
        // `translate:jit` import a host serves or declines), and what that adds to the node.
        [flag] if flag == "--jit" => {
            let dir = root.join("target/jit");
            std::fs::create_dir_all(&dir)?;
            let node = dir.join("wasmshim_linux_node.wasm");
            std::fs::copy(build_node_with(&root, None, &["jit"])?, &node)?;
            let plain = build_node(&root, None)?;
            let ((a, ag), (b, bg)) = (profile::sizes(&node)?, profile::sizes(&plain)?);
            println!(
                "xtask build: {} (valid): {a} bytes, {ag} gzipped; the run-time tier adds {:+} \
                 ({:+} gzipped) to the plain node",
                node.display(),
                a as i64 - b as i64,
                ag as i64 - bg as i64
            );
        }
        // Measurement: the tier counts its work and runs nothing it translates
        // (`wasmshim_aarch64_engine::model`), so `wasmshim-run` (which serves no
        // `translate:jit`) still shows what a policy makes.
        [flag] if flag == "--jit-model" => {
            let dir = root.join("target/jit-model");
            std::fs::create_dir_all(&dir)?;
            let node = dir.join("wasmshim_linux_node.wasm");
            std::fs::copy(build_node_with(&root, None, &["jit-model"])?, &node)?;
            build_node(&root, None)?;
            println!("xtask build: {} (valid)", node.display());
        }
        // The profiling node (it writes its profile to a file, `--profile-out`, which takes
        // `wasi:filesystem`), Linux's binder driver, SELinux: each a build of its own, so the
        // plain node, which stays the default build output, is as it was.
        flags => {
            let (name, features) =
                node_flavour(flags).ok_or_else(|| anyhow::anyhow!(BUILD_USAGE))?;
            let dir = root.join("target").join(name);
            std::fs::create_dir_all(&dir)?;
            let node = dir.join("wasmshim_linux_node.wasm");
            std::fs::copy(build_node_with(&root, None, &features)?, &node)?;
            build_node(&root, None)?;
            println!("xtask build: {} (valid)", node.display());
        }
    }
    Ok(())
}

/// `cargo xtask aot <recipe> [PATH...]` or `cargo xtask aot <recipe> --profile FILE...
/// [--max-pages N]`: a node that runs the image's programs as translated code (see `aot.rs`).
fn aot(args: &[String]) -> Result<()> {
    let request = aot::Request::parse(args)?;
    let root = root();
    let built = aot::build(&root, &request)?;
    println!(
        "run it: cargo run --release -p wasmshim-run -- --image {} {} PROGRAM [ARGS...]",
        aot::image_path(&root, &request.recipe).display(),
        built.node.display()
    );
    Ok(())
}

/// `npm` (`npm.cmd` on Windows, where Command does not search for `.cmd` files).
fn npm() -> Command {
    Command::new(if cfg!(windows) { "npm.cmd" } else { "npm" })
}

/// Runs `cmd`, failing on a non-zero status.
fn run(cmd: &mut Command) -> Result<()> {
    let status = cmd
        .status()
        .with_context(|| format!("running {:?}", cmd.get_program()))?;
    if !status.success() {
        bail!("{:?} failed: {status}", cmd.get_program());
    }
    Ok(())
}

/// The image the page ships (`images/<WEB_IMAGE>.toml`).
const WEB_IMAGE: &str = "toybox";

/// `npm ci` in `web` when there is no install, or when the lockfile changed since the last one.
fn npm_ci_if_stale(web: &Path) -> Result<()> {
    let modified = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    let stale = match (
        modified(&web.join("node_modules").join(".package-lock.json")),
        modified(&web.join("package-lock.json")),
    ) {
        (Some(installed), Some(lock)) => lock > installed,
        _ => true,
    };
    if stale {
        run(npm().current_dir(web).arg("ci"))?;
    }
    Ok(())
}

/// The browser page: the image and the page's node (`cargo xtask profile --web`: translated
/// from a profile of the page's examples, checked against the interpreter), then
/// web/package.json's scripts with that node.
fn web(args: &[String]) -> Result<()> {
    // `--bench` (anywhere): the page measured per node variant (`web_bench.rs`).
    if let Some(at) = args.iter().position(|a| a == "--bench") {
        let mut rest = args.to_vec();
        rest.remove(at);
        return web_bench::bench(&rest);
    }
    const USAGE: &str = "usage: cargo xtask web [--no-build] [--test] [--max-pages N]";
    let mut no_build = false;
    let mut test = false;
    let mut max_pages = web::MAX_PAGES;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--no-build" => no_build = true,
            "--test" => test = true,
            "--max-pages" => max_pages = profile::max_pages(it.next())?,
            other => bail!("{USAGE} (unknown option {other})"),
        }
    }
    let root = root();
    let web = root.join("web");
    if npm().arg("--version").output().is_err() {
        bail!(
            "web: needs Node 24 and npm on PATH (`cargo xtask profile --web` builds the node alone)"
        );
    }
    let node = if no_build {
        root.join("target/aot/web/wasmshim_linux_node.wasm")
    } else {
        profile::node(&root, &web::set(&root)?, Some(max_pages), true)?.node
    };
    if !node.is_file() {
        bail!("{}: missing (run without --no-build)", node.display());
    }
    npm_ci_if_stale(&web)?;
    // The page ships, and its test compares the browser with, the page's node.
    run(npm()
        .current_dir(&web)
        .env("WASMSHIM_NODE", &node)
        .args(["run", "build"]))?;
    if test {
        run(npm()
            .current_dir(&web)
            .env("WASMSHIM_NODE", &node)
            .arg("test"))?;
    }
    println!("xtask web: the page is in {}", web.join("dist").display());
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("build") => build(&args[1..]),
        Some("image") => image(&args[1..]),
        Some("aot") => aot(&args[1..]),
        Some("bench") => bench::bench(&args[1..]),
        Some("census") => census::run(&args[1..]),
        Some("checkpoint") => checkpoint::check(&args[1..]),
        Some("profile") => profile::profile(&args[1..]),
        Some("check-deps") => check_deps(&args[1..]),
        Some("web") => web(&args[1..]),
        _ => Err(anyhow::anyhow!(
            "usage: cargo xtask build [--jit | --jit-model | [--profiler] [--binder] [--selinux] [--drm] \
             [--ext4] [--bpf] [--netfilter] [--erofs] [--ashmem] [--evdev] [--checkpoint]] | \
             cargo xtask image <recipe> | \
             cargo xtask aot <recipe> [PATH... | --profile FILE... [--max-pages N]] [--out DIR] [--binder] \
             [--selinux] [--ext4] | \
             cargo xtask profile (--bench [WORKLOAD...] | --web) [--max-pages N] [--no-build] | \
             cargo xtask bench [--check] [--no-build] [--first N] [--later N] \
             [--node NAME=PATH]... [WORKLOAD...] | cargo xtask check-deps | cargo xtask checkpoint [--no-build] | \
             cargo xtask web [--no-build] [--test] [--max-pages N] | \
             cargo xtask web --bench [--runs N] [--firsts N] [--loads N] [--caps N,N...] \
             [--eager-compile] [--jit-threshold N] [--no-build] [--dry-run]"
        )),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask: {e:#}");
            ExitCode::FAILURE
        }
    }
}

/// Builds the engine's core module (`wasmshim-aarch64-engine-module`, `wasm32-wasip2`, release)
/// with the translations of `aot` linked in when given, for a node with `engine-link` to carry;
/// returns its path.
fn build_engine_module(root: &Path, aot: Option<&Path>) -> Result<PathBuf> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cmd = Command::new(cargo);
    cmd.current_dir(root).args([
        "build",
        "--release",
        "--target",
        TARGET,
        "-p",
        "wasmshim-aarch64-engine-module",
    ]);
    match aot {
        Some(object) => cmd.env("LINUX_AOT_OBJ", object),
        None => cmd.env_remove("LINUX_AOT_OBJ"),
    };
    let status = cmd.status()?;
    if !status.success() {
        bail!("cargo build -p wasmshim-aarch64-engine-module failed: {status}");
    }
    let target =
        std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| root.join("target"), PathBuf::from);
    Ok(target
        .join(TARGET)
        .join("release")
        .join("wasmshim_aarch64_engine_module.wasm"))
}

#[cfg(test)]
mod tests {
    use super::node_flavour;

    fn flavour(flags: &[&str]) -> Option<(String, Vec<&'static str>)> {
        node_flavour(&flags.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    /// A node's flavour is named in one order whatever the order of its flags, and the names
    /// the builds had before are kept.
    #[test]
    fn a_flavour_is_its_flags_in_one_order() {
        assert_eq!(
            flavour(&["--profiler"]).unwrap(),
            ("profiler".into(), vec!["profile-out"])
        );
        assert_eq!(
            flavour(&["--binder"]).unwrap(),
            ("binder".into(), vec!["binder"])
        );
        assert_eq!(
            flavour(&["--binder", "--profiler"]).unwrap(),
            ("profiler-binder".into(), vec!["profile-out", "binder"])
        );
        assert_eq!(
            flavour(&["--selinux", "--binder"]).unwrap(),
            ("binder-selinux".into(), vec!["binder", "selinux"])
        );
        assert_eq!(flavour(&["--selinux"]).unwrap().0, "selinux");
        assert_eq!(
            flavour(&["--drm", "--selinux", "--binder"]).unwrap(),
            (
                "binder-selinux-drm".into(),
                vec!["binder", "selinux", "drm"]
            )
        );
        assert_eq!(
            flavour(&["--ext4", "--drm", "--selinux", "--binder"]).unwrap(),
            (
                "binder-selinux-drm-ext4".into(),
                vec!["binder", "selinux", "drm", "ext4"]
            )
        );
        assert_eq!(
            flavour(&["--netfilter", "--bpf"]).unwrap(),
            ("bpf-netfilter".into(), vec!["bpf", "netfilter"])
        );
        for bad in [
            &[][..],
            &["--binder", "--binder"],
            &["--jit"],
            &["--selinux", "binder"],
        ] {
            assert_eq!(flavour(bad), None, "{bad:?}");
        }
    }
}
