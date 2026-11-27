//! `cargo xtask web --bench`: the page measured in headless Chromium, per node variant.
//!
//! ```text
//! cargo xtask web --bench [--runs N] [--firsts N] [--loads N] [--caps N,N...] [--eager-compile]
//!                         [--jit-threshold N] [--policy NAME=KEY=N,...]... [--more-commands]
//!                         [--no-build] [--dry-run]
//! ```
//!
//! The variants (see `docs/benchmarks.md`), from three page builds (one per node):
//!
//! | variant | node | page URL |
//! |---|---|---|
//! | `interp` | the plain node (no translations, no run-time tier) | `?stats` |
//! | `profile` | the page's node: the profile's pages (cap `web::MAX_PAGES`), tier declined | `?stats&jit=off` |
//! | `profile+tier` | the page's node, as the page ships it | `?stats` |
//! | `tier` | the run-time tier alone (`cargo xtask build --jit`: no profile pages) | `?stats` |
//!
//! `--caps 8,42` adds `profile-<N>+tier` variants: the page's node built with that cap instead,
//! one more node and one more page build each.
//!
//! `--eager-compile` measures the loads and the first runs a second time, with Chromium's lazy
//! WebAssembly compilation off (V8's `--no-wasm-lazy-compilation`): whether compiling the
//! node's functions on first call is what the first runs pay. `--jit-threshold N` gives every
//! variant above whose node has the run-time tier `&jit-threshold=N` (the node's
//! `--jit-threshold`), a measurement switch for the tier's policy.
//!
//! `--policy NAME=KEY=N,...` (repeatable) adds two variants with that policy, `tier[NAME]` and
//! `profile+tier[NAME]`, on the existing page builds: only the page's query differs. Its keys
//! are `threshold` (`&jit-threshold=N`) and the node's `--jit-policy` keys ([`POLICY_KEYS`],
//! `&jit-policy=KEY=N,...`); a policy variant takes only its own keys, not `--jit-threshold`.
//! `--more-commands` adds [`MORE_COMMANDS`], where tier policies differ.
//!
//! Steps: the nodes (unless `--no-build`), copied to `target/web-bench/nodes/`; `npm ci` when
//! the lockfile changed; one `npm run build` per node, each `web/dist` copied to
//! `target/web-bench/sites/<node>/` (the shipped node last, so `web/dist` ends as the page
//! ships); the manifest `target/web-bench/manifest.json`; then `npm run bench`
//! (`web/test/bench.mjs`), which reads the manifest, measures, compares every run with
//! `wasmshim-run` on the same node, prints a table and writes `target/bench/web.json`.
//! `--dry-run` stops before `npm`: everything this side checks without Node.js.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};

use crate::bench::json::Json;
use crate::{profile, web};

/// The usage.
pub const USAGE: &str = "usage: cargo xtask web --bench [--runs N] [--firsts N] [--loads N] \
                         [--caps N,N...] [--eager-compile] [--jit-threshold N] \
                         [--policy NAME=KEY=N,...]... [--more-commands] [--no-build] [--dry-run]";

/// Programs the page's examples do not run, measured besides them: a heavier one whose code
/// no profile covers (so only the run-time tier can translate it).
pub const EXTRA_COMMANDS: &[&str] = &["/bin/toybox md5sum /bin/toybox"];

/// With `--more-commands`: one shell running the same short command twice, and a longer shell
/// loop, where the run-time tier's policies differ.
pub const MORE_COMMANDS: &[&str] = &[
    "/bin/toybox sh -c 'ls /; ls /'",
    "/bin/toybox sh -c 'i=0; while [ $i -lt 200 ]; do echo $i; i=$((i+1)); done'",
];

/// The node's `--jit-policy` keys (`parse_policy` in `components/linux-node/src/lib.rs`) and
/// the largest value each takes (1: a flag).
pub const POLICY_KEYS: &[(&str, u32)] = &[
    ("warm", u32::MAX),
    ("retranslations", 255),
    ("page-insns", u32::MAX),
    ("rent", u32::MAX),
    ("rent-base", u32::MAX),
    ("incremental", 1),
    ("budget", u32::MAX),
    ("probe", 1),
];

/// A named run-time tier policy (`--policy NAME=KEY=N,...`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub name: String,
    /// `threshold=N`: the node's `--jit-threshold`.
    pub threshold: Option<u32>,
    /// The node's `--jit-policy` keys and values, in the order given.
    pub keys: Vec<(String, u32)>,
}

impl Policy {
    /// `NAME=KEY=N,...`, checked as the node checks `--jit-policy` (and duplicates refused), so
    /// that the page never ignores a policy the bench asked for.
    pub fn parse(s: &str) -> Result<Self> {
        let (name, spec) = s
            .split_once('=')
            .with_context(|| format!("--policy {s}: expected NAME=KEY=N,..."))?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            bail!("--policy {s}: a name is lowercase letters, digits and '-'");
        }
        let mut p = Policy {
            name: name.to_owned(),
            threshold: None,
            keys: Vec::new(),
        };
        for kv in spec.split(',').filter(|kv| !kv.is_empty()) {
            let (k, v) = kv
                .split_once('=')
                .with_context(|| format!("--policy {name}: expected KEY=N, got {kv}"))?;
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                bail!("--policy {name}: {k}={v}: N is digits");
            }
            let n: u32 = v
                .parse()
                .with_context(|| format!("--policy {name}: {k}={v}"))?;
            if k == "threshold" {
                if p.threshold.replace(n).is_some() {
                    bail!("--policy {name}: threshold twice");
                }
                continue;
            }
            let Some(&(_, max)) = POLICY_KEYS.iter().find(|(key, _)| *key == k) else {
                let keys: Vec<_> = POLICY_KEYS.iter().map(|(key, _)| *key).collect();
                bail!(
                    "--policy {name}: unknown key {k} (threshold, {})",
                    keys.join(", ")
                );
            };
            if n > max {
                bail!("--policy {name}: {k} is at most {max}");
            }
            if p.keys.iter().any(|(key, _)| key == k) {
                bail!("--policy {name}: {k} twice");
            }
            p.keys.push((k.to_owned(), n));
        }
        Ok(p)
    }

    /// The node's `--jit-policy` value (`KEY=N,...`), empty for none.
    pub fn spec(&self) -> String {
        let pairs: Vec<String> = self.keys.iter().map(|(k, v)| format!("{k}={v}")).collect();
        pairs.join(",")
    }

    /// The page's switches for this policy, after `?stats`.
    pub fn query(&self) -> String {
        let mut q = String::new();
        if let Some(t) = self.threshold {
            q += &format!("&jit-threshold={t}");
        }
        if !self.keys.is_empty() {
            q += &format!("&jit-policy={}", self.spec());
        }
        q
    }
}

/// The command line.
#[derive(Debug, PartialEq, Eq)]
pub struct Args {
    /// Runs of each command per variant: the first, then the later ones.
    pub runs: usize,
    /// More first runs of each command per variant, each in a fresh page (besides the first run
    /// of the page that takes the later ones).
    pub firsts: usize,
    /// Cold loads (a fresh browser context each) and as many warm ones, per variant.
    pub loads: usize,
    /// Extra caps for the page's node (`profile-<N>+tier`).
    pub caps: Vec<usize>,
    /// The loads and first runs again with lazy WebAssembly compilation off.
    pub eager: bool,
    /// `?jit-threshold=N` for every variant with the run-time tier but the policy ones.
    pub jit_threshold: Option<u32>,
    /// Named policies: two more variants each.
    pub policies: Vec<Policy>,
    /// [`MORE_COMMANDS`] too.
    pub more_commands: bool,
    pub build: bool,
    pub dry_run: bool,
}

pub fn parse_args(args: &[String]) -> Result<Args> {
    let mut a = Args {
        runs: 5,
        firsts: 3,
        loads: 3,
        caps: Vec::new(),
        eager: false,
        jit_threshold: None,
        policies: Vec::new(),
        more_commands: false,
        build: true,
        dry_run: false,
    };
    let mut it = args.iter();
    let count = |v: Option<&String>, flag: &str| -> Result<usize> {
        let v = v.with_context(|| format!("{flag} needs a number ({USAGE})"))?;
        match v.parse::<usize>() {
            Ok(0) => bail!("{flag} must be positive"),
            Ok(n) => Ok(n),
            Err(e) => bail!("{flag} {v}: {e}"),
        }
    };
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--runs" => a.runs = count(it.next(), "--runs")?,
            "--loads" => a.loads = count(it.next(), "--loads")?,
            "--firsts" => a.firsts = count(it.next(), "--firsts")?,
            "--eager-compile" => a.eager = true,
            "--jit-threshold" => {
                let v = it
                    .next()
                    .with_context(|| format!("--jit-threshold needs a number ({USAGE})"))?;
                a.jit_threshold = Some(v.parse().with_context(|| format!("--jit-threshold {v}"))?);
            }
            "--caps" => {
                let v = it
                    .next()
                    .with_context(|| format!("--caps needs N,N... ({USAGE})"))?;
                for c in v.split(',') {
                    let n = profile::max_pages(Some(&c.trim().to_owned()))?;
                    if n == web::MAX_PAGES {
                        bail!("--caps {n}: that is the shipped node's cap, measured anyway");
                    }
                    if !a.caps.contains(&n) {
                        a.caps.push(n);
                    }
                }
            }
            "--policy" => {
                let v = it
                    .next()
                    .with_context(|| format!("--policy needs NAME=KEY=N,... ({USAGE})"))?;
                let p = Policy::parse(v)?;
                if a.policies.iter().any(|q| q.name == p.name) {
                    bail!("--policy {}: that name twice", p.name);
                }
                a.policies.push(p);
            }
            "--more-commands" => a.more_commands = true,
            "--no-build" => a.build = false,
            "--dry-run" => a.dry_run = true,
            other => bail!("unknown option {other} ({USAGE})"),
        }
    }
    Ok(a)
}

/// One node the page is built with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Site {
    /// `plain`, `shipped`, `tier` or `cap-<N>`: also its directory names.
    pub name: String,
    /// What the node is.
    pub about: String,
}

/// One measured variant: a site and the page's query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Variant {
    pub name: String,
    pub site: String,
    pub query: String,
    pub about: String,
    /// The named policy whose switches the query carries, if any.
    pub policy: Option<String>,
}

/// The sites (the shipped one last) and the variants, for the extra `caps` and `policies`.
pub fn plan(caps: &[usize], policies: &[Policy]) -> (Vec<Site>, Vec<Variant>) {
    let site = |name: &str, about: String| Site {
        name: name.to_owned(),
        about,
    };
    let mut sites = vec![
        site(
            "plain",
            "the plain node: no translations, no run-time tier".into(),
        ),
        site(
            "tier",
            "the run-time tier alone (`cargo xtask build --jit`): no profile pages".into(),
        ),
    ];
    for c in caps {
        sites.push(site(
            &format!("cap-{c}"),
            format!("the page's profile with at most {c} pages, and the run-time tier"),
        ));
    }
    sites.push(site(
        "shipped",
        format!(
            "the page's node: its profile's {} hottest pages and the run-time tier",
            web::MAX_PAGES
        ),
    ));
    let variant = |name: String, site: &str, query: &str, about: String| Variant {
        name,
        site: site.to_owned(),
        query: query.to_owned(),
        about,
        policy: None,
    };
    let mut variants = vec![
        variant(
            "interp".into(),
            "plain",
            "?stats",
            "interpreter only".into(),
        ),
        variant(
            "profile".into(),
            "shipped",
            "?stats&jit=off",
            "translated from the profile, tier declined".into(),
        ),
        variant(
            "profile+tier".into(),
            "shipped",
            "?stats",
            "as the page ships it".into(),
        ),
        variant(
            "tier".into(),
            "tier",
            "?stats",
            "the run-time tier alone".into(),
        ),
    ];
    for c in caps {
        variants.push(variant(
            format!("profile-{c}+tier"),
            &format!("cap-{c}"),
            "?stats",
            format!("profile capped at {c} pages, and the tier"),
        ));
    }
    for p in policies {
        let query = format!("?stats{}", p.query());
        for (prefix, site, what) in [
            ("tier", "tier", "the run-time tier alone"),
            ("profile+tier", "shipped", "the page's node"),
        ] {
            variants.push(Variant {
                policy: Some(p.name.clone()),
                ..variant(
                    format!("{prefix}[{}]", p.name),
                    site,
                    &query,
                    format!("{what}, policy {}", p.name),
                )
            });
        }
    }
    (sites, variants)
}

/// The commands measured: the page's example buttons, in its order, then [`EXTRA_COMMANDS`],
/// then, with `more`, [`MORE_COMMANDS`].
pub fn commands(html: &str, more: bool) -> Result<Vec<String>> {
    let mut out = web::attribute_values(html, "data-command")?;
    if out.is_empty() {
        bail!("no data-command buttons");
    }
    let more: &[&str] = if more { MORE_COMMANDS } else { &[] };
    for extra in EXTRA_COMMANDS.iter().chain(more) {
        if !out.iter().any(|c| c == extra) {
            out.push((*extra).to_owned());
        }
    }
    Ok(out)
}

/// Where things are.
pub struct Paths {
    pub dir: PathBuf,
    pub runner: PathBuf,
    pub image: PathBuf,
    pub out: PathBuf,
}

impl Paths {
    pub fn new(root: &Path) -> Self {
        let p = profile::Paths::new(root, crate::WEB_IMAGE);
        Self {
            dir: root.join("target/web-bench"),
            runner: p.runner,
            image: p.image,
            out: root.join("target/bench/web.json"),
        }
    }

    pub fn node(&self, site: &str) -> PathBuf {
        self.dir.join("nodes").join(format!("{site}.wasm"))
    }

    pub fn site(&self, site: &str) -> PathBuf {
        self.dir.join("sites").join(site)
    }
}

/// `path` with forward slashes (the manifest is read by Node.js on any host).
fn slashed(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

/// The page query of `v`, with `&jit-threshold=N` when it is given and `v`'s node has the
/// run-time tier (every node but the plain one), unless `v` carries a named policy.
pub fn query(v: &Variant, jit_threshold: Option<u32>) -> String {
    match jit_threshold {
        Some(n) if v.site != "plain" && v.policy.is_none() => {
            format!("{}&jit-threshold={n}", v.query)
        }
        _ => v.query.clone(),
    }
}

/// The manifest `web/test/bench.mjs` reads.
pub fn manifest(
    paths: &Paths,
    a: &Args,
    sites: &[Site],
    variants: &[Variant],
    commands: &[String],
) -> String {
    let str = |s: &str| Json::str(s);
    Json::obj([
        ("format", Json::Int(1)),
        ("runner", str(&slashed(&paths.runner))),
        ("image", str(&slashed(&paths.image))),
        ("out", str(&slashed(&paths.out))),
        ("runs", Json::Int(a.runs as u64)),
        ("firsts", Json::Int(a.firsts as u64)),
        ("loads", Json::Int(a.loads as u64)),
        ("eager", Json::Bool(a.eager)),
        (
            "jitThreshold",
            Json::opt(a.jit_threshold, |n| Json::Int(u64::from(n))),
        ),
        ("seed", str("1")),
        (
            "policies",
            Json::Arr(
                a.policies
                    .iter()
                    .map(|p| {
                        Json::obj([
                            ("name", str(&p.name)),
                            (
                                "threshold",
                                Json::opt(p.threshold, |n| Json::Int(u64::from(n))),
                            ),
                            ("policy", str(&p.spec())),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "sites",
            Json::Arr(
                sites
                    .iter()
                    .map(|s| {
                        Json::obj([
                            ("name", str(&s.name)),
                            ("about", str(&s.about)),
                            ("node", str(&slashed(&paths.node(&s.name)))),
                            ("dir", str(&slashed(&paths.site(&s.name)))),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "variants",
            Json::Arr(
                variants
                    .iter()
                    .map(|v| {
                        Json::obj([
                            ("name", str(&v.name)),
                            ("site", str(&v.site)),
                            ("query", str(&query(v, a.jit_threshold))),
                            ("about", str(&v.about)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "commands",
            Json::Arr(commands.iter().map(|c| str(c)).collect()),
        ),
    ])
    .pretty()
}

/// Copies the directory tree `from` to `to` (replacing `to`).
fn copy_dir(from: &Path, to: &Path) -> Result<()> {
    if to.exists() {
        std::fs::remove_dir_all(to).with_context(|| to.display().to_string())?;
    }
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from).with_context(|| from.display().to_string())? {
        let entry = entry?;
        let (src, dst) = (entry.path(), to.join(entry.file_name()));
        if entry.file_type()?.is_dir() {
            copy_dir(&src, &dst)?;
        } else {
            std::fs::copy(&src, &dst).with_context(|| src.display().to_string())?;
        }
    }
    Ok(())
}

/// Builds the nodes into `target/web-bench/nodes/<site>.wasm`.
fn build_nodes(root: &Path, paths: &Paths, sites: &[Site], caps: &[usize]) -> Result<()> {
    std::fs::create_dir_all(paths.dir.join("nodes"))?;
    let keep = |from: &Path, site: &str| -> Result<()> {
        std::fs::copy(from, paths.node(site)).with_context(|| from.display().to_string())?;
        Ok(())
    };
    let set = web::set(root)?;
    // The image, the plain and profiling nodes, `wasmshim-run`, and the page's node.
    let shipped = profile::node(root, &set, Some(web::MAX_PAGES), true)?;
    keep(&shipped.node, "shipped")?;
    for c in caps {
        let capped = profile::node(root, &set, Some(*c), false)?;
        keep(&capped.node, &format!("cap-{c}"))?;
    }
    crate::build(&["--jit".to_owned()])?;
    keep(&root.join("target/jit/wasmshim_linux_node.wasm"), "tier")?;
    // `build --jit` rebuilt the plain node last.
    keep(&profile::Paths::new(root, crate::WEB_IMAGE).plain, "plain")?;
    debug_assert!(sites.iter().all(|s| paths.node(&s.name).is_file()));
    Ok(())
}

/// `cargo xtask web --bench ...`.
pub fn bench(args: &[String]) -> Result<()> {
    let a = parse_args(args)?;
    let root = crate::root();
    let paths = Paths::new(&root);
    let (sites, variants) = plan(&a.caps, &a.policies);
    let page = root.join(web::PAGE);
    let html = std::fs::read_to_string(&page).with_context(|| page.display().to_string())?;
    let commands = commands(&html, a.more_commands)?;
    if !a.dry_run && crate::npm().arg("--version").output().is_err() {
        bail!("web --bench: needs Node 24 and npm on PATH (--dry-run builds the nodes alone)");
    }
    if a.build {
        build_nodes(&root, &paths, &sites, &a.caps)?;
    }
    for p in sites
        .iter()
        .map(|s| paths.node(&s.name))
        .chain([paths.runner.clone(), paths.image.clone()])
    {
        if !p.is_file() {
            bail!("{}: missing (run without --no-build)", p.display());
        }
    }
    std::fs::create_dir_all(&paths.dir)?;
    let manifest_path = paths.dir.join("manifest.json");
    std::fs::write(
        &manifest_path,
        manifest(&paths, &a, &sites, &variants, &commands),
    )?;
    println!(
        "xtask web --bench: {} nodes, {} variants, {} commands; manifest {}",
        sites.len(),
        variants.len(),
        commands.len(),
        manifest_path.display()
    );
    for s in &sites {
        let (bytes, gz) = profile::sizes(&paths.node(&s.name))?;
        println!(
            "  {:<10} {bytes:>10} bytes, {gz:>9} gzipped  {}",
            s.name, s.about
        );
    }
    for v in &variants {
        println!(
            "  {:<24} {:<8} {}",
            v.name,
            v.site,
            query(v, a.jit_threshold)
        );
    }
    if a.dry_run {
        println!("xtask web --bench: --dry-run, stopping before npm");
        return Ok(());
    }
    let web_dir = root.join("web");
    crate::npm_ci_if_stale(&web_dir)?;
    for s in &sites {
        crate::run(
            crate::npm()
                .current_dir(&web_dir)
                .env("WASMSHIM_NODE", paths.node(&s.name))
                .args(["run", "build"]),
        )?;
        copy_dir(&web_dir.join("dist"), &paths.site(&s.name))?;
    }
    crate::run(
        crate::npm()
            .current_dir(&web_dir)
            .env("WEB_BENCH", &manifest_path)
            .args(["run", "bench"]),
    )?;
    println!("xtask web --bench: {}", paths.out.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn the_command_line() {
        let a = parse_args(&[]).unwrap();
        assert_eq!(
            a,
            Args {
                runs: 5,
                firsts: 3,
                loads: 3,
                caps: vec![],
                eager: false,
                jit_threshold: None,
                policies: vec![],
                more_commands: false,
                build: true,
                dry_run: false
            }
        );
        let a = parse_args(&s(&[
            "--runs",
            "7",
            "--firsts",
            "4",
            "--loads",
            "2",
            "--caps",
            "8,42,8",
            "--eager-compile",
            "--jit-threshold",
            "0",
            "--no-build",
            "--dry-run",
        ]))
        .unwrap();
        assert_eq!(
            (a.runs, a.firsts, a.loads, a.caps, a.build, a.dry_run),
            (7, 4, 2, vec![8, 42], false, true)
        );
        assert_eq!((a.eager, a.jit_threshold), (true, Some(0)));
        for bad in [
            &["--runs", "0"][..],
            &["--firsts", "0"],
            &["--loads"],
            &["--caps", "8,x"],
            &["--caps", "24"],
            &["--jit-threshold", "-1"],
            &["--jit-threshold"],
            &["--policy"],
            &["--policy", "a=warm=1", "--policy", "a=probe=1"],
            &["--frob"],
        ] {
            assert!(parse_args(&s(bad)).is_err(), "{bad:?}");
        }
        let a = parse_args(&s(&[
            "--policy",
            "next=threshold=4294967295,page-insns=16000,rent=2000,warm=64,incremental=1,probe=1",
            "--policy",
            "next-b8000=page-insns=16000,budget=8000",
            "--more-commands",
        ]))
        .unwrap();
        assert!(a.more_commands);
        assert_eq!(
            a.policies
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            ["next", "next-b8000"]
        );
    }

    #[test]
    fn a_policy_is_checked_as_the_node_checks_it() {
        let p = Policy::parse(
            "next=threshold=4294967295,page-insns=16000,rent=2000,warm=64,incremental=1,probe=1",
        )
        .unwrap();
        assert_eq!(p.name, "next");
        assert_eq!(p.threshold, Some(u32::MAX));
        assert_eq!(
            p.spec(),
            "page-insns=16000,rent=2000,warm=64,incremental=1,probe=1"
        );
        assert_eq!(
            p.query(),
            "&jit-threshold=4294967295&jit-policy=page-insns=16000,rent=2000,warm=64,incremental=1,probe=1"
        );
        let p = Policy::parse("t=threshold=0").unwrap();
        assert_eq!(
            (p.query().as_str(), p.spec().as_str()),
            ("&jit-threshold=0", "")
        );
        let p = Policy::parse("b=budget=8000,retranslations=255").unwrap();
        assert_eq!(p.query(), "&jit-policy=budget=8000,retranslations=255");
        assert_eq!(Policy::parse("today=").unwrap().query(), "");
        for bad in [
            "",
            "warm=1",
            "=warm=1",
            "Next=warm=1",
            "a b=warm=1",
            "a=warm",
            "a=warm=",
            "a=warm=+1",
            "a=warm=-1",
            "a=warm=x",
            "a=warm=4294967296",
            "a=threshold=4294967296",
            "a=probe=2",
            "a=incremental=2",
            "a=retranslations=256",
            "a=frob=1",
            "a=warm=1,warm=2",
            "a=threshold=1,threshold=2",
        ] {
            assert!(Policy::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_policy_keys_are_the_node_s() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let node = std::fs::read_to_string(root.join("components/linux-node/src/lib.rs")).unwrap();
        let body = node
            .split("pub fn parse_policy")
            .nth(1)
            .expect("parse_policy in the node");
        let body = &body[..body.find("\n}\n").expect("its end")];
        // Its match arms: `"warm" => ...`.
        let mut node_keys: Vec<&str> = body
            .lines()
            .filter_map(|l| l.trim().strip_prefix('"')?.split_once("\" =>"))
            .map(|(key, _)| key)
            .collect();
        let mut ours: Vec<&str> = POLICY_KEYS.iter().map(|(k, _)| *k).collect();
        node_keys.sort_unstable();
        ours.sort_unstable();
        assert_eq!(ours, node_keys);
    }

    #[test]
    fn three_page_builds_for_four_variants_and_one_more_per_cap() {
        let (sites, variants) = plan(&[], &[]);
        let names: Vec<_> = sites.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["plain", "tier", "shipped"], "the shipped page last");
        let v: Vec<_> = variants
            .iter()
            .map(|v| (v.name.as_str(), v.site.as_str(), v.query.as_str()))
            .collect();
        assert_eq!(
            v,
            [
                ("interp", "plain", "?stats"),
                ("profile", "shipped", "?stats&jit=off"),
                ("profile+tier", "shipped", "?stats"),
                ("tier", "tier", "?stats"),
            ]
        );
        let (sites, variants) = plan(&[8], &[]);
        assert_eq!(sites.len(), 4);
        assert_eq!(sites.last().unwrap().name, "shipped");
        assert!(sites.iter().any(|s| s.name == "cap-8"));
        assert!(
            variants
                .iter()
                .any(|v| v.name == "profile-8+tier" && v.site == "cap-8")
        );
        // Every variant's site is built.
        for v in &variants {
            assert!(sites.iter().any(|s| s.name == v.site), "{}", v.name);
        }
    }

    #[test]
    fn a_policy_adds_two_variants_and_no_page_build() {
        let policies = [
            Policy::parse("next=threshold=4294967295,page-insns=16000,probe=1").unwrap(),
            Policy::parse("b=budget=8000").unwrap(),
        ];
        let (sites, variants) = plan(&[8], &policies);
        assert_eq!(sites, plan(&[8], &[]).0, "the same page builds");
        let named: Vec<_> = variants
            .iter()
            .filter(|v| v.policy.is_some())
            .map(|v| (v.name.as_str(), v.site.as_str(), v.query.as_str()))
            .collect();
        assert_eq!(
            named,
            [
                (
                    "tier[next]",
                    "tier",
                    "?stats&jit-threshold=4294967295&jit-policy=page-insns=16000,probe=1"
                ),
                (
                    "profile+tier[next]",
                    "shipped",
                    "?stats&jit-threshold=4294967295&jit-policy=page-insns=16000,probe=1"
                ),
                ("tier[b]", "tier", "?stats&jit-policy=budget=8000"),
                (
                    "profile+tier[b]",
                    "shipped",
                    "?stats&jit-policy=budget=8000"
                ),
            ]
        );
        // `--jit-threshold` reaches the unnamed tier variants, never a policy's.
        let next = variants.iter().find(|v| v.name == "tier[next]").unwrap();
        assert_eq!(query(next, Some(64)), next.query);
        let tier = variants.iter().find(|v| v.name == "tier").unwrap();
        assert_eq!(query(tier, Some(64)), "?stats&jit-threshold=64");
    }

    #[test]
    fn the_commands_are_the_page_s_and_the_extra_ones() {
        let html = r#"<button data-command="/bin/toybox uname -a">a</button>
            <button data-command="/bin/toybox sha256sum /bin/toybox">b</button>"#;
        assert_eq!(
            commands(html, false).unwrap(),
            s(&[
                "/bin/toybox uname -a",
                "/bin/toybox sha256sum /bin/toybox",
                "/bin/toybox md5sum /bin/toybox"
            ])
        );
        assert!(commands("<p></p>", false).is_err());
        let more = commands(html, true).unwrap();
        assert_eq!(more.len(), 3 + MORE_COMMANDS.len());
        assert_eq!(&more[3..], MORE_COMMANDS);
        // The page in this tree: its buttons, then md5sum.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let page = std::fs::read_to_string(root.join(web::PAGE)).unwrap();
        let c = commands(&page, false).unwrap();
        assert!(c.len() >= 3);
        assert!(c.contains(&"/bin/toybox sha256sum /bin/toybox".to_owned()));
        assert_eq!(c.last().unwrap(), "/bin/toybox md5sum /bin/toybox");
        // The extra commands are not among the page's own, so `--more-commands` adds them all.
        for extra in MORE_COMMANDS {
            assert!(!c.contains(&(*extra).to_owned()), "{extra}");
        }
    }

    #[test]
    fn the_manifest_names_every_site_variant_and_command() {
        let paths = Paths {
            dir: PathBuf::from(r"w\target\web-bench"),
            runner: PathBuf::from("/w/target/release/wasmshim-run"),
            image: PathBuf::from("/w/target/images/toybox.tar"),
            out: PathBuf::from("/w/target/bench/web.json"),
        };
        let a = parse_args(&[]).unwrap();
        let (sites, variants) = plan(&[], &[]);
        let m = manifest(&paths, &a, &sites, &variants, &s(&["/bin/toybox uname -a"]));
        for want in [
            "\"format\": 1",
            "\"runner\": \"/w/target/release/wasmshim-run\"",
            "\"out\": \"/w/target/bench/web.json\"",
            "\"runs\": 5",
            "\"loads\": 3",
            "\"seed\": \"1\"",
            "\"node\": \"w/target/web-bench/nodes/shipped.wasm\"",
            "\"dir\": \"w/target/web-bench/sites/plain\"",
            "\"query\": \"?stats&jit=off\"",
            "\"commands\": [\n    \"/bin/toybox uname -a\"\n  ]",
        ] {
            assert!(m.contains(want), "{want} in\n{m}");
        }
        for want in [
            "\"firsts\": 3",
            "\"eager\": false",
            "\"jitThreshold\": null",
        ] {
            assert!(m.contains(want), "{want} in\n{m}");
        }
        // A threshold reaches every variant whose node has the tier, not the plain one.
        let a = parse_args(&s(&["--jit-threshold", "1024", "--eager-compile"])).unwrap();
        let m = manifest(&paths, &a, &sites, &variants, &s(&["x"]));
        for want in [
            "\"eager\": true",
            "\"jitThreshold\": 1024",
            "\"query\": \"?stats&jit=off&jit-threshold=1024\"",
            "\"query\": \"?stats&jit-threshold=1024\"",
        ] {
            assert!(m.contains(want), "{want} in\n{m}");
        }
        let plain = variants.iter().find(|v| v.site == "plain").unwrap();
        assert_eq!(query(plain, Some(1024)), "?stats");
        assert_eq!(query(&variants[1], None), "?stats&jit=off");
        // A policy: named in the manifest, its variants' queries its own.
        let a = parse_args(&s(&[
            "--jit-threshold",
            "1024",
            "--policy",
            "next=threshold=4294967295,page-insns=16000",
        ]))
        .unwrap();
        let (sites, variants) = plan(&[], &a.policies);
        let m = manifest(&paths, &a, &sites, &variants, &s(&["x"]));
        for want in [
            "\"name\": \"next\"",
            "\"threshold\": 4294967295",
            "\"policy\": \"page-insns=16000\"",
            "\"name\": \"profile+tier[next]\"",
            "\"query\": \"?stats&jit-threshold=4294967295&jit-policy=page-insns=16000\"",
            "\"query\": \"?stats&jit-threshold=1024\"",
        ] {
            assert!(m.contains(want), "{want} in\n{m}");
        }
        assert!(!m.contains("page-insns=16000&jit-threshold=1024"), "{m}");
    }
}
