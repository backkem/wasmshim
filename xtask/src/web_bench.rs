//! `cargo xtask web --bench`: the page measured in headless Chromium, per node variant.
//!
//! ```text
//! cargo xtask web --bench [--runs N] [--firsts N] [--loads N] [--caps N,N...] [--eager-compile]
//!                         [--jit-threshold N] [--no-build] [--dry-run]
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
//! variant whose node has the run-time tier `&jit-threshold=N` (the node's `--jit-threshold`),
//! a measurement switch for the tier's policy.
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
pub const USAGE: &str = "usage: cargo xtask web --bench [--runs N] [--loads N] [--caps N,N...] \
                         [--no-build] [--dry-run]";

/// Programs the page's examples do not run, measured besides them: a heavier one whose code
/// no profile covers (so only the run-time tier can translate it).
pub const EXTRA_COMMANDS: &[&str] = &["/bin/toybox md5sum /bin/toybox"];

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
    /// `?jit-threshold=N` for every variant with the run-time tier.
    pub jit_threshold: Option<u32>,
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
    pub query: &'static str,
    pub about: String,
}

/// The sites (the shipped one last) and the variants, for the extra `caps`.
pub fn plan(caps: &[usize]) -> (Vec<Site>, Vec<Variant>) {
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
    let variant = |name: String, site: &str, query, about: String| Variant {
        name,
        site: site.to_owned(),
        query,
        about,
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
    (sites, variants)
}

/// The commands measured: the page's example buttons, in its order, then [`EXTRA_COMMANDS`].
pub fn commands(html: &str) -> Result<Vec<String>> {
    let mut out = web::attribute_values(html, "data-command")?;
    if out.is_empty() {
        bail!("no data-command buttons");
    }
    for extra in EXTRA_COMMANDS {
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
/// run-time tier (every node but the plain one).
pub fn query(v: &Variant, jit_threshold: Option<u32>) -> String {
    match jit_threshold {
        Some(n) if v.site != "plain" => format!("{}&jit-threshold={n}", v.query),
        _ => v.query.to_owned(),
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
    let (sites, variants) = plan(&a.caps);
    let page = root.join(web::PAGE);
    let html = std::fs::read_to_string(&page).with_context(|| page.display().to_string())?;
    let commands = commands(&html)?;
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
            &["--frob"],
        ] {
            assert!(parse_args(&s(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn three_page_builds_for_four_variants_and_one_more_per_cap() {
        let (sites, variants) = plan(&[]);
        let names: Vec<_> = sites.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["plain", "tier", "shipped"], "the shipped page last");
        let v: Vec<_> = variants
            .iter()
            .map(|v| (v.name.as_str(), v.site.as_str(), v.query))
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
        let (sites, variants) = plan(&[8]);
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
    fn the_commands_are_the_page_s_and_the_extra_ones() {
        let html = r#"<button data-command="/bin/toybox uname -a">a</button>
            <button data-command="/bin/toybox sha256sum /bin/toybox">b</button>"#;
        assert_eq!(
            commands(html).unwrap(),
            s(&[
                "/bin/toybox uname -a",
                "/bin/toybox sha256sum /bin/toybox",
                "/bin/toybox md5sum /bin/toybox"
            ])
        );
        assert!(commands("<p></p>").is_err());
        // The page in this tree: its buttons, then md5sum.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let page = std::fs::read_to_string(root.join(web::PAGE)).unwrap();
        let c = commands(&page).unwrap();
        assert!(c.len() >= 3);
        assert!(c.contains(&"/bin/toybox sha256sum /bin/toybox".to_owned()));
        assert_eq!(c.last().unwrap(), "/bin/toybox md5sum /bin/toybox");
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
        let (sites, variants) = plan(&[]);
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
    }
}
