//! Ahead-of-time translation of an image's programs: the object a node links to run them as
//! translated code. The pages to translate come from one of two sources ([`Source`]).
//!
//! **A sweep** (`cargo xtask aot <recipe> [PATH...]`) needs no run. Every code page of the
//! image's AArch64 ELF files is translated, with the block entries a linear sweep finds
//! (`wasmshim_translate::aot::static_entries`): the page start, the instruction after each
//! block end, and the targets of direct branches inside the page. A block the sweep missed (an
//! indirect target in the middle of straight-line code) runs in the interpreter, with the same
//! result. A code page is the 4 KiB of the file at a page-aligned offset of an executable
//! `PT_LOAD` segment (zeros past the end of the file), which is what the loader maps. A file
//! the loader would reject has no code pages.
//!
//! **Profiles** (`cargo xtask aot <recipe> --profile FILE... [--max-pages N]`) are profile
//! files of `--engine profile` runs (`wasmshim_aarch64_engine::profile::format`): only the
//! pages and blocks those runs showed hot, which is a smaller object than a sweep of a large
//! image. Several files are merged (`Profile::merge`: entries united, heat summed).
//! `--max-pages N` keeps the `N` pages with the most heat (the block entries counted in them),
//! ties broken by key. The cap counts pages because heat is per page: the cut is a prefix of
//! the heat ranking, the same pages whatever the translator emits for them, and the command
//! prints the resulting size, so a size goal is met by choosing `N`.
//!
//! Either way a page is found again at run time by its content, so the object also serves any
//! other image that maps the same bytes, and code it does not hold runs in the interpreter.
//!
//! **Where the node goes** ([`Request::dir`]): `target/aot/<recipe>/` for a sweep,
//! `target/aot/<recipe>-profile/` for profiles, or `--out DIR`. A profile build never replaces
//! the swept node, which `cargo xtask bench` measures.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use wasmshim_aarch64_engine::profile::Profile;
use wasmshim_aarch64_translate::aot::PageProfile;
use wasmshim_aarch64_translate::{A64, Options};
use wasmshim_image_pack::tar::{self, Member};
use wasmshim_linux_elf::{Elf, PT_LOAD};
use wasmshim_translate::aot::{ObjectStats, PAGE, PageKey, page_key, static_entries};

/// The usage of `cargo xtask aot`.
pub const USAGE: &str = "usage: cargo xtask aot <recipe> [PATH...] [--out DIR] [--binder] [--selinux] \
     [--ext4] [--drm] [--bpf] [--netfilter] [--erofs] [--ashmem] [--evdev] [--checkpoint] [--profiler] | \
     cargo xtask aot <recipe> --profile FILE... [--max-pages N] [--out DIR] [--binder] [--selinux] \
     [--ext4] [--drm] [--bpf] [--netfilter] [--erofs] [--ashmem] [--evdev] [--checkpoint] [--profiler]";

/// Where the pages to translate come from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// A sweep of the image's programs (all of them when empty, or the files at these paths).
    Sweep(Vec<String>),
    /// Profile files, merged, with at most `max_pages` of their hottest pages.
    Profiles {
        files: Vec<PathBuf>,
        max_pages: Option<usize>,
    },
}

/// One `cargo xtask aot`: the recipe, the pages and where the node goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub recipe: String,
    pub source: Source,
    /// `--out DIR`; otherwise [`Request::dir`]'s default.
    pub out: Option<PathBuf>,
    /// Features of the node to build (`jit`: with the run-time tier; `binder`: with Linux's
    /// binder driver; `selinux`: with SELinux; `ext4`: with ext4; `drm`: with the DRM display; `bpf`: with bpf(2)).
    pub features: Vec<String>,
}

impl Request {
    /// `<recipe> [PATH...]` or `<recipe> --profile FILE... [--max-pages N]` (each `--profile`
    /// takes the files after it), either with `--out DIR`.
    pub fn parse(args: &[String]) -> Result<Request> {
        let Some((name, rest)) = args.split_first().filter(|(n, _)| !n.starts_with('-')) else {
            bail!(USAGE);
        };
        let (mut paths, mut files, mut max_pages, mut profiles) = (vec![], vec![], None, false);
        let mut features = Vec::new();
        let mut out = None;
        let mut it = rest.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--profile" => profiles = true,
                // The node with Linux's binder driver, with SELinux, with ext4, with the DRM display (as
                // `cargo xtask build`'s).
                "--binder" => features.push("binder".to_owned()),
                "--selinux" => features.push("selinux".to_owned()),
                "--ext4" => features.push("ext4".to_owned()),
                "--drm" => features.push("drm".to_owned()),
                "--bpf" => features.push("bpf".to_owned()),
                "--netfilter" => features.push("netfilter".to_owned()),
                "--erofs" => features.push("erofs".to_owned()),
                "--ashmem" => features.push("ashmem".to_owned()),
                "--evdev" => features.push("evdev".to_owned()),
                "--checkpoint" => features.push("checkpoint".to_owned()),
                // A node that also records what it still interprets (`--profile-out PATH` on the
                // two-tier engine), as `cargo xtask build --profiler`'s.
                "--profiler" => features.push("profile-out".to_owned()),
                "--max-pages" => {
                    let n = it.next().context("--max-pages needs a number")?;
                    let n: usize = n.parse().with_context(|| format!("--max-pages {n}"))?;
                    if n == 0 {
                        bail!("--max-pages must be positive");
                    }
                    max_pages = Some(n);
                }
                "--out" => out = Some(PathBuf::from(it.next().context("--out needs a directory")?)),
                s if s.starts_with('-') => bail!("unknown option {s}; {USAGE}"),
                _ if profiles => files.push(PathBuf::from(a)),
                _ => paths.push(a.clone()),
            }
        }
        let source = match (profiles, paths.is_empty()) {
            (false, _) if max_pages.is_some() => bail!("--max-pages needs --profile"),
            (false, _) => Source::Sweep(paths),
            (true, false) => bail!("PATH and --profile exclude each other; {USAGE}"),
            (true, true) if files.is_empty() => bail!("--profile needs a file"),
            (true, true) => Source::Profiles { files, max_pages },
        };
        Ok(Request {
            recipe: name.clone(),
            source,
            out,
            features,
        })
    }

    /// Where the node goes: `--out DIR`, else `target/aot/<recipe>/` for a sweep and
    /// `target/aot/<recipe>-profile/` for profiles. A profile build never replaces the swept
    /// node, which `cargo xtask bench` measures as its `aot` variant.
    pub fn dir(&self, root: &Path) -> PathBuf {
        match (&self.out, &self.source) {
            (Some(out), _) => out.clone(),
            (None, Source::Sweep(_)) => root.join("target/aot").join(&self.recipe),
            (None, Source::Profiles { .. }) => root
                .join("target/aot")
                .join(format!("{}-profile", self.recipe)),
        }
    }
}

/// What [`build`] made.
pub struct Built {
    /// The node, `<dir>/wasmshim_linux_node.wasm`.
    pub node: PathBuf,
    pub stats: ObjectStats,
}

/// Translates the request's pages, writes `<dir>/aot.o` and builds the node with it into
/// `<dir>/wasmshim_linux_node.wasm` (the build output stays the plain node).
pub fn build(root: &Path, request: &Request) -> Result<Built> {
    let tar = image_path(root, &request.recipe);
    let started = std::time::Instant::now();
    let (pages, what) = request.source.pages(&tar, &request.recipe)?;
    let (object, stats) = translate(&pages)?;
    let dir = request.dir(root);
    std::fs::create_dir_all(&dir).with_context(|| dir.display().to_string())?;
    let object_path = dir.join("aot.o");
    std::fs::write(&object_path, &object)?;
    println!(
        "xtask aot: {what}, {} blocks, {} instructions -> {} KiB of Wasm in {:.1}s",
        stats.blocks,
        stats.insns,
        stats.code_bytes / 1024,
        started.elapsed().as_secs_f64()
    );
    let node = dir.join("wasmshim_linux_node.wasm");
    let features: Vec<&str> = request.features.iter().map(String::as_str).collect();
    std::fs::copy(
        crate::build_node_with(root, Some(&object_path), &features)?,
        &node,
    )?;
    crate::build_node(root, None)?;
    println!("xtask aot: {} (valid)", node.display());
    Ok(Built { node, stats })
}

/// The recipe's image, `target/images/<recipe>.tar`.
pub fn image_path(root: &Path, recipe: &str) -> PathBuf {
    root.join("target/images").join(format!("{recipe}.tar"))
}

impl Source {
    /// The pages to translate, and what they are (for the summary line). `tar` is the
    /// recipe's image, which only a sweep reads.
    pub fn pages(&self, tar: &Path, recipe: &str) -> Result<(Vec<PageProfile>, String)> {
        match self {
            Source::Sweep(paths) => {
                let image = std::fs::read(tar).with_context(|| {
                    format!("{} (run `cargo xtask image {recipe}` first)", tar.display())
                })?;
                let (pages, swept) = sweep(&image, paths)?;
                if pages.is_empty() {
                    bail!("{}: no AArch64 code to translate", tar.display());
                }
                let what = format!("{} files, {} code pages", swept.files, swept.pages);
                Ok((pages, what))
            }
            Source::Profiles { files, max_pages } => {
                let profile = read_profiles(files)?;
                if profile.pages.is_empty() {
                    bail!("the profiles hold no pages");
                }
                let (pages, kept) = hottest(&profile, *max_pages);
                let mut what = format!(
                    "{} profile{}, {} hot pages",
                    files.len(),
                    if files.len() == 1 { "" } else { "s" },
                    profile.pages.len()
                );
                if pages.len() < profile.pages.len() {
                    what = format!("{what}, the hottest {} kept", pages.len());
                }
                if kept.total > 0 && pages.len() < profile.pages.len() {
                    let share = kept.heat as f64 * 100.0 / kept.total as f64;
                    what = format!("{what} ({share:.1}% of the heat)");
                }
                Ok((pages, what))
            }
        }
    }
}

/// The profile files at `files`, merged.
pub fn read_profiles(files: &[PathBuf]) -> Result<Profile> {
    let mut merged = Profile::default();
    for file in files {
        let bytes = std::fs::read(file).with_context(|| file.display().to_string())?;
        let profile = Profile::decode(&bytes).with_context(|| file.display().to_string())?;
        merged.merge(&profile);
    }
    Ok(merged)
}

/// The heat a cut kept, of the profile's total.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kept {
    pub heat: u64,
    pub total: u64,
}

/// The profile's pages, hottest first (ties by key), at most `max` of them (all without one),
/// each with its recorded entries and those this build's sweep finds.
pub fn hottest(profile: &Profile, max: Option<usize>) -> (Vec<PageProfile>, Kept) {
    let heat = |key: &PageKey| profile.heat.get(key).copied().unwrap_or(0);
    let mut ranked: Vec<_> = profile.pages.iter().collect();
    ranked.sort_by_key(|&(key, _)| (std::cmp::Reverse(heat(key)), *key));
    ranked.truncate(max.unwrap_or(usize::MAX));
    let kept = Kept {
        heat: ranked.iter().map(|&(key, _)| heat(key)).sum(),
        total: profile.pages.keys().map(heat).sum(),
    };
    // A profile keeps the entries the sweep found when it was recorded; this build's sweep
    // may find more (it ends blocks at padding since profiles of an earlier build).
    let pages = ranked
        .into_iter()
        .map(|(_, p)| {
            let mut p = p.clone();
            let mut all: BTreeSet<u16> = p.entries.iter().copied().collect();
            all.extend(static_entries::<A64>(&p.bytes));
            p.entries = all.into_iter().collect();
            p
        })
        .collect();
    (pages, kept)
}

/// `e_machine` of an AArch64 file.
const EM_AARCH64: u16 = 183;

/// `p_flags`: the segment is executable.
const PF_X: u32 = 1;

/// What a sweep found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Swept {
    /// AArch64 ELF files with code pages.
    pub files: usize,
    /// Distinct code pages.
    pub pages: usize,
    /// Block entries in them.
    pub entries: usize,
}

/// The page-aligned file offsets of an AArch64 ELF file's executable segments; empty for
/// anything else.
fn code_pages(file: &[u8]) -> Vec<usize> {
    let Ok(elf) = Elf::parse(file) else {
        return Vec::new();
    };
    if elf.machine != EM_AARCH64 {
        return Vec::new();
    }
    let mut pages = BTreeSet::new();
    for ph in &elf.phdrs {
        if ph.p_type != PT_LOAD || ph.flags & PF_X == 0 || ph.filesz == 0 {
            continue;
        }
        let (Ok(start), Some(end)) = (
            usize::try_from(ph.offset),
            ph.offset
                .checked_add(ph.filesz)
                .and_then(|e| usize::try_from(e).ok()),
        ) else {
            continue;
        };
        pages.extend((start & !(PAGE - 1)..end.min(file.len())).step_by(PAGE));
    }
    pages.into_iter().collect()
}

/// The code pages of the files of the archive `image` whose path is in `paths` (every AArch64
/// ELF file when `paths` is empty), each once, with their statically found entries.
pub fn sweep(image: &[u8], paths: &[String]) -> Result<(Vec<PageProfile>, Swept)> {
    let wanted = |name: &str| {
        paths.is_empty()
            || paths
                .iter()
                .any(|p| p.trim_start_matches('/') == name.trim_start_matches('/'))
    };
    let mut found = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut pages = Vec::new();
    let mut swept = Swept::default();
    for (name, member) in tar::read_all(image)? {
        let name = name.trim_start_matches("./");
        let Member::File { data, .. } = member else {
            continue;
        };
        if !wanted(name) {
            continue;
        }
        found.insert(name.trim_start_matches('/').to_owned());
        let offsets = code_pages(&data);
        if offsets.is_empty() {
            continue;
        }
        swept.files += 1;
        for off in offsets {
            let mut bytes = data[off..(off + PAGE).min(data.len())].to_vec();
            bytes.resize(PAGE, 0);
            if !seen.insert(page_key(&bytes)) {
                continue;
            }
            let entries = static_entries::<A64>(&bytes);
            swept.pages += 1;
            swept.entries += entries.len();
            pages.push(PageProfile { bytes, entries });
        }
    }
    if let Some(missing) = paths
        .iter()
        .find(|p| !found.contains(p.trim_start_matches('/')))
    {
        bail!("{missing}: no such file in the image");
    }
    Ok((pages, swept))
}

/// Sets the named switches of `opts`: a comma-separated list of `name=on` or `name=off`, the
/// names those of [`Options`]' boolean fields below (anything else is an error).
pub fn apply_opts(opts: &mut Options, list: &str) -> Result<()> {
    for item in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (name, value) = match item.split_once('=') {
            Some((name, "on")) => (name, true),
            Some((name, "off")) => (name, false),
            _ => bail!("translate options: {item}: expected name=on or name=off"),
        };
        let flag = match name {
            "mem_exits" => &mut opts.mem_exits,
            "merge_checks" => &mut opts.merge_checks,
            "block_regs" => &mut opts.block_regs,
            "carry" => &mut opts.carry,
            "trees" => &mut opts.trees,
            "direct_chain" => &mut opts.direct_chain,
            "compact_locals" => &mut opts.compact_locals,
            "miss_exits" => &mut opts.miss_exits,
            _ => bail!("translate options: unknown switch {name}"),
        };
        *flag = value;
    }
    Ok(())
}

/// The code shape `$XTASK_TRANSLATE_OPTS` asks for (see [`apply_opts`]; the defaults
/// without it): every translation of `cargo xtask aot`, `profile` and `web`, and of the
/// bench's profile-built nodes.
pub fn env_opts() -> Result<Options> {
    let mut opts = Options::default();
    if let Ok(list) = std::env::var("XTASK_TRANSLATE_OPTS") {
        apply_opts(&mut opts, &list)?;
    }
    Ok(opts)
}

/// Translates `pages` into one relocatable object (what `$LINUX_AOT_OBJ` names when the node is
/// built).
pub fn translate(pages: &[PageProfile]) -> Result<(Vec<u8>, ObjectStats)> {
    let opts = env_opts()?;
    let translated: Vec<_> = pages
        .iter()
        .map(|p| wasmshim_aarch64_translate::aot::translate_page_with(p, opts))
        .collect();
    Ok(wasmshim_aarch64_translate::aot::object_with(
        &translated,
        opts,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasmshim_image_pack::tar::TarWriter;

    /// A minimal AArch64 ELF64 executable: one executable segment of `code` at file offset
    /// 0x1000 and address 0x41000.
    fn elf(code: &[u32]) -> Vec<u8> {
        let mut f = vec![0u8; 0x1000];
        f[..4].copy_from_slice(b"\x7fELF");
        f[4] = 2; // 64-bit
        f[5] = 1; // little-endian
        f[6] = 1; // version
        f[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        f[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        f[20..24].copy_from_slice(&1u32.to_le_bytes());
        f[24..32].copy_from_slice(&0x41000u64.to_le_bytes()); // entry
        f[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        f[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
        f[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        f[56..58].copy_from_slice(&1u16.to_le_bytes()); // phnum
        let bytes = (code.len() * 4) as u64;
        let ph = 64;
        f[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        f[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // R + X
        f[ph + 8..ph + 16].copy_from_slice(&0x1000u64.to_le_bytes()); // offset
        f[ph + 16..ph + 24].copy_from_slice(&0x41000u64.to_le_bytes()); // vaddr
        f[ph + 24..ph + 32].copy_from_slice(&0x41000u64.to_le_bytes()); // paddr
        f[ph + 32..ph + 40].copy_from_slice(&bytes.to_le_bytes()); // filesz
        f[ph + 40..ph + 48].copy_from_slice(&bytes.to_le_bytes()); // memsz
        f[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes()); // align
        for word in code {
            f.extend_from_slice(&word.to_le_bytes());
        }
        f
    }

    fn image(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar = TarWriter::new();
        for (path, data) in files {
            let member = Member::File {
                mode: 0o755,
                data: data.to_vec(),
            };
            tar.add(path, &member).unwrap();
        }
        tar.finish()
    }

    // add x0, x0, #1; ret
    const PROGRAM: [u32; 2] = [0x9100_0400, 0xd65f_03c0];

    #[test]
    fn a_program_s_code_pages_are_found_once() {
        let program = elf(&PROGRAM);
        // The same program twice and a text file: one code page.
        let tar = image(&[
            ("bin/one", &program),
            ("bin/two", &program),
            ("etc/motd", b"hello\n"),
        ]);
        let (pages, swept) = sweep(&tar, &[]).unwrap();
        assert_eq!(swept.files, 2);
        assert_eq!(swept.pages, 1);
        assert_eq!(pages.len(), 1);
        assert_eq!(&pages[0].bytes[..4], &PROGRAM[0].to_le_bytes());
        assert_eq!(pages[0].bytes.len(), PAGE, "zeros past the end of the file");
        // The page start is always an entry.
        assert_eq!(pages[0].entries.first(), Some(&0));
        assert_eq!(swept.entries, pages[0].entries.len());
    }

    #[test]
    fn paths_select_files_and_a_missing_one_is_an_error() {
        let tar = image(&[("bin/one", &elf(&PROGRAM)), ("etc/motd", b"hello\n")]);
        let (_, swept) = sweep(&tar, &["/bin/one".into()]).unwrap();
        assert_eq!(swept.files, 1);
        // A file that is no program is found, with nothing to translate.
        let (pages, swept) = sweep(&tar, &["etc/motd".into()]).unwrap();
        assert!(pages.is_empty());
        assert_eq!(swept, Swept::default());
        let e = sweep(&tar, &["/bin/nope".into()]).unwrap_err();
        assert_eq!(e.to_string(), "/bin/nope: no such file in the image");
    }

    #[test]
    fn the_object_s_directory_finds_the_page_by_its_content() {
        let tar = image(&[("bin/one", &elf(&PROGRAM))]);
        let (pages, _) = sweep(&tar, &[]).unwrap();
        let (object, stats) = translate(&pages).unwrap();
        assert_eq!(stats.pages, 1);
        assert!(stats.blocks >= 1);
        let magic = wasmshim_translate::aot::DIRECTORY_MAGIC.to_le_bytes();
        let at = object
            .windows(4)
            .position(|w| w == magic)
            .expect("a directory in the object");
        let directory = wasmshim_aarch64_translate::aot::directory(&object[at..]).unwrap();
        assert_eq!(directory.pages(), 1);
        assert!(directory.lookup_page(&pages[0].bytes).next().is_some());
    }

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn the_command_line_picks_a_sweep_or_profiles() {
        let parse = |v: &[&str]| Request::parse(&args(v)).map(|r| (r.recipe, r.source));
        assert_eq!(
            parse(&["toybox"]).unwrap(),
            ("toybox".into(), Source::Sweep(vec![]))
        );
        assert_eq!(
            parse(&["toybox", "/bin/toybox"]).unwrap().1,
            Source::Sweep(vec!["/bin/toybox".into()])
        );
        // Where the node goes: the sweep's place, a profile's own, or `--out`.
        let root = Path::new("/w");
        let dir = |v: &[&str]| Request::parse(&args(v)).unwrap().dir(root);
        assert_eq!(dir(&["toybox"]), root.join("target/aot/toybox"));
        assert_eq!(
            dir(&["toybox", "--profile", "p"]),
            root.join("target/aot/toybox-profile")
        );
        assert_eq!(
            dir(&["toybox", "--profile", "p", "--out", "elsewhere"]),
            PathBuf::from("elsewhere")
        );
        assert_eq!(
            dir(&["toybox", "--out", "elsewhere", "/bin/toybox"]),
            PathBuf::from("elsewhere")
        );
        assert_eq!(
            parse(&[
                "toybox",
                "--profile",
                "a",
                "b",
                "--profile",
                "c",
                "--max-pages",
                "8"
            ])
            .unwrap()
            .1,
            Source::Profiles {
                files: ["a", "b", "c"].map(PathBuf::from).into(),
                max_pages: Some(8),
            }
        );
        // `--binder`, `--selinux`, `--ext4`, `--drm`, `--bpf`, `--netfilter`, `--profiler`: the node's
        // features, wherever the options stand.
        let features = |v: &[&str]| Request::parse(&args(v)).unwrap().features;
        assert_eq!(features(&["toybox"]), Vec::<String>::new());
        assert_eq!(
            features(&["toybox", "--profile", "p", "--binder"]),
            ["binder"]
        );
        assert_eq!(
            features(&["toybox", "--selinux", "--binder"]),
            ["selinux", "binder"]
        );
        assert_eq!(
            features(&[
                "toybox",
                "--binder",
                "--selinux",
                "--drm",
                "--ext4",
                "--bpf",
                "--netfilter",
                "--profiler"
            ]),
            [
                "binder",
                "selinux",
                "drm",
                "ext4",
                "bpf",
                "netfilter",
                "profile-out"
            ]
        );
        assert_eq!(
            parse(&["toybox", "--binder", "--profile", "p"]).unwrap().1,
            Source::Profiles {
                files: vec![PathBuf::from("p")],
                max_pages: None,
            }
        );
        for (bad, why) in [
            (&[][..], USAGE),
            (&["--profile", "a"][..], USAGE),
            (&["toybox", "--profile"][..], "--profile needs a file"),
            (
                &["toybox", "/bin/toybox", "--profile", "a"][..],
                "PATH and --profile",
            ),
            (
                &["toybox", "--max-pages", "3"][..],
                "--max-pages needs --profile",
            ),
            (
                &["toybox", "--profile", "a", "--max-pages", "0"][..],
                "must be positive",
            ),
            (
                &["toybox", "--profile", "a", "--max-pages"][..],
                "needs a number",
            ),
            (
                &["toybox", "--profile", "a", "--max-pages", "x"][..],
                "--max-pages x",
            ),
            (&["toybox", "--bogus"][..], "unknown option --bogus"),
            (&["toybox", "--out"][..], "--out needs a directory"),
        ] {
            let e = parse(bad).unwrap_err().to_string();
            assert!(e.contains(why), "{bad:?}: {e}");
        }
    }

    /// A page of `PROGRAM` followed by `seed` (distinct contents, the same code).
    fn page(seed: u8) -> Vec<u8> {
        let mut p = vec![seed; PAGE];
        for (i, w) in PROGRAM.iter().enumerate() {
            p[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        p
    }

    /// Three pages with heat 5, 9 and 5.
    fn profile() -> Profile {
        let mut p = Profile::default();
        for (seed, heat) in [(1, 5), (2, 9), (3, 5)] {
            p.record(&page(seed), 0);
            p.heat.insert(page_key(&page(seed)), heat);
        }
        p
    }

    #[test]
    fn a_cap_keeps_the_hottest_pages() {
        let p = profile();
        let (all, kept) = hottest(&p, None);
        assert_eq!(all.len(), 3);
        assert_eq!(
            kept,
            Kept {
                heat: 19,
                total: 19
            }
        );
        assert_eq!(all[0].bytes, page(2), "the hottest first");
        // Equal heat: the smaller key first, so the cut is the same on every run.
        let (k1, k3) = (page_key(&page(1)), page_key(&page(3)));
        let tie_first = if k1 < k3 { page(1) } else { page(3) };
        let (two, kept) = hottest(&p, Some(2));
        assert_eq!(two.len(), 2);
        assert_eq!(two[0].bytes, page(2));
        assert_eq!(two[1].bytes, tie_first);
        assert_eq!(
            kept,
            Kept {
                heat: 14,
                total: 19
            }
        );
        assert_eq!(hottest(&p, Some(10)).0.len(), 3);
        // A page without heat ranks last.
        let mut cold = p.clone();
        cold.record(&page(4), 0);
        assert_eq!(hottest(&cold, Some(4)).0[3].bytes, page(4));
    }

    #[test]
    fn entries_of_an_earlier_sweep_gain_this_ones() {
        // ret, padding, then code reached only indirectly: an earlier sweep took the padding
        // for code and kept no entry after it.
        let mut bytes = vec![0u8; PAGE];
        bytes[..4].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&0x8b01_0000u32.to_le_bytes());
        let mut p = Profile::default();
        p.record(&bytes, 0);
        for page in p.pages.values_mut() {
            page.entries = vec![0];
        }
        let (pages, _) = hottest(&p, None);
        assert!(pages[0].entries.contains(&0), "the recorded entry stays");
        assert!(pages[0].entries.contains(&12), "{:?}", pages[0].entries);
    }

    #[test]
    fn profile_files_are_merged_and_a_bad_one_is_an_error() {
        let dir = std::env::temp_dir().join(format!("xtask-aot-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (a, b, bad) = (dir.join("a"), dir.join("b"), dir.join("bad"));
        let mut first = profile();
        first.pages.remove(&page_key(&page(3)));
        first.heat.remove(&page_key(&page(3)));
        let mut second = Profile::default();
        second.record(&page(3), 0);
        second.record(&page(1), 4);
        second.heat.insert(page_key(&page(1)), 100);
        std::fs::write(&a, first.encode()).unwrap();
        std::fs::write(&b, second.encode()).unwrap();
        std::fs::write(&bad, b"not a profile").unwrap();

        let merged = read_profiles(&[a.clone(), b.clone()]).unwrap();
        assert_eq!(merged.pages.len(), 3);
        assert_eq!(merged.pages[&page_key(&page(1))].entries, [0, 4]);
        assert_eq!(merged.heat[&page_key(&page(1))], 105, "heat adds up");
        let source = Source::Profiles {
            files: vec![a.clone(), b.clone()],
            max_pages: Some(1),
        };
        let (pages, what) = source.pages(Path::new("unused.tar"), "toybox").unwrap();
        assert_eq!(pages.len(), 1);
        assert_eq!(pages[0].bytes, page(1));
        assert_eq!(
            what,
            "2 profiles, 3 hot pages, the hottest 1 kept (92.1% of the heat)"
        );
        // The kept page translates, and the object finds it.
        let (object, stats) = translate(&pages).unwrap();
        assert_eq!(stats.pages, 1);
        let magic = wasmshim_translate::aot::DIRECTORY_MAGIC.to_le_bytes();
        let at = object.windows(4).position(|w| w == magic).unwrap();
        let directory = wasmshim_aarch64_translate::aot::directory(&object[at..]).unwrap();
        assert!(directory.lookup_page(&page(1)).next().is_some());
        assert!(directory.lookup_page(&page(2)).next().is_none());

        let e = read_profiles(&[a, bad.clone()]).unwrap_err();
        assert!(format!("{e:#}").contains("not a profile file"), "{e:#}");
        assert!(format!("{e:#}").starts_with(&bad.display().to_string()));
        let empty = dir.join("empty");
        std::fs::write(&empty, Profile::default().encode()).unwrap();
        let none = Source::Profiles {
            files: vec![empty],
            max_pages: None,
        };
        let e = none.pages(Path::new("unused.tar"), "toybox").unwrap_err();
        assert_eq!(e.to_string(), "the profiles hold no pages");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
