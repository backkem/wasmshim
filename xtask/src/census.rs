//! `cargo xtask census`: what the Wasm bytes of a translation are made of.
//!
//! ```text
//! cargo xtask census [--opts LIST] (--profile FILE... [--max-pages N] | --pages DIR)
//! ```
//!
//! Translates the pages of the profile files (merged), or of a directory of pages (`<name>.page`:
//! the page's 4096 bytes, `<name>.hot`: its hot block entries as decimal page offsets, one per
//! line), into one object the way `cargo xtask aot` does, with the front half's byte census on,
//! and prints: bytes of region bodies per guest instruction translated, the function-size
//! distribution, the bytes by what they do (`wasmshim_aarch64_translate::census`), and an
//! operand view (padded call indices, two-byte local indices, constants, opcodes).
//!
//! `--opts` (or `$XTASK_TRANSLATE_OPTS`, which every ahead-of-time translation of xtask reads too)
//! sets code-shape switches: a comma-separated list of `name=on` or `name=off` (see
//! [`crate::aot::apply_opts`]), for example `miss_exits=off`.
//!
//! The census needs the `census` feature of `wasmshim-aarch64-translate`, which xtask turns on for
//! itself (no flag to pass); the nodes xtask builds are separate cargo builds without it, so the
//! census code is in no node.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use wasmparser::{BinaryReader, FunctionBody, Operator};
use wasmshim_aarch64_translate::aot::{PageProfile, page_key, translate_page_with};
use wasmshim_aarch64_translate::census;

fn read_page_dir(dir: &Path) -> Result<Vec<PageProfile>> {
    let mut pages = Vec::new();
    let mut names: Vec<PathBuf> = std::fs::read_dir(dir)
        .with_context(|| dir.display().to_string())?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "page"))
        .collect();
    names.sort();
    let mut mismatched = 0;
    for page in names {
        let bytes = std::fs::read(&page).with_context(|| page.display().to_string())?;
        if bytes.len() != 4096 {
            bail!("{}: not a 4096-byte page", page.display());
        }
        let hot = page.with_extension("hot");
        let text = std::fs::read_to_string(&hot).with_context(|| hot.display().to_string())?;
        let mut entries = Vec::new();
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let off: u16 = line
                .parse()
                .with_context(|| format!("{}: {line}", hot.display()))?;
            entries.push(off);
        }
        // A page named by its key must carry the bytes of that key.
        let key: String = page_key(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let stem = page.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if stem.len() == 32 && stem != key {
            mismatched += 1;
        }
        pages.push(PageProfile { bytes, entries });
    }
    println!(
        "census: {} pages from {} ({} named by another key than page_key)",
        pages.len(),
        dir.display(),
        mismatched
    );
    Ok(pages)
}

/// Per body: its size, guest instructions, and bytes by category.
#[derive(Default)]
struct Totals {
    funcs: Vec<(usize, usize)>,
    insns: usize,
    bytes: usize,
    by_cat: Vec<usize>,
    calls: usize,
    local_ops: usize,
    local_wide: usize,
    const_bytes: usize,
    /// Operators after an unconditional branch, before the end of its block: code that
    /// cannot run.
    dead_ops: usize,
    dead_bytes: usize,
    ops: BTreeMap<&'static str, (usize, usize)>,
}

fn op_name(op: &Operator<'_>) -> &'static str {
    match op {
        Operator::LocalGet { .. } => "local.get",
        Operator::LocalSet { .. } => "local.set",
        Operator::LocalTee { .. } => "local.tee",
        Operator::I64Load { .. } => "i64.load",
        Operator::I64Store { .. } => "i64.store",
        Operator::I32Load { .. } => "i32.load",
        Operator::I32Store { .. } => "i32.store",
        Operator::I64Const { .. } => "i64.const",
        Operator::I32Const { .. } => "i32.const",
        Operator::If { .. } => "if",
        Operator::Else => "else",
        Operator::End => "end",
        Operator::Block { .. } => "block",
        Operator::Loop { .. } => "loop",
        Operator::Br { .. } => "br",
        Operator::BrIf { .. } => "br_if",
        Operator::BrTable { .. } => "br_table",
        Operator::Call { .. } => "call",
        Operator::I64Add => "i64.add",
        Operator::I64Sub => "i64.sub",
        Operator::I64And => "i64.and",
        Operator::I32And => "i32.and",
        Operator::I32Add => "i32.add",
        Operator::I64LtS => "i64.lt_s",
        Operator::I64Ne => "i64.ne",
        Operator::I64Eq => "i64.eq",
        Operator::I32WrapI64 => "i32.wrap_i64",
        Operator::I64ExtendI32U => "i64.extend_i32_u",
        Operator::I64ShrU => "i64.shr_u",
        Operator::I64Shl => "i64.shl",
        Operator::V128Load { .. } => "v128.load",
        Operator::V128Store { .. } => "v128.store",
        _ => "other",
    }
}

fn add_body(t: &mut Totals, body: &[u8], marks: &[(usize, u8)], insns: usize) {
    t.funcs.push((body.len(), insns));
    t.insns += insns;
    t.bytes += body.len();
    if t.by_cat.is_empty() {
        t.by_cat = vec![0; census::NAMES.len()];
    }
    // The local declarations before the first mark belong to the prologue.
    let mut prev = (0, census::PROLOGUE);
    for &(at, c) in marks {
        t.by_cat[usize::from(prev.1)] += at.saturating_sub(prev.0);
        prev = (at, c);
    }
    t.by_cat[usize::from(prev.1)] += body.len().saturating_sub(prev.0);
    let Ok(fb) = FunctionBody::new(BinaryReader::new(body, 0)).get_operators_reader() else {
        return;
    };
    let mut r = fb;
    // After an unconditional branch: the blocks opened since (code up to the enclosing
    // block's `else` or `end` cannot run).
    let mut dead: Option<usize> = None;
    while !r.eof() {
        let at = r.original_position();
        let Ok(op) = r.read() else { return };
        let len = (r.original_position() - at) as usize;
        if let Some(depth) = dead.as_mut() {
            match &op {
                Operator::Else | Operator::End if *depth == 0 => dead = None,
                _ => {
                    match &op {
                        Operator::Block { .. } | Operator::Loop { .. } | Operator::If { .. } => {
                            *depth += 1
                        }
                        Operator::End => *depth -= 1,
                        _ => {}
                    }
                    t.dead_ops += 1;
                    t.dead_bytes += len;
                }
            }
        } else if matches!(
            op,
            Operator::Br { .. }
                | Operator::BrTable { .. }
                | Operator::Return
                | Operator::ReturnCall { .. }
                | Operator::ReturnCallIndirect { .. }
                | Operator::Unreachable
        ) {
            dead = Some(0);
        }
        match &op {
            Operator::Call { .. } | Operator::ReturnCall { .. } => t.calls += 1,
            Operator::LocalGet { local_index }
            | Operator::LocalSet { local_index }
            | Operator::LocalTee { local_index } => {
                t.local_ops += 1;
                if *local_index >= 128 {
                    t.local_wide += 1;
                }
            }
            Operator::I32Const { .. } | Operator::I64Const { .. } | Operator::V128Const { .. } => {
                t.const_bytes += len;
            }
            _ => {}
        }
        let e = t.ops.entry(op_name(&op)).or_default();
        e.0 += 1;
        e.1 += len;
    }
}

fn percentile(sorted: &[usize], p: f64) -> usize {
    if sorted.is_empty() {
        return 0;
    }
    sorted[((sorted.len() - 1) as f64 * p).round() as usize]
}

fn print(t: &Totals) {
    let per = |b: usize| b as f64 / t.insns.max(1) as f64;
    println!(
        "census: {} functions, {} guest instructions, {} bytes of bodies: {:.1} bytes per instruction",
        t.funcs.len(),
        t.insns,
        t.bytes,
        per(t.bytes)
    );
    let mut sizes: Vec<usize> = t.funcs.iter().map(|f| f.0).collect();
    sizes.sort_unstable();
    println!(
        "function bytes: mean {:.0}, median {}, p90 {}, p99 {}, max {}",
        t.bytes as f64 / sizes.len().max(1) as f64,
        percentile(&sizes, 0.5),
        percentile(&sizes, 0.9),
        percentile(&sizes, 0.99),
        sizes.last().copied().unwrap_or(0)
    );
    println!(
        "{:<20} {:>12} {:>7} {:>9}",
        "category", "bytes", "share", "per insn"
    );
    let mut cats: Vec<(usize, usize)> = t.by_cat.iter().copied().enumerate().collect();
    cats.sort_by_key(|&(_, b)| std::cmp::Reverse(b));
    for (c, b) in cats {
        println!(
            "{:<20} {:>12} {:>6.1}% {:>9.1}",
            census::NAMES[c],
            b,
            b as f64 * 100.0 / t.bytes.max(1) as f64,
            per(b)
        );
    }
    println!(
        "operands: {} calls (5-byte padded indices: {} bytes, about {} over a 2-byte index); \
         {} local accesses, {} with a 2-byte index; {} bytes of constants ({:.1} per insn)",
        t.calls,
        5 * t.calls,
        3 * t.calls,
        t.local_ops,
        t.local_wide,
        t.const_bytes,
        per(t.const_bytes)
    );
    println!(
        "unreachable: {} operators, {} bytes after an unconditional branch",
        t.dead_ops, t.dead_bytes
    );
    let mut ops: Vec<_> = t.ops.iter().collect();
    ops.sort_by_key(|(_, (_, b))| std::cmp::Reverse(*b));
    println!(
        "{:<18} {:>10} {:>12} {:>9}",
        "opcode", "count", "bytes", "per insn"
    );
    for (name, (n, b)) in ops.iter().take(24) {
        println!("{name:<18} {n:>10} {b:>12} {:>9.1}", per(*b));
    }
}

/// `cargo xtask census ...` (see the module docs).
pub fn run(args: &[String]) -> Result<()> {
    let mut opts = crate::aot::env_opts()?;
    let (mut files, mut dir, mut max_pages) = (Vec::new(), None, None);
    let mut it = args.iter();
    let mut profiles = false;
    while let Some(a) = it.next() {
        match a.as_str() {
            "--opts" => {
                crate::aot::apply_opts(&mut opts, it.next().context("--opts needs a list")?)?
            }
            "--profile" => profiles = true,
            "--pages" => dir = Some(PathBuf::from(it.next().context("--pages needs a dir")?)),
            "--max-pages" => {
                max_pages = Some(crate::profile::max_pages(it.next())?);
            }
            s if s.starts_with('-') => bail!("unknown option {s}"),
            _ if profiles => files.push(PathBuf::from(a)),
            _ => bail!("usage: cargo xtask census [--opts LIST] (--profile FILE... | --pages DIR)"),
        }
    }
    let pages: Vec<PageProfile> = match dir {
        Some(d) => read_page_dir(&d)?,
        None if !files.is_empty() => {
            let profile = crate::aot::read_profiles(&files)?;
            crate::aot::hottest(&profile, max_pages).0
        }
        None => bail!("--profile FILE... or --pages DIR"),
    };
    opts.census = true;
    println!("census: options {opts:?}");
    let translated: Vec<_> = pages.iter().map(|p| translate_page_with(p, opts)).collect();
    let helpers = wasmshim_aarch64_translate::helpers();
    let link = wasmshim_aarch64_translate::linking(&helpers, opts.direct_chain);
    let mut t = Totals::default();
    let (object, _) =
        wasmshim_translate::aot::object(&translated, &link, &mut |r, callees, peers| {
            let b = wasmshim_aarch64_translate::region_body_linked(r, callees, opts, peers);
            let insns = r.blocks.iter().map(|b| b.insts.len()).sum();
            add_body(&mut t, &b.body, &b.census, insns);
            b
        });
    println!(
        "census: {} pages, object {} bytes",
        pages.len(),
        object.len()
    );
    print(&t);
    Ok(())
}
