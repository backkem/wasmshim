//! The run-time tier's translator, natively: its speed over the pages a run compiled, as a
//! `jit-model` node logs them (`--stats --jit-log`: one `jit-page <hex> <entries>` line per
//! compile). A measurement, so ignored by default:
//!
//! ```text
//! JIT_PAGES=FILE cargo test --release -p wasmshim-aarch64-translate --test translate_speed \
//!     -- --ignored --nocapture
//! ```

use std::time::Instant;

use wasmshim_translate::tier::FrontHalf as _;

fn pages(text: &str) -> Vec<(Vec<u8>, Vec<u16>)> {
    text.lines()
        .filter_map(|l| l.split_once("jit-page ").map(|(_, rest)| rest))
        .filter_map(|rest| {
            let (hex, entries) = rest.trim().split_once(' ')?;
            let bytes = (0..hex.len() / 2)
                .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16))
                .collect::<Result<Vec<u8>, _>>()
                .ok()?;
            let entries = entries
                .split(',')
                .map(str::parse)
                .collect::<Result<Vec<u16>, _>>()
                .ok()?;
            Some((bytes, entries))
        })
        .collect()
}

#[test]
fn the_parser_reads_logged_pages() {
    let p = pages("[linux] jit-page 0aff 0,8\nother\n");
    assert_eq!(p, [(vec![0x0a, 0xff], vec![0, 8])]);
}

#[test]
#[ignore]
fn translate_speed() {
    let Some(path) = std::env::var_os("JIT_PAGES") else {
        eprintln!("JIT_PAGES is not set: nothing to measure");
        return;
    };
    let text = std::fs::read_to_string(&path).expect("JIT_PAGES");
    let pages = pages(&text);
    assert!(!pages.is_empty(), "no jit-page lines in {path:?}");
    let front = wasmshim_aarch64_translate::FrontHalf::default();
    let (mut insns, mut bytes) = (0usize, 0usize);
    for (page, entries) in &pages {
        let m = front.page_module(page, entries);
        insns += m.insns;
        bytes += m.bytes.len();
    }
    let reps = std::env::var("JIT_REPS")
        .ok()
        .and_then(|r| r.parse().ok())
        .unwrap_or(20u32);
    let mut best = f64::MAX;
    for _ in 0..reps {
        let t = Instant::now();
        for (page, entries) in &pages {
            std::hint::black_box(front.page_module(page, entries));
        }
        best = best.min(t.elapsed().as_secs_f64());
    }
    let mut decode = f64::MAX;
    for _ in 0..reps {
        let t = Instant::now();
        for (page, entries) in &pages {
            std::hint::black_box(front.insns(page, entries));
        }
        decode = decode.min(t.elapsed().as_secs_f64());
    }
    println!(
        "translate_speed: {} pages, {insns} instructions, {bytes} bytes of Wasm; best of {reps}: \
         {:.3} ms, {:.2} µs per instruction, {:.4} µs per byte; decoding alone (what rent and \
         budget weigh) {:.3} ms",
        pages.len(),
        best * 1e3,
        best * 1e6 / insns as f64,
        best * 1e6 / bytes as f64,
        decode * 1e3
    );
}
