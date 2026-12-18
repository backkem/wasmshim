//! Seeded sequences of mapping changes and stores, the interpreter as the oracle. Each seed
//! drives both sides with the same operations over a few adjacent pages: anonymous pages and
//! views of two memory objects (a page may be seen through two of them), mapped, unmapped and
//! protected; code written by the guest's own stores, by the kernel and through the object;
//! code run hot enough to be translated; a fork, the parent dropped, and the engine's decoded
//! code trimmed. After every operation both must list the same pages, take the same census and
//! count the same private pages and page-table leaves; every run must agree on its event,
//! registers and retired count ([`Pair::run`]).
//!
//! One test, so that the interpreter's counts (the process's) are this pair's alone.

mod common;

use common::{PAGE, Pair, Tier};
use wasmshim_cpu::Perms;

/// The guest's copy routine: `x4` words from `x2` to `x3`, then a system call.
const WRITER: u64 = 0xa0_0000;
/// Where the guest's "compiler" leaves the code (a data page).
const SRC: u64 = 0xa1_0000;
/// The first of [`SLOTS`] adjacent pages the operations change.
const BASE: u64 = 0xd0_0000;
const SLOTS: u64 = 3;
/// Pages of each of the two memory objects.
const OBJECT_PAGES: u64 = 2;
const SEEDS: u64 = 128;
const STEPS: usize = 60;

fn words(w: &[u32]) -> Vec<u8> {
    w.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn page(code: &[u8]) -> Vec<u8> {
    let mut p = code.to_vec();
    p.resize(PAGE, 0);
    p
}

/// `ldr x5, [x2], #8; str x5, [x3], #8; subs x4, x4, #1; b.ne .-12; svc #0`.
fn writer() -> Vec<u8> {
    page(&words(&[
        0xf840_8445,
        0xf800_8465,
        0xf100_0484,
        0x54ff_ffa1,
        0xd400_0001,
    ]))
}

/// Version `k` of the code: `mov x1, #50; add x0, x0, #k; subs x1, x1, #1; b.ne .-8; svc #0;
/// nop`, so `x0` grows by `50 * k`.
fn generated(k: u32) -> Vec<u8> {
    words(&[
        0xd280_0641,
        0x9100_0000 | (k % 4096) << 10,
        0xf100_0421,
        0x54ff_ffc1,
        0xd400_0001,
        0xd503_201f,
    ])
}

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn perms(&mut self) -> Perms {
        [Perms::NONE, Perms::R, Perms::RW, Perms::RX, Perms::RWX][self.below(5) as usize]
    }
}

/// What the generator knows of a slot: unmapped, or mapped with these permissions.
type Slots = [Option<Perms>; SLOTS as usize];

fn slot(i: u64) -> u64 {
    BASE + i * PAGE as u64
}

/// Both sides' counts that are the pair's own: (private pages, page-table leaves), less what
/// they were at the start.
fn counts(p: &Pair, start: (u64, u64, u64, u64)) -> ((u64, u64), (u64, u64)) {
    let e = p.engine_counts();
    let i = (
        wasmshim_cpu::private_pages(),
        wasmshim_cpu::page_table_leaves().0,
    );
    (
        (i.0.wrapping_sub(start.0), i.1.wrapping_sub(start.1)),
        (e.0.wrapping_sub(start.2), e.2.wrapping_sub(start.3)),
    )
}

/// Says, when a run of a seed panics, the seed and the operations so far.
struct Trail(u64, Vec<String>);

impl Drop for Trail {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("seed {}, operations@slot: {}", self.0, self.1.join(" "));
        }
    }
}

/// Runs seed `seed`; returns how many runs of a slot reached their system call, and the
/// instructions retired in translated code.
fn run_seed(seed: u64) -> (u64, u64) {
    let mut rng = Rng(seed);
    let mut p = Pair::new(Tier::Jit);
    let start = {
        let e = p.engine_counts();
        (
            wasmshim_cpu::private_pages(),
            wasmshim_cpu::page_table_leaves().0,
            e.0,
            e.2,
        )
    };
    p.map(WRITER, Perms::RX, &writer());
    p.map(SRC, Perms::RW, &[0; PAGE]);
    let mut objects = Vec::new();
    for o in 0..2u32 {
        let mut bytes = Vec::new();
        for i in 0..OBJECT_PAGES as u32 {
            bytes.extend(page(&generated(100 * (o + 1) + i)));
        }
        objects.push(p.object(&bytes));
    }
    let mut slots: Slots = [None; SLOTS as usize];
    let mut k = 1000u32;
    let mut trail = Trail(seed, Vec::new());
    let mut calls = 0;
    for step in 0..STEPS {
        let s = rng.below(SLOTS);
        let at = slot(s);
        let op = rng.below(11);
        k += 1;
        trail.1.push(format!("{op}@{s}"));
        match op {
            // An anonymous page with code of its own.
            0 => {
                let perms = rng.perms();
                p.map(at, perms, &page(&generated(k)));
                slots[s as usize] = Some(perms);
            }
            // A view of an object's page.
            1 | 2 => {
                let perms = rng.perms();
                let o = objects[rng.below(2) as usize];
                p.map_shared_page(at, perms, o, rng.below(OBJECT_PAGES));
                slots[s as usize] = Some(perms);
            }
            3 => {
                p.unmap(at);
                slots[s as usize] = None;
            }
            4 => {
                if slots[s as usize].is_some() {
                    let perms = rng.perms();
                    p.protect(at, perms);
                    slots[s as usize] = Some(perms);
                }
            }
            // The guest's own stores of new code (a fault where the page is not writable).
            5 => {
                p.poke(SRC, &generated(k));
                p.set_x(2, SRC);
                p.set_x(3, at);
                p.set_x(4, 3);
                p.run(WRITER);
            }
            // The kernel's write (a read(2) into the page).
            6 => match slots[s as usize] {
                Some(perms) if perms.write() => p.write(at, &generated(k)),
                _ => p.write_fails(at, &generated(k)),
            },
            // Another process's store through the object.
            7 => {
                let o = objects[rng.below(2) as usize];
                let index = rng.below(OBJECT_PAGES);
                p.write_pages(o, &[(index * PAGE as u64, &page(&generated(k)))]);
            }
            // Runs hot enough to be translated.
            8 | 9 => {
                for _ in 0..3 {
                    p.set_x(0, 0);
                    if matches!(p.run(at), wasmshim_cpu::Event::Syscall(_)) {
                        calls += 1;
                    }
                }
            }
            _ => match rng.below(3) {
                0 => p.fork(),
                1 if p.has_parent() => p.drop_parent(),
                _ => p.engine_trim(),
            },
        }
        let (i, e) = counts(&p, start);
        assert_eq!(e, i, "step {step}: (private pages, page-table leaves)");
        p.listing();
        p.census();
    }
    (calls, p.translated().1)
}

#[test]
fn seeded_mapping_changes_agree_with_the_interpreter() {
    let (mut calls, mut translated) = (0, 0);
    for seed in 0..SEEDS {
        let (c, t) = run_seed(seed);
        calls += c;
        translated += t;
    }
    println!("{calls} runs reached their call; {translated} instructions retired translated");
    assert!(calls > 5 * SEEDS, "{calls} runs reached their call");
    assert!(translated > 0);
}
