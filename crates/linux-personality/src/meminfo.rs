//! What the guest is told of the machine's memory: `/proc/meminfo`, `/proc/zoneinfo`,
//! `sysinfo(2)` and `/proc/pressure/memory`, from what holds the guest's memory now.
//!
//! The machine has [`crate::Config::memory`] bytes. What the guest holds is counted, not
//! estimated: the pages its address spaces hold, each once however many share it
//! ([`wasmshim_cpu::private_pages`]); the pages of memory objects (page caches of files mapped
//! shared, shared memory, memory files; [`wasmshim_cpu::shared_pages`]); the page tables; and
//! the bytes of files written since boot. Everything else is free. The counts are kept where the
//! guest's memory is (the frontend's `memory_counts`): by `wasmshim-cpu` for the whole process
//! that runs the machine, or with the two-tier engine by the engine in the host, which holds one
//! machine, so a run and its replay see the same numbers; two machines in one process (an
//! embedder's, or tests run side by side) count each other's pages.
//!
//! Nothing here is reclaimed or swapped, so no stall ever happens by itself. The memory
//! pressure the guest reads is what a machine of this size would show as its free memory
//! nears its watermarks: tasks stall some of the time once free memory is below a tenth of the
//! machine (or the high watermark, if that is more), all of the time at the min watermark, and
//! every task stalls from a twentieth (or the low watermark) down. A trigger on the pressure
//! file fires once per window while the stall that rate gives a window reaches its threshold.

use std::collections::VecDeque;
use std::fmt::Write as _;

use wasmshim_kernel::checkpoint::{Ckpt, CkptError, Reader, Writer};

use crate::kernel::Kernel;

const PAGE: u64 = 4096;
const PAGE_KB: u64 = PAGE / 1024;
const NS_PER_SEC: u64 = 1_000_000_000;

/// What holds the guest's memory now, in pages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Usage {
    /// Pages with bytes the address spaces hold, each once.
    pub anon: u64,
    /// Pages of memory objects.
    pub objects: u64,
    /// The page tables, in pages.
    pub page_tables: u64,
    /// Written files, in pages.
    pub files: u64,
}

impl Usage {
    /// All of it.
    pub fn used(&self) -> u64 {
        self.anon
            .saturating_add(self.objects)
            .saturating_add(self.page_tables)
            .saturating_add(self.files)
    }
}

/// A zone's watermarks, in pages: below `low` Linux wakes its reclaim, below `min` an
/// allocation reclaims itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Watermarks {
    pub min: u64,
    pub low: u64,
    pub high: u64,
}

/// The watermarks Linux gives a zone of `total` pages by its defaults: `min_free_kbytes` the
/// square root of 16 times the memory in KiB, from 128 KiB to 256 MiB, and the steps to `low`
/// and `high` a quarter of `min` or 0.1% of the zone (`watermark_scale_factor` 10), whichever
/// is more (gk).
pub(crate) fn watermarks(total: u64) -> Watermarks {
    let min_kb = isqrt(total.saturating_mul(PAGE_KB).saturating_mul(16)).clamp(128, 262_144);
    let min = min_kb / PAGE_KB;
    let step = (min / 4).max(total / 1000);
    Watermarks {
        min,
        low: min + step,
        high: min + 2 * step,
    }
}

fn isqrt(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    // Newton's method from above: decreases to the floor of the root.
    let mut x = n;
    let mut y = n / 2 + n % 2;
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

/// The share of time, per mille, at least one task (`some`) and every task (`full`) stalls for
/// memory on a machine of `total` pages with `free` pages free (see the module's documentation).
pub(crate) fn stall(total: u64, free: u64) -> (u32, u32) {
    let w = watermarks(total);
    let ramp = |start: u64| -> u32 {
        if free >= start {
            0
        } else if free <= w.min {
            1000
        } else {
            ((start - free) * 1000 / (start - w.min)) as u32
        }
    };
    (
        ramp((total / 10).max(w.high + 1)),
        ramp((total / 20).max(w.low + 1)),
    )
}

/// One stretch of the stall: from `at` (ns), with the totals then (ns), at these rates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Segment {
    at: u64,
    some: u64,
    full: u64,
    some_rate: u32,
    full_rate: u32,
}

impl Segment {
    /// The totals at `t` (not before `at`).
    fn totals(&self, t: u64) -> (u64, u64) {
        let dt = u128::from(t.saturating_sub(self.at));
        let grow = |rate: u32| (dt * u128::from(rate) / 1000) as u64;
        (
            self.some.saturating_add(grow(self.some_rate)),
            self.full.saturating_add(grow(self.full_rate)),
        )
    }
}

/// The most stretches kept: older ones go first.
const SEGMENTS: usize = 1024;
/// The longest average, and how far back stretches are kept for it.
const KEPT_NS: u64 = 300 * NS_PER_SEC;

/// The memory stall so far: stretches of constant rate, the last one going on, as far back as
/// the averages reach.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Psi {
    segments: VecDeque<Segment>,
}

impl Default for Psi {
    fn default() -> Self {
        Self {
            segments: VecDeque::from([Segment::default()]),
        }
    }
}

impl Psi {
    fn current(&self) -> Segment {
        self.segments.back().copied().unwrap_or_default()
    }

    /// The rates in force now: `(some, full)`, per mille.
    pub fn rates(&self) -> (u32, u32) {
        let s = self.current();
        (s.some_rate, s.full_rate)
    }

    /// The rates are `(some, full)` from `now` on. `true` if they changed.
    pub fn set(&mut self, now: u64, rates: (u32, u32)) -> bool {
        let cur = self.current();
        if (cur.some_rate, cur.full_rate) == rates {
            return false;
        }
        let now = now.max(cur.at);
        let (some, full) = cur.totals(now);
        self.segments.push_back(Segment {
            at: now,
            some,
            full,
            some_rate: rates.0,
            full_rate: rates.1,
        });
        // Keep one stretch that began at or before the longest average's start.
        let horizon = now.saturating_sub(KEPT_NS);
        while self.segments.len() > SEGMENTS
            || self.segments.get(1).is_some_and(|s| s.at <= horizon)
        {
            self.segments.pop_front();
        }
        true
    }

    /// The totals at `t`: exact within the stretches kept, the oldest one's before them.
    fn totals_at(&self, t: u64) -> (u64, u64) {
        let s = self
            .segments
            .iter()
            .rev()
            .find(|s| s.at <= t)
            .or_else(|| self.segments.front())
            .copied()
            .unwrap_or_default();
        if t < s.at {
            (s.some, s.full)
        } else {
            s.totals(t)
        }
    }

    /// `/proc/pressure/memory` at `now`: each average over its window, in hundredths of a
    /// percent, and the total in microseconds.
    pub fn text(&self, now: u64) -> String {
        let total = self.totals_at(now);
        let mut out = String::new();
        for (name, full) in [("some", false), ("full", true)] {
            let pick = |t: (u64, u64)| if full { t.1 } else { t.0 };
            let avg = |secs: u64| -> u64 {
                let window = secs * NS_PER_SEC;
                let before = pick(self.totals_at(now.saturating_sub(window)));
                pick(total).saturating_sub(before) * 10_000 / window
            };
            let (a10, a60, a300) = (avg(10), avg(60), avg(300));
            let _ = writeln!(
                out,
                "{name} avg10={}.{:02} avg60={}.{:02} avg300={}.{:02} total={}",
                a10 / 100,
                a10 % 100,
                a60 / 100,
                a60 % 100,
                a300 / 100,
                a300 % 100,
                pick(total) / 1000
            );
        }
        out
    }

    /// Writes it for a checkpoint.
    pub(crate) fn save(&self, w: &mut Writer) {
        (self.segments.len() as u64).save(w);
        for s in &self.segments {
            (s.at, s.some, s.full).save(w);
            (s.some_rate, s.full_rate).save(w);
        }
    }

    /// Reads what [`Psi::save`] wrote.
    pub(crate) fn load(r: &mut Reader<'_>) -> Result<Self, CkptError> {
        let n: u64 = Ckpt::load(r)?;
        if n == 0 || n > SEGMENTS as u64 {
            return Err(CkptError::new("a bad count of memory stall stretches"));
        }
        let mut segments = VecDeque::new();
        for _ in 0..n {
            let (at, some, full) = Ckpt::load(r)?;
            let (some_rate, full_rate): (u32, u32) = Ckpt::load(r)?;
            if some_rate > 1000 || full_rate > 1000 {
                return Err(CkptError::new("a memory stall rate past all of the time"));
            }
            segments.push_back(Segment {
                at,
                some,
                full,
                some_rate,
                full_rate,
            });
        }
        Ok(Self { segments })
    }
}

/// A trigger written to a pressure file: stall of `threshold` µs within `window` µs, of some
/// task or of all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Trigger {
    pub full: bool,
    pub threshold: u64,
    pub window: u64,
}

impl Trigger {
    /// The window holding `now`, counted from 1 at boot.
    fn window_at(&self, now: u64) -> u64 {
        now / self.window.saturating_mul(1000).max(1) + 1
    }

    /// Whether the rates in force give a window this trigger's stall.
    fn met(&self, (some, full): (u32, u32)) -> bool {
        let rate = u64::from(if self.full { full } else { some });
        rate.saturating_mul(self.window) >= self.threshold.saturating_mul(1000)
    }
}

/// A machine's memory as a node's argument gives it: `SIZE[K|M|G|T]`, in bytes, at least 64 MiB
/// (a machine of less boots nothing) and a whole number of pages.
pub fn parse_memory(s: &str) -> Result<u64, String> {
    let bytes =
        crate::memdisk::parse_size(s).ok_or_else(|| format!("--memory: not a size: {s}"))?;
    if bytes < 64 << 20 || bytes % PAGE != 0 {
        return Err(format!(
            "--memory: {s} is not a whole number of 4 KiB pages of at least 64 MiB"
        ));
    }
    Ok(bytes)
}

impl Kernel {
    /// What holds the guest's memory now.
    pub(crate) fn memory_usage(&self) -> Usage {
        let m = self.frontend.memory_counts();
        Usage {
            anon: m.private_pages,
            objects: m.object_pages,
            page_tables: m
                .page_table_leaves
                .saturating_mul(m.leaf_bytes)
                .div_ceil(PAGE),
            files: self.vfs.written_bytes().div_ceil(PAGE),
        }
    }

    /// The machine's pages.
    fn memory_pages(&self) -> u64 {
        self.cfg.memory / PAGE
    }

    /// The machine's memory and what is free of it, in bytes (`sysinfo(2)`), and the bytes of
    /// memory objects (its `sharedram`).
    pub(crate) fn memory_bytes(&self) -> (u64, u64, u64) {
        let u = self.memory_usage();
        let total = self.memory_pages();
        (
            total * PAGE,
            total.saturating_sub(u.used()) * PAGE,
            u.objects * PAGE,
        )
    }

    /// Brings the memory stall up to `now`, by what is free now. `true` if a trigger might
    /// fire that would not before: the rates rose.
    pub(crate) fn memory_tick(&mut self, now: u64) -> bool {
        let total = self.memory_pages();
        let free = total.saturating_sub(self.memory_usage().used());
        let before = self.psi.rates();
        let rates = stall(total, free);
        self.psi.set(now, rates) && (rates.0 > before.0 || rates.1 > before.1)
    }

    /// `/proc/meminfo`.
    pub(crate) fn meminfo_text(&self) -> String {
        let u = self.memory_usage();
        let total = self.memory_pages();
        let free = total.saturating_sub(u.used());
        let cached = u.objects + u.files;
        let mut out = String::new();
        let mut line = |name: &str, pages: u64| {
            let _ = writeln!(out, "{:<16}{:>8} kB", format!("{name}:"), pages * PAGE_KB);
        };
        line("MemTotal", total);
        line("MemFree", free);
        // Nothing is reclaimed: what is free is what is available.
        line("MemAvailable", free);
        line("Buffers", 0);
        line("Cached", cached);
        line("SwapCached", 0);
        line("Active", u.anon + cached);
        line("Inactive", 0);
        line("Active(anon)", u.anon + cached);
        line("Inactive(anon)", 0);
        line("Active(file)", 0);
        line("Inactive(file)", 0);
        line("Unevictable", 0);
        line("Mlocked", 0);
        line("SwapTotal", 0);
        line("SwapFree", 0);
        line("Dirty", 0);
        line("Writeback", 0);
        line("AnonPages", u.anon);
        line("Mapped", 0);
        line("Shmem", cached);
        line("KReclaimable", 0);
        line("Slab", 0);
        line("SReclaimable", 0);
        line("SUnreclaim", 0);
        line("KernelStack", 0);
        line("PageTables", u.page_tables);
        line("CommitLimit", total);
        line("Committed_AS", u.used());
        out
    }

    /// `/proc/zoneinfo`: the machine's memory as one zone, `Normal`, of node 0, in Linux 6.6's
    /// layout (gk).
    pub(crate) fn zoneinfo_text(&self) -> String {
        let u = self.memory_usage();
        let total = self.memory_pages();
        let free = total.saturating_sub(u.used());
        let w = watermarks(total);
        let anon = u.anon + u.objects + u.files;
        format!(
            "Node 0, zone   Normal\n  per-node stats\n      nr_inactive_anon 0\n      \
             nr_active_anon {anon}\n      nr_inactive_file 0\n      nr_active_file 0\n      \
             nr_unevictable 0\n      nr_slab_reclaimable 0\n      nr_slab_unreclaimable 0\n      \
             nr_isolated_anon 0\n      nr_isolated_file 0\n      nr_anon_pages {}\n      \
             nr_mapped    0\n      nr_file_pages {}\n      nr_dirty     0\n      nr_writeback 0\n      \
             nr_shmem     {}\n  pages free     {free}\n        boost    0\n        min      {}\n        \
             low      {}\n        high     {}\n        spanned  {total}\n        present  {total}\n        \
             managed  {total}\n        cma      0\n        protection: (0, 0, 0, 0, 0)\n      \
             nr_free_pages {free}\n      nr_zone_inactive_anon 0\n      nr_zone_active_anon {anon}\n      \
             nr_zone_inactive_file 0\n      nr_zone_active_file 0\n      nr_zone_unevictable 0\n      \
             nr_zone_write_pending 0\n      nr_mlock     0\n      nr_bounce    0\n      \
             nr_free_cma  0\n  pagesets\n  node_unreclaimable:  0\n  start_pfn:           0\n",
            u.anon,
            u.objects + u.files,
            u.objects + u.files,
            w.min,
            w.low,
            w.high,
        )
    }

    /// `/proc/pressure/memory` now.
    pub(crate) fn memory_pressure_text(&self, now: u64) -> String {
        self.psi.text(now)
    }

    /// A trigger's event for a poll at `now`, given the window it last reported (`seen`): the
    /// window to report now, if the rates in force give it the trigger's stall and it was not
    /// reported yet.
    pub(crate) fn pressure_event(&self, trigger: Trigger, seen: u64, now: u64) -> Option<u64> {
        let window = trigger.window_at(now);
        (trigger.met(self.psi.rates()) && window > seen).then_some(window)
    }

    /// When a trigger whose last report is `seen` fires next by itself: the start of the next
    /// window, while the rates in force give its stall.
    pub(crate) fn pressure_deadline(&self, trigger: Trigger, seen: u64) -> Option<u64> {
        trigger
            .met(self.psi.rates())
            .then(|| seen.saturating_mul(trigger.window.saturating_mul(1000)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = (1 << 30) / PAGE;

    #[test]
    fn watermarks_are_linuxs_for_its_sizes() {
        // 3 GiB: min_free_kbytes 7094 (sqrt of 50,331,648).
        let w = watermarks(3 * GIB);
        assert_eq!(w.min, 7094 / 4);
        assert_eq!(w.low - w.min, 3 * GIB / 1000);
        assert_eq!(w.high - w.low, w.low - w.min);
        // Small and large machines are clamped.
        assert_eq!(watermarks(10).min, 128 / 4);
        assert_eq!(watermarks(1 << 40).min, 262_144 / 4);
        for n in [0u64, 1, 2, 3, 4, 15, 16, 17, 1 << 40, u64::MAX] {
            let r = isqrt(n);
            assert!(u128::from(r) * u128::from(r) <= u128::from(n), "{n}");
            assert!(
                (u128::from(r) + 1) * (u128::from(r) + 1) > u128::from(n),
                "{n}"
            );
        }
    }

    #[test]
    fn the_stall_grows_as_free_memory_nears_the_min_watermark() {
        let total = 3 * GIB;
        let w = watermarks(total);
        assert_eq!(stall(total, total / 10), (0, 0));
        assert_eq!(stall(total, w.min), (1000, 1000));
        assert_eq!(stall(total, 0), (1000, 1000));
        let mut last = (0, 0);
        for free in (w.min..total / 10).rev().step_by(997) {
            let s = stall(total, free);
            assert!(
                s.0 >= last.0 && s.1 >= last.1,
                "{free}: {s:?} after {last:?}"
            );
            assert!(s.1 <= s.0, "full never more than some");
            last = s;
        }
    }

    #[test]
    fn the_totals_and_averages_follow_the_rates() {
        let s = NS_PER_SEC;
        let mut p = Psi::default();
        assert!(!p.set(0, (0, 0)));
        assert!(p.set(10 * s, (500, 100)));
        // 10 s at half the time and a tenth: 5 s and 1 s.
        let text = p.text(20 * s);
        assert!(
            text.starts_with("some avg10=50.00 avg60=8.33 avg300=1.66 total=5000000\n"),
            "{text}"
        );
        assert!(
            text.ends_with("full avg10=10.00 avg60=1.66 avg300=0.33 total=1000000\n"),
            "{text}"
        );
        assert!(p.set(20 * s, (0, 0)));
        assert!(p.text(40 * s).starts_with("some avg10=0.00 avg60=8.33 "));
        // Long after, the stretches before the longest average are gone and it reads 0.
        assert!(p.set(400 * s, (1, 0)));
        assert!(p.segments.len() <= 2, "{:?}", p.segments);
        assert!(p.text(400 * s).contains("avg300=0.00 total=5000000"));
        // A checkpoint holds it whole.
        let mut w = Writer::new();
        p.save(&mut w);
        let bytes = w.into_bytes();
        let back = Psi::load(&mut Reader::new(&bytes)).unwrap();
        assert_eq!(back, p);
    }

    #[test]
    fn a_trigger_fires_once_a_window_while_its_stall_is_met() {
        let t = Trigger {
            full: false,
            threshold: 70_000,
            window: 1_000_000,
        };
        assert!(!t.met((69, 1000)));
        assert!(t.met((70, 0)));
        assert_eq!(t.window_at(0), 1);
        assert_eq!(t.window_at(999_999_999), 1);
        assert_eq!(t.window_at(1_000_000_000), 2);
    }
}
