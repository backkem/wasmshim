//! What a process's memory reads as in `/proc/<pid>/status`, `statm`, `smaps` and
//! `smaps_rollup`: each mapping's resident pages by kind (anonymous, a file's, shared memory),
//! and for `smaps` how many address spaces share each page. The formats are Linux 6.12's, as a
//! reference arm64 machine printed them.
//!
//! A page is resident when it holds bytes ([`resident`]): an anonymous page once written, a
//! file's page once read or written, and every page of a shared mapping (gk: Linux counts the
//! pages of a shared mapping a process touched; the page tables here do not say which were).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use wasmshim_cpu::{PAGE_SIZE, PageView, Perms};

use crate::kernel::Kernel;
use crate::mm::{AddressSpace, VmaKind};

/// Linux's fixed point for a proportional share (`PSS_SHIFT`, gk).
const PSS_SHIFT: u32 = 12;

/// What a mapping's pages are, for the `Rss*` and `Pss_*` lines.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Anon,
    File,
    Shmem,
}

/// The class of a mapping of `kind`. A shared mapping is shared memory unless it maps a file
/// with a name of its own (a memfd, a SysV segment, `/dev/zero` and an anonymous shared mapping
/// are shared memory, as Linux keeps them in shmem; gk: a tmpfs file mapped shared is too).
fn class(kind: &VmaKind) -> Class {
    match kind {
        VmaKind::Anon
        | VmaKind::AnonNamed { .. }
        | VmaKind::UserFault { .. }
        | VmaKind::Heap
        | VmaKind::Stack => Class::Anon,
        VmaKind::File { .. } | VmaKind::Vdso => Class::File,
        VmaKind::Shared { name, .. } => {
            let shmem = name.is_empty()
                || [
                    &b"/memfd:"[..],
                    b"/SYSV",
                    b"/dev/zero",
                    b"/dev/ashmem",
                    b"[anon_shmem",
                ]
                .iter()
                .any(|p| name.starts_with(p));
            if shmem { Class::Shmem } else { Class::File }
        }
    }
}

/// One mapping's (or the whole space's) pages, in pages but for `pss`.
#[derive(Clone, Copy, Default)]
pub(crate) struct Usage {
    pub rss: u64,
    /// Bytes shifted left by [`PSS_SHIFT`]: each page's size divided among its sharers.
    pss: u64,
    pss_dirty: u64,
    pss_anon: u64,
    pss_file: u64,
    pss_shmem: u64,
    shared_clean: u64,
    shared_dirty: u64,
    private_clean: u64,
    private_dirty: u64,
    pub anon: u64,
    pub file: u64,
    pub shmem: u64,
}

impl Usage {
    /// `pages` pages of `class`, each mapped by `sharers` address spaces (1 alone).
    fn add(&mut self, class: Class, pages: u64, sharers: u64) {
        let dirty = class != Class::File;
        let share = pages * ((PAGE_SIZE << PSS_SHIFT) / sharers.max(1));
        self.rss += pages;
        self.pss += share;
        match class {
            Class::Anon => {
                self.anon += pages;
                self.pss_anon += share;
            }
            Class::File => {
                self.file += pages;
                self.pss_file += share;
            }
            Class::Shmem => {
                self.shmem += pages;
                self.pss_shmem += share;
            }
        }
        if dirty {
            self.pss_dirty += share;
        }
        match (sharers > 1, dirty) {
            (true, true) => self.shared_dirty += pages,
            (true, false) => self.shared_clean += pages,
            (false, true) => self.private_dirty += pages,
            (false, false) => self.private_clean += pages,
        }
    }

    fn sum(&mut self, o: &Usage) {
        self.rss += o.rss;
        self.pss += o.pss;
        self.pss_dirty += o.pss_dirty;
        self.pss_anon += o.pss_anon;
        self.pss_file += o.pss_file;
        self.pss_shmem += o.pss_shmem;
        self.shared_clean += o.shared_clean;
        self.shared_dirty += o.shared_dirty;
        self.private_clean += o.private_clean;
        self.private_dirty += o.private_dirty;
        self.anon += o.anon;
        self.file += o.file;
        self.shmem += o.shmem;
    }
}

/// How many address spaces map each page: a page with bytes of its own by its frame, a page
/// of a memory object by the object and its index.
#[derive(Default)]
pub(crate) struct Sharers {
    frames: BTreeMap<u64, u64>,
    objects: BTreeMap<(u64, u64), u64>,
}

impl Sharers {
    fn of(&self, page: Page) -> u64 {
        match page {
            Page::Frame(f) => self.frames.get(&f).copied().unwrap_or(1),
            Page::Object(o, i) => self.objects.get(&(o, i)).copied().unwrap_or(1),
        }
    }
}

/// A resident page, as [`resident`] names it.
#[derive(Clone, Copy)]
enum Page {
    Frame(u64),
    Object(u64, u64),
}

/// Calls `f(vma index, page)` for every resident page of `mm` (one listing of the space).
fn resident(mm: &AddressSpace, f: &mut dyn FnMut(usize, Page)) {
    let vmas: Vec<_> = mm.vmas().collect();
    let at = |addr: u64| vmas.partition_point(|v| v.end <= addr);
    let _ = mm.mem.for_each_mapped(&mut |addr, n, _, view| {
        let i = at(addr);
        let Some(v) = vmas.get(i).filter(|v| v.start <= addr) else {
            return;
        };
        match view {
            PageView::Data(_, frame) => f(i, Page::Frame(frame)),
            PageView::Shared(index) => {
                let obj = match &v.kind {
                    VmaKind::Shared { obj, .. } => obj.id,
                    _ => 0,
                };
                for k in 0..n {
                    f(i, Page::Object(obj, index + k));
                }
            }
            PageView::Zero | PageView::Source(..) => {}
        }
    });
}

/// Each mapping's usage in `mm`, in the order of its mappings, every page alone (`sharers`
/// `None`) or shared as `sharers` counts.
pub(crate) fn usage(mm: &AddressSpace, sharers: Option<&Sharers>) -> Vec<Usage> {
    let classes: Vec<Class> = mm.vmas().map(|v| class(&v.kind)).collect();
    let mut out = vec![Usage::default(); classes.len()];
    resident(mm, &mut |i, page| {
        let n = sharers.map_or(1, |s| s.of(page));
        out[i].add(classes[i], 1, n);
    });
    out
}

/// The whole space's usage, every page alone.
pub(crate) fn total(mm: &AddressSpace) -> Usage {
    let mut t = Usage::default();
    for u in usage(mm, None) {
        t.sum(&u);
    }
    t
}

/// The figures of `status`'s and `statm`'s that are sizes of mappings, in kB.
pub(crate) struct Sizes {
    pub size: u64,
    pub data: u64,
    pub stack: u64,
    pub exe: u64,
    pub lib: u64,
    pub pte: u64,
}

/// [`Sizes`] of `mm`, whose program is `exe`. `VmData` counts private writable mappings but
/// the stack, `VmExe` the program's executable mappings and `VmLib` every other one not
/// writable (gk: Linux takes `VmExe` from the program's text segment's bounds). `VmPTE` is
/// what page tables for the resident pages take: one table of 4 kB per 2 MiB, 1 GiB and
/// 512 GiB that holds one, and the root, as Linux makes tables where pages are touched (gk: it
/// keeps them after the pages go), so a reservation never touched costs none.
pub(crate) fn sizes(mm: &AddressSpace, exe: &[u8]) -> Sizes {
    let mut s = Sizes {
        size: 0,
        data: 0,
        stack: 0,
        exe: 0,
        lib: 0,
        pte: 0,
    };
    let mut tables = [Vec::new(), Vec::new(), Vec::new()];
    for v in mm.vmas() {
        let kb = (v.end - v.start) / 1024;
        s.size += kb;
        let shared = matches!(v.kind, VmaKind::Shared { .. });
        if matches!(v.kind, VmaKind::Stack) {
            s.stack += kb;
        } else if v.perms.contains(Perms::W) && !shared {
            s.data += kb;
        }
        if v.perms.contains(Perms::X) && !v.perms.contains(Perms::W) {
            match &v.kind {
                VmaKind::File { path, .. } if path == exe => s.exe += kb,
                VmaKind::Stack => {}
                _ => s.lib += kb,
            }
        }
    }
    let _ = mm.mem.for_each_mapped(&mut |addr, n, _, view| {
        if matches!(view, PageView::Zero | PageView::Source(..)) {
            return;
        }
        let last = addr + (n.max(1) - 1) * wasmshim_cpu::PAGE_SIZE;
        for (level, shift) in [21u32, 30, 39].into_iter().enumerate() {
            for block in (addr >> shift)..=(last >> shift) {
                tables[level].push(block);
            }
        }
    });
    let mut pte = 4;
    for t in &mut tables {
        t.sort_unstable();
        t.dedup();
        pte += 4 * t.len() as u64;
    }
    s.pte = pte;
    s
}

/// `smaps`' `VmFlags` of a mapping: Linux's two-letter names in its order (gk: the flags a
/// mapping of each kind carries, as the reference printed them).
fn vm_flags(kind: &VmaKind, perms: Perms) -> String {
    let shared = matches!(kind, VmaKind::Shared { .. });
    let may_write = match kind {
        VmaKind::Shared { may_write, .. } => *may_write,
        _ => true,
    };
    let mut f = String::new();
    for (on, name) in [
        (perms.contains(Perms::R), "rd"),
        (perms.contains(Perms::W), "wr"),
        (perms.contains(Perms::X), "ex"),
        (shared, "sh"),
        (true, "mr"),
        (may_write, "mw"),
        (true, "me"),
        (shared, "ms"),
        (matches!(kind, VmaKind::Stack), "gd"),
        (!shared && perms.contains(Perms::W), "ac"),
    ] {
        if on {
            f.push_str(name);
            f.push(' ');
        }
    }
    f
}

/// `smaps`' `THPeligible`: 1 for an anonymous private mapping that holds a whole aligned
/// 2 MiB block, as the reference's was (gk: Linux asks its transparent huge page settings).
fn thp_eligible(kind: &VmaKind, start: u64, end: u64) -> u8 {
    const HUGE: u64 = 2 << 20;
    let anon = matches!(
        kind,
        VmaKind::Anon | VmaKind::AnonNamed { .. } | VmaKind::Heap
    );
    let first = start.div_ceil(HUGE) * HUGE;
    u8::from(anon && first.checked_add(HUGE).is_some_and(|e| e <= end))
}

/// The lines `smaps` and `smaps_rollup` share, from `Rss` (`rollup`: with `Pss_Anon`,
/// `Pss_File` and `Pss_Shmem`) to `Locked`, each `name` padded to 16 and its kB to 8.
fn usage_lines(out: &mut String, u: &Usage, rollup: bool) {
    let kb = |pages: u64| pages * PAGE_SIZE / 1024;
    let pss = |x: u64| (x >> PSS_SHIFT) / 1024;
    let mut line = |name: &str, v: u64| {
        let _ = writeln!(out, "{:<16}{v:>8} kB", format!("{name}:"));
    };
    line("Rss", kb(u.rss));
    line("Pss", pss(u.pss));
    line("Pss_Dirty", pss(u.pss_dirty));
    if rollup {
        line("Pss_Anon", pss(u.pss_anon));
        line("Pss_File", pss(u.pss_file));
        line("Pss_Shmem", pss(u.pss_shmem));
    }
    line("Shared_Clean", kb(u.shared_clean));
    line("Shared_Dirty", kb(u.shared_dirty));
    line("Private_Clean", kb(u.private_clean));
    line("Private_Dirty", kb(u.private_dirty));
    // gk: Linux reads the pages' accessed bits; here every resident page was.
    line("Referenced", kb(u.rss));
    line("Anonymous", kb(u.anon));
    for name in [
        "KSM",
        "LazyFree",
        "AnonHugePages",
        "ShmemPmdMapped",
        "FilePmdMapped",
        "Shared_Hugetlb",
        "Private_Hugetlb",
        "Swap",
        "SwapPss",
        "Locked",
    ] {
        line(name, 0);
    }
}

impl Kernel {
    /// How many address spaces of the machine map each page, every space listed once.
    pub(crate) fn sharers(&self) -> Sharers {
        let mut s = Sharers::default();
        let mut seen = Vec::new();
        for p in self.procs.values() {
            let id = p.mm.borrow().id;
            if seen.contains(&id) {
                continue;
            }
            seen.push(id);
            resident(&p.mm.borrow(), &mut |_, page| match page {
                Page::Frame(f) => *s.frames.entry(f).or_insert(0) += 1,
                Page::Object(o, i) => *s.objects.entry((o, i)).or_insert(0) += 1,
            });
        }
        s
    }

    /// `/proc/<pid>/smaps` of `mm` (`rollup`: `smaps_rollup`), each mapping's header the line
    /// `maps` gives it.
    pub(crate) fn smaps(&self, mm: &AddressSpace, rollup: bool) -> String {
        let sharers = self.sharers();
        let usage = usage(mm, Some(&sharers));
        let mut out = String::new();
        if rollup {
            let first = mm.vmas().next().map_or(0, |v| v.start);
            let last = mm.vmas().last().map_or(0, |v| v.end);
            let mut head = format!("{first:08x}-{last:08x} ---p 00000000 00:00 0");
            while head.len() < 73 {
                head.push(' ');
            }
            let _ = writeln!(out, "{head}[rollup]");
            let mut t = Usage::default();
            for u in &usage {
                t.sum(u);
            }
            usage_lines(&mut out, &t, true);
            return out;
        }
        for (v, u) in mm.vmas().zip(&usage) {
            out.push_str(&crate::procfs::maps_line(v));
            let kb = (v.end - v.start) / 1024;
            let _ = writeln!(out, "{:<16}{kb:>8} kB", "Size:");
            let _ = writeln!(out, "{:<16}{:>8} kB", "KernelPageSize:", 4);
            let _ = writeln!(out, "{:<16}{:>8} kB", "MMUPageSize:", 4);
            usage_lines(&mut out, u, false);
            let _ = writeln!(
                out,
                "{:<16}{:>8}",
                "THPeligible:",
                thp_eligible(&v.kind, v.start, v.end)
            );
            let _ = writeln!(out, "VmFlags: {}", vm_flags(&v.kind, v.perms));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use wasmshim_cpu::Perms;

    use crate::checkpoint::tests::{machine, restored, saved};
    use crate::kernel::Kernel;
    use crate::mm::VmaKind;
    use crate::procfs::ProcNode;

    fn text(k: &Kernel, name: &str) -> String {
        match k.proc_pid(1, None, &[name]) {
            Ok(ProcNode::File(b)) => String::from_utf8(b).unwrap(),
            _ => panic!("/proc/1/{name}"),
        }
    }

    /// The kB of line `key` (`Name:` and padding, then the figure).
    fn kb(text: &str, key: &str) -> u64 {
        let line = text.lines().find(|l| l.starts_with(key)).unwrap();
        line[key.len()..]
            .trim()
            .trim_end_matches(" kB")
            .parse()
            .unwrap()
    }

    /// A restored process reads a resident size below its size, which grows by the pages it
    /// writes: in `status`, `statm`, its new mapping's `smaps` entry and `smaps_rollup`, each in
    /// Linux 6.12's form.
    #[test]
    fn a_restored_process_counts_the_pages_it_writes() {
        let mut k = machine();
        let mut d = restored(&saved(&mut k)).unwrap();
        let before = text(&d, "status");
        assert_eq!(
            text(&k, "status"),
            before,
            "the same figures after a restore"
        );
        let (size, rss) = (kb(&before, "VmSize:"), kb(&before, "VmRSS:"));
        assert!(rss < size, "{before}");
        assert!(
            before.contains(&format!("VmHWM:\t{rss:>8} kB\n")),
            "{before}"
        );
        {
            let p = d.procs.get_mut(&1).unwrap();
            let mut mm = p.mm.borrow_mut();
            mm.map(0x10_0000, 0x20_0000, Perms::RW, VmaKind::Anon)
                .unwrap();
            for page in 0..3u64 {
                mm.mem.write_u8(0x10_0000 + page * 4096, 1).unwrap();
            }
        }
        let after = text(&d, "status");
        assert_eq!(kb(&after, "VmSize:"), size + 1024);
        assert_eq!(kb(&after, "VmRSS:"), rss + 12);
        assert_eq!(kb(&after, "RssAnon:"), kb(&before, "RssAnon:") + 12);
        let statm: Vec<u64> = text(&d, "statm")
            .split_whitespace()
            .map(|n| n.parse().unwrap())
            .collect();
        assert_eq!((statm[0], statm[1]), ((size + 1024) / 4, (rss + 12) / 4));
        let smaps = text(&d, "smaps");
        let entry: String = smaps
            .split_inclusive('\n')
            .skip_while(|l| !l.starts_with("00100000-00200000 "))
            .take(25)
            .collect();
        assert!(entry.starts_with("00100000-00200000 rw-p 00000000 00:00 0\nSize:               1024 kB\nKernelPageSize:        4 kB\nMMUPageSize:           4 kB\nRss:                  12 kB\nPss:                  12 kB\nPss_Dirty:            12 kB\nShared_Clean:          0 kB\nShared_Dirty:          0 kB\nPrivate_Clean:         0 kB\nPrivate_Dirty:        12 kB\nReferenced:           12 kB\nAnonymous:            12 kB\n"), "{entry}");
        assert!(entry.ends_with("Locked:                0 kB\nTHPeligible:           0\nVmFlags: rd wr mr mw me ac \n"), "{entry}");
        let rollup = text(&d, "smaps_rollup");
        assert!(rollup.contains("[rollup]\nRss:  "), "{rollup}");
        assert_eq!(kb(&rollup, "Rss:"), rss + 12);
        assert_eq!(kb(&rollup, "Anonymous:"), kb(&after, "RssAnon:"));
    }

    /// A reservation of 4 GiB and 64 MiB made accessible in part, as a WebAssembly runtime's
    /// linear memory is, takes no page tables in `VmPTE` until a page of it is written: then one
    /// table for its 2 MiB and one for its 1 GiB (Linux makes them where pages are touched).
    #[test]
    fn an_untouched_reservation_takes_no_page_tables() {
        let mut k = machine();
        let pte = |k: &Kernel| kb(&text(k, "status"), "VmPTE:");
        let before = pte(&k);
        let at = 0x10_0000_0000u64;
        {
            let p = k.procs.get_mut(&1).unwrap();
            let mut mm = p.mm.borrow_mut();
            mm.map(at, at + (4 << 30) + (64 << 20), Perms::NONE, VmaKind::Anon)
                .unwrap();
            mm.protect(at + (32 << 20), at + (33 << 20), Perms::RW)
                .unwrap();
        }
        assert_eq!(pte(&k), before, "nothing touched");
        {
            let p = k.procs.get_mut(&1).unwrap();
            p.mm.borrow_mut().mem.write_u8(at + (32 << 20), 1).unwrap();
        }
        assert_eq!(pte(&k), before + 8, "one page written");
    }

    /// After a fork, a page written before it is the two processes': each reads it as shared,
    /// with half of it as its proportional share.
    #[test]
    fn a_page_two_spaces_hold_is_shared_and_halved() {
        let mut k = machine();
        let (child, page) = {
            let p = k.procs.get_mut(&1).unwrap();
            let mut mm = p.mm.borrow_mut();
            mm.map(0x10_0000, 0x10_1000, Perms::RW, VmaKind::Anon)
                .unwrap();
            mm.mem.write_u8(0x10_0000, 1).unwrap();
            (mm.duplicate(99), 0x10_0000u64)
        };
        let own = super::usage(&k.procs[&1].mm.borrow(), Some(&k.sharers()));
        let alone = own.iter().map(|u| u.rss).sum::<u64>();
        assert!(alone > 0);
        // The copy's space beside the first process's, as a fork leaves them.
        let copy = std::rc::Rc::new(std::cell::RefCell::new(child));
        let fds = k.procs[&1].fds.clone();
        let mut p2 = crate::checkpoint::tests::process(&mut k, 1, fds);
        p2.mm = copy;
        let pid = k.alloc_pid();
        k.procs.insert(pid, p2);
        let entry = |k: &Kernel| -> String {
            text(k, "smaps")
                .split_inclusive('\n')
                .skip_while(|l| !l.starts_with(&format!("{page:08x}-")))
                .take(11)
                .collect()
        };
        let e = entry(&k);
        assert!(
            e.contains("\nRss:                   4 kB\nPss:                   2 kB\n"),
            "{e}"
        );
        assert!(e.contains("\nShared_Dirty:          4 kB\nPrivate_Clean:         0 kB\nPrivate_Dirty:         0 kB\n"), "{e}");
    }
}
