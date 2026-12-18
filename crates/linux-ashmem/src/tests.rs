//! The region's laws, against a model of a page's pin state, and examples of what `libcutils`
//! asks of it.

use super::uapi::*;
use super::*;

/// A caller of 4 KiB of memory at 0x1000, with or without `CAP_SYS_ADMIN`.
struct Mem {
    mem: Vec<u8>,
    admin: bool,
}

const BASE: u64 = 0x1000;

impl Mem {
    fn new() -> Self {
        Self {
            mem: vec![0; 4096],
            admin: false,
        }
    }
    fn at(&mut self, addr: u64, len: usize) -> Result<&mut [u8], Errno> {
        let s = addr.checked_sub(BASE).ok_or(Errno::EFAULT)? as usize;
        self.mem
            .get_mut(s..s.checked_add(len).ok_or(Errno::EFAULT)?)
            .ok_or(Errno::EFAULT)
    }
    fn pin_arg(&mut self, offset: u32, len: u32) -> u64 {
        let mut b = offset.to_le_bytes().to_vec();
        b.extend_from_slice(&len.to_le_bytes());
        self.at(BASE, 8).unwrap().copy_from_slice(&b);
        BASE
    }
}

impl Env for Mem {
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Errno> {
        buf.copy_from_slice(self.at(addr, buf.len())?);
        Ok(())
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Errno> {
        self.at(addr, data.len())?.copy_from_slice(data);
        Ok(())
    }
    fn capable_sys_admin(&mut self) -> bool {
        self.admin
    }
}

fn done(r: Result<Outcome, Errno>) -> Result<u64, Errno> {
    match r? {
        Outcome::Done(v) => Ok(v),
        o => panic!("{o:?}"),
    }
}

/// A region as `ashmem_create_region` makes one: named, sized, mapped.
fn made(name: &[u8], size: u64, m: &mut Mem) -> Region {
    let mut r = Region::new();
    m.at(BASE + 512, name.len() + 1)
        .unwrap()
        .copy_from_slice(&[name, &[0]].concat());
    assert_eq!(done(r.ioctl(SET_NAME, BASE + 512, m)), Ok(0));
    assert_eq!(done(r.ioctl(SET_SIZE, size, m)), Ok(0));
    assert_eq!(r.map(page_up(size).unwrap(), 3), Ok(true));
    r
}

#[test]
fn the_ioctl_numbers_are_the_headers() {
    assert_eq!(SET_NAME, 0x4100_7701);
    assert_eq!(GET_NAME, 0x8100_7702);
    assert_eq!(SET_SIZE, 0x4008_7703);
    assert_eq!(GET_SIZE, 0x7704);
    assert_eq!(SET_PROT_MASK, 0x4008_7705);
    assert_eq!(GET_PROT_MASK, 0x7706);
    assert_eq!(PIN, 0x4008_7707);
    assert_eq!(UNPIN, 0x4008_7708);
    assert_eq!(GET_PIN_STATUS, 0x7709);
    assert_eq!(PURGE_ALL_CACHES, 0x770a);
}

#[test]
fn a_region_is_named_sized_and_then_fixed() {
    let mut m = Mem::new();
    let mut r = Region::new();
    // Not named: the default name.
    assert_eq!(done(r.ioctl(GET_NAME, BASE + 1024, &mut m)), Ok(0));
    assert_eq!(m.at(BASE + 1024, 11).unwrap(), b"dev/ashmem\0");
    assert_eq!(r.map_name(), b"/dev/ashmem (deleted)");
    // No size: no mapping.
    assert_eq!(r.map(4096, 1), Err(Errno::EINVAL));
    let mut r = made(b"dalvik-heap", 5000, &mut m);
    assert_eq!(done(r.ioctl(GET_SIZE, 0, &mut m)), Ok(5000));
    assert_eq!(done(r.ioctl(GET_NAME, BASE + 1024, &mut m)), Ok(0));
    assert_eq!(m.at(BASE + 1024, 12).unwrap(), b"dalvik-heap\0");
    assert_eq!(r.map_name(), b"/dev/ashmem/dalvik-heap (deleted)");
    // Mapped: its name and size stay; a second mapping is not the first.
    assert_eq!(r.ioctl(SET_SIZE, 1, &mut m), Err(Errno::EINVAL));
    assert_eq!(r.ioctl(SET_NAME, BASE + 512, &mut m), Err(Errno::EINVAL));
    assert_eq!(r.map(8192, 1), Ok(false));
    // Longer than its pages.
    assert_eq!(r.map(8193, 1), Err(Errno::EINVAL));
}

#[test]
fn a_name_is_kept_to_255_bytes_and_read_up_to_its_end() {
    let mut m = Mem::new();
    let mut r = Region::new();
    m.at(BASE, 300).unwrap().fill(b'a');
    assert_eq!(done(r.ioctl(SET_NAME, BASE, &mut m)), Ok(0));
    assert_eq!(done(r.ioctl(GET_NAME, BASE + 1024, &mut m)), Ok(0));
    assert_eq!(m.at(BASE + 1024, 256).unwrap()[..255], [b'a'; 255]);
    assert_eq!(m.at(BASE + 1024 + 255, 1).unwrap(), [0]);
    // A name that runs off the caller's memory before its end.
    let end = BASE + 4096 - 3;
    m.at(end, 3).unwrap().fill(b'b');
    assert_eq!(r.ioctl(SET_NAME, end, &mut m), Err(Errno::EFAULT));
    // One that ends at the last byte is read.
    m.at(end, 3).unwrap().copy_from_slice(b"bb\0");
    assert_eq!(done(r.ioctl(SET_NAME, end, &mut m)), Ok(0));
    assert_eq!(r.map_name(), b"/dev/ashmem/bb (deleted)");
}

#[test]
fn the_mask_only_narrows_and_bounds_mappings() {
    let mut m = Mem::new();
    let mut r = Region::new();
    assert_eq!(done(r.ioctl(GET_PROT_MASK, 0, &mut m)), Ok(PROT_MASK));
    assert_eq!(done(r.ioctl(SET_PROT_MASK, 1, &mut m)), Ok(0));
    assert_eq!(r.ioctl(SET_PROT_MASK, 3, &mut m), Err(Errno::EINVAL));
    assert_eq!(r.ioctl(SET_PROT_MASK, 8, &mut m), Err(Errno::EINVAL));
    assert_eq!(done(r.ioctl(SET_SIZE, 4096, &mut m)), Ok(0));
    assert_eq!(r.map(4096, 3), Err(Errno::EPERM));
    assert_eq!(r.map(4096, 1), Ok(true));
    assert_eq!(done(r.ioctl(SET_PROT_MASK, 0, &mut m)), Ok(0));
    assert_eq!(r.map(4096, 0), Ok(false));
}

#[test]
fn pins_need_a_mapped_region_and_whole_pages_within_it() {
    let mut m = Mem::new();
    let mut r = Region::new();
    let a = m.pin_arg(0, 0);
    assert_eq!(r.ioctl(PIN, a, &mut m), Err(Errno::EINVAL));
    let mut r = made(b"r", 3 * 4096 + 1, &mut m);
    for (off, len) in [(1, 4096), (0, 1), (16384, 4096), (8192, 12288), (20480, 0)] {
        let a = m.pin_arg(off, len);
        assert_eq!(r.ioctl(UNPIN, a, &mut m), Err(Errno::EINVAL), "{off} {len}");
    }
    assert_eq!(r.ioctl(PIN, BASE + 4092, &mut m), Err(Errno::EFAULT));
    let a = m.pin_arg(4096, 0);
    assert_eq!(done(r.ioctl(UNPIN, a, &mut m)), Ok(0));
    let a = m.pin_arg(0, 4096);
    assert_eq!(done(r.ioctl(GET_PIN_STATUS, a, &mut m)), Ok(IS_PINNED));
    let a = m.pin_arg(12288, 4096);
    assert_eq!(done(r.ioctl(GET_PIN_STATUS, a, &mut m)), Ok(IS_UNPINNED));
}

#[test]
fn a_purge_needs_the_capability_and_is_what_a_pin_reports() {
    let mut m = Mem::new();
    let mut r = made(b"cache", 4 * 4096, &mut m);
    assert_eq!(r.ioctl(PURGE_ALL_CACHES, 0, &mut m), Err(Errno::EPERM));
    let a = m.pin_arg(4096, 8192);
    assert_eq!(done(r.ioctl(UNPIN, a, &mut m)), Ok(0));
    // Never reclaimed: pinned again, nothing was lost.
    assert_eq!(done(r.ioctl(PIN, a, &mut m)), Ok(NOT_PURGED));
    assert_eq!(done(r.ioctl(UNPIN, a, &mut m)), Ok(0));
    m.admin = true;
    assert_eq!(r.ioctl(PURGE_ALL_CACHES, 0, &mut m), Ok(Outcome::PurgeAll));
    assert_eq!(r.purge(), vec![(4096, 8192)]);
    // Purged once only.
    assert_eq!(r.purge(), vec![]);
    let a = m.pin_arg(8192, 4096);
    assert_eq!(done(r.ioctl(PIN, a, &mut m)), Ok(WAS_PURGED));
    let a = m.pin_arg(0, 4096);
    assert_eq!(done(r.ioctl(PIN, a, &mut m)), Ok(NOT_PURGED));
    let a = m.pin_arg(4096, 4096);
    assert_eq!(done(r.ioctl(PIN, a, &mut m)), Ok(WAS_PURGED));
    assert_eq!(r.purge(), vec![]);
}

#[test]
fn unknown_requests_are_not_a_terminals() {
    let mut m = Mem::new();
    assert_eq!(Region::new().ioctl(0x770b, 0, &mut m), Err(Errno::ENOTTY));
    assert_eq!(Region::new().ioctl(0x5401, 0, &mut m), Err(Errno::ENOTTY));
}

/// A small deterministic generator for the laws.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Law: after any pins, unpins and purges, `ASHMEM_GET_PIN_STATUS` and `ASHMEM_PIN` answer as a
/// model of each page's state (pinned; unpinned; unpinned and purged) says; the ranges stay
/// disjoint; and the region survives its bytes.
#[test]
fn pins_unpins_and_purges_agree_with_a_page_model() {
    const PAGES: u64 = 12;
    for seed in 1..400u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut m = Mem::new();
        m.admin = true;
        let mut r = made(b"law", PAGES * 4096, &mut m);
        // Per page: None pinned, Some(purged) unpinned.
        let mut model = [None::<bool>; PAGES as usize];
        for _ in 0..40 {
            let s = rng.below(PAGES);
            let e = s + 1 + rng.below(PAGES - s);
            let a = m.pin_arg((s * 4096) as u32, ((e - s) * 4096) as u32);
            let pages = &mut model[s as usize..e as usize];
            match rng.below(4) {
                0 => {
                    let any = pages.contains(&Some(true));
                    let want = if any { WAS_PURGED } else { NOT_PURGED };
                    assert_eq!(done(r.ioctl(PIN, a, &mut m)), Ok(want), "seed {seed}");
                    pages.fill(None);
                }
                1 => {
                    assert_eq!(done(r.ioctl(UNPIN, a, &mut m)), Ok(0));
                    // Unpinned pages a new range merges with take on any purge among them, as
                    // do the new pages (Linux merges overlapping ranges whole).
                    for p in pages.iter_mut() {
                        if p.is_none() {
                            *p = Some(false);
                        }
                    }
                    resync(&r, &mut model);
                }
                2 => {
                    let want = if pages.iter().any(|p| p.is_some()) {
                        IS_UNPINNED
                    } else {
                        IS_PINNED
                    };
                    assert_eq!(done(r.ioctl(GET_PIN_STATUS, a, &mut m)), Ok(want));
                }
                _ => {
                    let purged: u64 = r.purge().iter().map(|(_, l)| l / 4096).sum();
                    let fresh = model.iter().filter(|p| **p == Some(false)).count() as u64;
                    assert_eq!(purged, fresh, "seed {seed}");
                    for p in model.iter_mut().flatten() {
                        *p = true;
                    }
                }
            }
            // The ranges are disjoint, ascending and not empty, and cover the unpinned pages.
            let mut last = 0;
            let mut covered = [false; PAGES as usize];
            for (&s, u) in &r.unpinned {
                assert!(s >= last && s < u.end && u.end <= PAGES, "seed {seed}");
                last = u.end;
                covered[s as usize..u.end as usize].fill(true);
            }
            for (i, p) in model.iter().enumerate() {
                assert_eq!(p.is_some(), covered[i], "seed {seed} page {i}");
            }
            assert_eq!(Region::from_bytes(&r.to_bytes()), Ok(r.clone()));
        }
    }
}

/// A merge makes every page of the merged range purged if one was: the model follows the ranges
/// for that (the rest of the law checks it against the pages).
fn resync(r: &Region, model: &mut [Option<bool>]) {
    for (&s, u) in &r.unpinned {
        for p in &mut model[s as usize..u.end as usize] {
            *p = Some(u.purged);
        }
    }
}

/// Law: bytes that are not a region's are refused, and none panics.
#[test]
fn other_bytes_are_refused() {
    let mut m = Mem::new();
    let mut r = made(b"x", 8 * 4096, &mut m);
    let a = m.pin_arg(4096, 8192);
    done(r.ioctl(UNPIN, a, &mut m)).unwrap();
    let good = r.to_bytes();
    for n in 0..good.len() {
        assert_eq!(Region::from_bytes(&good[..n]), Err(Bad), "cut at {n}");
    }
    let mut longer = good.clone();
    longer.push(0);
    assert_eq!(Region::from_bytes(&longer), Err(Bad));
    let mut rng = Rng(7);
    for _ in 0..20_000 {
        let mut b = good.clone();
        let i = rng.below(b.len() as u64) as usize;
        b[i] = rng.next() as u8;
        if let Ok(back) = Region::from_bytes(&b) {
            // Accepted: canonical, so it is these bytes again.
            assert_eq!(back.to_bytes(), b);
        }
    }
}

#[test]
fn a_first_map_that_failed_leaves_the_region_unmapped() {
    let mut m = Mem::new();
    // `made` maps it first; the memory behind that map is taken to have failed.
    let mut r = made(b"cache", 8192, &mut m);
    r.map_failed();
    // Still its size to set, and the next map is the first.
    assert_eq!(done(r.ioctl(SET_SIZE, 4096, &mut m)), Ok(0));
    assert_eq!(r.map(4096, 1), Ok(true));
    assert_eq!(r.map(4096, 1), Ok(false));
}
