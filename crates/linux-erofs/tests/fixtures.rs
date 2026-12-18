//! The reader against images erofs-utils made (`fixtures/make.sh`): every node reached from the
//! root listed as fsck.erofs's extraction and dump.erofs list it (`fixtures/list.sh`), reads at
//! any offset, refused features, and damaged bytes, which must give an error in bounded reads
//! and never a panic.

use std::cell::Cell;
use std::collections::BTreeSet;

use sha2::{Digest, Sha256};
use wasmshim_linux_erofs::{Erofs, Error, Kind, Source};

/// An image in memory, counting the reads made of it.
struct Image {
    bytes: Vec<u8>,
    reads: Cell<u64>,
}

impl Source for Image {
    fn size(&self) -> u64 {
        self.bytes.len() as u64
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bool {
        self.reads.set(self.reads.get() + 1);
        let Ok(start) = usize::try_from(offset) else {
            return false;
        };
        let Some(end) = start.checked_add(buf.len()) else {
            return false;
        };
        match self.bytes.get(start..end) {
            Some(b) => {
                buf.copy_from_slice(b);
                true
            }
            None => false,
        }
    }
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn open(bytes: Vec<u8>) -> Result<Erofs<Image>, Error> {
    Erofs::open(Image {
        bytes,
        reads: Cell::new(0),
    })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A regular file's bytes, read in pieces of `piece`.
fn contents(fs: &Erofs<Image>, nid: u32, piece: usize) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; piece];
    loop {
        let n = fs.read_at(nid, out.len() as u64, &mut buf)?;
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(&buf[..n]);
    }
}

/// Every node reached from the root, a line each as `list.sh` writes them, sorted, with the
/// node's label (or `-`) last; each directory read once.
fn listing(fs: &Erofs<Image>) -> Result<Vec<String>, Error> {
    let mut out = Vec::new();
    let mut dirs = BTreeSet::new();
    let mut stack = vec![(b"/".to_vec(), fs.root())];
    while let Some((path, nid)) = stack.pop() {
        let i = fs.inode(nid)?;
        let (mut sum, mut target) = ("-".to_owned(), "-".to_owned());
        let ty = match i.kind {
            Kind::Directory => "d",
            Kind::Regular => "f",
            Kind::Symlink => "l",
            Kind::Fifo => "p",
            Kind::Socket => "s",
            Kind::CharDevice => "c",
            Kind::BlockDevice => "b",
            _ => "?",
        };
        match i.kind {
            Kind::Regular => sum = hex(&Sha256::digest(contents(fs, nid, 65536)?)),
            Kind::Symlink => target = String::from_utf8_lossy(&fs.read_link(nid)?).into_owned(),
            Kind::Directory if dirs.insert(nid) => {
                for e in fs.read_dir(nid)? {
                    let mut p = path.clone();
                    if p.len() > 1 {
                        p.push(b'/');
                    }
                    p.extend_from_slice(&e.name);
                    stack.push((p, e.nid));
                }
            }
            _ => {}
        }
        let label = match fs.xattrs(nid)?.as_slice() {
            [] => "-".to_owned(),
            [(n, v)] if n == b"security.selinux" => String::from_utf8_lossy(v).into_owned(),
            // Several: each `name=value`, the value in hex, joined by commas (no spaces, so the
            // label stays one field).
            other => other
                .iter()
                .map(|(n, v)| format!("{}={}", String::from_utf8_lossy(n), hex(v)))
                .collect::<Vec<_>>()
                .join(","),
        };
        out.push(format!(
            "{} {nid} {ty} {:o} {} {} {} {} {} {sum} {target} {label}",
            String::from_utf8_lossy(&path),
            i.mode & 0o7777,
            i.uid,
            i.gid,
            i.links,
            i.size,
            i.mtime.sec,
        ));
    }
    out.sort();
    Ok(out)
}

const FIXTURES: [&str; 5] = ["plain", "extended", "lz4", "lz4big", "lz4full"];

#[test]
fn every_node_reads_as_the_tools_list_it() {
    for name in FIXTURES {
        let fs = open(fixture(&format!("{name}.img"))).unwrap();
        let want = String::from_utf8(fixture(&format!("{name}.list"))).unwrap();
        let got = listing(&fs).unwrap();
        for (g, w) in got.iter().zip(want.lines()) {
            assert_eq!(g, w, "{name}");
        }
        assert_eq!(got.len(), want.lines().count(), "{name}");
    }
}

#[test]
fn reads_at_any_offset_agree_with_whole_reads() {
    for name in FIXTURES {
        let fs = open(fixture(&format!("{name}.img"))).unwrap();
        for path in ["/d/blob", "/d/mixed", "/d/e/noise", "/tail", "/a"] {
            let mut nid = fs.root();
            for part in path[1..].split('/') {
                nid = fs.lookup(nid, part.as_bytes()).unwrap();
            }
            let whole = contents(&fs, nid, 1 << 20).unwrap();
            for piece in [1, 7, 4095, 4097, 16385] {
                if piece == 1 && whole.len() > 5000 {
                    continue;
                }
                assert_eq!(contents(&fs, nid, piece).unwrap(), whole, "{name} {path}");
            }
            // Past the end: nothing.
            let mut b = [0u8; 8];
            assert_eq!(fs.read_at(nid, whole.len() as u64 + 3, &mut b), Ok(0));
        }
    }
}

#[test]
fn names_and_kinds_are_checked() {
    let fs = open(fixture("lz4.img")).unwrap();
    let root = fs.root();
    let d = fs.lookup(root, b"d").unwrap();
    let a = fs.lookup(root, b"a").unwrap();
    let fast = fs.lookup(root, b"fast").unwrap();
    assert_eq!(fs.lookup(root, b"nothing"), Err(Error::NotFound));
    assert_eq!(fs.lookup(a, b"x"), Err(Error::NotADirectory));
    assert_eq!(fs.read_link(a), Err(Error::NotASymlink));
    assert_eq!(fs.read_link(fast).unwrap(), b"short");
    assert_eq!(fs.read_at(d, 0, &mut [0; 4]), Err(Error::NotARegularFile));
    assert_eq!(
        fs.read_at(fast, 0, &mut [0; 4]),
        Err(Error::NotARegularFile)
    );
    let u = fs.usage();
    assert_eq!(u.block_size, 4096);
    assert_eq!(u.blocks * 4096, fixture("lz4.img").len() as u64);
}

/// The superblock's incompatible features at byte 1024 + 80.
fn with_incompat(mut bytes: Vec<u8>, bits: u32) -> Vec<u8> {
    let at = 1024 + 80;
    let old = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    bytes[at..at + 4].copy_from_slice(&(old | bits).to_le_bytes());
    bytes
}

#[test]
fn what_it_does_not_read_is_refused_in_words() {
    let Err(e) = open(fixture("ztail.img")) else {
        panic!("a tail-packed image opened");
    };
    assert_eq!(e, Error::Unsupported("tail-packed compressed data"));
    for (bit, words) in [
        (0x4, "chunk-based files"),
        (0x20, "fragments or deduplication"),
        (0x80, "48-bit layouts"),
        (0x1000, "an incompatible feature of a later format"),
    ] {
        let Err(e) = open(with_incompat(fixture("lz4.img"), bit)) else {
            panic!("{bit:#x} opened");
        };
        assert_eq!(e, Error::Unsupported(words));
    }
    // Another algorithm in the image's bitmap (`available_compr_algs`).
    let mut b = fixture("lz4big.img");
    b[1024 + 84] |= 2;
    assert!(matches!(open(b), Err(Error::Unsupported(_))));
    let mut b = fixture("plain.img");
    b[1024] ^= 1;
    assert!(matches!(open(b), Err(Error::Corrupt(_))));
    assert!(matches!(open(vec![0; 1100]), Err(Error::Corrupt(_))));
}

/// xorshift32: positions and values for the damage below.
fn next(x: &mut u32) -> u32 {
    *x ^= *x << 13;
    *x ^= *x >> 17;
    *x ^= *x << 5;
    *x
}

#[test]
fn damaged_images_give_errors_in_bounded_reads() {
    let mut x = 0x9e37_79b9;
    for name in FIXTURES {
        let good = fixture(&format!("{name}.img"));
        // The metadata: the superblock, the inodes, the directories and indexes before the
        // first data (most damage there is seen; damage to data is only different bytes).
        let meta = good.len().min(16384);
        for round in 0..400 {
            let mut b = good.clone();
            for _ in 0..1 + round % 4 {
                let at = 1024 + next(&mut x) as usize % (meta - 1024);
                b[at] = next(&mut x) as u8;
            }
            let Ok(fs) = open(b) else { continue };
            let _ = listing(&fs);
            let reads = fs.source().reads.get();
            assert!(reads < 2_000_000, "{name} round {round}: {reads} reads");
        }
        // Cut short anywhere.
        for len in [
            0,
            1024,
            1100,
            1152,
            4096,
            8192,
            good.len() / 2,
            good.len() - 1,
        ] {
            if let Ok(fs) = open(good[..len].to_vec()) {
                let _ = listing(&fs);
            }
        }
    }
}

/// The acceptance check on a real image: `EROFS_IMAGE` read in full against `EROFS_LIST`,
/// list.sh's listing of it (labels are not in it, and are not compared).
#[test]
#[ignore = "needs an image and its listing: EROFS_IMAGE and EROFS_LIST"]
fn an_image_reads_as_its_listing() {
    let image = std::fs::read(std::env::var("EROFS_IMAGE").unwrap()).unwrap();
    let want = std::fs::read_to_string(std::env::var("EROFS_LIST").unwrap()).unwrap();
    let fs = open(image).unwrap();
    let got: Vec<String> = listing(&fs)
        .unwrap()
        .into_iter()
        .map(|l| l.rsplit_once(' ').unwrap().0.to_owned())
        .collect();
    let mut want: Vec<&str> = want.lines().collect();
    want.sort();
    for (g, w) in got.iter().zip(&want) {
        assert_eq!(g, w);
    }
    assert_eq!(got.len(), want.len());
    println!("{} nodes read as listed", got.len());
}
