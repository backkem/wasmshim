//! The reader against images e2fsprogs made (`fixtures/make.sh`): every inode reached from the
//! root listed as e2fsprogs' `debugfs` lists it (`fixtures/list.sh`), refused features, and
//! damaged bytes, which must give an error in bounded reads and never a panic.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::fmt::Write as _;

use sha2::{Digest, Sha256};
use wasmshim_linux_ext4::{Error, Ext4, Kind, ROOT, Source};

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
        match self.bytes.get(start..start.saturating_add(buf.len())) {
            Some(b) if start.checked_add(buf.len()).is_some() => {
                buf.copy_from_slice(b);
                true
            }
            _ => false,
        }
    }
}

/// A fixture's image: `EXT4FIXT`, its size, then its non-zero 1 KiB blocks by index.
fn image(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/fixtures/{name}.blocks",
        env!("CARGO_MANIFEST_DIR")
    );
    let kept = std::fs::read(path).unwrap();
    assert_eq!(&kept[..8], b"EXT4FIXT");
    let size = u64::from_le_bytes(kept[8..16].try_into().unwrap()) as usize;
    let mut out = vec![0u8; size];
    for rec in kept[16..].as_chunks::<{ 4 + 1024 }>().0 {
        let at = u32::from_le_bytes(rec[..4].try_into().unwrap()) as usize * 1024;
        out[at..at + 1024].copy_from_slice(&rec[4..]);
    }
    out
}

fn open(bytes: Vec<u8>) -> Result<Ext4<Image>, Error> {
    Ext4::open(Image {
        bytes,
        reads: Cell::new(0),
    })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Every inode reached from the root, a line each as `list.sh` writes them, sorted; each
/// directory read once.
fn listing(fs: &Ext4<Image>) -> Result<Vec<String>, Error> {
    let mut out = Vec::new();
    let mut dirs = BTreeSet::new();
    let mut stack = vec![(b"/".to_vec(), ROOT)];
    while let Some((path, ino)) = stack.pop() {
        let i = fs.inode(ino)?;
        let (ty, mut sum, mut target, mut rdev) =
            ("", "-".to_owned(), "-".to_owned(), "-".to_owned());
        let ty = match i.kind {
            Kind::Directory => "d",
            Kind::Regular => "f",
            Kind::Symlink => "l",
            Kind::Fifo => "p",
            Kind::Socket => "s",
            Kind::CharDevice => "c",
            Kind::BlockDevice => "b",
            _ => ty,
        };
        match i.kind {
            Kind::Regular => {
                let mut h = Sha256::new();
                let mut buf = vec![0u8; 65536];
                let mut pos = 0;
                loop {
                    let n = fs.read_at(ino, pos, &mut buf)?;
                    if n == 0 {
                        break;
                    }
                    h.update(&buf[..n]);
                    pos += n as u64;
                }
                sum = hex(&h.finalize());
            }
            Kind::Symlink => target = String::from_utf8_lossy(&fs.read_link(ino)?).into_owned(),
            Kind::CharDevice | Kind::BlockDevice => rdev = format!("{}:{}", i.rdev.0, i.rdev.1),
            Kind::Directory if dirs.insert(ino) => {
                for e in fs.read_dir(ino)? {
                    let mut p = path.clone();
                    if p.len() > 1 {
                        p.push(b'/');
                    }
                    p.extend_from_slice(&e.name);
                    stack.push((p, e.ino));
                }
            }
            _ => {}
        }
        let mut xs = fs.xattrs(ino)?;
        xs.sort();
        let mut x = String::new();
        for (n, v) in &xs {
            if !x.is_empty() {
                x.push(',');
            }
            let _ = write!(x, "{}={}", String::from_utf8_lossy(n), hex(v));
        }
        out.push(format!(
            "{} {ino} {ty} {:o} {} {} {} {} {} {sum} {target} {rdev} {}",
            String::from_utf8_lossy(&path),
            i.mode & 0o7777,
            i.uid,
            i.gid,
            i.links,
            i.size,
            i.mtime.sec,
            if x.is_empty() { "-" } else { &x },
        ));
    }
    out.sort();
    Ok(out)
}

const FIXTURES: [&str; 3] = ["csum4k", "plain1k", "ext2"];

#[test]
fn every_inode_reads_as_debugfs_lists_it() {
    for name in FIXTURES {
        let fs = open(image(name)).unwrap();
        let want = std::fs::read_to_string(format!(
            "{}/tests/fixtures/{name}.list",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let want: Vec<&str> = want.lines().collect();
        let got = listing(&fs).unwrap();
        assert_eq!(got.len(), want.len(), "{name}: inodes listed");
        for (g, w) in got.iter().zip(&want) {
            assert_eq!(g, w, "{name}");
        }
    }
}

#[test]
fn lookups_links_and_reads_at_offsets() {
    let fs = open(image("plain1k")).unwrap();
    let many = fs.lookup(ROOT, b"many").unwrap();
    let a = fs.lookup(ROOT, b"a").unwrap();
    assert_eq!(
        fs.lookup(many, b"a-name-long-enough-to-fill-blocks-77"),
        Ok(a)
    );
    assert_eq!(fs.lookup(ROOT, b"nothing"), Err(Error::NotFound));
    assert_eq!(fs.lookup(a, b"x"), Err(Error::NotADirectory));
    assert_eq!(fs.read_link(a), Err(Error::NotASymlink));
    assert_eq!(
        fs.read_at(many, 0, &mut [0; 4]),
        Err(Error::NotARegularFile)
    );
    // The sparse file: a record at blocks 0, 2, ..., 14 and 300, zeros between.
    let sparse = fs.lookup(ROOT, b"sparse").unwrap();
    let mut buf = [0xffu8; 16];
    assert_eq!(fs.read_at(sparse, 300 * 1024, &mut buf), Ok(10));
    assert_eq!(&buf[..10], b"block 300\n");
    assert_eq!(fs.read_at(sparse, 1024 + 5, &mut buf), Ok(16));
    assert_eq!(buf, [0; 16]);
    // A read across a block's end, and one past the file's end.
    let blob = fs.lookup(fs.lookup(ROOT, b"d").unwrap(), b"blob").unwrap();
    let mut two = [0u8; 74];
    assert_eq!(fs.read_at(blob, 1024 - 37, &mut two), Ok(74));
    let text: String = (0..300)
        .map(|i| format!("line {i:04} of a file of a few blocks\n"))
        .collect();
    assert_eq!(&two[..], &text.as_bytes()[1024 - 37..1024 + 37]);
    assert_eq!(fs.read_at(blob, 10_800, &mut two), Ok(0));
    assert_eq!(fs.inode(0).err(), Some(Error::NotFound));
    assert_eq!(fs.inode(u32::MAX).err(), Some(Error::NotFound));
    let u = fs.usage();
    assert_eq!((u.block_size, u.blocks), (1024, 2048));
}

/// Sets bits of the superblock's incompatible features (byte 1024 + 0x60).
fn with_incompat(mut bytes: Vec<u8>, bits: u32) -> Vec<u8> {
    let at = 1024 + 0x60;
    let v = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) | bits;
    bytes[at..at + 4].copy_from_slice(&v.to_le_bytes());
    bytes
}

#[test]
fn incompatible_features_it_does_not_read_are_refused() {
    let base = image("csum4k");
    for (bit, why) in [
        (0x8000_0000, "an incompatible feature it does not know"),
        (0x4, "a journal that needs recovery"),
        (0x10, "meta_bg"),
        (0x400, "attribute values in inodes"),
        (0x8000, "data in inodes"),
        (0x1_0000, "encryption"),
        (0x2_0000, "case folding"),
    ] {
        assert_eq!(
            open(with_incompat(base.clone(), bit)).err(),
            Some(Error::Unsupported(why)),
            "{bit:#x}"
        );
    }
    // Read-only compatible features are taken (shared blocks, 0x4000, among them).
    let mut shared = base.clone();
    shared[1024 + 0x64] |= 0x40;
    shared[1024 + 0x65] |= 0x40;
    assert!(open(shared).is_ok());
    let mut short = base;
    short.truncate(1024 * 1024);
    assert_eq!(
        open(short).err(),
        Some(Error::Corrupt("more blocks than the image holds"))
    );
}

/// The non-zero 1 KiB blocks of an image: its metadata, and the few data blocks of the
/// fixtures' small files.
fn kept_blocks(bytes: &[u8]) -> Vec<usize> {
    (0..bytes.len() / 1024)
        .filter(|&i| bytes[i * 1024..(i + 1) * 1024].iter().any(|&b| b != 0))
        .collect()
}

/// Flips one to four bytes of the kept blocks, a few thousand times per fixture, and reads
/// everything: an error or a listing, never a panic, and each call within its bound of reads.
#[test]
fn damaged_images_give_errors_in_bounded_reads() {
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for name in FIXTURES {
        let clean = image(name);
        let blocks = kept_blocks(&clean);
        let image_blocks = clean.len() as u64 / 1024;
        let (mut listed, mut refused) = (0, 0);
        for _ in 0..3000 {
            let mut bytes = clean.clone();
            for _ in 0..1 + next() % 4 {
                let b = blocks[(next() % blocks.len() as u64) as usize];
                bytes[b * 1024 + (next() % 1024) as usize] ^= (1 + next() % 255) as u8;
            }
            let Ok(fs) = open(bytes) else {
                refused += 1;
                continue;
            };
            // Each call below reads each block of the image at most a few times over, and the
            // file reads one more per block of the buffer.
            let bound = 4 * image_blocks + 64 + 64;
            let checked = |fs: &Ext4<Image>| {
                let before = fs.source().reads.get();
                move |fs: &Ext4<Image>| {
                    let made = fs.source().reads.get() - before;
                    assert!(made <= bound, "{name}: {made} reads in one call");
                }
            };
            let mut dirs = BTreeSet::new();
            let mut stack = vec![ROOT];
            let mut ok = true;
            while let Some(ino) = stack.pop() {
                let done = checked(&fs);
                let r = fs.inode(ino);
                done(&fs);
                let Ok(i) = r else {
                    ok = false;
                    continue;
                };
                let done = checked(&fs);
                ok &= fs.xattrs(ino).is_ok();
                done(&fs);
                match i.kind {
                    Kind::Directory if dirs.insert(ino) => {
                        let done = checked(&fs);
                        let r = fs.read_dir(ino);
                        done(&fs);
                        match r {
                            Ok(es) => stack.extend(es.iter().map(|e| e.ino)),
                            Err(_) => ok = false,
                        }
                    }
                    Kind::Symlink => {
                        let done = checked(&fs);
                        ok &= fs.read_link(ino).is_ok_and(|t| t.len() < 4096);
                        done(&fs);
                    }
                    Kind::Regular => {
                        // A damaged size may be huge: read a little at its start and its end.
                        let mut buf = vec![0u8; 64 * 1024];
                        for at in [0, i.size.saturating_sub(4096)] {
                            let done = checked(&fs);
                            ok &= fs.read_at(ino, at, &mut buf).is_ok();
                            done(&fs);
                        }
                    }
                    _ => {}
                }
            }
            if ok {
                listed += 1;
            } else {
                refused += 1;
            }
        }
        eprintln!("{name}: {listed} read whole, {refused} refused somewhere");
        assert!(listed > 0 && refused > 0, "{name}");
    }
}

/// Where inode `ino` of group 0 lies in an image with 32-byte descriptors.
fn inode_at(bytes: &[u8], ino: usize) -> usize {
    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    let bs = 1024 << word(1024 + 0x18);
    let inode_size = u16::from_le_bytes([bytes[1024 + 0x58], bytes[1024 + 0x59]]) as usize;
    let descs = (word(1024 + 0x14) + 1) * bs;
    word(descs + 8) * bs + (ino - 1) * inode_size
}

/// A directory whose extents map many logical blocks onto one: refused when its size is beyond
/// the image's blocks, read in bounded reads when it is not.
#[test]
fn a_directory_of_one_block_repeated() {
    let mut bytes = image("plain1k");
    let fs = open(bytes.clone()).unwrap();
    let d = fs.lookup(ROOT, b"d").unwrap() as usize;
    let names = fs.read_dir(d as u32).unwrap();
    drop(fs);
    let at = inode_at(&bytes, d);
    let root = at + 0x28;
    // The directory's one extent: its block.
    let block = u32::from_le_bytes(bytes[root + 20..root + 24].try_into().unwrap());
    // A root of depth 1 with one index to a leaf in a free block, of 84 extents of one block
    // each, all at `block`.
    let leaf = 2000usize;
    let mut node = vec![0u8; 1024];
    node[..8].copy_from_slice(&[0x0a, 0xf3, 84, 0, 84, 0, 0, 0]);
    for i in 0..84 {
        let e = 12 + i * 12;
        node[e..e + 4].copy_from_slice(&(i as u32).to_le_bytes());
        node[e + 4..e + 6].copy_from_slice(&1u16.to_le_bytes());
        node[e + 8..e + 12].copy_from_slice(&block.to_le_bytes());
    }
    bytes[leaf * 1024..(leaf + 1) * 1024].copy_from_slice(&node);
    let mut index = [0u8; 60];
    index[..8].copy_from_slice(&[0x0a, 0xf3, 1, 0, 4, 0, 1, 0]);
    index[16..20].copy_from_slice(&(leaf as u32).to_le_bytes());
    bytes[root..root + 60].copy_from_slice(&index);
    let size =
        |bytes: &mut Vec<u8>, n: u32| bytes[at + 4..at + 8].copy_from_slice(&n.to_le_bytes());
    size(&mut bytes, 84 * 1024);
    let fs = open(bytes.clone()).unwrap();
    let before = fs.source().reads.get();
    let got = fs.read_dir(d as u32).unwrap();
    assert_eq!(got.len(), 84 * names.len());
    assert!(fs.source().reads.get() - before < 100);
    // 4 GiB less a block: more blocks than the image has.
    size(&mut bytes, u32::MAX - 1023);
    let fs = open(bytes).unwrap();
    assert_eq!(
        fs.read_dir(d as u32),
        Err(Error::Corrupt("a directory's size"))
    );
    assert_eq!(
        fs.lookup(d as u32, b"blob"),
        Err(Error::Corrupt("a directory's size"))
    );
}
