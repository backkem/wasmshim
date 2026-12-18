//! Inodes made to lie, appended to images erofs-utils made: what they state is past what the
//! format allows or what a 32-bit `usize` holds, and every read ends in bounded work with an
//! answer or an error, never a panic or a loop. The images are built in, so these run as wasm
//! too (`wasm32-wasip2`, where `usize` is 32 bits).

use std::cell::Cell;

use wasmshim_linux_erofs::{Erofs, Error, Source};

/// An image in memory, counting the reads made of it and their bytes.
struct Image {
    bytes: Vec<u8>,
    reads: Cell<u64>,
    read_bytes: Cell<u64>,
}

impl Source for Image {
    fn size(&self) -> u64 {
        self.bytes.len() as u64
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bool {
        self.reads.set(self.reads.get() + 1);
        self.read_bytes
            .set(self.read_bytes.get() + buf.len() as u64);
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

const PLAIN: &[u8] = include_bytes!("fixtures/plain.img");
const LZ4FULL: &[u8] = include_bytes!("fixtures/lz4full.img");

/// `bytes` with `inode` (and what follows it) appended at the next 32-byte boundary: the
/// image and the new inode's number.
fn with_inode(bytes: &[u8], inode: &[u8]) -> (Vec<u8>, u32) {
    let sb = 1024;
    let blkbits = bytes[sb + 12];
    let meta = u64::from(u32::from_le_bytes(
        bytes[sb + 40..sb + 44].try_into().unwrap(),
    )) << blkbits;
    let mut b = bytes.to_vec();
    b.resize(b.len().next_multiple_of(32), 0);
    let nid = u32::try_from((b.len() as u64 - meta) / 32).unwrap();
    b.extend_from_slice(inode);
    (b, nid)
}

/// An extended (64-byte) inode of `layout` and `mode`, its size and first block.
fn extended(layout: u16, mode: u16, size: u64, start: u32) -> Vec<u8> {
    let mut i = vec![0u8; 64];
    i[0..2].copy_from_slice(&(1 | layout << 1).to_le_bytes());
    i[4..6].copy_from_slice(&mode.to_le_bytes());
    i[8..16].copy_from_slice(&size.to_le_bytes());
    i[16..20].copy_from_slice(&start.to_le_bytes());
    i[44..48].copy_from_slice(&1u32.to_le_bytes());
    i
}

fn open(bytes: Vec<u8>) -> Erofs<Image> {
    Erofs::open(Image {
        bytes,
        reads: Cell::new(0),
        read_bytes: Cell::new(0),
    })
    .unwrap()
}

const REGULAR: u16 = 0o100_644;
const DIRECTORY: u16 = 0o040_755;
const FLAT_PLAIN: u16 = 0;
const COMPRESSED_FULL: u16 = 1;

#[test]
fn a_flat_file_past_four_gib_reads_where_usize_is_32_bits() {
    let (b, nid) = with_inode(PLAIN, &extended(FLAT_PLAIN, REGULAR, (1 << 32) + 4096, 0));
    let fs = open(b);
    let mut buf = vec![0u8; 4096];
    assert_eq!(fs.read_at(nid, 4096, &mut buf), Ok(4096));
    assert_eq!(buf, PLAIN[4096..8192]);
}

#[test]
fn a_size_whose_last_block_is_past_64_bits_is_damaged() {
    for size in [u64::MAX, u64::MAX - 100, u64::MAX - 4094] {
        let (b, nid) = with_inode(PLAIN, &extended(FLAT_PLAIN, REGULAR, size, 0));
        let fs = open(b);
        let mut buf = vec![0u8; 4096];
        assert!(
            matches!(fs.read_at(nid, 0, &mut buf), Err(Error::Corrupt(_))),
            "size {size:#x}"
        );
    }
}

#[test]
fn a_directory_is_read_a_block_at_a_time() {
    // A directory said to be 8 MiB, its first block not a directory's: refused after that
    // block, not after reading (and holding) all it states.
    let (mut b, nid) = with_inode(PLAIN, &extended(FLAT_PLAIN, DIRECTORY, 8 << 20, 0));
    b.resize(16 << 20, 0);
    let fs = open(b);
    let before = fs.source().read_bytes.get();
    assert!(matches!(fs.read_dir(nid), Err(Error::Corrupt(_))));
    let read = fs.source().read_bytes.get() - before;
    assert!(read <= 64 << 10, "{read} bytes read");
}

#[test]
fn an_index_walk_stops_at_the_largest_extent() {
    // A compressed file of a head cluster and 20,000 non-head clusters after it, each saying
    // the next head is one further: no extent may span them (at most 12 MiB, 3,073 clusters of
    // 4 KiB), so a read refuses within that span, from the head and from the far end.
    const N: u32 = 20_000;
    let mut inode = vec![0u8; 32];
    inode[0..2].copy_from_slice(&(COMPRESSED_FULL << 1).to_le_bytes());
    inode[4..6].copy_from_slice(&REGULAR.to_le_bytes());
    inode[6..8].copy_from_slice(&1u16.to_le_bytes());
    inode[8..12].copy_from_slice(&((N + 1) * 4096).to_le_bytes());
    // The map header and the eight bytes after it, then the full index: eight bytes each.
    inode.extend_from_slice(&[0u8; 16]);
    inode.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
    for _ in 0..N {
        inode.extend_from_slice(&[2, 0, 0, 0, 1, 0, 1, 0]);
    }
    let (b, nid) = with_inode(LZ4FULL, &inode);
    let fs = open(b);
    let mut buf = vec![0u8; 4096];
    for at in [0, u64::from(N) * 4096] {
        let before = fs.source().reads.get();
        let got = fs.read_at(nid, at, &mut buf);
        let reads = fs.source().reads.get() - before;
        assert!(matches!(got, Err(Error::Corrupt(_))), "at {at}: {got:?}");
        assert!(reads < 4_000, "at {at}: {reads} reads");
    }
}
