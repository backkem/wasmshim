//! Where a compressed file's bytes are: its logical clusters' indexes, full (eight bytes each)
//! or compact (packs of two or sixteen), and the extent each byte belongs to. The layout is
//! that of erofs-utils' format header (`include/erofs_fs.h`) and index reader (`lib/zmap.c`),
//! both offered under the MIT licence.

use crate::{Error, Inode, Source, u16_at, u32_at};

/// `Z_EROFS_LCLUSTER_TYPE_*`.
const PLAIN: u8 = 0;
const HEAD1: u8 = 1;
const NONHEAD: u8 = 2;
/// `Z_EROFS_LI_D0_CBLKCNT`: a first non-head cluster's `delta[0]` is the physical cluster's
/// block count.
const D0_CBLKCNT: u32 = 1 << 11;
/// `Z_EROFS_LI_PARTIAL_REF`.
const PARTIAL_REF: u16 = 1 << 15;

// `h_advise`.
const COMPACTED_2B: u16 = 0x1;
const EXTENTS: u16 = 0x1;
const BIG_PCLUSTER_1: u16 = 0x2;
const BIG_PCLUSTER_2: u16 = 0x4;
const INLINE_PCLUSTER: u16 = 0x8;
const INTERLACED_PCLUSTER: u16 = 0x10;
const FRAGMENT_PCLUSTER: u16 = 0x20;

/// The largest physical cluster and its decoded size (`Z_EROFS_PCLUSTER_MAX_SIZE`,
/// `Z_EROFS_PCLUSTER_MAX_DSIZE`).
pub(crate) const MAX_PLEN: u64 = 1 << 20;
pub(crate) const MAX_LLEN: u64 = 12 << 20;

/// The most logical clusters of `2^bits` bytes one extent can span: an index walk that goes
/// further, forward to the next head or back to its own, is damaged.
fn max_span(bits: u32) -> u64 {
    (MAX_LLEN >> bits) + 1
}

/// A compressed inode's map header, checked.
pub(crate) struct Header {
    /// Where the header is: the indexes follow it.
    at: u64,
    advise: u16,
    compact: bool,
}

/// One logical cluster's index.
#[derive(Default)]
struct Lcluster {
    kind: u8,
    clusterofs: u32,
    delta: [u32; 2],
    pblk: u32,
    /// A big physical cluster's block count, from the first non-head cluster.
    cblks: Option<u32>,
}

/// An extent: the logical bytes `[la, la + llen)` decode from the `plen` bytes at `pa`, plainly
/// stored or LZ4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Extent {
    pub(crate) la: u64,
    pub(crate) llen: u64,
    pub(crate) pa: u64,
    pub(crate) plen: u64,
    pub(crate) plain: bool,
}

/// The header of compressed inode `i`, checked; what it asks that this reader does not read is
/// refused in words.
pub(crate) fn header<S: Source>(fs: &crate::Erofs<S>, i: &Inode) -> Result<Header, Error> {
    let at = i.data_start().next_multiple_of(8);
    let h = fs.read(at, 8)?;
    let advise = u16_at(&h, 4).ok_or(Error::Io)?;
    let compact = i.layout == crate::layout::COMPRESSED_COMPACT;
    if h[7] >> 7 != 0 || advise & FRAGMENT_PCLUSTER != 0 {
        return Err(Error::Unsupported("fragments"));
    }
    if advise & INLINE_PCLUSTER != 0 {
        return Err(Error::Unsupported("tail-packed compressed data"));
    }
    if advise & INTERLACED_PCLUSTER != 0 {
        return Err(Error::Unsupported("interlaced physical clusters"));
    }
    if !compact && advise & EXTENTS != 0 {
        return Err(Error::Unsupported("extent records"));
    }
    if h[6] != 0 {
        return Err(Error::Unsupported("a compression algorithm other than lz4"));
    }
    if h[7] & 15 != 0 {
        return Err(Error::Unsupported("logical clusters larger than a block"));
    }
    if compact && (advise & BIG_PCLUSTER_1 == 0) != (advise & BIG_PCLUSTER_2 == 0) {
        return Err(Error::Corrupt("big physical clusters of one head only"));
    }
    Ok(Header {
        at,
        advise,
        compact,
    })
}

/// The extent that the byte at `ofs` (within the file) is in.
pub(crate) fn extent<S: Source>(
    fs: &crate::Erofs<S>,
    i: &Inode,
    h: &Header,
    ofs: u64,
) -> Result<Extent, Error> {
    let bits = u32::from(fs.blkbits);
    let total = i.size.div_ceil(1 << bits);
    let lcn = ofs >> bits;
    let m = load(fs, i, h, lcn, false)?;
    let (head, m) = match m.kind {
        PLAIN | HEAD1 if u64::from(m.clusterofs) <= ofs & ((1 << bits) - 1) => (lcn, m),
        PLAIN | HEAD1 => lookback(fs, i, h, lcn, 1)?,
        NONHEAD => lookback(fs, i, h, lcn, u64::from(m.delta[0]))?,
        _ => return Err(Error::Unsupported("a second compression head")),
    };
    let la = (head << bits) | u64::from(m.clusterofs);
    // How many blocks the physical cluster has: one, unless a big one says otherwise in its
    // first non-head cluster.
    let big = match m.kind {
        HEAD1 => h.advise & BIG_PCLUSTER_1 != 0,
        _ => h.advise & BIG_PCLUSTER_2 != 0,
    };
    let blocks = if !big || (head + 1) << bits >= i.size {
        1
    } else {
        let next = load(fs, i, h, head + 1, false)?;
        match next.kind {
            NONHEAD => match next.cblks {
                Some(n) if next.delta[0] == 1 => u64::from(n),
                _ => return Err(Error::Corrupt("a big physical cluster without its count")),
            },
            _ => 1,
        }
    };
    // Where the extent ends: at the next head cluster's start, or the file's end.
    let mut at = head;
    let mut steps = 0u64;
    let end = loop {
        if at << bits >= i.size {
            break i.size;
        }
        let n = load(fs, i, h, at, true)?;
        match n.kind {
            NONHEAD => at += u64::from(n.delta[1].max(1)),
            _ if at != head => break (at << bits) | u64::from(n.clusterofs),
            _ => at += 1,
        }
        steps += 1;
        if steps > total || at - head > max_span(bits) {
            return Err(Error::Corrupt("an extent with no end"));
        }
    };
    let llen = end
        .checked_sub(la)
        .ok_or(Error::Corrupt("an extent ending before it starts"))?;
    let plen = blocks << bits;
    if llen > MAX_LLEN || plen > MAX_PLEN {
        return Err(Error::Corrupt(
            "a physical cluster past the format's bounds",
        ));
    }
    let plain = m.kind == PLAIN;
    if plain && llen > plen {
        return Err(Error::Corrupt("plain data longer than its cluster"));
    }
    Ok(Extent {
        la,
        llen,
        pa: u64::from(m.pblk) << bits,
        plen,
        plain,
    })
}

/// Back from cluster `lcn` by `distance`, and on by each non-head cluster's own, to the head,
/// which is at most an extent's span back.
fn lookback<S: Source>(
    fs: &crate::Erofs<S>,
    i: &Inode,
    h: &Header,
    from: u64,
    mut distance: u64,
) -> Result<(u64, Lcluster), Error> {
    let mut lcn = from;
    loop {
        if distance == 0
            || distance > lcn
            || from - (lcn - distance) > max_span(u32::from(fs.blkbits))
        {
            break;
        }
        lcn -= distance;
        let m = load(fs, i, h, lcn, false)?;
        match m.kind {
            NONHEAD => distance = u64::from(m.delta[0]),
            PLAIN | HEAD1 => return Ok((lcn, m)),
            _ => return Err(Error::Unsupported("a second compression head")),
        }
    }
    Err(Error::Corrupt("a non-head cluster with no head"))
}

/// Logical cluster `lcn`'s index. `lookahead`: a compact non-head cluster's distance to the
/// next head is wanted too.
fn load<S: Source>(
    fs: &crate::Erofs<S>,
    i: &Inode,
    h: &Header,
    lcn: u64,
    lookahead: bool,
) -> Result<Lcluster, Error> {
    let bits = u32::from(fs.blkbits);
    let m = if h.compact {
        compact(fs, i, h, lcn, lookahead)?
    } else {
        full(fs, h, lcn)?
    };
    if m.kind > 3 || (m.kind != NONHEAD && m.clusterofs >= 1 << bits) {
        return Err(Error::Corrupt("a logical cluster's index"));
    }
    if m.cblks.is_some() && h.advise & (BIG_PCLUSTER_1 | BIG_PCLUSTER_2) == 0 {
        return Err(Error::Corrupt(
            "a block count without big physical clusters",
        ));
    }
    Ok(m)
}

/// A full index: eight bytes per cluster, after the header and eight more.
fn full<S: Source>(fs: &crate::Erofs<S>, h: &Header, lcn: u64) -> Result<Lcluster, Error> {
    let at = lcn
        .checked_mul(8)
        .and_then(|o| o.checked_add(h.at + 16))
        .ok_or(Error::Corrupt("an index past the image"))?;
    let d = fs.read(at, 8)?;
    let advise = u16_at(&d, 0).ok_or(Error::Io)?;
    let mut m = Lcluster {
        kind: (advise & 3) as u8,
        ..Lcluster::default()
    };
    if m.kind == NONHEAD {
        m.clusterofs = 1 << fs.blkbits;
        let d0 = u32::from(u16_at(&d, 4).ok_or(Error::Io)?);
        m.delta = [d0, u32::from(u16_at(&d, 6).ok_or(Error::Io)?)];
        if d0 & D0_CBLKCNT != 0 {
            m.cblks = Some(d0 & !D0_CBLKCNT);
            m.delta[0] = 1;
        }
    } else {
        if advise & PARTIAL_REF != 0 {
            return Err(Error::Unsupported("partly referenced clusters"));
        }
        m.clusterofs = u32::from(u16_at(&d, 2).ok_or(Error::Io)?);
        m.pblk = u32_at(&d, 4).ok_or(Error::Io)?;
    }
    Ok(m)
}

/// One entry of a compact pack: its low bits and its type, `bits` wide at bit `pos`.
fn entry(pack: &[u8], lobits: u32, pos: usize) -> Result<(u32, u8), Error> {
    let v = u32_at(pack, pos / 8).ok_or(Error::Corrupt("a compact index"))? >> (pos & 7);
    Ok((v & ((1 << lobits) - 1), ((v >> lobits) & 3) as u8))
}

/// A compact index: packs of two clusters in eight bytes (4B) or sixteen in thirty-two (2B),
/// each pack ending in the block address its first head has; 4B packs first, to bring the
/// 2B packs to a 32-byte boundary, and after them.
fn compact<S: Source>(
    fs: &crate::Erofs<S>,
    i: &Inode,
    h: &Header,
    lcn: u64,
    lookahead: bool,
) -> Result<Lcluster, Error> {
    let bits = u32::from(fs.blkbits);
    let total = i.size.div_ceil(1 << bits);
    if lcn >= total {
        return Err(Error::Corrupt("a logical cluster past the file"));
    }
    let ebase = h.at + 8;
    let initial = ((32 - ebase % 32) / 4) & 7;
    let two_b = if h.advise & COMPACTED_2B != 0 && initial < total {
        (total - initial) / 16 * 16
    } else {
        0
    };
    let (mut pos, mut n, mut shift) = (ebase, lcn, 2u32);
    if n >= initial {
        pos += initial * 4;
        n -= initial;
        if n < two_b {
            shift = 1;
        } else {
            pos += two_b * 2;
            n -= two_b;
        }
    }
    pos += n << shift;
    let (vcnt, encodebits): (u64, u32) = match shift {
        2 => (2, 16),
        _ if bits <= 12 => (16, 14),
        _ => return Err(Error::Unsupported("compact indexes of clusters past 4 KiB")),
    };
    let packsize = vcnt << shift;
    let start = pos - pos % packsize;
    let pack = fs.read(start, packsize as usize)?;
    let idx = ((pos - start) >> shift) as i64;
    let lobits = bits.max(12);
    let at = |k: i64| entry(&pack, lobits, (encodebits as i64 * k) as usize);
    let (lo, kind) = at(idx)?;
    let big = h.advise & BIG_PCLUSTER_1 != 0;
    let mut m = Lcluster {
        kind,
        ..Lcluster::default()
    };
    if kind == NONHEAD {
        m.clusterofs = 1 << bits;
        if lookahead {
            // Clusters to the next head: counted in the pack, and past its end by its last.
            let mut d1 = 0;
            let mut k = idx;
            let mut last = 0;
            while k < vcnt as i64 {
                let (lo, t) = at(k)?;
                last = lo;
                if t != NONHEAD {
                    break;
                }
                d1 += 1;
                k += 1;
            }
            if k == vcnt as i64 && last & D0_CBLKCNT == 0 {
                d1 += last.saturating_sub(1);
            }
            m.delta[1] = d1;
        }
        if lo & D0_CBLKCNT != 0 {
            m.cblks = Some(lo & !D0_CBLKCNT);
            m.delta[0] = 1;
        } else if idx + 1 != vcnt as i64 {
            m.delta[0] = lo;
        } else {
            // The pack's last cluster keeps its distance to the next head: its distance back is
            // the one before it's, plus one.
            let (prev, t) = at(idx - 1)?;
            let prev = match t {
                NONHEAD if prev & D0_CBLKCNT != 0 => 1,
                NONHEAD => prev,
                _ => 0,
            };
            m.delta[0] = prev + 1;
        }
        return Ok(m);
    }
    m.clusterofs = lo;
    // The head's block: the pack's base address plus the blocks the heads before it use.
    let mut nblk: u32 = 0;
    let mut k = idx;
    if !big {
        nblk = 1;
        while k > 0 {
            k -= 1;
            let (lo, t) = at(k)?;
            if t == NONHEAD {
                k -= i64::from(lo);
            }
            if k >= 0 {
                nblk += 1;
            }
        }
    } else {
        while k > 0 {
            k -= 1;
            let (lo, t) = at(k)?;
            if t == NONHEAD {
                if lo & D0_CBLKCNT != 0 {
                    k -= 1;
                    nblk = nblk.saturating_add(lo & !D0_CBLKCNT);
                    continue;
                }
                if lo <= 1 {
                    return Err(Error::Corrupt("a big physical cluster's distance of one"));
                }
                k -= i64::from(lo) - 2;
                continue;
            }
            nblk += 1;
        }
    }
    let base = u32_at(&pack, packsize as usize - 4).ok_or(Error::Io)?;
    m.pblk = base
        .checked_add(nblk)
        .ok_or(Error::Corrupt("a block address past the format's"))?;
    Ok(m)
}
