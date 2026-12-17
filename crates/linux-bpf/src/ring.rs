//! A ring buffer's memory, as user space maps and polls it (`Documentation/bpf/ringbuf.rst`).
//!
//! The memory is the personality's: one object of [`ring_bytes`] bytes for each ring buffer, a
//! page holding the consumer position, a page holding the producer position, then the data.
//! Here are the rules of a mapping of it (which offsets and lengths, which may be writable) and
//! what `poll` reports for the two positions. The positions are words user space may write at
//! any time, to anything (the consumer's directly, both through a checkpoint's bytes): they are
//! read as untrusted, with wrapping arithmetic, and nothing loops on them or takes a length from
//! them.

use alloc::vec::Vec;

use wasmshim_linux_abi::Errno;

use crate::PAGE;

/// Where the consumer position is, in the memory: the first word of the first page.
pub const CONSUMER_POS: u64 = 0;
/// Where the producer position is: the first word of the second page.
pub const PRODUCER_POS: u64 = PAGE;
/// Where the data starts: the third page.
pub(crate) const DATA: u64 = 2 * PAGE;

/// The bytes of a ring buffer's memory for `size` bytes of data: the consumer's page, the
/// producer's page and the data once.
pub(crate) fn ring_bytes(size: u32) -> u64 {
    DATA + u64::from(size)
}

/// One piece of a mapping of a ring buffer: `len` bytes from `at` in the mapping are the memory
/// from byte `from`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingPiece {
    /// Bytes from the mapping's start.
    pub at: u64,
    /// Its length, whole pages.
    pub len: u64,
    /// Where it starts in the memory.
    pub from: u64,
}

/// A mapping of a ring buffer as it is to be made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingMapping {
    /// The memory's size ([`Bpf::ring_bytes`](crate::Bpf::ring_bytes)): what the personality holds for the ring.
    pub bytes: u64,
    /// The pieces, in order, covering the mapping.
    pub pieces: Vec<RingPiece>,
    /// Whether `mprotect` may make the mapping writable (Linux's `VM_MAYWRITE`): only a writable
    /// mapping keeps it.
    pub may_write: bool,
}

/// A mapping of `len` bytes from file offset `off` of a ring buffer of `size` bytes of data,
/// `writable` if asked with `PROT_WRITE`, `shared` unless `MAP_PRIVATE`, through a descriptor
/// opened for writing if `described_writable`. `off` and `len` are whole pages (the
/// personality's `mmap` checked them, and refused a writable mapping through a descriptor not
/// opened for writing, as `mmap` does for any file).
///
/// The file is laid out as Linux's (as Linux 6.12 answers):
/// the consumer's page at 0, the producer's page at one page, the data at two, and the data
/// again right after it, so a record that wraps reads as one run of bytes. A writable mapping
/// is the consumer's page alone (`EPERM` otherwise), a read-only one may never be made writable,
/// a mapping past the second copy of the data is `EINVAL`, and so is any mapping through a
/// descriptor not opened for writing, or a private one (the reference's answers).
pub(crate) fn mapping(
    size: u32,
    off: u64,
    len: u64,
    writable: bool,
    shared: bool,
    described_writable: bool,
) -> Result<RingMapping, Errno> {
    if !shared || !described_writable {
        return Err(Errno::EINVAL);
    }
    if writable && (off != 0 || len != PAGE) {
        return Err(Errno::EPERM);
    }
    let size = u64::from(size);
    let once = DATA + size;
    let end = off.checked_add(len).ok_or(Errno::EINVAL)?;
    if end > once + size {
        return Err(Errno::EINVAL);
    }
    let mut pieces = Vec::new();
    if off < once {
        pieces.push(RingPiece {
            at: 0,
            len: end.min(once) - off,
            from: off,
        });
    }
    if end > once {
        let start = off.max(once);
        pieces.push(RingPiece {
            at: start - off,
            len: end - start,
            from: start - size,
        });
    }
    Ok(RingMapping {
        bytes: once,
        pieces,
        may_write: writable,
    })
}

/// What `poll` reports for a ring buffer whose memory holds these positions: readable while the
/// producer is anywhere but at the consumer (Linux's available bytes, the producer less the
/// consumer, wrapping, not zero; gk).
pub(crate) fn poll(consumer: u64, producer: u64) -> u32 {
    const EPOLLIN: u32 = 0x1;
    const EPOLLRDNORM: u32 = 0x40;
    if producer.wrapping_sub(consumer) != 0 {
        EPOLLIN | EPOLLRDNORM
    } else {
        0
    }
}
