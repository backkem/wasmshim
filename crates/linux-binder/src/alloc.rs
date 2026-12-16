//! A process's buffer space: the area it mapped, cut into buffers as Linux's
//! `drivers/android/binder_alloc.c` cuts it.
//!
//! The buffers tile the area: each starts where the one before it ends, and the last ends at
//! the area's end. A request takes the smallest free buffer that is large enough (the lowest
//! of equal ones: Linux's tree of free buffers by size breaks ties by its own shape) and leaves
//! the rest of it free; a freed buffer joins its free neighbours. One-way calls may use half
//! the area at most, counted with the driver's own bookkeeping per buffer.
//!
//! Pages are not modelled: the area is one object that holds every byte, so Linux's lazy
//! page allocation and its shrinker have nothing to do here.

use std::collections::BTreeMap;

use wasmshim_linux_abi::Errno;

use crate::Area;

/// The most of a mapping the driver uses (`SZ_4M`).
pub(crate) const MAX_AREA: u64 = 4 << 20;

/// What Linux counts per one-way buffer besides its bytes: `sizeof(struct binder_buffer)` on a
/// 64-bit kernel (6.6).
pub(crate) const BUFFER_OVERHEAD: u64 = 104;

/// One buffer of the area.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Buffer {
    pub free: bool,
    pub data_size: u64,
    pub offsets_size: u64,
    pub extra_size: u64,
    /// The transaction it carries, while there is one.
    pub txn: Option<u64>,
    /// The node a call was sent to (none for a reply).
    pub target_node: Option<u64>,
    pub async_txn: bool,
    /// The receiver may free it (`BC_FREE_BUFFER`): set once it was delivered.
    pub allow_user_free: bool,
    pub clear_on_free: bool,
    pub spam_suspect: bool,
    /// The sending process (`debug_low_async_space_locked` counts by it).
    pub pid: u32,
}

/// The area of one process and its buffers.
pub(crate) struct Alloc<A> {
    pub area: A,
    /// The user address the area is mapped at.
    pub base: u64,
    /// Bytes of it in use (at most [`MAX_AREA`]).
    pub size: u64,
    pub free_async_space: u64,
    pub spam_detected: bool,
    /// Every buffer, by its offset in the area.
    pub buffers: BTreeMap<u64, Buffer>,
}

pub(crate) fn align8(v: u64) -> Option<u64> {
    v.checked_add(7).map(|v| v & !7)
}

impl<A: Area> Alloc<A> {
    /// The space of a new mapping of `len` bytes at `base`.
    pub fn new(area: A, base: u64, len: u64) -> Self {
        let size = len.min(MAX_AREA);
        let mut buffers = BTreeMap::new();
        buffers.insert(
            0,
            Buffer {
                free: true,
                ..Buffer::default()
            },
        );
        Self {
            area,
            base,
            size,
            free_async_space: size / 2,
            spam_detected: false,
            buffers,
        }
    }

    /// The size of the buffer at `off`: up to the next one, or the end.
    pub fn buffer_size(&self, off: u64) -> u64 {
        let end = off
            .checked_add(1)
            .and_then(|from| self.buffers.range(from..).next().map(|(&o, _)| o))
            .unwrap_or(self.size);
        end.saturating_sub(off)
    }

    /// The offset of the buffer whose user address is `user_ptr`.
    pub fn offset_of(&self, user_ptr: u64) -> Option<u64> {
        user_ptr.checked_sub(self.base)
    }

    /// `binder_alloc_new_buf`: a buffer for `data_size` bytes of data, `offsets_size` of
    /// offsets and `extra_size` of extra buffers (scatter-gather and a security context).
    pub fn new_buf(
        &mut self,
        data_size: u64,
        offsets_size: u64,
        extra_size: u64,
        is_async: bool,
        pid: u32,
    ) -> Result<u64, Errno> {
        let data_offsets = align8(data_size)
            .zip(align8(offsets_size))
            .and_then(|(a, b)| a.checked_add(b))
            .ok_or(Errno::EINVAL)?;
        let size = align8(extra_size)
            .and_then(|e| data_offsets.checked_add(e))
            .ok_or(Errno::EINVAL)?;
        if is_async
            && size
                .checked_add(BUFFER_OVERHEAD)
                .is_none_or(|need| self.free_async_space < need)
        {
            return Err(Errno::ENOSPC);
        }
        let size = size.max(8);
        let best = self
            .buffers
            .iter()
            .filter(|(_, b)| b.free)
            .map(|(&off, _)| (self.buffer_size(off), off))
            .filter(|&(bsize, _)| bsize >= size)
            .min();
        let Some((bsize, off)) = best else {
            return Err(Errno::ENOSPC);
        };
        if bsize != size {
            // `size < bsize <= self.size - off`: the sum stays inside the area.
            self.buffers.insert(
                off + size,
                Buffer {
                    free: true,
                    ..Buffer::default()
                },
            );
        }
        let mut spam = false;
        if is_async {
            self.free_async_space = self
                .free_async_space
                .saturating_sub(size.saturating_add(BUFFER_OVERHEAD));
        }
        let b = Buffer {
            free: false,
            data_size,
            offsets_size,
            extra_size,
            async_txn: is_async,
            pid,
            ..Buffer::default()
        };
        self.buffers.insert(off, b);
        if is_async {
            if self.free_async_space < self.size / 10 {
                spam = self.low_async_space(pid);
            } else {
                self.spam_detected = false;
            }
        }
        if let Some(b) = self.buffers.get_mut(&off) {
            b.spam_suspect = spam;
        }
        Ok(off)
    }

    /// `debug_low_async_space_locked`: whether `pid` holds so many one-way buffers (more than
    /// 50, or more than a quarter of the area) that it looks like a spammer; said once.
    fn low_async_space(&mut self, pid: u32) -> bool {
        let (mut count, mut total) = (0u64, 0u64);
        for (&off, b) in &self.buffers {
            if !b.free && b.async_txn && b.pid == pid {
                count += 1;
                total = total.saturating_add(self.buffer_size(off));
            }
        }
        if (count > 50 || total > self.size / 4) && !self.spam_detected {
            self.spam_detected = true;
            return true;
        }
        false
    }

    /// `binder_alloc_prepare_to_free`: the buffer a process asks to free by its address.
    /// `Ok(None)`: none there; `Err`: one there it may not free (not delivered, or freed).
    pub fn prepare_to_free(&mut self, user_ptr: u64) -> Result<Option<u64>, Errno> {
        let Some(off) = self.offset_of(user_ptr) else {
            return Ok(None);
        };
        match self.buffers.get_mut(&off) {
            Some(b) if !b.free => {
                if !b.allow_user_free {
                    return Err(Errno::EPERM);
                }
                b.allow_user_free = false;
                Ok(Some(off))
            }
            _ => Ok(None),
        }
    }

    /// `binder_alloc_free_buf`: frees the buffer at `off` and merges it with free neighbours.
    pub fn free_buf(&mut self, off: u64) {
        let size = self.buffer_size(off);
        let Some(b) = self.buffers.get_mut(&off) else {
            return;
        };
        if b.free {
            return;
        }
        if b.async_txn {
            self.free_async_space = self
                .free_async_space
                .saturating_add(size.saturating_add(BUFFER_OVERHEAD));
        }
        let clear = b.clear_on_free;
        *b = Buffer {
            free: true,
            ..Buffer::default()
        };
        if clear {
            let zeros = vec![0u8; usize::try_from(size).unwrap_or(0)];
            self.area.write(off, &zeros);
        }
        if let Some((&next, nb)) = off
            .checked_add(1)
            .and_then(|from| self.buffers.range(from..).next())
            && nb.free
        {
            self.buffers.remove(&next);
        }
        if let Some((_, pb)) = self.buffers.range(..off).next_back()
            && pb.free
        {
            self.buffers.remove(&off);
        }
    }

    /// Copies `data` to `off` bytes into the buffer at `buf` (`binder_alloc_copy_to_buffer`):
    /// it must stay inside that buffer.
    pub fn copy_to(&self, buf: u64, off: u64, data: &[u8]) -> Result<(), Errno> {
        let end = off.checked_add(data.len() as u64).ok_or(Errno::EINVAL)?;
        if end > self.buffer_size(buf) {
            return Err(Errno::EINVAL);
        }
        let at = buf.checked_add(off).ok_or(Errno::EINVAL)?;
        if self.area.write(at, data) {
            Ok(())
        } else {
            Err(Errno::EFAULT)
        }
    }

    /// Copies `out.len()` bytes from `off` bytes into the buffer at `buf`.
    pub fn copy_from(&self, buf: u64, off: u64, out: &mut [u8]) -> Result<(), Errno> {
        let end = off.checked_add(out.len() as u64).ok_or(Errno::EINVAL)?;
        if end > self.buffer_size(buf) {
            return Err(Errno::EINVAL);
        }
        let at = buf.checked_add(off).ok_or(Errno::EINVAL)?;
        if self.area.read(at, out) {
            Ok(())
        } else {
            Err(Errno::EFAULT)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::VecArea;

    fn space() -> Alloc<VecArea> {
        Alloc::new(VecArea::new(1 << 20), 0x10_0000, 1 << 20)
    }

    /// The buffers tile the area, and no two free buffers are neighbours.
    pub(crate) fn check<A: Area>(a: &Alloc<A>) {
        let mut at = 0;
        let mut was_free = false;
        for (&off, b) in &a.buffers {
            assert_eq!(off, at);
            assert!(!(was_free && b.free), "free neighbours at {off}");
            was_free = b.free;
            at = off + a.buffer_size(off);
        }
        assert_eq!(at, a.size);
    }

    #[test]
    fn takes_the_smallest_fit_and_merges_on_free() {
        let mut a = space();
        let x = a.new_buf(100, 16, 0, false, 1).unwrap();
        let y = a.new_buf(8, 0, 0, false, 1).unwrap();
        let z = a.new_buf(4000, 0, 0, false, 1).unwrap();
        assert_eq!((x, y, z), (0, 120, 128));
        check(&a);
        a.free_buf(y);
        check(&a);
        // 8 bytes fit the hole `y` left, not the rest of the area.
        assert_eq!(a.new_buf(1, 0, 0, false, 1).unwrap(), 120);
        a.free_buf(x);
        a.free_buf(120);
        a.free_buf(z);
        check(&a);
        assert_eq!(a.buffers.len(), 1);
    }

    #[test]
    fn refuses_what_does_not_fit_or_overflows() {
        let mut a = space();
        assert_eq!(a.new_buf(u64::MAX, 0, 0, false, 1), Err(Errno::EINVAL));
        assert_eq!(a.new_buf(u64::MAX - 7, 8, 0, false, 1), Err(Errno::EINVAL));
        assert_eq!(a.new_buf(8, 8, u64::MAX - 3, false, 1), Err(Errno::EINVAL));
        assert_eq!(a.new_buf((1 << 20) + 1, 0, 0, false, 1), Err(Errno::ENOSPC));
        // One-way calls get half.
        assert_eq!(a.new_buf(1 << 19, 0, 0, true, 1), Err(Errno::ENOSPC));
        assert!(a.new_buf((1 << 19) - 200, 0, 0, true, 1).is_ok());
        check(&a);
    }

    #[test]
    fn only_a_delivered_buffer_is_freed_by_its_process_once() {
        let mut a = space();
        let x = a.new_buf(16, 0, 0, false, 1).unwrap();
        assert_eq!(a.prepare_to_free(a.base + x), Err(Errno::EPERM));
        a.buffers.get_mut(&x).unwrap().allow_user_free = true;
        assert_eq!(a.prepare_to_free(a.base + x), Ok(Some(x)));
        assert_eq!(a.prepare_to_free(a.base + x), Err(Errno::EPERM));
        assert_eq!(a.prepare_to_free(a.base + 8), Ok(None));
        assert_eq!(a.prepare_to_free(0), Ok(None));
    }
}
