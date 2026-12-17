//! The attribute every command reads (`union bpf_attr`), and the verifier's log.

use alloc::vec;
use alloc::vec::Vec;

use wasmshim_linux_abi::Errno;

use crate::{Env, PAGE};

/// The size of `union bpf_attr` as this machine knows it: `BPF_PROG_LOAD`'s fields end at 144
/// (`log_true_size`), the largest of 6.6's commands (gk: counted from the uapi header's
/// fields, not from a kernel's `sizeof`).
pub(crate) const SIZE: usize = 144;

/// A command's attribute, copied in: the caller's bytes up to [`SIZE`], zero after.
pub(crate) struct Attr {
    /// Where it is in the caller's memory (for fields written back).
    pub(crate) base: u64,
    /// How many bytes the caller gave.
    pub(crate) size: u32,
    bytes: [u8; SIZE],
}

impl Attr {
    /// Copies the attribute in, as Linux does: more than a page is `E2BIG`; bytes past what
    /// this machine knows must be zero (`E2BIG` otherwise); fewer bytes than it knows read as
    /// zero.
    pub(crate) fn read(base: u64, size: u32, env: &mut dyn Env) -> Result<Self, Errno> {
        if u64::from(size) > PAGE {
            return Err(Errno::E2BIG);
        }
        let size_us = size as usize;
        if size_us > SIZE {
            let mut tail = vec![0u8; size_us - SIZE];
            env.read(
                base.checked_add(SIZE as u64).ok_or(Errno::EFAULT)?,
                &mut tail,
            )?;
            if tail.iter().any(|&b| b != 0) {
                return Err(Errno::E2BIG);
            }
        }
        let mut bytes = [0u8; SIZE];
        let n = size_us.min(SIZE);
        if let Some(head) = bytes.get_mut(..n) {
            env.read(base, head)?;
        }
        Ok(Self { base, size, bytes })
    }

    /// Linux's `CHECK_ATTR`: every byte past the command's last field (`end`) is zero, or the
    /// command is `EINVAL`.
    pub(crate) fn fields_end(&self, end: usize) -> Result<(), Errno> {
        match self.bytes.get(end..) {
            Some(rest) if rest.iter().any(|&b| b != 0) => Err(Errno::EINVAL),
            _ => Ok(()),
        }
    }

    pub(crate) fn u32(&self, off: usize) -> u32 {
        let mut b = [0u8; 4];
        if let Some(s) = self.bytes.get(off..off + 4) {
            b.copy_from_slice(s);
        }
        u32::from_le_bytes(b)
    }

    pub(crate) fn u64(&self, off: usize) -> u64 {
        let mut b = [0u8; 8];
        if let Some(s) = self.bytes.get(off..off + 8) {
            b.copy_from_slice(s);
        }
        u64::from_le_bytes(b)
    }

    pub(crate) fn bytes(&self, off: usize, len: usize) -> &[u8] {
        self.bytes.get(off..off + len).unwrap_or(&[])
    }

    /// Whether the caller's attribute holds the field at `off..off + len`.
    pub(crate) fn covers(&self, off: usize, len: usize) -> bool {
        off + len <= self.size as usize
    }

    /// Writes a `u32` field back into the caller's attribute.
    pub(crate) fn write_u32(&self, env: &mut dyn Env, off: usize, v: u32) -> Result<(), Errno> {
        let at = self.base.checked_add(off as u64).ok_or(Errno::EFAULT)?;
        env.write(at, &v.to_le_bytes())
    }
}

/// `BPF_LOG_LEVEL1 | BPF_LOG_LEVEL2 | BPF_LOG_STATS | BPF_LOG_FIXED`.
const LOG_MASK: u32 = 15;
/// The shortest log buffer Linux takes.
const LOG_MIN: u32 = 128;

/// The log a load writes its reasons into (`log_buf`, `log_size`, `log_level`).
pub(crate) struct Log {
    buf: u64,
    size: u32,
    pub(crate) level: u32,
}

impl Log {
    /// The log's fields, checked as Linux checks them (gk): with no level, no buffer and no
    /// size; with one, a known level, and a buffer of at least 128 bytes if a buffer is given.
    pub(crate) fn new(buf: u64, size: u32, level: u32) -> Result<Self, Errno> {
        let ok = if level == 0 {
            buf == 0 && size == 0
        } else {
            level & !LOG_MASK == 0 && (buf != 0) == (size != 0) && (buf == 0 || size >= LOG_MIN)
        };
        if !ok {
            return Err(Errno::EINVAL);
        }
        Ok(Self { buf, size, level })
    }

    /// Writes `text` (and a NUL) into the log if there is one, cut to its size, and the size
    /// the whole would have taken into `log_true_size` at `true_off` if the caller's
    /// attribute holds it.
    pub(crate) fn write(
        &self,
        env: &mut dyn Env,
        text: &str,
        a: &Attr,
        true_off: usize,
    ) -> Result<(), Errno> {
        if self.level == 0 {
            return Ok(());
        }
        let mut line: Vec<u8> = text.as_bytes().to_vec();
        if !line.is_empty() && line.last() != Some(&b'\n') {
            line.push(b'\n');
        }
        line.push(0);
        let whole = u32::try_from(line.len()).unwrap_or(u32::MAX);
        if self.buf != 0 {
            let n = line.len().min(self.size as usize);
            if let Some(last) = line.get_mut(n.saturating_sub(1)) {
                *last = 0;
            }
            env.write(self.buf, line.get(..n).unwrap_or(&[]))?;
        }
        if a.covers(true_off, 4) {
            a.write_u32(env, true_off, whole)?;
        }
        Ok(())
    }
}

/// An object's name (`map_name`, `prog_name`): at most 15 bytes of letters, digits, `_` and
/// `.`, ended by a NUL within the 16 (`EINVAL` otherwise).
pub(crate) fn name(field: &[u8]) -> Result<Vec<u8>, Errno> {
    let end = field.iter().position(|&b| b == 0).ok_or(Errno::EINVAL)?;
    let name = field.get(..end).unwrap_or(&[]);
    if name
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
    {
        Ok(name.to_vec())
    } else {
        Err(Errno::EINVAL)
    }
}
