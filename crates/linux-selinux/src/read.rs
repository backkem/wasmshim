//! A cursor over a binary policy's bytes: little-endian words, counted strings, and a check of
//! every count against what is left before anything is allocated for it.

/// Why a policy was refused: a short description of the first fault found, as Linux's
/// `SELinux: ...` lines name it. Loading it is `EINVAL`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bad(pub &'static str);

impl std::fmt::Display for Bad {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

/// Reads a policy from the front.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    /// How many bytes are left.
    pub fn left(&self) -> usize {
        self.bytes.len() - self.at
    }

    /// How many bytes were read.
    pub fn read(&self) -> usize {
        self.at
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Bad> {
        if n > self.left() {
            return Err(Bad("truncated policy"));
        }
        let s = &self.bytes[self.at..self.at + n];
        self.at += n;
        Ok(s)
    }

    pub fn u8(&mut self) -> Result<u8, Bad> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, Bad> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub fn u32(&mut self) -> Result<u32, Bad> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn u64(&mut self) -> Result<u64, Bad> {
        let b = self.take(8)?;
        let mut a = [0; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }

    /// `n` bytes of a name: not empty, and no NUL inside (Linux's `str_read` takes any bytes,
    /// but a name with a NUL could never be asked for by a context string).
    pub fn name(&mut self, n: u32) -> Result<Vec<u8>, Bad> {
        if n == 0 {
            return Err(Bad("empty name"));
        }
        let s = self.take(n as usize)?;
        if s.contains(&0) {
            return Err(Bad("a name holds a NUL"));
        }
        Ok(s.to_vec())
    }

    /// Refuses a count of items of at least `each` bytes that cannot fit in what is left:
    /// what a count makes the reader allocate is bounded by the policy's own size.
    pub fn room(&self, count: u32, each: usize) -> Result<(), Bad> {
        if (count as usize).saturating_mul(each) > self.left() {
            return Err(Bad("a count larger than the policy"));
        }
        Ok(())
    }
}
