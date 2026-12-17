//! Type information (BTF, the kernel's `Documentation/bpf/btf.rst`): its layout checked at
//! load, kept as given.
//!
//! What is checked: the header, the two sections inside the data and apart, the strings
//! (NUL-terminated, the first empty), every type of a kind from 1 to 19 with the bytes its kind
//! and count say follow it, every name inside the strings and every type it names among the
//! types there are. What Linux's BTF checker checks beyond that (sizes against members, bit
//! offsets, names a C identifier, loops of references) is not.

use alloc::vec::Vec;

/// The most bytes a BTF may have (`BTF_MAX_SIZE`, gk).
pub(crate) const MAX_SIZE: u32 = 16 << 20;
/// The most types (`BTF_MAX_TYPE`).
const MAX_TYPES: u32 = 0x000f_ffff;
/// `BTF_MAGIC`.
const MAGIC: u16 = 0xeb9f;
/// The header's length.
const HDR: u32 = 24;

/// A BTF loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Btf {
    /// The bytes as given.
    pub(crate) raw: Vec<u8>,
    /// How many types (ids 1 to this; 0 is `void`).
    pub(crate) types: u32,
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    let s: [u8; 4] = b.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(s))
}

impl Btf {
    /// Checks `raw` and keeps it; the reason for a refusal is the log's line.
    pub(crate) fn check(raw: Vec<u8>) -> Result<Self, &'static str> {
        let b = &raw[..];
        let magic = b.get(..2).map(|m| u16::from_le_bytes([m[0], m[1]]));
        if magic != Some(MAGIC) {
            return Err("btf: bad magic");
        }
        if b.get(2) != Some(&1) {
            return Err("btf: unsupported version");
        }
        if b.get(3) != Some(&0) {
            return Err("btf: unsupported flags");
        }
        let field = |i: usize| u32_at(b, 4 + 4 * i).ok_or("btf: header too short");
        let (hdr_len, type_off, type_len, str_off, str_len) =
            (field(0)?, field(1)?, field(2)?, field(3)?, field(4)?);
        if hdr_len < HDR || hdr_len as usize > b.len() {
            return Err("btf: bad header length");
        }
        // A longer header than this machine knows must be zero past it.
        if b.get(HDR as usize..hdr_len as usize)
            .is_some_and(|t| t.iter().any(|&x| x != 0))
        {
            return Err("btf: unsupported header fields");
        }
        let data = b.get(hdr_len as usize..).unwrap_or(&[]);
        let end = |off: u32, len: u32| off.checked_add(len).filter(|&e| e as usize <= data.len());
        let type_end = end(type_off, type_len).ok_or("btf: type section out of the data")?;
        let str_end = end(str_off, str_len).ok_or("btf: string section out of the data")?;
        if type_off % 4 != 0 {
            return Err("btf: type section not aligned");
        }
        if type_end > str_off && str_end > type_off {
            return Err("btf: sections overlap");
        }
        // Every byte of the data in one section or the other.
        if type_len.checked_add(str_len) != u32::try_from(data.len()).ok() {
            return Err("btf: bytes outside the sections");
        }
        let strings = data.get(str_off as usize..str_end as usize).unwrap_or(&[]);
        if strings.first() != Some(&0) || strings.last() != Some(&0) {
            return Err("btf: strings not NUL-terminated or first not empty");
        }
        let types = data
            .get(type_off as usize..type_end as usize)
            .unwrap_or(&[]);
        // First pass: count and bound each type; second: check every reference.
        let mut at = 0usize;
        let mut count = 0u32;
        let mut refs: Vec<u32> = Vec::new();
        while at < types.len() {
            count += 1;
            if count > MAX_TYPES {
                return Err("btf: too many types");
            }
            let t = |i: usize| u32_at(types, at + 4 * i).ok_or("btf: type cut short");
            let (name_off, info, size_or_type) = (t(0)?, t(1)?, t(2)?);
            if name_off as usize >= strings.len() {
                return Err("btf: name out of the strings");
            }
            let kind = (info >> 24) & 0x1f;
            let vlen = (info & 0xffff) as usize;
            if info & 0x60ff_0000 != 0 {
                return Err("btf: reserved bits set");
            }
            let base = at + 12;
            let tail = match kind {
                1 => 4,                        // INT
                2 | 8 | 9 | 10 | 11 | 18 => 0, // PTR, TYPEDEF, VOLATILE, CONST, RESTRICT, TYPE_TAG
                3 => 12,                       // ARRAY
                4 | 5 => 12 * vlen,            // STRUCT, UNION
                6 => 8 * vlen,                 // ENUM
                7 | 16 => 0,                   // FWD, FLOAT
                12 => 0,                       // FUNC
                13 => 8 * vlen,                // FUNC_PROTO
                14 => 4,                       // VAR
                15 => 12 * vlen,               // DATASEC
                17 => 4,                       // DECL_TAG
                19 => 12 * vlen,               // ENUM64
                _ => return Err("btf: unknown kind"),
            };
            let next = base.checked_add(tail).filter(|&n| n <= types.len());
            let next = next.ok_or("btf: type cut short")?;
            let word = |off: usize| u32_at(types, base + off).unwrap_or(0);
            match kind {
                2 | 8 | 9 | 10 | 11 | 18 | 12 | 14 | 17 => refs.push(size_or_type),
                3 => {
                    refs.push(word(0));
                    refs.push(word(4));
                }
                4 | 5 => {
                    for m in 0..vlen {
                        let name = word(12 * m);
                        if name as usize >= strings.len() {
                            return Err("btf: name out of the strings");
                        }
                        refs.push(word(12 * m + 4));
                    }
                }
                13 => {
                    refs.push(size_or_type);
                    for p in 0..vlen {
                        if word(8 * p) as usize >= strings.len() {
                            return Err("btf: name out of the strings");
                        }
                        refs.push(word(8 * p + 4));
                    }
                }
                15 => {
                    for v in 0..vlen {
                        refs.push(word(12 * v));
                    }
                }
                6 | 19 => {
                    let step = if kind == 6 { 8 } else { 12 };
                    for e in 0..vlen {
                        if word(step * e) as usize >= strings.len() {
                            return Err("btf: name out of the strings");
                        }
                    }
                }
                _ => {}
            }
            at = next;
        }
        if refs.iter().any(|&r| r > count) {
            return Err("btf: a type names a type there is not");
        }
        Ok(Self { raw, types: count })
    }

    /// Whether `id` names a type (0, `void`, among them).
    pub(crate) fn has_type(&self, id: u32) -> bool {
        id <= self.types
    }
}
