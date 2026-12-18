//! LZ4's block format, decoding only: what a compressed physical cluster holds. Written from
//! the format's own description (`lz4_Block_format.md` in the LZ4 project: sequences of a
//! token, literals, a two-byte offset and a match).

use alloc::vec::Vec;

/// The least bytes a match copies; a token's match length counts from it.
const MIN_MATCH: usize = 4;

/// Reads a length that a token's four bits began: each further byte adds, while it is 255.
fn length(input: &[u8], at: &mut usize, start: usize) -> Option<usize> {
    let mut n = start;
    if n == 15 {
        loop {
            let b = *input.get(*at)?;
            *at += 1;
            n = n.checked_add(usize::from(b))?;
            if b != 255 {
                break;
            }
        }
    }
    Some(n)
}

/// The first `want` bytes `input` decodes to, stopping there (the rest of the input is not
/// read): `None` if the input ends sooner, a match reaches before the output's start, or a
/// length runs past the input.
pub(crate) fn decode(input: &[u8], want: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(want);
    let mut at = 0;
    while out.len() < want {
        let token = *input.get(at)?;
        at += 1;
        let literals = length(input, &mut at, usize::from(token >> 4))?;
        let end = at.checked_add(literals)?;
        let bytes = input.get(at..end)?;
        let room = want - out.len();
        if bytes.len() >= room {
            out.extend_from_slice(&bytes[..room]);
            break;
        }
        out.extend_from_slice(bytes);
        at = end;
        if at == input.len() {
            // The last sequence has literals only: the output ended short of `want`.
            return None;
        }
        let offset = usize::from(u16::from_le_bytes([*input.get(at)?, *input.get(at + 1)?]));
        at += 2;
        if offset == 0 || offset > out.len() {
            return None;
        }
        let len = length(input, &mut at, usize::from(token & 15))?.checked_add(MIN_MATCH)?;
        let from = out.len() - offset;
        // A match may overlap what it writes: byte by byte, as the format means it.
        for k in 0..len.min(want - out.len()) {
            let b = out[from + k];
            out.push(b);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn literals_matches_and_overlaps_decode() {
        // "abcd" then a match of 8 at offset 4 (overlapping), then "xyz" as the last literals.
        let block = [0x44, b'a', b'b', b'c', b'd', 4, 0, 0x30, b'x', b'y', b'z'];
        assert_eq!(decode(&block, 15).unwrap(), b"abcdabcdabcdxyz");
        // Stopping early reads no further.
        assert_eq!(decode(&block, 6).unwrap(), b"abcdab");
        assert_eq!(decode(&block, 16), None, "the output ends short");
    }

    #[test]
    fn long_lengths_take_further_bytes() {
        let mut block = vec![0xf0, 255, 2];
        block.extend(core::iter::repeat_n(b'q', 15 + 255 + 2));
        assert_eq!(decode(&block, 272).unwrap(), vec![b'q'; 272]);
    }

    #[test]
    fn bad_blocks_are_refused_without_a_panic() {
        // An offset of 0, one past the output, a length past the input, an empty input.
        assert_eq!(decode(&[0x10, b'a', 0, 0], 5), None);
        assert_eq!(decode(&[0x10, b'a', 2, 0], 5), None);
        assert_eq!(decode(&[0x50, b'a'], 5), None);
        assert_eq!(decode(&[], 1), None);
        assert_eq!(decode(&[], 0).unwrap(), b"");
        // Every short input of a few bytes: no panic.
        let mut x: u32 = 7;
        for _ in 0..50_000 {
            let mut b = [0u8; 9];
            for v in &mut b {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                *v = x as u8;
            }
            let _ = decode(&b[..(x % 10) as usize], (x >> 8) as usize % 64);
        }
    }
}
