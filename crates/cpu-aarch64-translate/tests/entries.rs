//! The static entry sweep on A64 pages: where padding between functions or handler slots
//! ends, an entry starts.

use wasmshim_aarch64_translate::A64;
use wasmshim_translate::aot::static_entries;

const RET: u32 = 0xd65f_03c0;
const ADD: u32 = 0x8b01_0000; // add x0, x0, x1
const PAD: u32 = 0; // udf #0

fn page(words: &[u32]) -> Vec<u8> {
    let mut b: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    b.resize(4096, 0);
    b
}

#[test]
fn code_after_zero_padding_is_an_entry() {
    // A function, its return, padding, the next function (reached only by indirect calls).
    let e = static_entries::<A64>(&page(&[ADD, RET, PAD, PAD, ADD, ADD, RET]));
    assert!(e.contains(&16), "the function after the padding: {e:?}");
    assert!(!e.contains(&20), "inside straight-line code: {e:?}");
}

#[test]
fn straight_line_code_has_no_entries_inside() {
    let e = static_entries::<A64>(&page(&[ADD, ADD, ADD, RET, ADD]));
    assert_eq!(&e[..2], &[0, 16]);
}
