//! Whether accesses ignore an address's top byte, set by the personality and heard by the
//! engine before the next access that depends on it: a tagged address reads and writes while it
//! is on and faults while it is off, however often it was turned on and off in between.

#![cfg(not(target_arch = "wasm32"))]

mod common;

use common::*;
use wasmshim_cpu::{GuestMemory, Perms};

const A: u64 = 0x40_0000;

#[test]
fn the_top_byte_is_ignored_as_last_set() {
    let t = Pair::new(Tier::Aot);
    let mut m = t.remote().new_memory();
    m.map(A, 4096, Perms::RW).unwrap();
    m.write(A, &[5]).unwrap();
    let tagged = A | (0x5a << 56);
    let mut b = [0; 1];
    assert!(
        m.read(tagged, &mut b).is_err(),
        "off: the top byte is part of the address"
    );
    assert!(!m.set_top_byte_ignore(true));
    m.read(tagged, &mut b).unwrap();
    assert_eq!(b, [5]);
    m.write(tagged, &[6]).unwrap();
    assert!(m.set_top_byte_ignore(false));
    assert!(m.read(tagged, &mut b).is_err());
    m.read(A, &mut b).unwrap();
    assert_eq!(b, [6]);
    // On and off again with no access between: off.
    assert!(!m.set_top_byte_ignore(true));
    assert!(m.set_top_byte_ignore(false));
    assert!(m.check(tagged, 1, wasmshim_cpu::Access::Read).is_err());
    assert!(m.write(tagged, &[7]).is_err());
    // A copy starts with it off.
    m.set_top_byte_ignore(true);
    let copy = m.duplicate();
    assert!(copy.read(tagged, &mut b).is_err());
    m.read(tagged, &mut b).unwrap();
}
