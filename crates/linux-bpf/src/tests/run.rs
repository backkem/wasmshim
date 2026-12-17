//! The machine's laws: each operation as the instruction set defines it, every access outside
//! its region refused, the same run twice the same, no program or input making it panic or run
//! without end; and the helpers and contexts as examples.

use super::*;
use crate::ctx::{Context, Sock, SockAddr, Sockopt};
use crate::vm::{Fault, MAX_STEPS, Ran, RunEnv, Task};

mod hooks;

/// Ring buffers' memory, as the caller would hold it.
#[derive(Default, Clone, PartialEq, Debug)]
struct Rings(BTreeMap<ObjId, Vec<u8>>);

impl RunEnv for Rings {
    fn ring_read(&mut self, ring: ObjId, at: u64, buf: &mut [u8]) -> bool {
        let at = at as usize;
        match self.0.get(&ring).and_then(|m| m.get(at..at + buf.len())) {
            Some(s) => {
                buf.copy_from_slice(s);
                true
            }
            None => false,
        }
    }
    fn ring_write(&mut self, ring: ObjId, at: u64, data: &[u8]) -> bool {
        let at = at as usize;
        match self
            .0
            .get_mut(&ring)
            .and_then(|m| m.get_mut(at..at + data.len()))
        {
            Some(s) => {
                s.copy_from_slice(data);
                true
            }
            None => false,
        }
    }
}

// Program types and attach points.
const SOCK: u32 = 9;
const ADDR: u32 = 18;
const SOCKOPT: u32 = 25;
const CREATE: u32 = 2;
const CONNECT4: u32 = 10;
const GETSOCKOPT: u32 = 21;
const SETSOCKOPT: u32 = 22;

const CALL: u8 = 0x85;
const JA: u8 = 0x05;

fn ld64(dst: u8, v: u64) -> [u64; 2] {
    [
        ins(LD_DW, dst, 0, 0, v as u32 as i32),
        ins(0, 0, 0, 0, (v >> 32) as u32 as i32),
    ]
}

fn ldmap(dst: u8, fd: u32) -> [u64; 2] {
    [ins(LD_DW, dst, 1, 0, fd as i32), 0]
}

fn call(id: i32) -> u64 {
    ins(CALL, 0, 0, 0, id)
}

fn exit() -> u64 {
    ins(EXIT, 0, 0, 0, 0)
}

fn sock(cookie: u64) -> Sock {
    Sock {
        cookie,
        family: 2,
        ty: 1,
        protocol: 6,
        src_port: 8080,
        dst_port: 443,
        dst_ip4: [10, 0, 0, 1],
        rx_queue_mapping: -1,
        ..Sock::default()
    }
}

fn task() -> Task {
    Task {
        pid: 101,
        tgid: 100,
        uid: 10_000,
        gid: 10_001,
        now_ns: 5_000_000,
    }
}

impl World {
    /// Loads a program of type `ty` attached as `attach`.
    pub(super) fn load_as(&mut self, ty: u32, attach: u32, insns: &[u64]) -> Result<u32, Errno> {
        let raw: Vec<u8> = insns.iter().flat_map(|i| i.to_le_bytes()).collect();
        let p = self.m.put(&raw);
        let lic = self.m.put(b"GPL\0");
        let a = Attr8::new(144)
            .u32(0, ty)
            .u32(4, insns.len() as u32)
            .u64(8, p)
            .u64(16, lic)
            .u32(68, attach);
        self.call(cmd::PROG_LOAD, &a.0).map(|f| f as u32)
    }

    fn obj(&self, fd: u32) -> ObjId {
        self.m.fds[&fd].obj
    }

    fn run(&mut self, fd: u32, ctx: &mut Context, rings: &mut Rings) -> Result<Ran, Fault> {
        let p = self.obj(fd);
        let out = self
            .bpf
            .run(p, ctx, task(), rings)
            .expect("a program and its context");
        self.check();
        out
    }

    /// Runs `insns` as a socket program at creation on `sock(1)`: `r0`, or the fault.
    fn sock_prog(&mut self, insns: &[u64]) -> Result<u64, &'static str> {
        let fd = self.load_as(SOCK, CREATE, insns).expect("taken");
        let mut ctx = Context::Sock(sock(1));
        let out = self.run(fd, &mut ctx, &mut Rings::default());
        self.close(fd);
        out.map(|r| r.ret).map_err(|f| f.why)
    }

    /// A ring buffer of `size` bytes and its memory.
    fn ring(&mut self, rings: &mut Rings, size: u32) -> u32 {
        let fd = self.map(27, 0, 0, size, 0).unwrap();
        let obj = self.obj(fd);
        let bytes = self.bpf.ring_bytes(obj).unwrap();
        rings.0.insert(obj, vec![0; bytes as usize]);
        fd
    }
}

/// The instruction set's arithmetic, written out from its definition
/// (`Documentation/bpf/standardization/instruction-set.rst`): wrapping, a division by zero
/// giving zero and a remainder by zero leaving the dividend, shifts by the amount masked to the
/// width, 32-bit results zero-extended.
fn defined(op: u8, wide: bool, signed: bool, a: u64, b: u64) -> u64 {
    let bits: u32 = if wide { 64 } else { 32 };
    let mask: u64 = if wide { u64::MAX } else { 0xffff_ffff };
    let (a, b) = (a & mask, b & mask);
    let sa = if wide {
        a as i64 as i128
    } else {
        a as u32 as i32 as i128
    };
    let sb = if wide {
        b as i64 as i128
    } else {
        b as u32 as i32 as i128
    };
    let sh = (b as u32) & (bits - 1);
    let r: u128 = match op {
        0x00 => a as u128 + b as u128,
        0x10 => (a as u128).wrapping_sub(b as u128),
        0x20 => (a as u128) * (b as u128),
        0x30 if b == 0 => 0,
        0x30 if signed => (sa / sb) as u128,
        0x30 => (a / b) as u128,
        0x40 => (a | b) as u128,
        0x50 => (a & b) as u128,
        0x60 => (a as u128) << sh,
        0x70 => (a >> sh) as u128,
        0x80 => (0u128).wrapping_sub(a as u128),
        0x90 if b == 0 => a as u128,
        0x90 if signed => (sa % sb) as u128,
        0x90 => (a % b) as u128,
        0xa0 => (a ^ b) as u128,
        0xb0 => b as u128,
        0xc0 => (sa >> sh) as u128,
        _ => unreachable!(),
    };
    (r as u64) & mask
}

/// Values that find the edges.
fn edgy(r: &mut Rng) -> u64 {
    match r.below(8) {
        0 => 0,
        1 => u64::MAX,
        2 => 1 << 63,
        3 => 0x8000_0000,
        4 => r.below(70),
        5 => (r.below(70) as i64 - 35) as u64,
        6 => 0xffff_ffff,
        _ => r.next(),
    }
}

#[test]
fn each_arithmetic_operation_is_its_definition() {
    let mut r = Rng(3);
    let mut w = World::new();
    let ops = [
        0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0,
    ];
    for round in 0..3000 {
        let op = ops[round % ops.len()];
        let wide = r.below(2) == 0;
        let by_reg = r.below(2) == 0 && op != 0x80;
        let signed = matches!(op, 0x30 | 0x90) && r.below(2) == 0;
        let a = edgy(&mut r);
        let mut b = edgy(&mut r);
        let class = if wide { 7 } else { 4 };
        let code = class | op | if by_reg { 8 } else { 0 };
        let off = i16::from(signed);
        let mut p = Vec::new();
        p.extend(ld64(0, a));
        if by_reg {
            p.extend(ld64(1, b));
            p.push(ins(code, 0, 1, off, 0));
        } else {
            // An immediate is 32 bits, sign-extended for ALU64; no division by zero and no shift
            // past the width, which the load refuses.
            let mut k = b as u32 as i32;
            if matches!(op, 0x30 | 0x90) && k == 0 {
                k = 7;
            }
            if matches!(op, 0x60 | 0x70 | 0xc0) {
                k = k.rem_euclid(if wide { 64 } else { 32 });
            }
            if op == 0x80 {
                k = 0;
            }
            b = if wide {
                k as i64 as u64
            } else {
                k as u32 as u64
            };
            p.push(ins(code, 0, 0, off, k));
        }
        p.push(exit());
        let got = w.sock_prog(&p).unwrap();
        let want = if op == 0xb0 && wide {
            b
        } else {
            defined(op, wide, signed, a, b)
        };
        assert_eq!(got, want, "op {code:#x} off {off} on {a:#x}, {b:#x}");
    }
}

#[test]
fn byte_swaps_and_sign_extensions_are_their_definitions() {
    let mut w = World::new();
    let a = 0x1122_3344_5566_8788u64;
    let cases: [(u8, i16, i32, u64); 9] = [
        // to big-endian (this machine is little-endian): swapped and cut
        (0xdc, 0, 16, 0x8887),
        (0xdc, 0, 32, 0x8887_6655),
        (0xdc, 0, 64, 0x8887_6655_4433_2211),
        // to little-endian: cut only
        (0xd4, 0, 16, 0x8788),
        (0xd4, 0, 32, 0x5566_8788),
        // the unconditional swap of ALU64
        (0xd7, 0, 32, 0x8887_6655),
        // movsx, 64 and 32 bits
        (0xbf, 8, 0, 0xffff_ffff_ffff_ff88),
        (0xbf, 16, 0, 0xffff_ffff_ffff_8788),
        (0xbc, 16, 0, 0xffff_8788),
    ];
    for (code, off, imm, want) in cases {
        let mut p = ld64(1, a).to_vec();
        if code & 0xf0 == 0xb0 {
            p.push(ins(code, 0, 1, off, 0));
        } else {
            p.push(ins(0xbf, 0, 1, 0, 0));
            p.push(ins(code, 0, 0, 0, imm));
        }
        p.push(exit());
        assert_eq!(w.sock_prog(&p), Ok(want), "{code:#x} {off} {imm}");
    }
}

#[test]
fn each_jump_is_its_definition() {
    let mut r = Rng(5);
    let mut w = World::new();
    let conds = [
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0xa0, 0xb0, 0xc0, 0xd0,
    ];
    for round in 0..2000 {
        let cond = conds[round % conds.len()];
        let narrow = r.below(2) == 0;
        let (a, b) = (edgy(&mut r), edgy(&mut r));
        let (x, y) = if narrow {
            (a & 0xffff_ffff, b & 0xffff_ffff)
        } else {
            (a, b)
        };
        let (sx, sy) = if narrow {
            (x as u32 as i32 as i64, y as u32 as i32 as i64)
        } else {
            (x as i64, y as i64)
        };
        let want = match cond {
            0x10 => x == y,
            0x20 => x > y,
            0x30 => x >= y,
            0x40 => x & y != 0,
            0x50 => x != y,
            0x60 => sx > sy,
            0x70 => sx >= sy,
            0xa0 => x < y,
            0xb0 => x <= y,
            0xc0 => sx < sy,
            _ => sx <= sy,
        };
        let class = if narrow { 6 } else { 5 };
        let mut p = vec![ins(MOV_K, 0, 0, 0, 0)];
        p.extend(ld64(1, a));
        p.extend(ld64(2, b));
        p.push(ins(class | cond | 8, 1, 2, 1, 0));
        p.push(exit());
        p.push(ins(MOV_K, 0, 0, 0, 1));
        p.push(exit());
        assert_eq!(
            w.sock_prog(&p),
            Ok(u64::from(want)),
            "{cond:#x} {a:#x} {b:#x}"
        );
    }
}

#[test]
fn memory_of_each_width_reads_back_and_sign_extends() {
    let mut w = World::new();
    for (st, ld, ldsx, size) in [
        (0x7b, 0x79, 0x79, 8),
        (0x63, 0x61, 0x81, 4),
        (0x6b, 0x69, 0x89, 2),
        (0x73, 0x71, 0x91, 1),
    ] {
        let v = 0x8899_aabb_ccdd_eeffu64;
        let mut p = ld64(1, v).to_vec();
        p.push(ins(st, 10, 1, -16, 0));
        p.push(ins(ld, 0, 10, -16, 0));
        p.push(exit());
        let mask = if size == 8 {
            u64::MAX
        } else {
            (1u64 << (size * 8)) - 1
        };
        assert_eq!(w.sock_prog(&p), Ok(v & mask));
        let mut p = ld64(1, v).to_vec();
        p.push(ins(st, 10, 1, -16, 0));
        p.push(ins(ldsx, 0, 10, -16, 0));
        p.push(exit());
        let want = match size {
            1 => v as u8 as i8 as i64 as u64,
            2 => v as u16 as i16 as i64 as u64,
            4 => v as u32 as i32 as i64 as u64,
            _ => v,
        };
        assert_eq!(w.sock_prog(&p), Ok(want));
    }
}

#[test]
fn atomic_operations_are_their_definitions() {
    let mut w = World::new();
    // (imm, old, src, the slot after, r0 or src after)
    let a = 0x0f0f_0000_ffff_0001u64;
    let s = 0x00ff_00ff_0000_0003u64;
    for (imm, slot, fetched) in [
        (0x00, a.wrapping_add(s), None),
        (0x01, a.wrapping_add(s), Some(a)),
        (0x41, a | s, Some(a)),
        (0x51, a & s, Some(a)),
        (0xa1, a ^ s, Some(a)),
        (0xe1, s, Some(a)),
    ] {
        let mut p = ld64(1, a).to_vec();
        p.push(ins(0x7b, 10, 1, -8, 0));
        p.extend(ld64(2, s));
        p.push(ins(0xdb, 10, 2, -8, imm));
        if fetched.is_some() {
            p.push(ins(0xbf, 0, 2, 0, 0));
        } else {
            p.push(ins(0x79, 0, 10, -8, 0));
        }
        p.push(exit());
        assert_eq!(w.sock_prog(&p), Ok(fetched.unwrap_or(slot)), "{imm:#x}");
    }
    // Compare and exchange: r0 the old value either way.
    for (expect, slot) in [(a, s), (a ^ 1, a)] {
        let mut p = ld64(1, a).to_vec();
        p.push(ins(0x7b, 10, 1, -8, 0));
        p.extend(ld64(2, s));
        p.extend(ld64(0, expect));
        p.push(ins(0xdb, 10, 2, -8, 0xf1));
        p.push(ins(0x79, 3, 10, -8, 0));
        p.push(ins(0x5d, 0, 1, 2, 0)); // r0 != old: fault below
        p.push(ins(0xbf, 0, 3, 0, 0));
        p.push(exit());
        p.push(ins(0x79, 0, 0, 0, 0));
        p.push(exit());
        assert_eq!(w.sock_prog(&p), Ok(slot));
    }
}

#[test]
fn every_access_outside_its_region_is_refused() {
    let mut w = World::new();
    let mut r = Rng(9);
    let arr = w.map(2, 4, 24, 4, 0).unwrap();
    for _ in 0..1500 {
        let (st, size) = [(0x7a, 8i64), (0x62, 4), (0x6a, 2), (0x72, 1)][r.below(4) as usize];
        let off = r.below(1200) as i64 - 600;
        // The stack: [-512, 0) from the frame pointer.
        let p = vec![
            ins(st, 10, 0, off as i16, 1),
            ins(MOV_K, 0, 0, 0, 0),
            exit(),
        ];
        let inside = off >= -512 && off + size <= 0;
        let got = w.sock_prog(&p);
        assert_eq!(got.is_ok(), inside, "stack {off} {size}: {got:?}");
        // A map's value: [0, 24).
        let voff = r.below(80) as i64 - 30;
        let mut p = vec![
            ins(0x62, 10, 0, -4, 1),
            ins(0xbf, 2, 10, 0, 0),
            ins(0x07, 2, 0, 0, -4),
        ];
        p.extend(ldmap(1, arr));
        p.push(call(1));
        p.push(ins(0x55, 0, 0, 1, 0));
        p.push(exit());
        p.push(ins(st, 0, 0, voff as i16, 1));
        p.push(ins(MOV_K, 0, 0, 0, 0));
        p.push(exit());
        let inside = voff >= 0 && voff + size <= 24;
        let got = w.sock_prog(&p);
        assert_eq!(got.is_ok(), inside, "value {voff} {size}: {got:?}");
        // Through a pointer moved by arithmetic past its region and back: refused only where
        // the access lands.
        let mut p = vec![ins(0xbf, 1, 10, 0, 0)];
        p.extend(ld64(2, (off as u64).wrapping_add(1 << 40)));
        p.push(ins(0x0f, 1, 2, 0, 0));
        p.extend(ld64(2, 1 << 40));
        p.push(ins(0x1f, 1, 2, 0, 0));
        p.push(ins(st, 1, 0, 0, 1));
        p.push(ins(MOV_K, 0, 0, 0, 0));
        p.push(exit());
        let inside = off >= -512 && off + size <= 0;
        assert_eq!(w.sock_prog(&p).is_ok(), inside);
    }
    // The context: each field of a socket at its width, nothing past its 80 bytes, no write to
    // a field a socket program at creation may not write.
    for off in -8i16..96 {
        for (ld, size) in [(0x61u8, 4i16), (0x69, 2), (0x71, 1), (0x79, 8)] {
            let p = vec![ins(ld, 0, 1, off, 0), exit()];
            let ok = off >= 0 && off + size <= 80 && size <= 4 && off % size == 0;
            assert_eq!(w.sock_prog(&p).is_ok(), ok, "ctx load {off} {size}");
        }
        let p = vec![ins(0x62, 1, 0, off, 5), ins(MOV_K, 0, 0, 0, 0), exit()];
        let ok = matches!(off, 0 | 16 | 20);
        assert_eq!(w.sock_prog(&p).is_ok(), ok, "ctx store {off}");
    }
}

#[test]
fn pointers_keep_to_their_rules() {
    let mut w = World::new();
    let arr = w.map(2, 4, 8, 1, 0).unwrap();
    // A register read before it is written.
    assert!(w.sock_prog(&[ins(0xbf, 0, 3, 0, 0), exit()]).is_err());
    // A pointer returned, multiplied, moved into 32 bits, compared with a number.
    assert!(w.sock_prog(&[ins(0xbf, 0, 10, 0, 0), exit()]).is_err());
    assert!(
        w.sock_prog(&[ins(0x27, 1, 0, 0, 2), ins(MOV_K, 0, 0, 0, 0), exit()])
            .is_err()
    );
    assert!(w.sock_prog(&[ins(0xbc, 0, 10, 0, 0), exit()]).is_err());
    assert!(
        w.sock_prog(&[ins(MOV_K, 0, 0, 0, 0), ins(0x25, 10, 0, 0, 5), exit()])
            .is_err()
    );
    // A pointer is not NULL; two of one region compare by offset; their difference a number.
    let p = [
        ins(MOV_K, 0, 0, 0, 7),
        ins(0x15, 10, 0, 1, 0),
        ins(0xbf, 2, 10, 0, 0),
        ins(0x07, 2, 0, 0, -8),
        ins(0x2d, 10, 2, 1, 0),
        ins(MOV_K, 0, 0, 0, 9),
        ins(0xbf, 3, 10, 0, 0),
        ins(0x1f, 3, 2, 0, 0),
        ins(0x0f, 0, 3, 0, 0),
        exit(),
    ];
    assert_eq!(w.sock_prog(&p), Ok(7 + 8));
    // A pointer spilled to the stack comes back whole; part of it, or a pointer stored in a
    // map, is refused; a number written over it is a number.
    let spill = |tail: &[u64]| {
        let mut p = vec![ins(0x7b, 10, 1, -8, 0)];
        p.extend_from_slice(tail);
        p
    };
    assert_eq!(
        w.sock_prog(&spill(&[
            ins(0x79, 2, 10, -8, 0),
            ins(0x61, 0, 2, 4, 0),
            exit()
        ])),
        Ok(2)
    );
    assert!(
        w.sock_prog(&spill(&[ins(0x61, 0, 10, -8, 0), exit()]))
            .is_err()
    );
    assert_eq!(
        w.sock_prog(&spill(&[
            ins(0x62, 10, 0, -4, 3),
            ins(0x61, 0, 10, -4, 0),
            exit()
        ])),
        Ok(3)
    );
    let mut p = vec![
        ins(0x62, 10, 0, -4, 0),
        ins(0xbf, 2, 10, 0, 0),
        ins(0x07, 2, 0, 0, -4),
    ];
    p.extend(ldmap(1, arr));
    p.push(call(1));
    p.push(ins(0x55, 0, 0, 1, 0));
    p.push(exit());
    p.push(ins(0x7b, 0, 10, 0, 0));
    p.push(ins(MOV_K, 0, 0, 0, 0));
    p.push(exit());
    assert!(w.sock_prog(&p).is_err());
    // A map is not memory, and a helper's bytes may not hold a pointer.
    let mut p = ldmap(1, arr).to_vec();
    p.push(ins(0x61, 0, 1, 0, 0));
    p.push(exit());
    assert!(w.sock_prog(&p).is_err());
    let mut p = vec![
        ins(0x7b, 10, 10, -8, 0),
        ins(0xbf, 2, 10, 0, 0),
        ins(0x07, 2, 0, 0, -4),
    ];
    p.extend(ldmap(1, arr));
    p.push(call(1));
    p.push(ins(MOV_K, 0, 0, 0, 0));
    p.push(exit());
    assert!(w.sock_prog(&p).is_err());
}

#[test]
fn calls_keep_each_frames_registers_and_stack() {
    let mut w = World::new();
    // main: r6 = 5; stack[-8] = 11; call f; r0 += r6 + stack[-8]; exit
    // f:    r6 = 100; stack[-8] = 1000; r0 = r1 + 1; exit (r1 = 41)
    let p = [
        ins(MOV_K, 6, 0, 0, 5),
        ins(0x7a, 10, 0, -8, 11),
        ins(MOV_K, 1, 0, 0, 41),
        ins(CALL, 0, 1, 0, 4),
        ins(0x0f, 0, 6, 0, 0),
        ins(0x79, 2, 10, -8, 0),
        ins(0x0f, 0, 2, 0, 0),
        exit(),
        ins(MOV_K, 6, 0, 0, 100),
        ins(0x7a, 10, 0, -8, 1000),
        ins(0xbf, 0, 1, 0, 0),
        ins(0x07, 0, 0, 0, 1),
        exit(),
    ];
    assert_eq!(w.sock_prog(&p), Ok(42 + 5 + 11));
    // A pointer to the caller's stack reaches it from the callee.
    let p = [
        ins(0x7a, 10, 0, -8, 3),
        ins(0xbf, 1, 10, 0, 0),
        ins(CALL, 0, 1, 0, 1),
        exit(),
        ins(0x79, 0, 1, -8, 0),
        exit(),
    ];
    assert_eq!(w.sock_prog(&p), Ok(3));
    // Recursion stops at eight frames.
    let p = [
        ins(MOV_K, 0, 0, 0, 0),
        ins(CALL, 0, 1, 0, 1),
        exit(),
        ins(CALL, 0, 1, 0, -1),
        exit(),
    ];
    assert_eq!(w.sock_prog(&p), Err("calls nested past eight frames"));
}

#[test]
fn no_run_goes_on_without_end() {
    let mut w = World::new();
    let p = [ins(MOV_K, 0, 0, 0, 0), ins(JA, 0, 0, -1, 0), exit()];
    assert_eq!(w.sock_prog(&p), Err("ran past its bound of steps"));
    // A helper's copies count: a key as large as a hash takes, looked up again and again.
    let h = w.map(1, 512, 8, 4, 0).unwrap();
    let mut p = vec![ins(0xbf, 2, 10, 0, 0), ins(0x07, 2, 0, 0, -512)];
    p.extend(ldmap(1, h));
    p.push(call(1));
    p.push(ins(JA, 0, 0, -6, 0));
    p.push(exit());
    let fd = w.load_as(SOCK, CREATE, &p).unwrap();
    let mut ctx = Context::Sock(sock(1));
    let out = w.run(fd, &mut ctx, &mut Rings::default());
    assert!(matches!(
        out,
        Err(Fault {
            why: "ran past its bound of steps",
            ..
        })
    ));
    // The bound is exact: a loop of k rounds takes 2k + 2 steps.
    let k = |k: u64| {
        [
            ins(MOV_K, 0, 0, 0, 0),
            ins(0x07, 0, 0, 0, 1),
            ins(0x55, 0, 0, -2, k as i32),
            exit(),
        ]
    };
    assert_eq!(
        w.sock_prog(&k((MAX_STEPS - 2) / 2)),
        Ok((MAX_STEPS - 2) / 2)
    );
    assert_eq!(
        w.sock_prog(&k((MAX_STEPS - 2) / 2 + 1)),
        Err("ran past its bound of steps")
    );
}

#[test]
fn maps_are_read_and_written_by_their_helpers() {
    let mut w = World::new();
    let h = w.map(1, 4, 8, 2, 0).unwrap();
    let a = w.map(2, 4, 8, 4, 0).unwrap();
    let pc = w.map(5, 4, 4, 2, 0).unwrap();
    // key 7 = value 0x55 in each; then the lookup's value doubled in place; then delete.
    let prog = |fd: u32, delete: bool| {
        let mut tail = Vec::new();
        if delete {
            tail.extend(ldmap(1, fd));
            tail.extend([ins(0xbf, 2, 10, 0, 0), ins(0x07, 2, 0, 0, -4), call(3)]);
        } else {
            tail.push(ins(MOV_K, 0, 0, 0, 0));
        }
        let t = tail.len() as i16;
        let mut p = vec![
            ins(0x62, 10, 0, -4, 7),
            ins(0x7a, 10, 0, -16, 0x55),
            ins(0xbf, 2, 10, 0, 0),
            ins(0x07, 2, 0, 0, -4),
            ins(0xbf, 3, 10, 0, 0),
            ins(0x07, 3, 0, 0, -16),
            ins(MOV_K, 4, 0, 0, 0),
        ];
        p.extend(ldmap(1, fd));
        p.push(call(2));
        p.push(ins(0x55, 0, 0, 9 + t, 0));
        p.extend(ldmap(1, fd));
        p.extend([ins(0xbf, 2, 10, 0, 0), ins(0x07, 2, 0, 0, -4), call(1)]);
        p.push(ins(0x15, 0, 0, 3 + t, 0));
        p.extend([
            ins(0x61, 1, 0, 0, 0),
            ins(0x27, 1, 0, 0, 2),
            ins(0x63, 0, 1, 0, 0),
        ]);
        p.extend(tail);
        p.push(exit());
        p
    };
    assert_eq!(w.sock_prog(&prog(h, false)), Ok(0));
    assert_eq!(
        w.lookup(h, &7u32.to_le_bytes(), 8),
        Ok(0xaau64.to_le_bytes().to_vec())
    );
    // The array's key 7 is past its four: the update says E2BIG.
    assert_eq!(
        w.sock_prog(&prog(a, false)),
        Ok((-(Errno::E2BIG.0 as i64)) as u64)
    );
    assert_eq!(w.sock_prog(&prog(h, true)), Ok(0));
    assert_eq!(w.lookup(h, &7u32.to_le_bytes(), 8), Err(Errno::ENOENT));
    // A per-CPU value: the run is the first CPU's, the others kept.
    w.update(
        pc,
        &7u32.to_le_bytes(),
        &[1, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0],
        0,
    )
    .unwrap();
    assert_eq!(w.sock_prog(&prog(pc, false)), Ok(0));
    assert_eq!(
        w.lookup(pc, &7u32.to_le_bytes(), 16),
        Ok(vec![0xaa, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0])
    );
    // An array element written to zeros through its pointer is not held.
    let held = |w: &World| w.bpf.map(w.obj(a)).unwrap().elems.len();
    assert_eq!(held(&w), 0);
    let mut p = vec![
        ins(0x62, 10, 0, -4, 1),
        ins(0xbf, 2, 10, 0, 0),
        ins(0x07, 2, 0, 0, -4),
    ];
    p.extend(ldmap(1, a));
    p.push(call(1));
    p.push(ins(0x15, 0, 0, 2, 0));
    p.push(ins(0x7a, 0, 0, 0, 1));
    p.push(ins(0x7a, 0, 0, 0, 0));
    p.push(ins(MOV_K, 0, 0, 0, 0));
    p.push(exit());
    assert_eq!(w.sock_prog(&p), Ok(0));
    assert_eq!(held(&w), 0);
}

#[test]
fn a_map_value_by_address_and_a_read_only_map() {
    let mut w = World::new();
    let a = w.map(2, 4, 16, 1, 0).unwrap();
    // `BPF_PSEUDO_MAP_VALUE` with offset 8: the value's second word.
    let p = [
        ins(LD_DW, 1, 2, 0, a as i32),
        ins(0, 0, 0, 0, 8),
        ins(0x7a, 1, 0, 0, 77),
        ins(0x79, 0, 1, 0, 0),
        exit(),
    ];
    assert_eq!(w.sock_prog(&p), Ok(77));
    let mut v = [0u8; 16];
    v[8] = 77;
    assert_eq!(w.lookup(a, &0u32.to_le_bytes(), 16), Ok(v.to_vec()));
    // A map its programs may only read (`BPF_F_RDONLY_PROG`).
    let ro = w.map(2, 4, 16, 1, 128).unwrap();
    let p = [
        ins(LD_DW, 1, 2, 0, ro as i32),
        0,
        ins(0x7a, 1, 0, 0, 1),
        ins(MOV_K, 0, 0, 0, 0),
        exit(),
    ];
    assert_eq!(
        w.sock_prog(&p),
        Err("a write to a map its programs may only read")
    );
    let p = [
        ins(LD_DW, 1, 2, 0, ro as i32),
        0,
        ins(0x79, 0, 1, 0, 0),
        exit(),
    ];
    assert_eq!(w.sock_prog(&p), Ok(0));
}

#[test]
fn an_lpm_lookup_finds_the_longest_prefix_and_an_lru_lookup_is_a_use() {
    let mut w = World::new();
    let t = w.map(11, 8, 8, 4, 1).unwrap();
    w.update(t, &v4(8, [10, 0, 0, 0]), &1u64.to_le_bytes(), 0)
        .unwrap();
    w.update(t, &v4(24, [10, 1, 2, 0]), &2u64.to_le_bytes(), 0)
        .unwrap();
    let find = |addr: [u8; 4]| {
        let k = u64::from_le_bytes(v4(32, addr).try_into().unwrap());
        let mut p = ld64(1, k).to_vec();
        p.push(ins(0x7b, 10, 1, -8, 0));
        p.push(ins(0xbf, 2, 10, 0, 0));
        p.push(ins(0x07, 2, 0, 0, -8));
        p.extend(ldmap(1, t));
        p.push(call(1));
        p.push(ins(0x15, 0, 0, 1, 0));
        p.push(ins(0x79, 0, 0, 0, 0));
        p.push(exit());
        p
    };
    assert_eq!(w.sock_prog(&find([10, 1, 2, 3])), Ok(2));
    assert_eq!(w.sock_prog(&find([10, 9, 9, 9])), Ok(1));
    assert_eq!(w.sock_prog(&find([11, 0, 0, 0])), Ok(0));
    // An LRU hash of two: 1 and 2 written, 1 looked up by a program, 3 written; 2 goes.
    let l = w.map(9, 4, 8, 2, 0).unwrap();
    for k in 1u32..=2 {
        w.update(l, &k.to_le_bytes(), &[1; 8], 0).unwrap();
    }
    let mut p = vec![
        ins(0x62, 10, 0, -4, 1),
        ins(0xbf, 2, 10, 0, 0),
        ins(0x07, 2, 0, 0, -4),
    ];
    p.extend(ldmap(1, l));
    p.push(call(1));
    p.push(ins(MOV_K, 0, 0, 0, 0));
    p.push(exit());
    assert_eq!(w.sock_prog(&p), Ok(0));
    w.update(l, &3u32.to_le_bytes(), &[1; 8], 0).unwrap();
    assert!(w.lookup(l, &1u32.to_le_bytes(), 8).is_ok());
    assert_eq!(w.lookup(l, &2u32.to_le_bytes(), 8), Err(Errno::ENOENT));
}

#[test]
fn the_tasks_facts_and_the_cookies() {
    let mut w = World::new();
    for (id, want) in [
        (14, 100u64 << 32 | 101),
        (15, 10_001u64 << 32 | 10_000),
        (5, 5_000_000),
        (125, 5_000_000),
        (8, 0),
        (46, 1),
        (122, 1),
    ] {
        assert_eq!(w.sock_prog(&[call(id), exit()]), Ok(want), "helper {id}");
    }
    // The network namespace's cookie with no context.
    assert_eq!(
        w.sock_prog(&[ins(MOV_K, 1, 0, 0, 0), call(122), exit()]),
        Ok(1)
    );
    // A helper this machine does not have.
    assert!(w.sock_prog(&[call(6), exit()]).is_err());
}

fn storage_map(w: &mut World, value: u32) -> u32 {
    let b = load_btf(w, &btf_int()).unwrap();
    let a = Attr8::new(72)
        .u32(0, 24)
        .u32(4, 4)
        .u32(8, value)
        .u32(16, 1)
        .u32(48, b)
        .u32(52, 1)
        .u32(56, 1);
    w.call(cmd::MAP_CREATE, &a.0).unwrap() as u32
}

#[test]
fn socket_storage_is_made_kept_and_freed_with_its_socket() {
    let mut w = World::new();
    let s = storage_map(&mut w, 16);
    // get(map, sk, NULL, flags); none: 0; with the flag to make it, value[0] += 1; r0 = value[0].
    let p = |flags: i32| {
        let mut p = vec![ins(0xbf, 6, 1, 0, 0)];
        p.extend(ldmap(1, s));
        p.extend([
            ins(0xbf, 2, 6, 0, 0),
            ins(MOV_K, 3, 0, 0, 0),
            ins(MOV_K, 4, 0, 0, flags),
        ]);
        p.push(call(107));
        p.push(ins(0x55, 0, 0, 1, 0));
        p.push(exit());
        if flags == 1 {
            p.extend([ins(MOV_K, 3, 0, 0, 1), ins(0xdb, 0, 3, 0, 0)]);
        }
        p.extend([ins(0x79, 0, 0, 0, 0), exit()]);
        p
    };
    let fd = w.load_as(SOCK, CREATE, &p(1)).unwrap();
    let without = w.load_as(SOCK, CREATE, &p(0)).unwrap();
    let used = w.bpf.used;
    let mut rings = Rings::default();
    let mut ctx1 = Context::Sock(sock(1));
    let mut ctx2 = Context::Sock(sock(2));
    assert_eq!(w.run(without, &mut ctx1, &mut rings).unwrap().ret, 0);
    assert_eq!(w.bpf.used, used);
    assert_eq!(w.run(fd, &mut ctx1, &mut rings).unwrap().ret, 1);
    assert_eq!(w.run(fd, &mut ctx1, &mut rings).unwrap().ret, 2);
    assert_eq!(w.run(fd, &mut ctx2, &mut rings).unwrap().ret, 1);
    assert_eq!(w.run(without, &mut ctx1, &mut rings).unwrap().ret, 2);
    assert!(w.bpf.used > used);
    w.checkpoint();
    assert_eq!(w.run(without, &mut ctx2, &mut rings).unwrap().ret, 1);
    w.bpf.sock_gone(1);
    w.bpf.sock_gone(2);
    assert_eq!(w.bpf.used, used);
    assert_eq!(w.run(without, &mut ctx1, &mut rings).unwrap().ret, 0);
    // Past the limit, no storage: NULL.
    let mut w = World::with(Limits { bytes: 1 << 16 });
    let s2 = storage_map(&mut w, 4000);
    let _ = s;
    let mut p = ldmap(1, s2).to_vec();
    p.insert(0, ins(0xbf, 6, 1, 0, 0));
    p.push(ins(0xbf, 2, 6, 0, 0));
    p.push(ins(MOV_K, 3, 0, 0, 0));
    p.push(ins(MOV_K, 4, 0, 0, 1));
    p.push(call(107));
    p.push(ins(0x15, 0, 0, 1, 0));
    p.push(ins(MOV_K, 0, 0, 0, 1));
    p.push(exit());
    let fd = w.load_as(SOCK, CREATE, &p).unwrap();
    let mut made = 0;
    for c in 1..100 {
        let mut ctx = Context::Sock(sock(c));
        if w.run(fd, &mut ctx, &mut rings).unwrap().ret != 0 {
            made += 1;
        }
    }
    assert!(made > 0 && made < 99, "{made}");
    assert!(w.bpf.used <= w.bpf.limits.bytes);
}

/// The records a consumer would read from `ring` from its position: each record's length,
/// discarded or not, and bytes; the busy one stops it.
fn consume(rings: &Rings, ring: ObjId, size: u64) -> Vec<(bool, Vec<u8>)> {
    let mem = &rings.0[&ring];
    let word = |at: u64| u64::from_le_bytes(mem[at as usize..at as usize + 8].try_into().unwrap());
    let (mut cons, prod) = (word(0), word(4096));
    let mut out = Vec::new();
    while cons < prod {
        let at = 8192 + (cons & (size - 1));
        let h = u32::from_le_bytes(mem[at as usize..at as usize + 4].try_into().unwrap());
        if h & (1 << 31) != 0 {
            break;
        }
        let len = u64::from(h & !(3 << 30));
        let data: Vec<u8> = (0..len)
            .map(|i| mem[(8192 + ((cons + 8 + i) & (size - 1))) as usize])
            .collect();
        out.push((h & (1 << 30) != 0, data));
        cons += (len + 8 + 7) & !7;
    }
    out
}

#[test]
fn a_ring_buffer_takes_records_as_its_documentation_says() {
    let mut w = World::new();
    let mut rings = Rings::default();
    let rb = w.ring(&mut rings, 4096);
    let obj = w.obj(rb);
    // reserve 12, write "abcdefghijkl" as three words, submit; reserve 3, discard; output 5
    // bytes from the stack; query the bytes available.
    let mut p = ldmap(1, rb).to_vec();
    p.extend([ins(MOV_K, 2, 0, 0, 12), ins(MOV_K, 3, 0, 0, 0), call(131)]);
    p.push(ins(0x55, 0, 0, 2, 0));
    p.push(ins(MOV_K, 0, 0, 0, 99));
    p.push(exit());
    p.push(ins(0x62, 0, 0, 0, 0x6463_6261));
    p.push(ins(0x62, 0, 0, 4, 0x6867_6665));
    p.push(ins(0x62, 0, 0, 8, 0x6c6b_6a69));
    p.extend([ins(0xbf, 1, 0, 0, 0), ins(MOV_K, 2, 0, 0, 0), call(132)]);
    p.extend(ldmap(1, rb));
    p.extend([ins(MOV_K, 2, 0, 0, 3), ins(MOV_K, 3, 0, 0, 0), call(131)]);
    p.push(ins(0x15, 0, 0, 3, 0));
    p.extend([ins(0xbf, 1, 0, 0, 0), ins(MOV_K, 2, 0, 0, 0), call(133)]);
    p.push(ins(0x62, 10, 0, -8, 0x7a79_7877));
    p.push(ins(0x72, 10, 0, -4, 0x76));
    p.extend(ldmap(1, rb));
    p.extend([
        ins(0xbf, 2, 10, 0, 0),
        ins(0x07, 2, 0, 0, -8),
        ins(MOV_K, 3, 0, 0, 5),
        ins(MOV_K, 4, 0, 0, 0),
        call(130),
    ]);
    p.extend(ldmap(1, rb));
    p.extend([ins(MOV_K, 2, 0, 0, 0), call(134)]);
    p.push(exit());
    let fd = w.load_as(SOCK, CREATE, &p).unwrap();
    let mut ctx = Context::Sock(sock(1));
    let ran = w.run(fd, &mut ctx, &mut rings).unwrap();
    assert_eq!(ran.ret, 24 + 16 + 16);
    // The consumer was at the first record when it was submitted: one wakeup.
    assert_eq!(ran.wake, vec![obj]);
    assert_eq!(
        consume(&rings, obj, 4096),
        vec![
            (false, b"abcdefghijkl".to_vec()),
            (true, vec![0; 3]),
            (false, b"wxyzv".to_vec()),
        ]
    );
    // The consumer moves past them; the next runs wrap around the data's end.
    rings.0.get_mut(&obj).unwrap()[..8].copy_from_slice(&56u64.to_le_bytes());
    for _ in 0..200 {
        let ran = w.run(fd, &mut ctx, &mut rings).unwrap();
        let recs = consume(&rings, obj, 4096);
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[0].1, b"abcdefghijkl");
        assert_eq!(ran.ret, 56);
        let mem = rings.0.get_mut(&obj).unwrap();
        let prod = u64::from_le_bytes(mem[4096..4104].try_into().unwrap());
        mem[..8].copy_from_slice(&prod.to_le_bytes());
    }
}

#[test]
fn a_record_is_its_bytes_and_ends_with_its_run() {
    let mut w = World::new();
    let mut rings = Rings::default();
    let rb = w.ring(&mut rings, 4096);
    let obj = w.obj(rb);
    // reserve 12; store 4 bytes at `at`; submit.
    let prog = |at: i16, submit: bool| {
        let mut p = ldmap(1, rb).to_vec();
        p.extend([ins(MOV_K, 2, 0, 0, 12), ins(MOV_K, 3, 0, 0, 0), call(131)]);
        p.push(ins(0x55, 0, 0, 1, 0));
        p.push(exit());
        p.push(ins(0x62, 0, 0, at, 7));
        if submit {
            p.extend([ins(0xbf, 1, 0, 0, 0), ins(MOV_K, 2, 0, 0, 0), call(132)]);
        }
        p.extend([ins(MOV_K, 0, 0, 0, 0), exit()]);
        p
    };
    for at in -4i16..16 {
        let fd = w.load_as(SOCK, CREATE, &prog(at, true)).unwrap();
        let before = consume(&rings, obj, 4096).len();
        let out = w.run(fd, &mut Context::Sock(sock(1)), &mut rings);
        assert_eq!(out.is_ok(), (0..=8).contains(&at), "{at}");
        // A run that faults with its record open discards it: a reader passes over it.
        let recs = consume(&rings, obj, 4096);
        assert_eq!(recs.len(), before + 1);
        assert_eq!(recs.last().unwrap().0, out.is_err());
        w.close(fd);
    }
    // A record neither submitted nor discarded ends the run in a fault, and is discarded.
    let fd = w.load_as(SOCK, CREATE, &prog(0, false)).unwrap();
    let out = w.run(fd, &mut Context::Sock(sock(1)), &mut rings);
    assert_eq!(
        out.map_err(|f| f.why),
        Err("a ring buffer record neither submitted nor discarded")
    );
    assert!(consume(&rings, obj, 4096).last().unwrap().0);
    // A record submitted twice, or used after, is a fault.
    let mut p = prog(0, true);
    let at = p.len() - 2;
    p.splice(at..at, [ins(0x62, 6, 0, 0, 1)]);
    p.splice(at - 3..at - 3, [ins(0xbf, 6, 0, 0, 0)]);
    let fd = w.load_as(SOCK, CREATE, &p).unwrap();
    assert_eq!(
        w.run(fd, &mut Context::Sock(sock(1)), &mut rings)
            .map_err(|f| f.why),
        Err("a record already submitted or discarded")
    );
}

#[test]
fn a_hash_element_deleted_under_its_pointer_is_a_fault() {
    let mut w = World::new();
    let h = w.map(1, 4, 8, 4, 0).unwrap();
    w.update(h, &1u32.to_le_bytes(), &[3; 8], 0).unwrap();
    let mut p = vec![
        ins(0x62, 10, 0, -4, 1),
        ins(0xbf, 2, 10, 0, 0),
        ins(0x07, 2, 0, 0, -4),
    ];
    p.extend(ldmap(1, h));
    p.push(call(1));
    p.push(ins(0x15, 0, 0, 7, 0));
    p.push(ins(0xbf, 6, 0, 0, 0));
    p.extend(ldmap(1, h));
    p.extend([ins(0xbf, 2, 10, 0, 0), ins(0x07, 2, 0, 0, -4), call(3)]);
    p.push(ins(0x79, 0, 6, 0, 0));
    p.push(exit());
    assert_eq!(w.sock_prog(&p), Err("an element that was deleted"));
}

#[test]
fn a_ring_buffers_consumer_position_is_untrusted() {
    let mut w = World::new();
    let mut rings = Rings::default();
    let rb = w.ring(&mut rings, 4096);
    let obj = w.obj(rb);
    // reserve r6 bytes; if made, submit with flags 0 and return 1.
    let mut p = vec![ins(MOV_K, 6, 0, 0, 0)];
    p.extend(ldmap(1, rb));
    p.extend([
        ins(0xbf, 2, 6, 0, 0),
        ins(0x07, 2, 0, 0, 100),
        ins(MOV_K, 3, 0, 0, 0),
        call(131),
    ]);
    p.push(ins(0x55, 0, 0, 1, 0));
    p.push(exit());
    p.extend([
        ins(0xbf, 1, 0, 0, 0),
        ins(MOV_K, 2, 0, 0, 0),
        call(132),
        ins(MOV_K, 0, 0, 0, 1),
        exit(),
    ]);
    let fd = w.load_as(SOCK, CREATE, &p).unwrap();
    let mut ctx = Context::Sock(sock(1));
    let mut r = Rng(17);
    for round in 0..400 {
        let prod = if round % 2 == 0 {
            edgy(&mut r)
        } else {
            r.below(1 << 20)
        };
        let cons = match round % 6 {
            0 => prod.wrapping_add(8),       // ahead
            1 => prod.wrapping_add(1 << 40), // far ahead
            2 => prod.wrapping_sub(3) | 1,   // unaligned
            3 => u64::MAX,
            4 => prod.wrapping_sub(4096), // full
            _ => prod,
        };
        let mem = rings.0.get_mut(&obj).unwrap();
        mem[..8].copy_from_slice(&cons.to_le_bytes());
        mem[4096..4104].copy_from_slice(&prod.to_le_bytes());
        let ran = w.run(fd, &mut ctx, &mut rings).unwrap();
        let mem = &rings.0[&obj];
        let after = u64::from_le_bytes(mem[4096..4104].try_into().unwrap());
        // A record is made only where the room the positions say there is holds it.
        let room = prod.wrapping_add(112).wrapping_sub(cons) < 4096;
        assert_eq!(ran.ret == 1, room, "cons {cons:#x} prod {prod:#x}");
        assert_eq!(after, if room { prod.wrapping_add(112) } else { prod });
    }
}

fn sockopt(optval: Vec<u8>) -> Context {
    Context::Sockopt(Sockopt {
        sock: sock(4),
        level: 1,
        optname: 2,
        optlen: optval.len() as i32,
        retval: 0,
        optval,
    })
}

#[test]
fn an_option_program_reads_its_bytes_within_their_end() {
    let mut w = World::new();
    // if (optval + 4 > optval_end) return 1; *(u32 *)optval = 0x01020304; optlen = 4;
    // retval = 0 (getsockopt), return 1.
    let p = [
        ins(0x79, 2, 1, 8, 0),
        ins(0x79, 3, 1, 16, 0),
        ins(0xbf, 4, 2, 0, 0),
        ins(0x07, 4, 0, 0, 4),
        ins(0x2d, 4, 3, 5, 0),
        ins(0x62, 2, 0, 0, 0x0102_0304),
        ins(0x62, 1, 0, 32, 4),
        ins(0x62, 1, 0, 36, 0),
        ins(MOV_K, 0, 0, 0, 1),
        exit(),
        ins(MOV_K, 0, 0, 0, 1),
        exit(),
    ];
    let fd = w.load_as(SOCKOPT, GETSOCKOPT, &p).unwrap();
    let mut ctx = sockopt(vec![0xff; 16]);
    if let Context::Sockopt(o) = &mut ctx {
        o.retval = -22;
    }
    let ran = w.run(fd, &mut ctx, &mut Rings::default()).unwrap();
    assert_eq!((ran.ret, ran.retval), (1, 0));
    let Context::Sockopt(o) = &ctx else {
        unreachable!()
    };
    assert_eq!(o.optlen, 4);
    assert_eq!(&o.optval[..4], &[4, 3, 2, 1]);
    // Too short a buffer: the program leaves it be.
    let mut ctx = sockopt(vec![0xff; 3]);
    let ran = w.run(fd, &mut ctx, &mut Rings::default()).unwrap();
    assert_eq!(ran.ret, 1);
    let Context::Sockopt(o) = &ctx else {
        unreachable!()
    };
    assert_eq!(o.optval, vec![0xff; 3]);
    // Without the check, the write past the end is refused.
    let p = [
        ins(0x79, 2, 1, 8, 0),
        ins(0x62, 2, 0, 0, 1),
        ins(MOV_K, 0, 0, 0, 1),
        exit(),
    ];
    let fd = w.load_as(SOCKOPT, GETSOCKOPT, &p).unwrap();
    assert_eq!(
        w.run(fd, &mut sockopt(vec![0; 3]), &mut Rings::default()),
        Err(Fault {
            insn: 1,
            why: "an access out of bounds"
        })
    );
    // A set program may change the level and name but has no retval field; it has the helpers.
    let p = [
        ins(0x62, 1, 0, 24, 6),
        ins(0x62, 1, 0, 28, 7),
        ins(0xb4, 1, 0, 0, -1),
        call(187),
        call(186),
        exit(),
    ];
    let fd = w.load_as(SOCKOPT, SETSOCKOPT, &p).unwrap();
    let mut ctx = sockopt(vec![]);
    let ran = w.run(fd, &mut ctx, &mut Rings::default()).unwrap();
    assert_eq!((ran.ret, ran.retval), (u64::MAX, -1));
    let Context::Sockopt(o) = &ctx else {
        unreachable!()
    };
    assert_eq!((o.level, o.optname), (6, 7));
    let p = [ins(0x62, 1, 0, 36, 0), ins(MOV_K, 0, 0, 0, 1), exit()];
    let fd = w.load_as(SOCKOPT, SETSOCKOPT, &p).unwrap();
    assert!(
        w.run(fd, &mut sockopt(vec![]), &mut Rings::default())
            .is_err()
    );
    // The socket behind `sk`: its fields read, never written.
    let p = [ins(0x79, 2, 1, 0, 0), ins(0x61, 0, 2, 4, 0), exit()];
    let fd = w.load_as(SOCKOPT, GETSOCKOPT, &p).unwrap();
    assert_eq!(
        w.run(fd, &mut sockopt(vec![]), &mut Rings::default())
            .unwrap()
            .ret,
        2
    );
    let p = [
        ins(0x79, 2, 1, 0, 0),
        ins(0x62, 2, 0, 16, 1),
        ins(MOV_K, 0, 0, 0, 1),
        exit(),
    ];
    let fd = w.load_as(SOCKOPT, GETSOCKOPT, &p).unwrap();
    assert!(
        w.run(fd, &mut sockopt(vec![]), &mut Rings::default())
            .is_err()
    );
}

#[test]
fn an_address_program_rewrites_what_its_point_lets_it() {
    let mut w = World::new();
    // user_ip4 = 127.0.0.1; user_port = htons(53) (as the word's first two bytes).
    let p = [
        ins(0x62, 1, 0, 4, i32::from_le_bytes([127, 0, 0, 1])),
        ins(0x62, 1, 0, 24, i32::from_le_bytes([0, 53, 0, 0])),
        ins(0x61, 0, 1, 28, 0),
        exit(),
    ];
    let fd = w.load_as(ADDR, CONNECT4, &p).unwrap();
    let mut ctx = Context::SockAddr(SockAddr {
        user_family: 2,
        user_ip4: [10, 0, 0, 9],
        user_port: 80,
        sock: sock(5),
        ..SockAddr::default()
    });
    assert_eq!(w.run(fd, &mut ctx, &mut Rings::default()).unwrap().ret, 2);
    let Context::SockAddr(a) = &ctx else {
        unreachable!()
    };
    assert_eq!((a.user_ip4, a.user_port), ([127, 0, 0, 1], 53));
    // A connect program for IPv4 may not write an IPv6 address or a send's source.
    for off in [8i16, 40, 44, 28] {
        let p = [ins(0x62, 1, 0, off, 1), ins(MOV_K, 0, 0, 0, 1), exit()];
        let fd = w.load_as(ADDR, CONNECT4, &p).unwrap();
        assert!(
            w.run(fd, &mut ctx.clone(), &mut Rings::default()).is_err(),
            "{off}"
        );
    }
    // A context of another type is refused before anything runs.
    let p = w.obj(fd);
    assert_eq!(
        w.bpf.run(
            p,
            &mut Context::Sock(sock(1)),
            task(),
            &mut Rings::default()
        ),
        Err(Errno::EINVAL)
    );
}

/// A random program of instructions this machine knows, with operands near the edges.
fn random_program(r: &mut Rng, maps: &[u32]) -> Vec<u64> {
    const CODES: [u8; 40] = [
        0xb7, 0xbf, 0x07, 0x0f, 0x17, 0x1f, 0x27, 0x37, 0x3f, 0x47, 0x57, 0x67, 0x77, 0x87, 0x97,
        0xa7, 0xc7, 0xb4, 0x04, 0x34, 0x94, 0xdc, 0xd4, 0x05, 0x15, 0x1d, 0x25, 0x2d, 0x55, 0x65,
        0x16, 0xa5, 0x85, 0x95, 0x18, 0x61, 0x79, 0x63, 0x7b, 0x7a,
    ];
    // Registers written first, as a load on Linux would insist; then the random part.
    let mut p: Vec<u64> = [0, 2, 3, 4, 5, 6, 7, 8, 9]
        .into_iter()
        .map(|d| ins(MOV_K, d, 0, 0, edgy(r) as i32))
        .collect();
    let n = p.len() + 1 + r.below(24) as usize;
    while p.len() < n {
        let code = CODES[r.below(CODES.len() as u64) as usize];
        let class = code & 7;
        let x = code & 8 != 0;
        let reg = |r: &mut Rng, n: u64| r.below(n) as u8;
        let mem = |r: &mut Rng| r.below(80) as i16 - 64;
        // Fields as the load takes them, so that most programs are taken; forward jumps only,
        // so that these runs end (the bound of steps has its own test).
        let (dst, src, off, imm) = match code {
            0x85 => {
                let id = [
                    1, 2, 3, 5, 14, 46, 107, 122, 130, 131, 132, 133, 134, 186, 187,
                ];
                (0, 0, 0, id[r.below(15) as usize])
            }
            0x95 => (0, 0, 0, 0),
            0x05 => (0, 0, r.below(4) as i16, 0),
            0x61 | 0x79 => (reg(r, 10), reg(r, 11), mem(r), 0),
            0x63 | 0x7b => (reg(r, 11), reg(r, 11), mem(r), 0),
            0x7a => (reg(r, 11), 0, mem(r), edgy(r) as i32),
            0xd4 | 0xdc => (reg(r, 10), 0, 0, [16, 32, 64][r.below(3) as usize]),
            0x87 => (reg(r, 10), 0, 0, 0),
            _ if class == 5 || class == 6 => {
                let (s, k) = if x {
                    (reg(r, 11), 0)
                } else {
                    (0, edgy(r) as i32)
                };
                (reg(r, 11), s, r.below(4) as i16, k)
            }
            _ => {
                let k = match code & 0xf0 {
                    _ if x => 0,
                    0x30 | 0x90 => (edgy(r) as i32) | 1,
                    0x60 | 0x70 | 0xc0 => r.below(if class == 7 { 64 } else { 32 }) as i32,
                    _ => edgy(r) as i32,
                };
                (reg(r, 10), if x { reg(r, 11) } else { 0 }, 0, k)
            }
        };
        if code == 0x18 {
            let (s, imm) = match r.below(3) {
                0 => (0u8, edgy(r) as i32),
                _ => (
                    1,
                    *maps.get(r.below(maps.len() as u64) as usize).unwrap_or(&0) as i32,
                ),
            };
            p.push(ins(code, reg(r, 10), s, 0, imm));
            p.push(0);
        } else {
            p.push(ins(code, dst, src, off, imm));
        }
    }
    p.push(exit());
    p
}

#[test]
fn random_programs_never_panic_and_run_the_same_twice() {
    let mut r = Rng(23);
    let mut taken = 0;
    let mut ran = 0;
    for round in 0..3000 {
        let mut ws = [World::new(), World::new()];
        let mut rings = [Rings::default(), Rings::default()];
        let mut fds = Vec::new();
        for (w, rings) in ws.iter_mut().zip(rings.iter_mut()) {
            let h = w.map(1, 4, 8, 4, 0).unwrap();
            let a = w.map(2, 4, 8, 4, 0).unwrap();
            let rb = w.ring(rings, 4096);
            fds = vec![h, a, rb];
        }
        let p = random_program(&mut r, &fds);
        let (ty, attach) = [(SOCK, CREATE), (SOCKOPT, GETSOCKOPT), (ADDR, CONNECT4)][round % 3];
        let ctx = match ty {
            SOCK => Context::Sock(sock(r.next())),
            SOCKOPT => sockopt(vec![0x5a; r.below(40) as usize]),
            _ => Context::SockAddr(SockAddr {
                sock: sock(3),
                ..SockAddr::default()
            }),
        };
        let mut outs = Vec::new();
        for (w, rings) in ws.iter_mut().zip(rings.iter_mut()) {
            let Ok(fd) = w.load_as(ty, attach, &p) else {
                continue;
            };
            let mut c = ctx.clone();
            let out = w.run(fd, &mut c, rings);
            outs.push((out, c, w.bpf.encode(), rings.clone()));
        }
        if outs.len() == 2 {
            taken += 1;
            ran += usize::from(outs[0].0.is_ok());
            assert_eq!(outs[0], outs[1], "the same run twice");
        }
    }
    assert!(
        taken > 1000 && ran > 100,
        "{taken} taken, {ran} ran to the end"
    );
}

/// The bound of steps bounds the work: the worst programs found for each thing a run may do at
/// a cost (a large key searched, an element of a large key used, a large value made, as many
/// elements as a run may point into, socket storage made and freed, records copied, calls) end
/// at the bound, or at the elements' limit, within a second in a release build.
#[test]
fn the_worst_programs_end_at_their_bound_soon() {
    extern crate std;
    use std::time::Instant;
    let mut w = World::new();
    let mut rings = Rings::default();
    let big = w.map(2, 4, 1 << 20, 1, 0).unwrap();
    let hash = w.map(1, 1 << 19, 8, 4, 0).unwrap();
    for i in 0..4u8 {
        let mut k = vec![0u8; 1 << 19];
        k[(1 << 19) - 1] = i;
        w.update(hash, &k, &[i; 8], 0).unwrap();
    }
    let wide = w.map(2, 4, 4 << 20, 16, 0).unwrap();
    let many = w.map(2, 4, 8, 8192, 0).unwrap();
    let st = storage_map(&mut w, 4000);
    let rb = w.ring(&mut rings, 1 << 20);
    let mut programs: Vec<(&str, Vec<u64>)> = Vec::new();
    // A key of 512 KiB looked up again and again.
    let mut p = vec![ins(LD_DW, 6, 2, 0, big as i32), 0];
    p.extend(ldmap(1, hash));
    p.extend([ins(0xbf, 2, 6, 0, 0), call(1), ins(JA, 0, 0, -5, 0)]);
    programs.push(("large keys searched", p));
    // An element of a 512 KiB key read again and again.
    let mut p = vec![ins(LD_DW, 6, 2, 0, big as i32), 0];
    p.extend(ldmap(1, hash));
    p.extend([
        ins(0xbf, 2, 6, 0, 0),
        call(1),
        ins(0x55, 0, 0, 2, 0),
        ins(MOV_K, 0, 0, 0, 0),
        exit(),
    ]);
    p.extend([ins(0x79, 3, 0, 0, 0), ins(JA, 0, 0, -2, 0)]);
    programs.push(("an element of a large key used", p));
    // Array elements of 4 MiB made one after another; then as many elements as a run may hold.
    for (name, map, store) in [
        ("large values made", wide, 0x72u8),
        ("4,096 elements", many, 0x7a),
    ] {
        let mut p = vec![
            ins(MOV_K, 7, 0, 0, 0),
            ins(0x63, 10, 7, -4, 0),
            ins(0xbf, 2, 10, 0, 0),
            ins(0x07, 2, 0, 0, -4),
        ];
        p.extend(ldmap(1, map));
        p.extend([
            call(1),
            ins(0x55, 0, 0, 2, 0),
            ins(MOV_K, 0, 0, 0, 0),
            exit(),
        ]);
        p.extend([
            ins(store, 0, 0, 0, 1),
            ins(0x07, 7, 0, 0, 1),
            ins(JA, 0, 0, -12, 0),
        ]);
        programs.push((name, p));
    }
    // Socket storage of 4,000 bytes made and freed.
    let mut p = vec![ins(0xbf, 6, 1, 0, 0)];
    p.extend(ldmap(1, st));
    p.extend([
        ins(0xbf, 2, 6, 0, 0),
        ins(MOV_K, 3, 0, 0, 0),
        ins(MOV_K, 4, 0, 0, 1),
        call(107),
    ]);
    p.extend(ldmap(1, st));
    p.extend([ins(0xbf, 2, 6, 0, 0), call(108), ins(JA, 0, 0, -11, 0)]);
    programs.push(("socket storage made and freed", p));
    // Records of 512 bytes output until the ring is full, and refused after.
    let mut p = ldmap(1, rb).to_vec();
    p.extend([
        ins(0xbf, 2, 10, 0, 0),
        ins(0x07, 2, 0, 0, -512),
        ins(MOV_K, 3, 0, 0, 512),
        ins(MOV_K, 4, 0, 0, 0),
        call(130),
        ins(JA, 0, 0, -8, 0),
    ]);
    programs.push(("records copied", p));
    // A call and its return, again and again.
    let p = vec![
        ins(CALL, 0, 1, 0, 1),
        ins(JA, 0, 0, -2, 0),
        ins(MOV_K, 0, 0, 0, 0),
        exit(),
    ];
    programs.push(("calls", p));
    // A million plain steps: loads and stores of the stack.
    let p = vec![
        ins(0x7a, 10, 0, -8, 1),
        ins(0x79, 3, 10, -8, 0),
        ins(JA, 0, 0, -3, 0),
    ];
    programs.push(("plain steps", p));
    for (name, p) in programs {
        let fd = w
            .load_as(SOCK, CREATE, &p)
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let start = Instant::now();
        let out = w.run(fd, &mut Context::Sock(sock(9)), &mut rings);
        let took = start.elapsed();
        let why = out.map_err(|f| f.why);
        assert!(
            why == Err("ran past its bound of steps")
                || why == Err("pointers into more elements than a run may hold"),
            "{name}: {why:?}"
        );
        std::eprintln!("{name}: {why:?} in {took:?}");
        if !cfg!(debug_assertions) {
            assert!(took.as_millis() < 1000, "{name} took {took:?}");
        }
        w.close(fd);
    }
}
