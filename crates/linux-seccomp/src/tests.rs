//! The filter machine's laws, over programs and data from a small deterministic generator, and
//! a few programs written by hand.

extern crate std;

use alloc::vec;
use alloc::vec::Vec;

use super::*;

fn stmt(code: u16, k: u32) -> Insn {
    Insn {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> Insn {
    Insn { code, jt, jf, k }
}

const ALLOW: Insn = Insn {
    code: RET | K,
    jt: 0,
    jf: 0,
    k: SECCOMP_RET_ALLOW,
};

/// `action` for system call `nr`, the rest allowed.
fn on(nr: u32, action: u32) -> Filter {
    Filter::new(&[
        stmt(LD | W | ABS, 0),
        jump(JMP | JEQ | K, nr, 0, 1),
        stmt(RET | K, action),
        ALLOW,
    ])
    .unwrap()
}

fn call(nr: i32) -> Data {
    Data {
        nr,
        arch: AUDIT_ARCH_AARCH64,
        ip: 0x40_1000,
        args: [1, 2, 3, 4, 5, 6],
    }
}

/// A xorshift generator: the same programs every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    /// An instruction near the ones seccomp takes, often one of them.
    fn insn(&mut self, len: usize) -> Insn {
        const CODES: [u16; 30] = [
            0x20, 0x28, 0x30, 0x40, 0x80, 0x81, 0x00, 0x01, 0x60, 0x61, 0x02, 0x03, 0x04, 0x0c,
            0x34, 0x3c, 0x64, 0x6c, 0x74, 0x84, 0x94, 0xa4, 0x05, 0x15, 0x1d, 0x25, 0x45, 0x06,
            0x16, 0x07,
        ];
        let code = if self.below(8) == 0 {
            self.next() as u16
        } else {
            CODES[self.below(CODES.len() as u64) as usize]
        };
        let k = match self.below(4) {
            0 => self.below(70) as u32,
            1 => self.below(len as u64 + 2) as u32,
            2 => [
                SECCOMP_RET_ALLOW,
                SECCOMP_RET_ERRNO | 5,
                SECCOMP_RET_TRAP,
                0,
            ][self.below(4) as usize],
            _ => self.next() as u32,
        };
        let j = (len as u64).min(255) + 2;
        Insn {
            code,
            jt: self.below(j) as u8,
            jf: self.below(j) as u8,
            k,
        }
    }

    fn program(&mut self) -> Vec<Insn> {
        let len = 1 + self.below(12) as usize;
        let mut p: Vec<Insn> = (0..len).map(|_| self.insn(len)).collect();
        if self.below(2) == 0
            && let Some(last) = p.last_mut()
        {
            *last = stmt(RET | [K, A][self.below(2) as usize], last.k);
        }
        p
    }

    fn data(&mut self) -> Data {
        Data {
            nr: self.below(300) as i32,
            arch: if self.below(8) == 0 {
                self.next() as u32
            } else {
                AUDIT_ARCH_AARCH64
            },
            ip: self.next(),
            args: [0; 6].map(|_: u64| {
                if self.below(2) == 0 {
                    self.below(4)
                } else {
                    self.next()
                }
            }),
        }
    }
}

/// Every program is refused or taken without a panic; one taken runs on any data to a return
/// (never off its end), its jumps stay in it, and it ends with a return.
#[test]
fn any_program_is_refused_or_runs_to_a_return() {
    let mut r = Rng(0x2545_f491_4f6c_dd1d);
    let mut taken = 0;
    for _ in 0..200_000 {
        let p = r.program();
        let Ok(f) = Filter::new(&p) else {
            continue;
        };
        taken += 1;
        assert_eq!(f.insns(), &p[..]);
        assert!(matches!(p.last().map(|i| i.code), Some(0x06 | 0x16)));
        for _ in 0..4 {
            let d = r.data();
            assert!(
                f.exec(|off| Some(d.word(off))).is_some(),
                "{p:?} fell off on {d:?}"
            );
        }
    }
    assert!(
        taken > 2_000,
        "the generator reaches programs that are taken: {taken}"
    );
}

/// The bytes of an instruction come back.
#[test]
fn instructions_round_trip_through_bytes() {
    let mut r = Rng(7);
    for _ in 0..1000 {
        let b = r.next().to_le_bytes();
        assert_eq!(Insn::from_bytes(b).to_bytes(), b);
    }
}

/// A chain's answer is the lowest action of its filters' answers, newest of equals; the
/// remembered numbers change no answer.
#[test]
fn a_chain_answers_the_lowest_action_of_its_filters() {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..3_000 {
        let mut chain = Chain::EMPTY;
        let mut filters = Vec::new();
        for _ in 0..1 + r.below(4) {
            let p = loop {
                let p = r.program();
                if Filter::new(&p).is_ok() {
                    break p;
                }
            };
            filters.push(p.clone());
            chain = chain.push(Filter::new(&p).unwrap()).unwrap();
        }
        assert_eq!(chain.len() as usize, filters.len());
        for _ in 0..8 {
            let d = r.data();
            let answers: Vec<u32> = filters
                .iter()
                .rev()
                .map(|p| Filter::new(p).unwrap().run(&d))
                .collect();
            let mut want = SECCOMP_RET_ALLOW;
            for a in answers {
                if ((a & SECCOMP_RET_ACTION_FULL) as i32)
                    < ((want & SECCOMP_RET_ACTION_FULL) as i32)
                {
                    want = a;
                }
            }
            assert_eq!(chain.run(&d), want);
            assert_eq!(chain.run_all(&d), want);
        }
    }
}

#[test]
fn priorities_and_data_are_linux_s() {
    let chain = |a: u32, b: u32| {
        Chain::EMPTY
            .push(on(173, a))
            .unwrap()
            .push(on(173, b))
            .unwrap()
            .run(&call(173))
    };
    let e = |n| SECCOMP_RET_ERRNO | n;
    assert_eq!(chain(e(1), e(2)), e(2), "the newest of equals");
    assert_eq!(chain(e(3), SECCOMP_RET_ALLOW), e(3));
    assert_eq!(chain(SECCOMP_RET_ALLOW, e(4)), e(4));
    assert_eq!(chain(e(5), SECCOMP_RET_TRAP | 6), SECCOMP_RET_TRAP | 6);
    assert_eq!(
        chain(SECCOMP_RET_TRAP, SECCOMP_RET_KILL_PROCESS),
        SECCOMP_RET_KILL_PROCESS
    );
    assert_eq!(chain(SECCOMP_RET_LOG, e(7)), e(7));
    assert_eq!(chain(SECCOMP_RET_TRACE, e(8)), e(8));
    assert_eq!(chain(SECCOMP_RET_USER_NOTIF, e(9)), e(9));
    assert_eq!(
        chain(0x0001_0000, e(1)),
        0x0001_0000,
        "below ERRNO, above KILL_THREAD"
    );
    assert_eq!(chain(SECCOMP_RET_KILL_THREAD, SECCOMP_RET_ALLOW), 0);
    assert_eq!(Action::of(0x0001_0000), Action::KillProcess);
    assert_eq!(Action::of(e(5000)), Action::Errno(4095));
    assert_eq!(Action::of(SECCOMP_RET_TRAP | 0x42), Action::Trap(0x42));
    assert!(Action::available(SECCOMP_RET_LOG));
    assert!(!Action::available(e(5)));
    assert!(!Action::available(0x0001_0000));
}

#[test]
fn the_checks_refuse_what_seccomp_refuses() {
    let refused: Vec<(&str, Vec<Insn>)> = vec![
        ("empty", vec![]),
        ("ld abs 64", vec![stmt(0x20, 64), ALLOW]),
        ("ld abs 2", vec![stmt(0x20, 2), ALLOW]),
        ("ld h abs", vec![stmt(0x28, 0), ALLOW]),
        ("ld b abs", vec![stmt(0x30, 0), ALLOW]),
        ("ld w ind", vec![stmt(0x40, 0), ALLOW]),
        ("ldx msh", vec![stmt(0xb1, 0), ALLOW]),
        ("div k 0", vec![stmt(0x34, 0), ALLOW]),
        ("mod k 3", vec![stmt(0x94, 3), ALLOW]),
        ("lsh k 32", vec![stmt(0x64, 32), ALLOW]),
        ("rsh k 32", vec![stmt(0x74, 32), ALLOW]),
        ("ja out", vec![stmt(0x05, 1), ALLOW]),
        ("ja huge", vec![stmt(0x05, u32::MAX), ALLOW]),
        ("jeq jt out", vec![jump(0x15, 0, 1, 0), ALLOW]),
        ("jeq jf out", vec![jump(0x15, 0, 0, 1), ALLOW]),
        ("last not ret", vec![stmt(0x00, 0)]),
        ("ret x", vec![stmt(0x0e, 0)]),
        ("ld mem unset", vec![stmt(0x60, 0), ALLOW]),
        ("st 16", vec![stmt(0x02, 16), ALLOW]),
        ("ldx mem unset", vec![stmt(0x61, 0), ALLOW]),
        (
            "one path",
            vec![jump(0x15, 0, 0, 1), stmt(0x02, 0), stmt(0x60, 0), ALLOW],
        ),
        ("unknown", vec![stmt(0xff, 0), ALLOW]),
        (
            "a jump over the write",
            vec![stmt(0x05, 1), stmt(0x02, 0), stmt(0x60, 0), ALLOW],
        ),
    ];
    for (name, p) in refused {
        assert_eq!(Filter::new(&p).err(), Some(Errno::EINVAL), "{name}");
    }
    let taken: Vec<(&str, Vec<Insn>)> = vec![
        ("ld abs 60", vec![stmt(0x20, 60), ALLOW]),
        ("ld w len", vec![stmt(0x80, 0), ALLOW]),
        ("ldx w len", vec![stmt(0x81, 0), ALLOW]),
        ("div k 2", vec![stmt(0x34, 2), ALLOW]),
        ("xor", vec![stmt(0xa4, 3), ALLOW]),
        ("lsh k 31", vec![stmt(0x64, 31), ALLOW]),
        ("neg", vec![stmt(0x84, 0), ALLOW]),
        ("ja in", vec![stmt(0x05, 0), ALLOW]),
        ("jset x", vec![jump(0x4d, 0, 0, 0), ALLOW]),
        ("ret a", vec![stmt(0x00, SECCOMP_RET_ALLOW), stmt(0x16, 0)]),
        ("mem set", vec![stmt(0x02, 3), stmt(0x60, 3), ALLOW]),
        ("tax txa", vec![stmt(0x07, 0), stmt(0x87, 0), ALLOW]),
        ("unknown action", vec![stmt(0x06, 0x0001_0000)]),
        (
            "written before a jump",
            vec![stmt(0x02, 0), stmt(0x05, 0), stmt(0x60, 0), ALLOW],
        ),
    ];
    for (name, p) in taken {
        assert!(Filter::new(&p).is_ok(), "{name}");
    }
    let mut long = vec![stmt(0x05, 0); 4095];
    long.push(ALLOW);
    assert!(Filter::new(&long).is_ok());
    long.insert(0, stmt(0x05, 0));
    assert_eq!(Filter::new(&long).err(), Some(Errno::EINVAL));
}

#[test]
fn a_thread_s_filters_total_at_most_32768_instructions() {
    let mut long = vec![stmt(0x05, 0); 4095];
    long.push(ALLOW);
    let mut chain = Chain::EMPTY;
    for _ in 0..7 {
        chain = chain.push(Filter::new(&long).unwrap()).unwrap();
    }
    // 4096 + 7 * 4100 > 32768.
    assert_eq!(
        chain.push(Filter::new(&long).unwrap()).err(),
        Some(Errno::ENOMEM)
    );
    let short = |n: usize| {
        let mut p = vec![stmt(0x05, 0); n - 1];
        p.push(ALLOW);
        Filter::new(&p).unwrap()
    };
    // 28700 taken: 4068 more fit exactly.
    assert!(chain.push(short(4068)).is_ok());
    assert_eq!(chain.push(short(4069)).err(), Some(Errno::ENOMEM));
}

#[test]
fn shared_filters_and_their_ancestors() {
    let a = Chain::EMPTY.push(on(1, SECCOMP_RET_ERRNO | 1)).unwrap();
    let b = a.push(on(2, SECCOMP_RET_ERRNO | 2)).unwrap();
    let c = a.push(on(3, SECCOMP_RET_ERRNO | 3)).unwrap();
    assert!(Chain::EMPTY.is_ancestor_of(&b));
    assert!(a.is_ancestor_of(&b) && a.is_ancestor_of(&c) && b.is_ancestor_of(&b));
    assert!(!b.is_ancestor_of(&a) && !b.is_ancestor_of(&c) && !c.is_ancestor_of(&b));
    assert!(a.clone().same(&a) && b.prev().same(&a) && a.key() == c.prev().key());
    assert!(
        !Chain::EMPTY.push(on(1, 0)).unwrap().same(&a),
        "equal programs are not shared"
    );
    assert_eq!((b.len(), Chain::EMPTY.len()), (2, 0));
}

#[test]
fn the_runtime_is_classic_bpf_s() {
    // Division by an X of 0 returns 0; a shift by X shifts by its low five bits.
    let div = Filter::new(&[stmt(0x01, 0), stmt(0x3c, 0), stmt(0x16, 0)]).unwrap();
    assert_eq!(div.run(&call(0)), SECCOMP_RET_KILL_THREAD);
    let shift = Filter::new(&[
        stmt(0x00, 1),
        stmt(0x01, 33),
        stmt(0x6c, 0),
        stmt(0x04, SECCOMP_RET_ERRNO),
        stmt(0x16, 0),
    ])
    .unwrap();
    assert_eq!(shift.run(&call(0)), SECCOMP_RET_ERRNO | 2);
    // The words of seccomp_data: number, arch, address, arguments, low word first.
    let d = Data {
        nr: 64,
        arch: AUDIT_ARCH_AARCH64,
        ip: 0x1111_2222_3333_4444,
        args: [0x99, 0x5555_6666_7777_8888, 0, 0, 0, 0xaaaa_bbbb_cccc_dddd],
    };
    let word = |off| {
        Filter::new(&[stmt(0x20, off), stmt(0x16, 0)])
            .unwrap()
            .run(&d)
    };
    assert_eq!(
        [0, 4, 8, 12, 16, 20, 24, 28, 56, 60].map(word),
        [
            64,
            AUDIT_ARCH_AARCH64,
            0x3333_4444,
            0x1111_2222,
            0x99,
            0,
            0x7777_8888,
            0x5555_6666,
            0xcccc_dddd,
            0xaaaa_bbbb
        ]
    );
}

#[test]
fn numbers_always_allowed_are_remembered() {
    // A filter on write's first argument: write is not always allowed, getpid is.
    let f = Filter::new(&[
        stmt(0x20, 0),
        jump(0x15, 64, 0, 3),
        stmt(0x20, 16),
        jump(0x15, 99, 0, 1),
        stmt(0x06, SECCOMP_RET_ERRNO | 21),
        ALLOW,
    ])
    .unwrap();
    assert!(f.allows_always(172));
    assert!(!f.allows_always(64));
    let chain = Chain::EMPTY.push(f).unwrap();
    let mut d = call(64);
    d.args[0] = 99;
    assert_eq!(chain.run(&d), SECCOMP_RET_ERRNO | 21);
    d.args[0] = 98;
    assert_eq!(chain.run(&d), SECCOMP_RET_ALLOW);
    // Another arch is never taken from what is remembered.
    let other = Chain::EMPTY.push(on(172, SECCOMP_RET_ALLOW)).unwrap();
    let arch_check = Filter::new(&[
        stmt(0x20, 4),
        jump(0x15, AUDIT_ARCH_AARCH64, 1, 0),
        stmt(0x06, SECCOMP_RET_KILL_PROCESS),
        ALLOW,
    ])
    .unwrap();
    let chain = other.push(arch_check).unwrap();
    let mut d = call(172);
    d.arch = 0x4000_003e;
    assert_eq!(chain.run(&d), SECCOMP_RET_KILL_PROCESS);
}

/// A full chain of one-instruction filters (6554: each but the newest counts 4 more) is dropped
/// without recursing
/// once per filter: on a 64 KiB stack natively, on the default stack under wasm.
#[test]
fn a_full_chain_drops_in_constant_stack() {
    fn full() -> Chain {
        let mut c = Chain::EMPTY;
        while let Ok(next) = c.push(Filter::new(&[ALLOW]).unwrap()) {
            c = next;
        }
        assert_eq!(c.len(), 6554);
        c
    }
    #[cfg(not(target_family = "wasm"))]
    std::thread::Builder::new()
        .stack_size(64 * 1024)
        .spawn(|| drop(full()))
        .unwrap()
        .join()
        .unwrap();
    #[cfg(target_family = "wasm")]
    drop(full());
    // A shared tail outlives the chain dropped above it.
    let tail = full();
    let longer = tail.prev();
    drop(tail);
    assert_eq!(longer.len(), 6553);
}
