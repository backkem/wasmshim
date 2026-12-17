//! Programs attached to cgroups: the attach flags' rules as the uapi header states them, the
//! effective programs of a group, and a hook's run of them (its answer, a fault refusing the
//! call and putting the context back).

use super::*;

const MULTI: u32 = 2;
const OVERRIDE: u32 = 1;
const REPLACE: u32 = 4;
const EPERM: i32 = -(Errno::EPERM.0 as i32);

/// `mark = mark * 10 + d`, then `r0 = ret`: a socket program at creation.
fn marker(d: i32, ret: i32) -> Vec<u64> {
    vec![
        ins(0x61, 2, 1, 16, 0),
        ins(0x27, 2, 0, 0, 10),
        ins(0x07, 2, 0, 0, d),
        ins(0x63, 1, 2, 16, 0),
        ins(MOV_K, 0, 0, 0, ret),
        exit(),
    ]
}

/// Sets `mark` to 9, then reads past the context's end.
fn faulter() -> Vec<u64> {
    vec![
        ins(0x62, 1, 0, 16, 9),
        ins(0x61, 2, 1, 200, 0),
        ins(MOV_K, 0, 0, 0, 1),
        exit(),
    ]
}

impl World {
    fn attach(&mut self, group: u32, prog: u32, at: u32, flags: u32) -> Result<u64, Errno> {
        self.attach_replacing(group, prog, at, flags, 0)
    }

    fn attach_replacing(
        &mut self,
        group: u32,
        prog: u32,
        at: u32,
        flags: u32,
        replace: u32,
    ) -> Result<u64, Errno> {
        let a = Attr8::new(32)
            .u32(0, group)
            .u32(4, prog)
            .u32(8, at)
            .u32(12, flags)
            .u32(16, replace);
        let out = self.call(cmd::PROG_ATTACH, &a.0);
        self.check();
        out
    }

    fn detach(&mut self, group: u32, prog: u32, at: u32) -> Result<u64, Errno> {
        let a = Attr8::new(32).u32(0, group).u32(4, prog).u32(8, at);
        let out = self.call(cmd::PROG_DETACH, &a.0);
        self.check();
        out
    }

    /// `BPF_PROG_QUERY`: the flags and the programs' ids, at most `cap` of them.
    fn query(
        &mut self,
        group: u32,
        at: u32,
        effective: bool,
        cap: u32,
    ) -> (Result<u64, Errno>, u32, Vec<u32>) {
        let ids = self.m.put(&vec![0u8; 4 * cap as usize + 4]);
        let a = Attr8::new(64)
            .u32(0, group)
            .u32(4, at)
            .u32(8, u32::from(effective))
            .u64(16, ids)
            .u32(24, cap);
        let out = self.call(cmd::PROG_QUERY, &a.0);
        let back = self.attr_at(64);
        let flags = u32::from_le_bytes(back[12..16].try_into().unwrap());
        let n = u32::from_le_bytes(back[24..28].try_into().unwrap());
        let shown = n.min(cap) as usize;
        let got = self.m.get(ids, 4 * shown);
        let list = got
            .chunks(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
            .collect();
        (out, flags, list)
    }

    fn id(&self, fd: u32) -> u32 {
        self.bpf.id_of(self.obj(fd)).unwrap()
    }

    /// The hook's run for the group behind `group`, on a new socket: the mark it ends with.
    fn create(&mut self, group: u32) -> (Hooked, u32) {
        let chain = self.m.groups[&group].clone();
        let mut ctx = Context::Sock(sock(7));
        let h = self
            .bpf
            .run_hook(&chain, CREATE, &mut ctx, task(), &mut Rings::default());
        self.check();
        let Context::Sock(s) = ctx else {
            unreachable!()
        };
        (h, s.mark)
    }
}

/// Groups 10 (the root) to 14, each the child of the one before, as descriptors 10 to 14.
fn five_deep() -> World {
    let mut w = World::new();
    for g in 0..5u64 {
        w.m.groups.insert(10 + g as u32, (0..=g).rev().collect());
    }
    w
}

#[test]
fn the_uapi_headers_example_runs_in_its_order() {
    // cgrp1 (MULTI A, B) > cgrp2 (OVERRIDE C) > cgrp3 (MULTI D) > cgrp4 (OVERRIDE E) >
    // cgrp5 (NONE F): an event in cgrp5 runs F, D, A, B.
    let mut w = five_deep();
    let p: Vec<u32> = (1..=6)
        .map(|d| w.load_as(SOCK, CREATE, &marker(d, 1)).unwrap())
        .collect();
    let [a, b, c, d, e, f] = p[..] else {
        unreachable!()
    };
    w.attach(10, a, CREATE, MULTI).unwrap();
    w.attach(10, b, CREATE, MULTI).unwrap();
    w.attach(11, c, CREATE, OVERRIDE).unwrap();
    w.attach(12, d, CREATE, MULTI).unwrap();
    w.attach(13, e, CREATE, OVERRIDE).unwrap();
    w.attach(14, f, CREATE, 0).unwrap();
    let ids = |w: &World, fds: &[u32]| fds.iter().map(|x| w.id(*x)).collect::<Vec<_>>();
    let (_, flags, got) = w.query(14, CREATE, true, 8);
    assert_eq!((flags, got), (0, ids(&w, &[f, d, a, b])));
    assert_eq!(
        w.create(14),
        (
            Hooked {
                retval: 0,
                faulted: false,
                wake: vec![]
            },
            6412
        )
    );
    w.checkpoint();
    w.detach(14, f, CREATE).unwrap();
    assert_eq!(w.query(14, CREATE, true, 8).2, ids(&w, &[e, d, a, b]));
    w.detach(12, d, CREATE).unwrap();
    assert_eq!(w.query(14, CREATE, true, 8).2, ids(&w, &[e, a, b]));
    w.detach(13, e, CREATE).unwrap();
    assert_eq!(w.query(14, CREATE, true, 8).2, ids(&w, &[c, a, b]));
    // A group's own programs and flags.
    let (_, flags, got) = w.query(10, CREATE, false, 8);
    assert_eq!((flags, got), (MULTI, ids(&w, &[a, b])));
    // Fewer places than programs: those that fit, and ENOSPC.
    let (out, _, got) = w.query(10, CREATE, false, 1);
    assert_eq!((out, got), (Err(Errno::ENOSPC), ids(&w, &[a])));
    w.checkpoint();
}

#[test]
fn attach_flags_are_kept_as_the_header_says() {
    let mut w = five_deep();
    let p: Vec<u32> = (1..=4)
        .map(|d| w.load_as(SOCK, CREATE, &marker(d, 1)).unwrap())
        .collect();
    let [p1, p2, p3, p4] = p[..] else {
        unreachable!()
    };
    let refs = |w: &World, fd| w.bpf.refs_of(w.obj(fd)).unwrap();
    // No flag: one program, and another takes its place; the same again is taken.
    w.attach(10, p1, CREATE, 0).unwrap();
    assert_eq!(w.bpf.attached(), 1 << CREATE);
    w.attach(10, p2, CREATE, 0).unwrap();
    assert_eq!((refs(&w, p1), refs(&w, p2)), (1, 2));
    w.attach(10, p2, CREATE, 0).unwrap();
    assert_eq!(w.query(10, CREATE, false, 4).2, vec![w.id(p2)]);
    // Flags given again as they are; none below a group of no flag.
    assert_eq!(w.attach(10, p1, CREATE, MULTI), Err(Errno::EPERM));
    assert_eq!(w.attach(10, p1, CREATE, OVERRIDE), Err(Errno::EPERM));
    assert_eq!(w.attach(11, p3, CREATE, 0), Err(Errno::EPERM));
    assert_eq!(w.attach(12, p3, CREATE, MULTI), Err(Errno::EPERM));
    // Flags that cannot be.
    assert_eq!(
        w.attach(10, p1, CREATE, MULTI | OVERRIDE),
        Err(Errno::EINVAL)
    );
    assert_eq!(w.attach(10, p1, CREATE, REPLACE), Err(Errno::EINVAL));
    assert_eq!(w.attach(10, p1, CREATE, 8), Err(Errno::EINVAL));
    // Detach: what is not there is ENOENT; with no program named, the one of a group of one.
    assert_eq!(w.detach(10, p1, CREATE), Err(Errno::ENOENT));
    assert_eq!(w.detach(11, p2, CREATE), Err(Errno::ENOENT));
    w.detach(10, 0, CREATE).unwrap();
    assert_eq!(w.bpf.attached(), 0);
    assert_eq!(refs(&w, p2), 1);
    // Many: in order, each once, replaced in place.
    w.attach(10, p1, CREATE, MULTI).unwrap();
    w.attach(10, p2, CREATE, MULTI).unwrap();
    assert_eq!(w.attach(10, p1, CREATE, MULTI), Err(Errno::EEXIST));
    w.attach_replacing(10, p3, CREATE, MULTI | REPLACE, p1)
        .unwrap();
    assert_eq!(w.query(10, CREATE, false, 4).2, vec![w.id(p3), w.id(p2)]);
    assert_eq!(
        w.attach_replacing(10, p4, CREATE, MULTI | REPLACE, p1),
        Err(Errno::ENOENT)
    );
    assert_eq!(
        w.attach_replacing(10, p2, CREATE, MULTI | REPLACE, p3),
        Err(Errno::EEXIST)
    );
    // With no program named, a group of many is EINVAL (seen).
    assert_eq!(w.detach(10, 0, CREATE), Err(Errno::EINVAL));
    // Below a group of many, any flags.
    w.attach(11, p4, CREATE, OVERRIDE).unwrap();
    w.attach(12, p1, CREATE, 0).unwrap();
    assert_eq!(w.attach(13, p2, CREATE, 0), Err(Errno::EPERM));
    w.checkpoint();
    // No more than MAX_PROGS in a group.
    let more: Vec<u32> = (0..MAX_PROGS as i32)
        .map(|d| w.load_as(SOCK, CREATE, &marker(d, 1)).unwrap())
        .collect();
    for (i, m) in more.iter().enumerate() {
        let out = w.attach(10, *m, CREATE, MULTI);
        assert_eq!(out.is_ok(), i + 2 < MAX_PROGS, "program {i}");
    }
    // A group gone takes its programs with it (descriptor 10 is group 0).
    w.bpf.group_gone(0);
    w.check();
    assert_eq!(w.query(14, CREATE, true, 8).2, vec![w.id(p1)]);
    w.bpf.group_gone(1);
    w.bpf.group_gone(2);
    assert_eq!(w.bpf.attached(), 0);
    w.check();
    w.checkpoint();
}

#[test]
fn attaching_is_asked_of_the_right_program_and_group() {
    let mut w = five_deep();
    let get = w
        .load_as(SOCKOPT, GETSOCKOPT, &[ins(MOV_K, 0, 0, 0, 1), exit()])
        .unwrap();
    // Loaded for getsockopt: not for setsockopt.
    assert_eq!(w.attach(10, get, SETSOCKOPT, 0), Err(Errno::EINVAL));
    // Not a cgroup.
    assert_eq!(w.attach(3, get, GETSOCKOPT, 0), Err(Errno::EBADF));
    // A hook not here (getsockname).
    let name = w
        .load_as(ADDR, 31, &[ins(MOV_K, 0, 0, 0, 1), exit()])
        .unwrap();
    assert_eq!(w.attach(10, name, 31, 0), Err(Errno::EOPNOTSUPP));
    // Who may: attach and detach whoever holds the descriptors, query only with
    // CAP_NET_ADMIN (seen).
    w.m.who.net_admin = false;
    assert_eq!(w.attach(10, get, GETSOCKOPT, 0), Ok(0));
    assert_eq!(w.query(10, GETSOCKOPT, false, 1).0, Err(Errno::EPERM));
    assert_eq!(w.detach(10, get, GETSOCKOPT), Ok(0));
    w.m.who.net_admin = true;
    // Ordering by another program is not a cgroup's.
    let a = Attr8::new(32)
        .u32(0, 10)
        .u32(4, get)
        .u32(8, GETSOCKOPT)
        .u32(20, 1);
    assert_eq!(w.call(cmd::PROG_ATTACH, &a.0), Err(Errno::EINVAL));
    w.attach(10, get, GETSOCKOPT, 0).unwrap();
    assert_eq!(w.bpf.attached(), 1 << GETSOCKOPT);
    // The per-packet hooks and sock_ops take their programs, which never run: said once each.
    let skb = w.load(8, &ret0()).unwrap();
    let ops = w.load(13, &ret0()).unwrap();
    w.bpf.take_notes();
    w.attach(10, skb, 0, MULTI).unwrap();
    w.attach(10, skb, 1, MULTI).unwrap();
    w.attach(11, skb, 0, 0).unwrap();
    w.attach(10, ops, 3, 0).unwrap();
    assert_eq!(w.bpf.take_notes().len(), 3);
    assert_eq!(w.bpf.attached(), 1 << GETSOCKOPT);
    assert_eq!(w.query(10, 0, false, 4).2, vec![w.id(skb)]);
    w.checkpoint();
    w.close(skb);
    w.close(ops);
    w.check();
}

#[test]
fn a_hook_runs_every_program_and_a_fault_refuses() {
    let mut w = five_deep();
    let one = w.load_as(SOCK, CREATE, &marker(1, 1)).unwrap();
    let two = w.load_as(SOCK, CREATE, &marker(2, 1)).unwrap();
    let no = w.load_as(SOCK, CREATE, &marker(3, 0)).unwrap();
    let bad = w.load_as(SOCK, CREATE, &faulter()).unwrap();
    let odd = w.load_as(SOCK, CREATE, &marker(4, 2)).unwrap();
    // Nothing attached: nothing runs, the call goes on.
    assert_eq!(
        w.create(14),
        (
            Hooked {
                retval: 0,
                faulted: false,
                wake: vec![]
            },
            0
        )
    );
    w.attach(10, one, CREATE, MULTI).unwrap();
    w.attach(12, two, CREATE, MULTI).unwrap();
    assert_eq!(w.create(14).1, 21);
    assert_eq!(w.create(11).1, 1);
    // A program that answers 0 refuses the call, and those after it still run.
    w.attach(12, no, CREATE, MULTI).unwrap();
    assert_eq!(
        w.create(14),
        (
            Hooked {
                retval: EPERM,
                faulted: false,
                wake: vec![]
            },
            231
        )
    );
    w.detach(12, no, CREATE).unwrap();
    // A fault refuses, and what the programs changed of the context is dropped; said once.
    w.bpf.take_notes();
    w.attach(12, bad, CREATE, MULTI).unwrap();
    let faulted = Hooked {
        retval: EPERM,
        faulted: true,
        wake: vec![],
    };
    assert_eq!(w.create(14), (faulted.clone(), 0));
    assert_eq!(w.create(13), (faulted.clone(), 0));
    let notes = w.bpf.take_notes();
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].contains("instruction 1"), "{notes:?}");
    // Its root's programs did not run either.
    assert_eq!(w.create(10).1, 1);
    w.checkpoint();
    // The fault said stays said across a checkpoint.
    assert_eq!(w.create(14), (faulted.clone(), 0));
    assert!(w.bpf.take_notes().is_empty());
    w.detach(12, bad, CREATE).unwrap();
    // An answer other than 0 or 1 is a fault too.
    w.attach(12, odd, CREATE, MULTI).unwrap();
    assert_eq!(w.create(14), (faulted, 0));
    assert_eq!(w.bpf.take_notes().len(), 1);
}

#[test]
fn an_option_hook_carries_retval_from_program_to_program() {
    let mut w = five_deep();
    // `retval = 0`, answer 1: an option the kernel refused, answered.
    let answer = w
        .load_as(
            SOCKOPT,
            GETSOCKOPT,
            &[ins(0x62, 1, 0, 36, 0), ins(MOV_K, 0, 0, 0, 1), exit()],
        )
        .unwrap();
    // Answer 0.
    let refuse = w
        .load_as(SOCKOPT, GETSOCKOPT, &[ins(MOV_K, 0, 0, 0, 0), exit()])
        .unwrap();
    let run = |w: &mut World| {
        let mut ctx = sockopt(vec![0; 8]);
        if let Context::Sockopt(o) = &mut ctx {
            o.retval = -92;
        }
        let chain = w.m.groups[&12].clone();
        w.bpf
            .run_hook(&chain, GETSOCKOPT, &mut ctx, task(), &mut Rings::default())
            .retval
    };
    assert_eq!(run(&mut w), -92, "nothing attached: the kernel's answer");
    w.attach(10, answer, GETSOCKOPT, MULTI).unwrap();
    assert_eq!(run(&mut w), 0);
    // The child's refusal first: the kernel's error stands, then the root's answer clears it.
    w.attach(12, refuse, GETSOCKOPT, 0).unwrap();
    assert_eq!(run(&mut w), 0);
    w.detach(10, answer, GETSOCKOPT).unwrap();
    assert_eq!(run(&mut w), -92, "an error already there is kept");
    w.checkpoint();
}

#[test]
fn each_hook_takes_its_own_answers() {
    // (attach type, answer, the call's answer, a fault)
    let cases = [
        (attach::INET4_BIND, 3, 0, false),
        (attach::INET4_BIND, 2, EPERM, false),
        (attach::INET4_BIND, 4, EPERM, true),
        (attach::UDP4_RECVMSG, 1, 0, false),
        (attach::UDP4_RECVMSG, 0, EPERM, true),
        (attach::INET4_CONNECT, 2, EPERM, true),
        (attach::INET4_POST_BIND, 2, EPERM, true),
        (attach::INET_SOCK_RELEASE, 0, EPERM, false),
    ];
    for (at, answer, retval, faulted) in cases {
        let mut w = five_deep();
        let ty = if matches!(at, attach::INET4_POST_BIND | attach::INET_SOCK_RELEASE) {
            9
        } else {
            18
        };
        let p = w
            .load_as(ty, at, &[ins(MOV_K, 0, 0, 0, answer), exit()])
            .unwrap();
        assert_eq!(w.attach(10, p, at, 0), Ok(0), "{at}");
        let mut ctx = if ty == 9 {
            Context::Sock(sock(7))
        } else {
            Context::SockAddr(SockAddr {
                user_family: 2,
                user_port: 80,
                sock: sock(7),
                ..SockAddr::default()
            })
        };
        let h = w
            .bpf
            .run_hook(&[0], at, &mut ctx, task(), &mut Rings::default());
        assert_eq!(
            (h.retval, h.faulted),
            (retval, faulted),
            "{at} answering {answer}"
        );
        assert_eq!(w.bpf.take_notes().len(), usize::from(faulted));
    }
}

#[test]
fn a_group_above_takes_a_program_whatever_its_descendants_hold() {
    // Linux 6.12 seen: only the groups above the one attached to are asked.
    let mut w = five_deep();
    let ps: Vec<u32> = (1..=3)
        .map(|d| w.load_as(9, CREATE, &marker(d, 1)).unwrap())
        .collect();
    w.attach(12, ps[0], CREATE, 0).unwrap();
    assert_eq!(w.attach(11, ps[1], CREATE, 0), Ok(0));
    // The group below keeps its own, which runs alone; one below it is refused.
    assert_eq!(w.create(12).1, 1);
    assert_eq!(w.attach(13, ps[2], CREATE, 0), Err(Errno::EPERM));
    assert_eq!(w.create(11).1, 2);
}
