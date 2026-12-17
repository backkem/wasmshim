//! The driver as processes use it: calls, objects, deaths and failures, each against what
//! Linux's driver does; and laws over random command streams.

use wasmshim_linux_abi::Errno;

use crate::testing::*;
use crate::uapi::{TransactionData, bc, br, flat_flags, ioctl, object, tf};
use crate::{Outcome, Queue, Work};

const S: u32 = 1; // a server: the context manager
const C: u32 = 2; // a client

fn world() -> World {
    let mut w = World::new();
    w.spawn(S);
    w.spawn(C);
    w
}

/// The server as context manager, looping on thread 10.
fn with_mgr(flags: u32) -> World {
    let mut w = world();
    let fbo = binder_obj(0, 0, flags);
    let at = w.put(S, &fbo);
    assert_eq!(
        w.ioctl(S, 10, ioctl::BINDER_SET_CONTEXT_MGR_EXT, at),
        Ok(Outcome::Done(0))
    );
    assert_eq!(
        w.wr_nb(S, 10, &enter_looper(), 0, false).0,
        Ok(Outcome::Done(0))
    );
    w
}

fn txn_of(r: &[Ret]) -> TransactionData {
    r.iter()
        .find_map(|r| match r {
            Ret::Transaction(t, _) | Ret::Reply(t) => Some(*t),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no transaction in {r:?}"))
}

/// Checks what must always hold of the driver's state.
fn laws(w: &World) {
    let b = &w.b;
    for (&pid, p) in &b.procs {
        assert_eq!(p.refs.len(), p.refs_by_node.len());
        for (&desc, r) in &p.refs {
            assert_eq!(p.refs_by_node.get(&r.node), Some(&desc));
            let n = b.nodes.get(&r.node).expect("a reference's node lives");
            assert!(n.refs.contains(&(pid, desc)));
            assert!(r.strong > 0 || r.weak > 0, "an empty reference is removed");
        }
        for (&ptr, n) in &p.nodes {
            assert_eq!(b.nodes[n].ptr, ptr);
            assert_eq!(b.nodes[n].proc, Some(pid));
        }
        if let Some(a) = &p.alloc {
            let mut at = 0;
            let mut was_free = false;
            for (&off, buf) in &a.buffers {
                assert_eq!(off, at);
                assert!(!(was_free && buf.free));
                was_free = buf.free;
                at = off + a.buffer_size(off);
            }
            assert_eq!(at, a.size);
            assert!(a.free_async_space <= a.size / 2);
        }
        for w in p.todo.iter().chain(&p.delivered_death) {
            work_lives(w, b);
        }
    }
    for (&id, n) in &b.nodes {
        let strong_refs = n
            .refs
            .iter()
            .filter(|(p, d)| b.procs[p].refs[d].strong > 0)
            .count() as u32;
        assert_eq!(n.internal_strong, strong_refs, "node {id}");
        for (p, d) in &n.refs {
            assert_eq!(b.procs[p].refs[d].node, id);
        }
        if n.proc.is_none() {
            assert!(
                !n.refs.is_empty(),
                "a dead node lives only while referred to"
            );
        }
    }
    for t in b.threads.values() {
        for w in &t.todo {
            work_lives(w, b);
        }
        if let Some(s) = t.stack {
            assert!(b.txns.contains_key(&s));
        }
    }
}

fn work_lives(w: &Work, b: &crate::Binder<u32, VecArea>) {
    match *w {
        Work::Txn(t) => assert!(b.txns.contains_key(&t)),
        Work::Node(n) => assert!(b.nodes.contains_key(&n)),
        Work::Death(d) => assert!(b.deaths.contains_key(&d)),
        _ => {}
    }
}

#[test]
fn version_threads_and_unknown_requests() {
    let mut w = world();
    let at = w.put(C, &[0xff; 4]);
    assert_eq!(
        w.ioctl(C, 20, ioctl::BINDER_VERSION, at),
        Ok(Outcome::Done(0))
    );
    assert_eq!(
        w.procs[&C].mem[(at - MEM) as usize..][..4],
        8i32.to_le_bytes()
    );
    // A version that cannot be written is EINVAL, as Linux's put_user failure there is.
    assert_eq!(w.ioctl(C, 20, ioctl::BINDER_VERSION, 8), Err(Errno::EINVAL));
    let n = w.put(C, &15u32.to_le_bytes());
    assert_eq!(
        w.ioctl(C, 20, ioctl::BINDER_SET_MAX_THREADS, n),
        Ok(Outcome::Done(0))
    );
    assert_eq!(w.b.procs[&(u64::from(C) * 1000)].max_threads, 15);
    assert_eq!(
        w.ioctl(C, 20, ioctl::BINDER_SET_MAX_THREADS, 8),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        w.ioctl(C, 20, ioctl::BINDER_SET_IDLE_TIMEOUT, n),
        Err(Errno::EINVAL)
    );
    assert_eq!(w.ioctl(C, 20, ioctl::BINDER_FREEZE, n), Err(Errno::EINVAL));
    assert_eq!(w.ioctl(C, 20, 0x1234, n), Err(Errno::EINVAL));
    assert_eq!(
        w.ioctl(C, 20, ioctl::BINDER_WRITE_READ, 8),
        Err(Errno::EFAULT)
    );
}

#[test]
fn mapping_rules() {
    let mut w = World::new();
    w.b.open(7, 0, 7, 0).unwrap();
    assert_eq!(w.b.mmap_check(7, 8, false), Err(Errno::EINVAL));
    assert_eq!(w.b.mmap_check(7, 7, true), Err(Errno::EPERM));
    assert_eq!(w.b.mmap_check(7, 7, false), Ok(()));
    w.b.mmap(7, AREA, 8 << 20, VecArea::new(4 << 20));
    assert_eq!(w.b.mmap_check(7, 7, false), Err(Errno::EBUSY));
    assert_eq!(w.b.procs[&7].alloc.as_ref().unwrap().size, 4 << 20);
}

#[test]
fn one_context_manager() {
    let mut w = with_mgr(0);
    let at = w.put(C, &0i32.to_le_bytes());
    assert_eq!(
        w.ioctl(C, 20, ioctl::BINDER_SET_CONTEXT_MGR, at),
        Err(Errno::EBUSY)
    );
    w.close(S);
    // The manager's uid is the first one's (1001): another euid may not take its place.
    assert_eq!(
        w.ioctl(C, 20, ioctl::BINDER_SET_CONTEXT_MGR, at),
        Err(Errno::EPERM)
    );
    w.procs.get_mut(&C).unwrap().euid = 1001;
    assert_eq!(
        w.ioctl(C, 20, ioctl::BINDER_SET_CONTEXT_MGR, at),
        Ok(Outcome::Done(0))
    );
}

#[test]
fn a_call_and_its_reply() {
    let mut w = with_mgr(0);
    let call = w.txn_cmd(C, bc::TRANSACTION, 0, 7, 0, b"hello", &[]);
    // The first read of a new thread returns at once.
    assert_eq!(w.wr(C, 20, &call), vec![Ret::Noop, Ret::Complete]);
    let (r, _, rets) = w.wr_nb(C, 20, &[], 256, false);
    assert_eq!((r, rets), (Ok(Outcome::Block), vec![]));
    let got = w.wr(S, 10, &[]);
    let t = txn_of(&got);
    assert!(matches!(got[1], Ret::Transaction(_, None)), "{got:?}");
    assert_eq!(
        (t.code, t.flags, t.sender_pid, t.sender_euid),
        (7, 0, C as i32, 1000 + C)
    );
    assert_eq!(w.area_bytes(S, t.buffer, t.data_size), b"hello");
    let mut reply = w.txn_cmd(S, bc::REPLY, 0, 0, 0, b"world!", &[]);
    reply.extend(cmd64(bc::FREE_BUFFER, t.buffer));
    assert_eq!(w.wr(S, 10, &reply), vec![Ret::Noop, Ret::Complete]);
    let got = w.wr(C, 20, &[]);
    let r = txn_of(&got);
    assert!(matches!(got[1], Ret::Reply(_)));
    assert_eq!(r.sender_pid, 0, "a reply names no sender");
    assert_eq!(w.area_bytes(C, r.buffer, r.data_size), b"world!");
    w.send(C, 20, &cmd64(bc::FREE_BUFFER, r.buffer));
    laws(&w);
}

#[test]
fn objects_become_handles_and_come_back() {
    let mut w = with_mgr(0);
    let obj = binder_obj(0x55, 0x66, 0);
    let call = w.txn_cmd(C, bc::TRANSACTION, 0, 1, 0, &obj, &[0]);
    // The client is asked to hold its object (its thread's own list, read with the call's
    // completion).
    let got = w.wr(C, 20, &call);
    assert_eq!(
        got,
        vec![
            Ret::Noop,
            Ret::Node(br::INCREFS, 0x55, 0x66),
            Ret::Node(br::ACQUIRE, 0x55, 0x66),
            Ret::Complete
        ]
    );
    let t = txn_of(&w.wr(S, 10, &[]));
    let fo = crate::uapi::FlatObject::parse(&w.area_bytes(S, t.buffer, 24).try_into().unwrap());
    assert_eq!((fo.kind, fo.binder, fo.cookie), (object::HANDLE, 1, 0));
    // Sent back to its owner, the handle is the object again.
    let back = handle_obj(1);
    let mut reply = w.txn_cmd(S, bc::REPLY, 0, 0, 0, &back, &[0]);
    reply.extend(cmd64(bc::FREE_BUFFER, t.buffer));
    w.wr(S, 10, &reply);
    let mut ack = cmd_ptr_cookie(bc::INCREFS_DONE, 0x55, 0x66);
    ack.extend(cmd_ptr_cookie(bc::ACQUIRE_DONE, 0x55, 0x66));
    let r = txn_of(&w.wr(C, 20, &ack));
    let fo = crate::uapi::FlatObject::parse(&w.area_bytes(C, r.buffer, 24).try_into().unwrap());
    assert_eq!(
        (fo.kind, fo.binder, fo.cookie),
        (object::BINDER, 0x55, 0x66)
    );
    laws(&w);
    // The server's handle went with its buffer; freeing the reply drops the last count, and
    // the client's looper is told to let go.
    assert!(w.b.procs[&(u64::from(S) * 1000)].refs.is_empty());
    let mut cmds = cmd64(bc::FREE_BUFFER, r.buffer);
    cmds.extend(enter_looper());
    w.send(C, 20, &cmds);
    let got = w.poll_read(C, 20);
    assert_eq!(
        got,
        vec![
            Ret::Noop,
            Ret::Node(br::RELEASE, 0x55, 0x66),
            Ret::Node(br::DECREFS, 0x55, 0x66)
        ]
    );
    assert!(w.b.nodes.values().all(|n| n.ptr != 0x55));
    laws(&w);
}

#[test]
fn reference_counts_by_command() {
    let mut w = with_mgr(0);
    // Handle 0 is the manager's; the manager itself may not take it.
    assert_eq!(w.wr(C, 20, &cmd32(bc::ACQUIRE, 0)), vec![Ret::Noop]);
    let (r, consumed, _) = w.wr_nb(S, 10, &cmd32(bc::ACQUIRE, 0), 0, false);
    assert_eq!((r, consumed), (Err(Errno::EINVAL), 0));
    let cp = u64::from(C) * 1000;
    assert_eq!(w.b.procs[&cp].refs[&0].strong, 1);
    let mut cmds = cmd32(bc::INCREFS, 0);
    cmds.extend(cmd32(bc::RELEASE, 0));
    cmds.extend(cmd32(bc::RELEASE, 0)); // one too many: a user error, ignored
    cmds.extend(cmd32(bc::DECREFS, 9)); // no such handle: likewise
    let (r, consumed, _) = w.wr_nb(C, 20, &cmds, 0, false);
    assert_eq!((r, consumed), (Ok(Outcome::Done(0)), 32));
    assert_eq!(
        (w.b.procs[&cp].refs[&0].strong, w.b.procs[&cp].refs[&0].weak),
        (0, 1)
    );
    laws(&w);
    w.send(C, 20, &cmd32(bc::DECREFS, 0));
    assert!(w.b.procs[&cp].refs.is_empty());
    laws(&w);
}

#[test]
fn descriptors_go_to_nodes_that_accept_them() {
    let mut w = with_mgr(0);
    let f = w.new_file(C, 5);
    let call = w.txn_cmd(C, bc::TRANSACTION, 0, 1, 0, &fd_obj(5), &[0]);
    let got = w.wr(C, 20, &call);
    assert_eq!(got, vec![Ret::Noop, Ret::Error(br::FAILED_REPLY)]);
    let at = w.put(C, &[0u8; 12]);
    w.ioctl(C, 20, ioctl::BINDER_GET_EXTENDED_ERROR, at)
        .unwrap();
    let ee = &w.procs[&C].mem[(at - MEM) as usize..][..12];
    assert_eq!(&ee[4..8], br::FAILED_REPLY.to_le_bytes());
    assert_eq!(
        i32::from_le_bytes(ee[8..12].try_into().unwrap()),
        -1,
        "EPERM"
    );
    assert_eq!(w.files[&f], 1);

    let mut w = with_mgr(flat_flags::ACCEPTS_FDS);
    let f = w.new_file(C, 5);
    w.new_file(S, 0);
    let call = w.txn_cmd(C, bc::TRANSACTION, 0, 1, 0, &fd_obj(5), &[0]);
    w.wr(C, 20, &call);
    assert_eq!(w.files[&f], 2, "the driver holds it in flight");
    let t = txn_of(&w.wr(S, 10, &[]));
    let fo = crate::uapi::FlatObject::parse(&w.area_bytes(S, t.buffer, 24).try_into().unwrap());
    assert_eq!(
        (fo.kind, fo.handle()),
        (object::FD, 1),
        "the server's lowest free descriptor"
    );
    assert_eq!(w.procs[&S].fds[&1], f);
    // A descriptor in a reply needs `TF_ACCEPT_FDS` on the call; this one did not say so.
    let g = w.new_file(S, 7);
    let reply = w.txn_cmd(S, bc::REPLY, 0, 0, 0, &fd_obj(7), &[0]);
    assert_eq!(w.wr(S, 10, &reply), vec![Ret::Noop, Ret::Complete]);
    assert_eq!(
        w.wr(C, 20, &[]),
        vec![Ret::Noop, Ret::Error(br::FAILED_REPLY)]
    );
    assert_eq!(w.files[&g], 1);
    laws(&w);
}

#[test]
fn one_way_calls_queue_on_their_node() {
    let mut w = with_mgr(0);
    for code in [1, 2] {
        let call = w.txn_cmd(C, bc::TRANSACTION, 0, code, tf::ONE_WAY, b"x", &[]);
        let got = w.wr(C, 20, &call);
        assert!(got.contains(&Ret::Complete), "{got:?}");
    }
    let t = txn_of(&w.wr(S, 10, &[]));
    assert_eq!(
        (t.code, t.flags & tf::ONE_WAY, t.sender_pid),
        (1, tf::ONE_WAY, 0)
    );
    // The second waits on the node until the first's buffer is freed.
    assert_eq!(w.poll_read(S, 10), vec![]);
    let got = w.wr(S, 10, &cmd64(bc::FREE_BUFFER, t.buffer));
    assert_eq!(txn_of(&got).code, 2);
    laws(&w);
}

#[test]
fn a_nested_call_goes_back_to_the_waiting_thread() {
    let mut w = with_mgr(0);
    let obj = binder_obj(0x77, 0x78, 0);
    let call = w.txn_cmd(C, bc::TRANSACTION, 0, 1, 0, &obj, &[0]);
    w.wr(C, 20, &call);
    let mut ack = cmd_ptr_cookie(bc::INCREFS_DONE, 0x77, 0x78);
    ack.extend(cmd_ptr_cookie(bc::ACQUIRE_DONE, 0x77, 0x78));
    assert_eq!(w.wr_nb(C, 20, &ack, 256, false).0, Ok(Outcome::Block));
    let t = txn_of(&w.wr(S, 10, &[]));
    // While handling it, the server calls the client's object: the client's thread 20, which
    // waits for the reply, takes it.
    let inner = w.txn_cmd(S, bc::TRANSACTION, 1, 2, 0, b"in", &[]);
    w.wr(S, 10, &inner);
    let got = w.wr(C, 20, &[]);
    let n = txn_of(&got);
    assert_eq!((n.code, n.target, n.cookie), (2, 0x77, 0x78));
    let mut r = w.txn_cmd(C, bc::REPLY, 0, 0, 0, b"inner reply", &[]);
    r.extend(cmd64(bc::FREE_BUFFER, n.buffer));
    w.wr(C, 20, &r);
    let got = w.wr(S, 10, &[]);
    assert!(got.iter().any(|r| matches!(r, Ret::Reply(_))), "{got:?}");
    let mut r = w.txn_cmd(S, bc::REPLY, 0, 0, 0, b"outer", &[]);
    r.extend(cmd64(bc::FREE_BUFFER, t.buffer));
    r.extend(cmd64(bc::FREE_BUFFER, txn_of(&got).buffer));
    w.wr(S, 10, &r);
    let got = w.wr(C, 20, &[]);
    let o = txn_of(&got);
    assert_eq!(w.area_bytes(C, o.buffer, o.data_size), b"outer");
    laws(&w);
}

#[test]
fn death_notices() {
    let mut w = with_mgr(0);
    w.send(C, 20, &cmd32(bc::ACQUIRE, 0));
    w.send(
        C,
        20,
        &cmd_handle_cookie(bc::REQUEST_DEATH_NOTIFICATION, 0, 0xd1),
    );
    w.send(C, 20, &enter_looper());
    w.close(S);
    assert_eq!(w.poll_read(C, 20), vec![Ret::Noop, Ret::DeadBinder(0xd1)]);
    // Cleared while delivered: done once the client says it handled it.
    let mut cmds = cmd_handle_cookie(bc::CLEAR_DEATH_NOTIFICATION, 0, 0xd1);
    cmds.extend(cmd64(bc::DEAD_BINDER_DONE, 0xd1));
    assert_eq!(w.wr(C, 20, &cmds), vec![Ret::Noop, Ret::ClearDone(0xd1)]);
    laws(&w);
    // Asked of a node that is dead already: told at once.
    w.send(
        C,
        20,
        &cmd_handle_cookie(bc::REQUEST_DEATH_NOTIFICATION, 0, 0xd2),
    );
    assert_eq!(w.poll_read(C, 20), vec![Ret::Noop, Ret::DeadBinder(0xd2)]);
    w.send(C, 20, &cmd32(bc::RELEASE, 0));
    assert!(
        w.b.nodes.is_empty(),
        "the dead node goes with the last reference"
    );
    laws(&w);
}

#[test]
fn a_server_that_dies_in_a_call_fails_it() {
    let mut w = with_mgr(0);
    let call = w.txn_cmd(C, bc::TRANSACTION, 0, 1, 0, b"x", &[]);
    w.wr(C, 20, &call);
    txn_of(&w.wr(S, 10, &[]));
    w.close(S);
    assert_eq!(
        w.wr(C, 20, &[]),
        vec![Ret::Noop, Ret::Error(br::DEAD_REPLY)]
    );
    laws(&w);
}

#[test]
fn a_thread_that_exits_in_a_call_fails_it() {
    let mut w = with_mgr(0);
    let call = w.txn_cmd(C, bc::TRANSACTION, 0, 1, 0, b"x", &[]);
    w.wr(C, 20, &call);
    txn_of(&w.wr(S, 10, &[]));
    assert_eq!(
        w.ioctl(S, 10, ioctl::BINDER_THREAD_EXIT, 0),
        Ok(Outcome::Done(0))
    );
    assert_eq!(
        w.wr(C, 20, &[]),
        vec![Ret::Noop, Ret::Error(br::DEAD_REPLY)]
    );
    laws(&w);
}

#[test]
fn a_reply_to_a_client_that_died() {
    let mut w = with_mgr(0);
    let call = w.txn_cmd(C, bc::TRANSACTION, 0, 1, 0, b"x", &[]);
    w.wr(C, 20, &call);
    let t = txn_of(&w.wr(S, 10, &[]));
    w.close(C);
    let mut r = w.txn_cmd(S, bc::REPLY, 0, 0, 0, b"late", &[]);
    r.extend(cmd64(bc::FREE_BUFFER, t.buffer));
    // The replier is told it is done; no one gets the reply.
    assert_eq!(w.wr(S, 10, &r), vec![Ret::Noop, Ret::Complete]);
    laws(&w);
}

#[test]
fn a_full_area_fails_the_call() {
    let mut w = with_mgr(0);
    let big = vec![1u8; AREA_LEN as usize + 1];
    let call = w.txn_cmd(C, bc::TRANSACTION, 0, 1, 0, &big, &[]);
    assert_eq!(
        w.wr(C, 20, &call),
        vec![Ret::Noop, Ret::Error(br::FAILED_REPLY)]
    );
    // One-way calls get half the area.
    let half = vec![1u8; AREA_LEN as usize / 2];
    let call = w.txn_cmd(C, bc::TRANSACTION, 0, 1, tf::ONE_WAY, &half, &[]);
    assert_eq!(
        w.wr(C, 20, &call),
        vec![Ret::Noop, Ret::Error(br::FAILED_REPLY)]
    );
    laws(&w);
}

#[test]
fn bad_commands_and_offsets() {
    let mut w = with_mgr(0);
    // An unknown command: EINVAL, consumed up to it.
    let mut cmds = cmd32(bc::INCREFS, 0);
    cmds.extend(0xdead_beefu32.to_le_bytes());
    let (r, consumed, _) = w.wr_nb(C, 20, &cmds, 0, false);
    assert_eq!((r, consumed), (Err(Errno::EINVAL), 8));
    for (data, offsets) in [
        (vec![0u8; 24], vec![4u64]), // the object runs past the data
        (vec![0u8; 24], vec![0]),    // no type
        (binder_obj(1, 1, 0).repeat(2), vec![8, 0]), // inside the one before
        (binder_obj(1, 1, 0).repeat(2), vec![24, 0]), // below the one before
        (vec![0u8; 8], vec![u64::MAX]),
    ] {
        let call = w.txn_cmd(C, bc::TRANSACTION, 0, 1, 0, &data, &offsets);
        let got = w.wr(C, 20, &call);
        assert!(
            got.contains(&Ret::Error(br::FAILED_REPLY)),
            "{offsets:?}: {got:?}"
        );
        laws(&w);
    }
    // Offsets that are no whole number of offsets.
    let mut call = w.txn_cmd(C, bc::TRANSACTION, 0, 1, 0, b"abcd", &[0]);
    call[4 + 40..4 + 48].copy_from_slice(&7u64.to_le_bytes());
    assert!(w.wr(C, 20, &call).contains(&Ret::Error(br::FAILED_REPLY)));
    // A reply with no call to answer.
    let r = w.txn_cmd(C, bc::REPLY, 0, 0, 0, b"", &[]);
    assert!(w.wr(C, 20, &r).contains(&Ret::Error(br::FAILED_REPLY)));
    // A handle the client does not hold.
    let call = w.txn_cmd(C, bc::TRANSACTION, 9, 1, 0, b"", &[]);
    assert!(w.wr(C, 20, &call).contains(&Ret::Error(br::FAILED_REPLY)));
    // A buffer it may not free is ignored.
    w.wr(C, 20, &cmd64(bc::FREE_BUFFER, AREA));
    laws(&w);
    // The server's area is untouched by every failed call.
    let s = &w.b.procs[&(u64::from(S) * 1000)];
    assert_eq!(s.alloc.as_ref().unwrap().buffers.len(), 1);
    assert!(w.b.txns.is_empty());
    assert!(
        w.b.nodes.values().all(|n| n.ptr == 0),
        "no node was left behind"
    );
}

#[test]
fn the_pool_asks_for_loopers() {
    let mut w = with_mgr(0);
    let n = w.put(S, &2u32.to_le_bytes());
    w.ioctl(S, 10, ioctl::BINDER_SET_MAX_THREADS, n).unwrap();
    let call = w.txn_cmd(C, bc::TRANSACTION, 0, 1, tf::ONE_WAY, b"", &[]);
    w.wr(C, 20, &call);
    // No thread waits: the read ends asking for one, over its first word.
    let got = w.wr(S, 10, &[]);
    assert_eq!(got[0], Ret::SpawnLooper, "{got:?}");
    let t1 = txn_of(&got);
    // Once one is asked for, no other until it registers.
    let call = w.txn_cmd(C, bc::TRANSACTION, 0, 2, tf::ONE_WAY, b"", &[]);
    w.wr(C, 20, &call);
    let got = w.wr(S, 10, &cmd64(bc::FREE_BUFFER, t1.buffer));
    assert_eq!((&got[0], txn_of(&got).code), (&Ret::Noop, 2));
    w.send(S, 11, &bc::REGISTER_LOOPER.to_le_bytes());
    let p = &w.b.procs[&(u64::from(S) * 1000)];
    assert_eq!((p.requested_threads, p.requested_threads_started), (0, 1));
}

#[test]
fn poll_says_when_there_is_work() {
    let mut w = with_mgr(0);
    let sp = u64::from(S) * 1000;
    assert_eq!(w.b.poll(sp, 10), Some(false));
    let call = w.txn_cmd(C, bc::TRANSACTION, 0, 1, tf::ONE_WAY, b"", &[]);
    w.wr(C, 20, &call);
    assert!(w.b.take_wakes().contains(&sp));
    assert_eq!(w.b.poll(sp, 10), Some(true));
    assert_eq!(w.b.poll(99, 10), None);
}

#[test]
fn a_manager_that_asks_gets_the_security_context() {
    let mut w = with_mgr(flat_flags::TXN_SECURITY_CTX);
    let call = w.txn_cmd(C, bc::TRANSACTION, 0, 1, 0, b"abc", &[]);
    w.wr(C, 20, &call);
    let got = w.wr(S, 10, &[]);
    let Ret::Transaction(t, Some(ctx)) = got[1] else {
        panic!("{got:?}");
    };
    assert_eq!(w.area_bytes(S, ctx, 9), b"test:ctx\0");
    assert!(ctx >= t.buffer + 8, "after the data");
}

#[test]
fn a_blocked_read_resumes_where_it_was() {
    let mut w = with_mgr(0);
    w.wr(C, 20, &[]);
    let mut cmds = cmd32(bc::ACQUIRE, 0);
    cmds.extend(enter_looper());
    // The commands are consumed before the thread waits; run again, it only reads.
    let (r, consumed, _) = w.wr_nb(C, 20, &cmds, 256, false);
    assert_eq!((r, consumed), (Ok(Outcome::Block), 12));
    let cp = u64::from(C) * 1000;
    assert_eq!(w.b.procs[&cp].refs[&0].strong, 1);
    assert_eq!(w.wr_nb(C, 20, &[], 256, true).0, Err(Errno::EAGAIN));
}

#[test]
fn nodes_and_refs_answer_their_ioctls() {
    let mut w = with_mgr(0);
    w.send(C, 20, &cmd32(bc::ACQUIRE, 0));
    let obj = binder_obj(0x55, 0x66, 0);
    let call = w.txn_cmd(C, bc::TRANSACTION, 0, 1, 0, &obj, &[0]);
    w.wr(C, 20, &call);
    let at = w.put(C, &[0u8; 24]);
    w.ioctl(C, 20, ioctl::BINDER_GET_NODE_DEBUG_INFO, at)
        .unwrap();
    let info = &w.procs[&C].mem[(at - MEM) as usize..][..24];
    assert_eq!(
        &info[..16],
        [0x55u64.to_le_bytes(), 0x66u64.to_le_bytes()].concat()
    );
    // Only the manager may ask about a handle's counts.
    let q = w.put(C, &[0u8; 24]);
    assert_eq!(
        w.ioctl(C, 20, ioctl::BINDER_GET_NODE_INFO_FOR_REF, q),
        Err(Errno::EPERM)
    );
    let q = w.put(
        S,
        &1u32
            .to_le_bytes()
            .iter()
            .copied()
            .chain([0; 20])
            .collect::<Vec<_>>(),
    );
    w.wr(S, 10, &[]);
    assert_eq!(
        w.ioctl(S, 10, ioctl::BINDER_GET_NODE_INFO_FOR_REF, q),
        Ok(Outcome::Done(0))
    );
    let info = &w.procs[&S].mem[(q - MEM) as usize..][..24];
    assert_eq!(u32::from_le_bytes(info[4..8].try_into().unwrap()), 1);
}

#[test]
fn save_and_load_keep_everything() {
    let mut w = with_mgr(flat_flags::ACCEPTS_FDS);
    w.new_file(C, 3);
    let mut data = binder_obj(0x55, 0x66, 0).to_vec();
    data.extend(fd_obj(3));
    let call = w.txn_cmd(C, bc::TRANSACTION, 0, 1, 0, &data, &[0, 24]);
    w.wr(C, 20, &call);
    let saved = w.b.save();
    let bytes = saved.bytes.clone();
    let files: Vec<u32> = saved.files.iter().map(|&&f| f).collect();
    let areas: Vec<VecArea> = saved.areas.iter().map(|&a| a.clone()).collect();
    let b2 = crate::Binder::load(&bytes, files.clone(), areas.clone()).unwrap();
    assert_eq!(b2.save().bytes, bytes);
    // A call in the middle goes on from the copy as from the original.
    let orig = std::mem::replace(&mut w.b, b2);
    let got = w.wr(S, 10, &[]);
    let t = txn_of(&got);
    assert_eq!((t.data_size, t.offsets_size), (48, 16));
    drop(orig);
    assert_eq!(
        crate::Binder::<u32, VecArea>::load(&bytes[..bytes.len() - 1], files, areas).err(),
        Some(crate::LoadError::Malformed("a count"))
    );
    let mut other = bytes.clone();
    other[0] = 9;
    assert!(matches!(
        crate::Binder::<u32, VecArea>::load(&other, vec![], vec![]),
        Err(crate::LoadError::Version(9))
    ));
}

/// A small deterministic generator (xorshift64*), for the laws below.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len() as u64) as usize]
    }
}

/// Untrusted write buffers: any bytes. The driver neither panics nor consumes past them.
#[test]
fn law_any_bytes_are_safe_commands() {
    let cmds = [
        bc::TRANSACTION,
        bc::REPLY,
        bc::FREE_BUFFER,
        bc::INCREFS,
        bc::ACQUIRE,
        bc::RELEASE,
        bc::DECREFS,
        bc::INCREFS_DONE,
        bc::ACQUIRE_DONE,
        bc::REGISTER_LOOPER,
        bc::ENTER_LOOPER,
        bc::EXIT_LOOPER,
        bc::REQUEST_DEATH_NOTIFICATION,
        bc::CLEAR_DEATH_NOTIFICATION,
        bc::DEAD_BINDER_DONE,
        bc::TRANSACTION_SG,
        bc::REPLY_SG,
    ];
    for seed in 1..400u64 {
        let mut g = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mut w = with_mgr(flat_flags::ACCEPTS_FDS);
        w.new_file(C, 3);
        for _ in 0..20 {
            let mut b = Vec::new();
            for _ in 0..g.below(6) {
                b.extend(g.pick(&cmds).to_le_bytes());
                for _ in 0..g.below(80) {
                    // Small words, often addresses in the client's memory or area.
                    let v = match g.below(4) {
                        0 => g.below(64),
                        1 => MEM + g.below(4096),
                        2 => AREA + g.below(256),
                        _ => g.next(),
                    };
                    b.extend(&v.to_le_bytes()[..g.pick(&[4usize, 8])]);
                }
            }
            let (pid, tid) = g.pick(&[(C, 20), (C, 21), (S, 10)]);
            let (r, consumed, _) = w.wr_nb(pid, tid, &b, g.below(400), true);
            // Linux reads a command's arguments past the end it was given, as this does.
            assert!(consumed <= b.len() as u64 + 76);
            assert!(
                matches!(
                    r,
                    Ok(Outcome::Done(0)) | Err(Errno::EINVAL | Errno::EFAULT | Errno::EAGAIN)
                ),
                "{r:?}"
            );
            laws(&w);
        }
    }
}

/// Well-formed traffic between three processes, with deaths: the counts stay consistent,
/// nothing leaks once everyone is gone, and the same seed gives the same state.
#[test]
fn law_counts_stay_consistent() {
    let seen = std::cell::RefCell::new([0u32; 5]);
    let run = |seed: u64| -> Vec<u8> {
        let mut g = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut w = with_mgr(flat_flags::ACCEPTS_FDS);
        w.spawn(3);
        w.new_file(C, 3);
        w.new_file(3, 3);
        let mut buffers: Vec<(u32, u32, u64)> = Vec::new();
        for _ in 0..60 {
            let pid = g.pick(&[S, C, 3]);
            if !w.procs.contains_key(&pid) {
                continue;
            }
            let tid = pid * 10 + g.below(2) as u32;
            let handle = g.pick(&[0, 0, 1, 2]);
            let mut cmds = Vec::new();
            match g.below(9) {
                0..=2 => {
                    let mut data = Vec::new();
                    let mut offs = Vec::new();
                    for _ in 0..g.below(3) {
                        offs.push(data.len() as u64);
                        match g.below(3) {
                            0 => data.extend(binder_obj(0x100 * (1 + g.below(3)), 0, 0)),
                            1 => data.extend(handle_obj(g.below(3) as u32)),
                            _ => data.extend(fd_obj(3)),
                        }
                    }
                    let flags = g.pick(&[0, tf::ONE_WAY]);
                    let cmd = g.pick(&[bc::TRANSACTION, bc::TRANSACTION, bc::REPLY]);
                    cmds = w.txn_cmd(pid, cmd, handle, 1, flags, &data, &offs);
                }
                3 => {
                    cmds = cmd32(
                        g.pick(&[bc::INCREFS, bc::ACQUIRE, bc::RELEASE, bc::DECREFS]),
                        handle,
                    )
                }
                4 => {
                    if let Some(i) =
                        (!buffers.is_empty()).then(|| g.below(buffers.len() as u64) as usize)
                    {
                        let (p, _, at) = buffers.swap_remove(i);
                        if p == pid {
                            cmds = cmd64(bc::FREE_BUFFER, at);
                        }
                    }
                }
                5 => {
                    let ptr = 0x100 * (1 + g.below(3));
                    cmds = cmd_ptr_cookie(g.pick(&[bc::INCREFS_DONE, bc::ACQUIRE_DONE]), ptr, 0);
                }
                6 => cmds = cmd_handle_cookie(bc::REQUEST_DEATH_NOTIFICATION, handle, 7),
                7 => cmds = enter_looper(),
                _ => {
                    if g.below(4) == 0 {
                        w.close(pid);
                        laws(&w);
                        continue;
                    }
                }
            }
            let (_, _, rets) = w.wr_nb(pid, tid, &cmds, 600, true);
            for r in rets {
                let kind = match r {
                    Ret::Transaction(t, _) | Ret::Reply(t) => {
                        buffers.push((pid, tid, t.buffer));
                        usize::from(matches!(r, Ret::Reply(_)))
                    }
                    Ret::DeadBinder(_) => 2,
                    Ret::Node(..) => 3,
                    Ret::Error(_) => 4,
                    _ => continue,
                };
                seen.borrow_mut()[kind] += 1;
            }
            laws(&w);
        }
        let state = w.b.save().bytes;
        for pid in [S, C, 3] {
            if w.procs.contains_key(&pid) {
                w.close(pid);
            }
        }
        laws(&w);
        assert!(w.b.procs.is_empty() && w.b.threads.is_empty());
        assert!(w.b.nodes.is_empty(), "seed {seed}: {:?}", w.b.nodes);
        assert!(
            w.b.txns.is_empty() && w.b.deaths.is_empty(),
            "seed {seed}: {:?} {:?}",
            w.b.txns,
            w.b.deaths
        );
        assert!(w.files.is_empty(), "seed {seed}: files left {:?}", w.files);
        state
    };
    for seed in 1..300 {
        assert_eq!(run(seed), run(seed), "seed {seed} is not deterministic");
    }
    // The traffic reaches calls, replies, death notices, node requests and errors.
    let seen = seen.into_inner();
    eprintln!("calls, replies, deaths, node returns, errors: {seen:?}");
    assert!(seen.iter().all(|&n| n > 20), "{seen:?}");
}

#[test]
fn work_lists_name_their_queue() {
    let mut w = with_mgr(0);
    let obj = binder_obj(0x55, 0x66, 0);
    let call = w.txn_cmd(C, bc::TRANSACTION, 0, 1, 0, &obj, &[0]);
    let (_, _, _) = w.wr_nb(C, 20, &call, 0, false);
    let n = *w.b.procs[&(u64::from(C) * 1000)].nodes.get(&0x55).unwrap();
    let th = w.b.procs[&(u64::from(C) * 1000)].threads[&20];
    assert_eq!(w.b.nodes[&n].queued, Some(Queue::Thread(th)));
}

/// A thread that waits for a reply cannot take its process's work, and running it again wakes
/// no one: Linux wakes a thread that can take it (`binder_wakeup_proc_ilocked`). Were it
/// otherwise, two such threads would wake each other for ever.
#[test]
fn a_wait_for_a_reply_wakes_no_one_for_work_it_cannot_take() {
    let mut w = with_mgr(0);
    let obj = binder_obj(0x77, 0x78, 0);
    let call = w.txn_cmd(C, bc::TRANSACTION, 0, 1, 0, &obj, &[0]);
    w.wr(C, 20, &call);
    txn_of(&w.wr(S, 10, &[]));
    // The server calls the client back and waits for its reply.
    let inner = w.txn_cmd(S, bc::TRANSACTION, 1, 2, 0, b"in", &[]);
    w.wr(S, 10, &inner);
    assert_eq!(w.wr_nb(S, 10, &[], 256, false).0, Ok(Outcome::Block));
    // A one-way call for the server: no thread of it is free.
    let oneway = w.txn_cmd(C, bc::TRANSACTION, 0, 3, tf::ONE_WAY, b"later", &[]);
    w.send(C, 21, &oneway);
    let server = w.procs[&S].id;
    assert!(w.b.take_wakes().contains(&server));
    assert_eq!(w.wr_nb(S, 10, &[], 256, false).0, Ok(Outcome::Block));
    assert_eq!(w.b.take_wakes(), []);
}

/// A thread whose wait ended without a call (a signal, its end) waits no more: the pool asks
/// for another looper as though it were gone, as Linux does once such a wait returns.
#[test]
fn a_wait_ended_by_a_signal_waits_no_more() {
    for interrupted in [false, true] {
        let mut w = with_mgr(0);
        let n = w.put(S, &2u32.to_le_bytes());
        w.ioctl(S, 10, ioctl::BINDER_SET_MAX_THREADS, n).unwrap();
        w.send(S, 11, &bc::REGISTER_LOOPER.to_le_bytes());
        assert_eq!(w.wr_nb(S, 11, &[], 256, false).0, Ok(Outcome::Block));
        if interrupted {
            w.interrupt(S, 11);
        }
        let call = w.txn_cmd(C, bc::TRANSACTION, 0, 1, tf::ONE_WAY, b"", &[]);
        w.wr(C, 20, &call);
        let got = w.wr(S, 10, &[]);
        txn_of(&got);
        assert_eq!(got[0] == Ret::SpawnLooper, interrupted, "{got:?}");
        let p = &w.b.procs[&(u64::from(S) * 1000)];
        assert_eq!(p.waiting.is_empty(), interrupted);
    }
}

/// The extended error of the client's last failed call.
fn last_error(w: &mut World) -> (u32, i32) {
    let at = w.put(C, &[0u8; 12]);
    w.ioctl(C, 20, ioctl::BINDER_GET_EXTENDED_ERROR, at)
        .unwrap();
    let ee = &w.procs[&C].mem[(at - MEM) as usize..][..12];
    (
        u32::from_le_bytes(ee[4..8].try_into().unwrap()),
        i32::from_le_bytes(ee[8..12].try_into().unwrap()),
    )
}

/// Linux's security hooks: asked where Linux asks them, with the processes that opened the
/// device; a refusal is the module's error for the context manager and `EPERM` in a call,
/// whatever the module said; nothing is left held. A sender's own context reaches a node
/// that asks for one.
#[test]
fn the_security_hooks_are_asked_and_obeyed() {
    let (sp, cp) = (u64::from(S) * 1000, u64::from(C) * 1000);
    // The context manager.
    let mut w = world();
    w.refuse.insert("set_context_mgr");
    let at = w.put(S, &binder_obj(0, 0, 0));
    assert_eq!(
        w.ioctl(S, 10, ioctl::BINDER_SET_CONTEXT_MGR_EXT, at),
        Err(Errno::EACCES)
    );
    assert_eq!(w.asked, [("set_context_mgr", sp, sp)]);
    assert!(
        w.b.contexts
            .values()
            .all(|c| c.mgr.is_none() && c.mgr_uid.is_none())
    );

    // A call, refused before anything is sent.
    let mut w = with_mgr(flat_flags::ACCEPTS_FDS);
    w.refuse.insert("transact");
    let call = w.txn_cmd(C, bc::TRANSACTION, 0, 1, 0, b"abc", &[]);
    assert_eq!(
        w.wr(C, 20, &call),
        vec![Ret::Noop, Ret::Error(br::FAILED_REPLY)]
    );
    assert_eq!(last_error(&mut w), (br::FAILED_REPLY, -1));
    assert_eq!(w.asked.last(), Some(&("transact", cp, sp)));
    assert_eq!(
        w.wr_nb(S, 10, &[], 256, true).0,
        Err(Errno::EAGAIN),
        "nothing arrived"
    );

    // An object of the client's own, and a descriptor.
    for (hook, obj) in [
        ("transfer_binder", binder_obj(0x55, 0x66, 0)),
        ("transfer_file", fd_obj(5)),
    ] {
        let mut w = with_mgr(flat_flags::ACCEPTS_FDS);
        let f = w.new_file(C, 5);
        w.refuse.insert(hook);
        let call = w.txn_cmd(C, bc::TRANSACTION, 0, 1, 0, &obj, &[0]);
        assert_eq!(
            w.wr(C, 20, &call),
            vec![Ret::Noop, Ret::Error(br::FAILED_REPLY)]
        );
        assert_eq!(last_error(&mut w), (br::FAILED_REPLY, -1), "{hook}");
        assert_eq!(w.asked.last(), Some(&(hook, cp, sp)));
        assert_eq!(w.files[&f], 1, "{hook}: the descriptor is not held");
        laws(&w);
    }

    // Allowed: each asked once, in Linux's order, and the context is the sender's own.
    let mut w = with_mgr(flat_flags::ACCEPTS_FDS | flat_flags::TXN_SECURITY_CTX);
    w.contexts.insert(cp, b"u:r:client:s0\0".to_vec());
    w.new_file(C, 5);
    w.asked.clear();
    let objs = [binder_obj(0x55, 0x66, 0), fd_obj(5)].concat();
    let call = w.txn_cmd(C, bc::TRANSACTION, 0, 1, 0, &objs, &[0, 24]);
    w.wr(C, 20, &call);
    assert_eq!(
        w.asked,
        [
            ("transact", cp, sp),
            ("transfer_binder", cp, sp),
            ("transfer_file", cp, sp)
        ]
    );
    let got = w.wr(S, 10, &[]);
    let Ret::Transaction(_, Some(ctx)) = got[1] else {
        panic!("{got:?}");
    };
    assert_eq!(w.area_bytes(S, ctx, 14), b"u:r:client:s0\0");
    laws(&w);
}
