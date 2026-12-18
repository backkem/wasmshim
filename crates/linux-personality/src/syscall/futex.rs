//! `futex`: wait queues keyed by (address space, address).
//!
//! Waiters are woken in arrival order. `FUTEX_WAIT` completes with 0 when woken and with
//! `ETIMEDOUT` at its deadline; it does not restart. Private and shared futexes use the same
//! key. Words in shared memory are keyed by (memory object, offset), so processes sharing an
//! object wake each other; any other word by (address space, address).
//!
//! The priority-inheriting operations (`FUTEX_LOCK_PI`, `FUTEX_LOCK_PI2`, `FUTEX_TRYLOCK_PI`,
//! `FUTEX_UNLOCK_PI`) keep futex(2)'s protocol on the word: its owner's thread id,
//! `FUTEX_WAITERS` while a thread waits for it in the kernel, `FUTEX_OWNER_DIED`. A lock
//! taken from a word with no owner keeps `FUTEX_OWNER_DIED` and drops `FUTEX_WAITERS`; an unlock
//! hands the lock to the first waiter (the word its id and `FUTEX_WAITERS`) and wakes it, or
//! leaves the word 0. Its waiters are apart from plain waits on the same word (a `FUTEX_WAKE`
//! does not reach them); a signal handled while one waits runs it again (Linux's
//! `ERESTARTNOINTR`: never `EINTR`). A thread that ends holding one hands it to its first waiter
//! as an unlock would ([`Kernel::futex_pi_owner_gone`]).
//!
//! There is no priority to inherit: `sched_setscheduler` is taken and kept nowhere, every
//! thread has the same priority, and Linux orders waiters of the same priority by arrival, so
//! the first waiter is the first that came (gk: Linux 5.15 on, ordering threads that are not
//! real-time as of one priority). Nothing is boosted (on one CPU, the owner runs when
//! the scheduler reaches it, as every thread does). `FUTEX_WAIT_REQUEUE_PI` and
//! `FUTEX_CMP_REQUEUE_PI` are not there (`ENOSYS`).

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::futex;
use wasmshim_linux_abi::structs::Timespec;

use super::Flow;
use crate::host::Host;
use crate::kernel::{Blocker, Kernel, Tid, WaitKey};
use crate::uaccess::read_array;

/// Marks futex keys of memory objects (address-space ids never reach this bit).
const SHARED_FUTEX: u64 = 1 << 63;

/// Marks the wait keys of priority-inheriting futexes, apart from plain waits on the same word.
const PI_FUTEX: u64 = 1 << 62;

/// The wait key of the priority-inheriting futex whose word has key `key`.
fn pi_key(key: WaitKey) -> WaitKey {
    match key {
        WaitKey::Futex(space, addr) => WaitKey::Futex(space | PI_FUTEX, addr),
        k => k,
    }
}

/// Whether `key` is a priority-inheriting futex's.
pub(crate) fn is_pi_key(key: WaitKey) -> bool {
    matches!(key, WaitKey::Futex(space, _) if space & PI_FUTEX != 0)
}

impl Kernel {
    /// A futex word in a shared mapping is keyed by its memory object (so processes sharing it
    /// wake each other); any other word by its address space and its address as given, tag
    /// and all (`get_futex_key` keys a private futex by the pointer it was handed). `EFAULT`
    /// where the kernel may not access the word at all (a tagged pointer without the
    /// tagged-address ABI).
    fn futex_key(&self, tid: Tid, addr: u64) -> Result<WaitKey, Errno> {
        let at = self.user_addr(tid, addr).ok_or(Errno::EFAULT)?;
        let mm = self.mm(tid);
        let mm = mm.borrow();
        Ok(match mm.shared_at(at) {
            Some((obj, off)) => WaitKey::Futex(SHARED_FUTEX | obj.id, off),
            None => WaitKey::Futex(mm.id, addr),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn sys_futex(
        &mut self,
        tid: Tid,
        uaddr: u64,
        op: u64,
        val: u64,
        timeout: u64,
        uaddr2: u64,
        val3: u64,
        host: &mut dyn Host,
    ) -> Flow {
        let cmd = op & futex::FUTEX_CMD_MASK;
        if !uaddr.is_multiple_of(4) {
            return Flow::Ret(Errno::EINVAL.ret());
        }
        let known = [
            futex::FUTEX_WAIT,
            futex::FUTEX_WAIT_BITSET,
            futex::FUTEX_WAKE,
            futex::FUTEX_WAKE_BITSET,
            futex::FUTEX_REQUEUE,
            futex::FUTEX_CMP_REQUEUE,
            futex::FUTEX_LOCK_PI,
            futex::FUTEX_LOCK_PI2,
            futex::FUTEX_TRYLOCK_PI,
            futex::FUTEX_UNLOCK_PI,
        ];
        if !known.contains(&cmd) {
            return Flow::Ret(Errno::ENOSYS.ret());
        }
        // `FUTEX_CLOCK_REALTIME` is for the waits and `FUTEX_LOCK_PI2` alone (futex(2)).
        if op & futex::FUTEX_CLOCK_REALTIME != 0
            && !matches!(
                cmd,
                futex::FUTEX_WAIT | futex::FUTEX_WAIT_BITSET | futex::FUTEX_LOCK_PI2
            )
        {
            return Flow::Ret(Errno::ENOSYS.ret());
        }
        let key = match self.futex_key(tid, uaddr) {
            Ok(k) => k,
            Err(e) => return Flow::Ret(e.ret()),
        };
        match cmd {
            futex::FUTEX_LOCK_PI | futex::FUTEX_LOCK_PI2 | futex::FUTEX_TRYLOCK_PI => {
                self.futex_lock_pi(tid, uaddr, key, cmd, op, timeout, host)
            }
            futex::FUTEX_UNLOCK_PI => Flow::Ret(match self.futex_unlock_pi(tid, uaddr, key) {
                Ok(()) => 0,
                Err(e) => e.ret(),
            }),
            futex::FUTEX_WAIT | futex::FUTEX_WAIT_BITSET => {
                let bitset = if cmd == futex::FUTEX_WAIT {
                    u32::MAX
                } else {
                    val3 as u32
                };
                if bitset == 0 {
                    return Flow::Ret(Errno::EINVAL.ret());
                }
                let current = match self.mm(tid).borrow().mem.read_u32(uaddr) {
                    Ok(v) => v,
                    Err(_) => return Flow::Ret(Errno::EFAULT.ret()),
                };
                if current != val as u32 {
                    return Flow::Ret(Errno::EAGAIN.ret());
                }
                let deadline = if timeout == 0 {
                    None
                } else {
                    let ts = match read_array::<16>(self.mm(tid).borrow_mut().mem.as_mut(), timeout)
                    {
                        Ok(b) => Timespec::from_bytes(&b),
                        Err(e) => return Flow::Ret(e.ret()),
                    };
                    let Some(ns) = ts.to_nanos_saturating() else {
                        return Flow::Ret(Errno::EINVAL.ret());
                    };
                    let now = host.monotonic_ns();
                    Some(if cmd == futex::FUTEX_WAIT {
                        now.saturating_add(ns)
                    } else if op & futex::FUTEX_CLOCK_REALTIME != 0 {
                        // Absolute CLOCK_REALTIME: convert to the monotonic clock.
                        now.saturating_add(ns.saturating_sub(host.realtime_ns()))
                    } else {
                        ns // absolute CLOCK_MONOTONIC
                    })
                };
                let seq = self.core.next_wait_seq;
                self.core.next_wait_seq += 1;
                Flow::Block(Blocker::Futex {
                    key,
                    bitset,
                    deadline,
                    seq,
                })
            }
            futex::FUTEX_WAKE | futex::FUTEX_WAKE_BITSET => {
                let bitset = if cmd == futex::FUTEX_WAKE {
                    u32::MAX
                } else {
                    val3 as u32
                };
                if bitset == 0 {
                    return Flow::Ret(Errno::EINVAL.ret());
                }
                // A word a priority-inheriting lock is waited for is not woken plainly (`EINVAL`, Linux
                // 6.12 seen).
                if self.pi_top_waiter(pi_key(key)).is_some() {
                    return Flow::Ret(Errno::EINVAL.ret());
                }
                let n = self.wake(key, (val as u32).min(i32::MAX as u32) as usize, bitset);
                Flow::Ret(n as u64)
            }
            futex::FUTEX_REQUEUE | futex::FUTEX_CMP_REQUEUE => {
                // Both keys before anything (`futex_requeue`).
                let key2 = match self.futex_key(tid, uaddr2) {
                    Ok(k) => k,
                    Err(e) => return Flow::Ret(e.ret()),
                };
                if cmd == futex::FUTEX_CMP_REQUEUE {
                    match self.mm(tid).borrow().mem.read_u32(uaddr) {
                        Ok(v) if v == val3 as u32 => {}
                        Ok(_) => return Flow::Ret(Errno::EAGAIN.ret()),
                        Err(_) => return Flow::Ret(Errno::EFAULT.ret()),
                    }
                }
                let woken = self.wake(key, (val as u32) as usize, u32::MAX);
                // For the requeue ops, the timeout argument is the requeue limit (`val2`).
                let moved = self.requeue(key, key2, (timeout as u32) as usize);
                Flow::Ret(
                    (woken
                        + if cmd == futex::FUTEX_CMP_REQUEUE {
                            moved
                        } else {
                            0
                        }) as u64,
                )
            }
            _ => Flow::Ret(Errno::ENOSYS.ret()),
        }
    }
}

impl Kernel {
    /// Reads the futex word at `uaddr` in `tid`'s memory.
    fn futex_word(&self, tid: Tid, uaddr: u64) -> Result<u32, Errno> {
        self.mm(tid)
            .borrow()
            .mem
            .read_u32(uaddr)
            .map_err(|_| Errno::EFAULT)
    }

    /// Writes the futex word at `uaddr` in `tid`'s memory.
    fn set_futex_word(&self, tid: Tid, uaddr: u64, v: u32) -> Result<(), Errno> {
        let mm = self.mm(tid);
        let mut mm = mm.borrow_mut();
        crate::uaccess::write_u32(mm.mem.as_mut(), uaddr, v)
    }

    /// The first thread waiting for the priority-inheriting futex of wait key `pk`.
    fn pi_top_waiter(&self, pk: WaitKey) -> Option<Tid> {
        self.core
            .tasks
            .values()
            .filter_map(|t| match t.state {
                crate::kernel::ThreadState::Blocked(Blocker::Futex { key, seq, .. })
                    if key == pk =>
                {
                    Some((seq, t.tid))
                }
                _ => None,
            })
            .min()
            .map(|(_, tid)| tid)
    }

    /// `FUTEX_LOCK_PI`, `FUTEX_LOCK_PI2` and `FUTEX_TRYLOCK_PI` of the word at `uaddr` (key
    /// `key`) for `tid`.
    #[allow(clippy::too_many_arguments)]
    fn futex_lock_pi(
        &mut self,
        tid: Tid,
        uaddr: u64,
        key: WaitKey,
        cmd: u64,
        op: u64,
        timeout: u64,
        host: &mut dyn Host,
    ) -> Flow {
        // The timeout is read before anything else, as futex(2)'s entry reads it; a try has none.
        let abs = if timeout == 0 || cmd == futex::FUTEX_TRYLOCK_PI {
            None
        } else {
            let ts = match read_array::<16>(self.mm(tid).borrow_mut().mem.as_mut(), timeout) {
                Ok(b) => Timespec::from_bytes(&b),
                Err(e) => return Flow::Ret(e.ret()),
            };
            match ts.to_nanos_saturating() {
                Some(ns) => Some(ns),
                None => return Flow::Ret(Errno::EINVAL.ret()),
            }
        };
        let word = match self.futex_word(tid, uaddr) {
            Ok(w) => w,
            Err(e) => return Flow::Ret(e.ret()),
        };
        let owner = word & futex::FUTEX_TID_MASK;
        if owner == 0 {
            // Taken: the owner's death stays said, the waiters' bit goes (no one waits).
            let r = self.set_futex_word(tid, uaddr, (word & futex::FUTEX_OWNER_DIED) | tid);
            return Flow::Ret(r.map_or_else(|e| e.ret(), |()| 0));
        }
        if owner == tid {
            return Flow::Ret(Errno::EDEADLK.ret());
        }
        if !self.core.tasks.contains_key(&owner) {
            // A lock sets the waiters' bit before it finds the owner gone, and the bit stays (Linux
            // 6.12 seen); what a try leaves was not seen, and it leaves the word.
            if cmd != futex::FUTEX_TRYLOCK_PI && word & futex::FUTEX_WAITERS == 0 {
                let _ = self.set_futex_word(tid, uaddr, word | futex::FUTEX_WAITERS);
            }
            return Flow::Ret(Errno::ESRCH.ret());
        }
        if cmd == futex::FUTEX_TRYLOCK_PI {
            return Flow::Ret(Errno::EAGAIN.ret());
        }
        if word & futex::FUTEX_WAITERS == 0
            && let Err(e) = self.set_futex_word(tid, uaddr, word | futex::FUTEX_WAITERS)
        {
            return Flow::Ret(e.ret());
        }
        // `FUTEX_LOCK_PI`'s timeout is on the wall clock; `FUTEX_LOCK_PI2`'s on the monotonic
        // clock unless `FUTEX_CLOCK_REALTIME`. Both absolute.
        let deadline = abs.map(|ns| {
            let now = host.monotonic_ns();
            if cmd == futex::FUTEX_LOCK_PI || op & futex::FUTEX_CLOCK_REALTIME != 0 {
                now.saturating_add(ns.saturating_sub(host.realtime_ns()))
            } else {
                ns
            }
        });
        let seq = self.core.next_wait_seq;
        self.core.next_wait_seq += 1;
        Flow::Block(Blocker::Futex {
            key: pi_key(key),
            bitset: u32::MAX,
            deadline,
            seq,
        })
    }

    /// `FUTEX_UNLOCK_PI` of the word at `uaddr` (key `key`) by `tid`: `EPERM` unless it owns it.
    fn futex_unlock_pi(&mut self, tid: Tid, uaddr: u64, key: WaitKey) -> Result<(), Errno> {
        let word = self.futex_word(tid, uaddr)?;
        if word & futex::FUTEX_TID_MASK != tid {
            return Err(Errno::EPERM);
        }
        let pk = pi_key(key);
        match self.pi_top_waiter(pk) {
            Some(next) => {
                self.set_futex_word(tid, uaddr, next | futex::FUTEX_WAITERS)?;
                self.wake(pk, 1, u32::MAX);
            }
            None => self.set_futex_word(tid, uaddr, 0)?,
        }
        Ok(())
    }

    /// Thread `gone` has ended (it is no longer among the tasks): each priority-inheriting futex
    /// it held that a thread waits for goes to its first waiter, as an unlock would give it, with
    /// the owner's death said (`FUTEX_OWNER_DIED`, whether the owner kept a robust list or not:
    /// Linux 6.12 seen). The word is read where the waiter named it.
    pub(crate) fn futex_pi_owner_gone(&mut self, gone: Tid) {
        // Each futex with waiters and its first waiter: (key, arrival, thread).
        let mut tops: Vec<(WaitKey, u64, Tid)> = Vec::new();
        for t in self.core.tasks.values() {
            if let crate::kernel::ThreadState::Blocked(Blocker::Futex { key, seq, .. }) = t.state
                && is_pi_key(key)
            {
                match tops.iter_mut().find(|(k, ..)| *k == key) {
                    Some(e) if seq < e.1 => *e = (key, seq, t.tid),
                    Some(_) => {}
                    None => tops.push((key, seq, t.tid)),
                }
            }
        }
        for (pk, _, next) in tops {
            let Some(uaddr) = self.core.tasks.get(&next).map(|t| match t.cpu.context() {
                wasmshim_cpu::CpuContext::A64(c) => c.x[0],
            }) else {
                continue;
            };
            let Some(at) = self.user_addr(next, uaddr) else {
                continue;
            };
            let Ok(word) = self.futex_word(next, at) else {
                continue;
            };
            if word & futex::FUTEX_TID_MASK != gone {
                continue;
            }
            let v = next | futex::FUTEX_WAITERS | futex::FUTEX_OWNER_DIED;
            if self.set_futex_word(next, at, v).is_ok() {
                self.wake(pk, 1, u32::MAX);
            }
        }
    }
}
