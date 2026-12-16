//! The write half of `BINDER_WRITE_READ` (`binder_thread_write`): the commands a thread sends.
//!
//! Commands are read one at a time; `consumed` moves past each one done, so an error leaves it
//! at the command that failed. A command that names nothing (a handle, a node, a buffer, a
//! cookie that is not there) is a user error: Linux logs it and goes on, and so does this.
//! The loop stops early when the thread has an error to read (`return_error`).

use wasmshim_linux_abi::Errno;

use crate::uapi::{TRANSACTION_DATA_SIZE, TransactionData, bc, br, looper};
use crate::{Area, Binder, Env, R};

impl<F, A: Area> Binder<F, A> {
    /// Reads a little-endian `u32` of the caller's at `at`.
    fn get_u32<E: Env<File = F>>(env: &mut E, at: u64) -> R<u32> {
        let mut b = [0u8; 4];
        env.read(at, &mut b).map_err(|_| Errno::EFAULT)?;
        Ok(u32::from_le_bytes(b))
    }

    /// Reads a little-endian `u64` of the caller's at `at`.
    fn get_u64<E: Env<File = F>>(env: &mut E, at: u64) -> R<u64> {
        let mut b = [0u8; 8];
        env.read(at, &mut b).map_err(|_| Errno::EFAULT)?;
        Ok(u64::from_le_bytes(b))
    }

    /// `binder_thread_write`.
    pub(crate) fn thread_write<E: Env<File = F>>(
        &mut self,
        proc: u64,
        th: u64,
        buffer: u64,
        size: u64,
        consumed: &mut u64,
        env: &mut E,
    ) -> R<()> {
        let end = buffer.checked_add(size).ok_or(Errno::EFAULT)?;
        let mut ptr = buffer.checked_add(*consumed).ok_or(Errno::EFAULT)?;
        while ptr < end
            && self
                .threads
                .get(&th)
                .is_some_and(|t| t.return_error == br::OK)
        {
            let cmd = Self::get_u32(env, ptr)?;
            ptr = ptr.checked_add(4).ok_or(Errno::EFAULT)?;
            match cmd {
                bc::INCREFS | bc::ACQUIRE | bc::RELEASE | bc::DECREFS => {
                    let target = Self::get_u32(env, ptr)?;
                    ptr = ptr.checked_add(4).ok_or(Errno::EFAULT)?;
                    let strong = cmd == bc::ACQUIRE || cmd == bc::RELEASE;
                    let increment = cmd == bc::INCREFS || cmd == bc::ACQUIRE;
                    let mut done = false;
                    if increment && target == 0 {
                        let ctx = self.procs.get(&proc).map(|p| p.ctx);
                        let mgr = ctx.and_then(|c| self.contexts.get(&c)).and_then(|c| c.mgr);
                        if let Some(mgr) = mgr {
                            if self.nodes.get(&mgr).and_then(|n| n.proc) == Some(proc) {
                                return Err(Errno::EINVAL);
                            }
                            done = self.inc_ref_for_node(proc, mgr, strong, None).is_ok();
                        }
                    }
                    if !done {
                        // An invalid handle is a user error, not the call's.
                        let _ = self.update_ref(proc, target, increment, strong);
                    }
                }
                bc::INCREFS_DONE | bc::ACQUIRE_DONE => {
                    let node_ptr = Self::get_u64(env, ptr)?;
                    let cookie = Self::get_u64(env, ptr.checked_add(8).ok_or(Errno::EFAULT)?)?;
                    ptr = ptr.checked_add(16).ok_or(Errno::EFAULT)?;
                    self.ref_done(proc, node_ptr, cookie, cmd == bc::ACQUIRE_DONE);
                }
                bc::ATTEMPT_ACQUIRE | bc::ACQUIRE_RESULT => return Err(Errno::EINVAL),
                bc::FREE_BUFFER => {
                    let data_ptr = Self::get_u64(env, ptr)?;
                    ptr = ptr.checked_add(8).ok_or(Errno::EFAULT)?;
                    let off = self
                        .procs
                        .get_mut(&proc)
                        .and_then(|p| p.alloc.as_mut())
                        .map(|a| a.prepare_to_free(data_ptr));
                    if let Some(Ok(Some(off))) = off {
                        self.free_buf(proc, off);
                    }
                }
                bc::TRANSACTION | bc::REPLY | bc::TRANSACTION_SG | bc::REPLY_SG => {
                    let sg = cmd == bc::TRANSACTION_SG || cmd == bc::REPLY_SG;
                    let mut b = [0u8; TRANSACTION_DATA_SIZE];
                    env.read(ptr, &mut b).map_err(|_| Errno::EFAULT)?;
                    let tr = TransactionData::parse(&b);
                    let extra = if sg {
                        Self::get_u64(env, ptr.checked_add(64).ok_or(Errno::EFAULT)?)?
                    } else {
                        0
                    };
                    ptr = ptr
                        .checked_add(if sg { 72 } else { 64 })
                        .ok_or(Errno::EFAULT)?;
                    let reply = cmd == bc::REPLY || cmd == bc::REPLY_SG;
                    self.transaction(proc, th, &tr, reply, extra, env);
                }
                bc::REGISTER_LOOPER => {
                    let entered = self
                        .threads
                        .get(&th)
                        .is_some_and(|t| t.looper & looper::ENTERED != 0);
                    let requested = self.procs.get(&proc).map_or(0, |p| p.requested_threads);
                    let mut invalid = false;
                    if entered || requested == 0 {
                        invalid = true;
                    } else if let Some(p) = self.procs.get_mut(&proc) {
                        p.requested_threads -= 1;
                        p.requested_threads_started = p.requested_threads_started.saturating_add(1);
                    }
                    if let Some(t) = self.threads.get_mut(&th) {
                        if invalid {
                            t.looper |= looper::INVALID;
                        }
                        t.looper |= looper::REGISTERED;
                    }
                }
                bc::ENTER_LOOPER => {
                    if let Some(t) = self.threads.get_mut(&th) {
                        if t.looper & looper::REGISTERED != 0 {
                            t.looper |= looper::INVALID;
                        }
                        t.looper |= looper::ENTERED;
                    }
                }
                bc::EXIT_LOOPER => {
                    if let Some(t) = self.threads.get_mut(&th) {
                        t.looper |= looper::EXITED;
                    }
                }
                bc::REQUEST_DEATH_NOTIFICATION | bc::CLEAR_DEATH_NOTIFICATION => {
                    let target = Self::get_u32(env, ptr)?;
                    let cookie = Self::get_u64(env, ptr.checked_add(4).ok_or(Errno::EFAULT)?)?;
                    ptr = ptr.checked_add(12).ok_or(Errno::EFAULT)?;
                    if cmd == bc::REQUEST_DEATH_NOTIFICATION {
                        self.request_death(proc, target, cookie);
                    } else {
                        self.clear_death(proc, th, target, cookie);
                    }
                }
                bc::DEAD_BINDER_DONE => {
                    let cookie = Self::get_u64(env, ptr)?;
                    ptr = ptr.checked_add(8).ok_or(Errno::EFAULT)?;
                    self.dead_binder_done(proc, th, cookie);
                }
                _ => return Err(Errno::EINVAL),
            }
            *consumed = ptr - buffer;
        }
        Ok(())
    }

    /// `BC_INCREFS_DONE` and `BC_ACQUIRE_DONE`: the owner holds its object as asked.
    fn ref_done(&mut self, proc: u64, node_ptr: u64, cookie: u64, strong: bool) {
        let Some(&node) = self.procs.get(&proc).and_then(|p| p.nodes.get(&node_ptr)) else {
            return;
        };
        let Some(n) = self.nodes.get_mut(&node) else {
            return;
        };
        if n.cookie != cookie {
            return;
        }
        if strong {
            if !n.pending_strong_ref {
                return;
            }
            n.pending_strong_ref = false;
        } else {
            if !n.pending_weak_ref {
                return;
            }
            n.pending_weak_ref = false;
        }
        self.dec_node(node, strong, false);
    }
}
