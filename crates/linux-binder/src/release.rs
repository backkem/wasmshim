//! A thread leaving (`BINDER_THREAD_EXIT`, `binder_thread_release`) and a process closing the
//! device (`binder_deferred_release`).
//!
//! A thread that leaves in the middle of a call fails the call it was handling
//! (`BR_DEAD_REPLY` to its sender) and drops the ones it sent: their replies find no one. A
//! process that closes releases its threads so, fails every call queued to it, tells every
//! holder of a reference to one of its nodes that asked (`BR_DEAD_BINDER`), and drops its own
//! references and its area.

use crate::uapi::br;
use crate::{Area, Binder, Queue, Work};

impl<F, A: Area> Binder<F, A> {
    /// `binder_thread_release`.
    pub(crate) fn thread_release(&mut self, th: u64) {
        let Some(thread) = self.threads.remove(&th) else {
            return;
        };
        if let Some(p) = self.procs.get_mut(&thread.proc) {
            p.threads.remove(&thread.tid);
            p.waiting.remove(&th);
        }
        let mut send_reply = None;
        if let Some(top) = thread.stack
            && self.txns.get(&top).and_then(|x| x.to_thread) == Some(th)
        {
            send_reply = Some(top);
        }
        let mut at = thread.stack;
        while let Some(t) = at {
            let Some(x) = self.txns.get_mut(&t) else {
                break;
            };
            if x.to_thread == Some(th) {
                x.to_proc = None;
                x.to_thread = None;
                let (bp, buf) = (x.buffer_proc, x.buffer.take());
                at = x.to_parent;
                if let Some(off) = buf
                    && let Some(b) = self.alloc_of(bp).and_then(|a| a.buffers.get_mut(&off))
                {
                    b.txn = None;
                }
            } else if x.from == Some(th) {
                x.from = None;
                at = x.from_parent;
            } else {
                break;
            }
        }
        if let Some(t) = send_reply {
            self.send_failed_reply(t, br::DEAD_REPLY);
        }
        self.release_work(thread.proc, thread.todo);
    }

    /// `binder_release_work`: drops a list's work; calls in it fail their senders.
    fn release_work(&mut self, _proc: u64, list: impl IntoIterator<Item = Work>) {
        for w in list {
            match w {
                Work::Txn(t) => self.cleanup_transaction(t, br::DEAD_REPLY),
                Work::Death(d) => {
                    if let Some(death) = self.deaths.get_mut(&d) {
                        death.queued = None;
                    }
                    if self
                        .deaths
                        .get(&d)
                        .is_some_and(|x| x.kind != crate::DeathKind::Dead)
                    {
                        self.deaths.remove(&d);
                    }
                }
                Work::Node(n) => {
                    if let Some(node) = self.nodes.get_mut(&n) {
                        node.queued = None;
                    }
                }
                Work::Error { .. } | Work::Complete { .. } => {}
            }
        }
    }

    /// `binder_deferred_release`: process `id` is gone.
    pub(crate) fn deferred_release(&mut self, id: u64) {
        if !self.procs.contains_key(&id) {
            return;
        }
        for c in self.contexts.values_mut() {
            if let Some(m) = c.mgr
                && self.nodes.get(&m).and_then(|n| n.proc) == Some(id)
            {
                c.mgr = None;
            }
        }
        let ths: Vec<u64> = self
            .procs
            .get(&id)
            .map(|p| p.threads.values().copied().collect())
            .unwrap_or_default();
        for th in ths {
            self.thread_release(th);
        }
        let nodes: Vec<u64> = self
            .procs
            .get(&id)
            .map(|p| p.nodes.values().copied().collect())
            .unwrap_or_default();
        for n in nodes {
            self.node_release(id, n);
        }
        if let Some(p) = self.procs.get_mut(&id) {
            p.nodes.clear();
        }
        let refs: Vec<u32> = self
            .procs
            .get(&id)
            .map(|p| p.refs.keys().copied().collect())
            .unwrap_or_default();
        for desc in refs {
            self.cleanup_ref(id, desc);
        }
        let todo = self
            .procs
            .get_mut(&id)
            .map(|p| std::mem::take(&mut p.todo))
            .unwrap_or_default();
        self.release_work(id, todo);
        let delivered = self
            .procs
            .get_mut(&id)
            .map(|p| std::mem::take(&mut p.delivered_death))
            .unwrap_or_default();
        for w in delivered {
            if let Work::Death(d) = w {
                self.deaths.remove(&d);
            }
        }
        // Calls whose buffers were in the area lose them; the area goes with the process.
        for x in self.txns.values_mut() {
            if x.buffer_proc == id {
                x.buffer = None;
            }
            if x.to_proc == Some(id) {
                x.to_proc = None;
            }
        }
        self.procs.remove(&id);
        self.wakes.remove(&id);
    }

    /// `binder_node_release`: a node of a dying process. Freed if no one refers to it;
    /// otherwise it lives on without a process, and every holder that asked is told.
    fn node_release(&mut self, proc: u64, node: u64) {
        let Some(n) = self.nodes.get_mut(&node) else {
            return;
        };
        let async_todo = std::mem::take(&mut n.async_todo);
        self.release_work(proc, async_todo.into_iter().map(Work::Txn));
        self.dequeue_anywhere(Work::Node(node));
        let Some(n) = self.nodes.get_mut(&node) else {
            return;
        };
        if n.refs.is_empty() {
            self.nodes.remove(&node);
            return;
        }
        n.proc = None;
        n.local_strong = 0;
        n.local_weak = 0;
        let holders: Vec<(u64, u32)> = n.refs.iter().copied().collect();
        for (p, desc) in holders {
            let Some(d) = self.get_ref(p, desc, false).and_then(|r| r.death) else {
                continue;
            };
            let Some(death) = self.deaths.get_mut(&d) else {
                continue;
            };
            death.kind = crate::DeathKind::Dead;
            if death.queued.is_none() {
                self.enqueue(Queue::Proc(p), Work::Death(d), true);
            }
        }
    }
}
