//! Nodes and references, and their counts, as `binder.c` keeps them.
//!
//! A node counts four ways: `internal_strong` (references with a strong count), `local_strong`
//! and `local_weak` (the driver's own: a call in flight to it, a buffer holding it, the owner's
//! acknowledgement pending), and its list of references (each a weak count). While any
//! strong count is held the owner is asked to hold its object strongly (`BR_ACQUIRE`), while
//! any count is held weakly (`BR_INCREFS`); when they go, it is told (`BR_RELEASE`,
//! `BR_DECREFS`). A node whose process died lives on while references to it do.

use wasmshim_linux_abi::Errno;

use crate::uapi::{FlatObject, flat_flags};
use crate::{Area, Binder, Death, DeathKind, Node, Queue, R, Ref, Work};

impl<F, A: Area> Binder<F, A> {
    /// `binder_new_node`: process `proc`'s node for `fp.binder`, made if it has none.
    pub(crate) fn new_node(&mut self, proc: u64, fp: FlatObject) -> u64 {
        if let Some(&n) = self.procs.get(&proc).and_then(|p| p.nodes.get(&fp.binder)) {
            return n;
        }
        let id = self.new_id();
        self.nodes.insert(
            id,
            Node {
                proc: Some(proc),
                ptr: fp.binder,
                cookie: fp.cookie,
                min_priority: fp.flags & flat_flags::PRIORITY_MASK,
                accept_fds: fp.flags & flat_flags::ACCEPTS_FDS != 0,
                txn_security_ctx: fp.flags & flat_flags::TXN_SECURITY_CTX != 0,
                ..Node::default()
            },
        );
        if let Some(p) = self.procs.get_mut(&proc) {
            p.nodes.insert(fp.binder, id);
        }
        id
    }

    /// Whether `node` is its context's manager.
    fn is_context_mgr(&self, node: u64) -> bool {
        self.contexts.values().any(|c| c.mgr == Some(node))
    }

    /// `binder_inc_node_nilocked`. `target` is the thread whose list asks the owner, if the
    /// increment comes from that thread sending its own object.
    pub(crate) fn inc_node(
        &mut self,
        node: u64,
        strong: bool,
        internal: bool,
        target: Option<u64>,
    ) -> R<()> {
        let is_mgr = self.is_context_mgr(node);
        let n = self.nodes.get_mut(&node).ok_or(Errno::EINVAL)?;
        if strong {
            if internal {
                if target.is_none()
                    && n.internal_strong == 0
                    && !(n.proc.is_some() && is_mgr && n.has_strong_ref)
                {
                    return Err(Errno::EINVAL);
                }
                n.internal_strong = n.internal_strong.saturating_add(1);
            } else {
                n.local_strong = n.local_strong.saturating_add(1);
            }
            if !n.has_strong_ref
                && let Some(th) = target
            {
                self.dequeue_anywhere(Work::Node(node));
                self.enqueue(Queue::Thread(th), Work::Node(node), false);
            }
        } else {
            if !internal {
                n.local_weak = n.local_weak.saturating_add(1);
            }
            let ask = !n.has_weak_ref && n.queued.is_none();
            if ask {
                let Some(th) = target else {
                    return Err(Errno::EINVAL);
                };
                self.enqueue(Queue::Thread(th), Work::Node(node), false);
            }
        }
        Ok(())
    }

    /// `binder_dec_node_nilocked`: `true` if the node is to be freed now.
    fn dec_node_nilocked(&mut self, node: u64, strong: bool, internal: bool) -> bool {
        let Some(n) = self.nodes.get_mut(&node) else {
            return false;
        };
        if strong {
            if internal {
                n.internal_strong = n.internal_strong.saturating_sub(1);
            } else {
                n.local_strong = n.local_strong.saturating_sub(1);
            }
            if n.local_strong > 0 || n.internal_strong > 0 {
                return false;
            }
        } else {
            if !internal {
                n.local_weak = n.local_weak.saturating_sub(1);
            }
            if n.local_weak > 0 || !n.refs.is_empty() {
                return false;
            }
        }
        if let Some(p) = n.proc
            && (n.has_strong_ref || n.has_weak_ref)
        {
            let queued = n.queued.is_some();
            if !queued {
                self.enqueue(Queue::Proc(p), Work::Node(node), true);
            }
            return false;
        }
        n.refs.is_empty() && n.local_strong == 0 && n.local_weak == 0
    }

    /// `binder_dec_node`.
    pub(crate) fn dec_node(&mut self, node: u64, strong: bool, internal: bool) {
        if self.dec_node_nilocked(node, strong, internal) {
            self.free_node(node);
        }
    }

    /// Frees a node: off its process's tree and any list.
    pub(crate) fn free_node(&mut self, node: u64) {
        self.dequeue_anywhere(Work::Node(node));
        if let Some(n) = self.nodes.remove(&node)
            && let Some(p) = n.proc.and_then(|p| self.procs.get_mut(&p))
            && p.nodes.get(&n.ptr) == Some(&node)
        {
            p.nodes.remove(&n.ptr);
        }
    }

    /// `binder_get_ref_olocked`: process `proc`'s reference `desc`; with `strong`, only if
    /// it holds a strong count.
    pub(crate) fn get_ref(&self, proc: u64, desc: u32, strong: bool) -> Option<&Ref> {
        self.procs
            .get(&proc)?
            .refs
            .get(&desc)
            .filter(|r| !strong || r.strong > 0)
    }

    /// `binder_get_ref_for_node_olocked`: process `proc`'s reference to `node`, made if it has
    /// none, at the lowest free handle (0 only for its context's manager).
    fn ref_for_node(&mut self, proc: u64, node: u64) -> Option<(u32, bool)> {
        let ctx = self.procs.get(&proc)?.ctx;
        let is_mgr = self.contexts.get(&ctx).and_then(|c| c.mgr) == Some(node);
        let p = self.procs.get_mut(&proc)?;
        if let Some(&d) = p.refs_by_node.get(&node) {
            return Some((d, false));
        }
        let mut desc: u32 = if is_mgr { 0 } else { 1 };
        for &d in p.refs.keys() {
            if d > desc {
                break;
            }
            if d == desc {
                desc = desc.checked_add(1)?;
            }
        }
        p.refs.insert(
            desc,
            Ref {
                node,
                strong: 0,
                weak: 0,
                death: None,
            },
        );
        p.refs_by_node.insert(node, desc);
        if let Some(n) = self.nodes.get_mut(&node) {
            n.refs.insert((proc, desc));
        }
        Some((desc, true))
    }

    /// `binder_inc_ref_olocked`.
    fn inc_ref(&mut self, proc: u64, desc: u32, strong: bool, target: Option<u64>) -> R<()> {
        let r = self.get_ref(proc, desc, false).ok_or(Errno::EINVAL)?;
        let (node, count) = (r.node, if strong { r.strong } else { r.weak });
        if count == 0 {
            self.inc_node(node, strong, true, target)?;
        }
        let r = self
            .procs
            .get_mut(&proc)
            .and_then(|p| p.refs.get_mut(&desc))
            .ok_or(Errno::EINVAL)?;
        if strong {
            r.strong = r.strong.saturating_add(1);
        } else {
            r.weak = r.weak.saturating_add(1);
        }
        Ok(())
    }

    /// `binder_inc_ref_for_node`: a count on process `proc`'s reference to `node`; its handle.
    pub(crate) fn inc_ref_for_node(
        &mut self,
        proc: u64,
        node: u64,
        strong: bool,
        target: Option<u64>,
    ) -> R<u32> {
        let (desc, new) = self.ref_for_node(proc, node).ok_or(Errno::ENOMEM)?;
        if let Err(e) = self.inc_ref(proc, desc, strong, target) {
            if new {
                self.cleanup_ref(proc, desc);
            }
            return Err(e);
        }
        Ok(desc)
    }

    /// `binder_update_ref_for_handle`: a count on reference `desc` up or down (`EINVAL`: no
    /// such reference, or a strong change of one that holds no strong count).
    pub(crate) fn update_ref(
        &mut self,
        proc: u64,
        desc: u32,
        increment: bool,
        strong: bool,
    ) -> R<()> {
        self.get_ref(proc, desc, strong).ok_or(Errno::EINVAL)?;
        if increment {
            return self.inc_ref(proc, desc, strong, None);
        }
        let r = self
            .procs
            .get_mut(&proc)
            .and_then(|p| p.refs.get_mut(&desc))
            .ok_or(Errno::EINVAL)?;
        let node = r.node;
        if strong {
            if r.strong == 0 {
                return Ok(());
            }
            r.strong -= 1;
            if r.strong == 0 {
                self.dec_node(node, true, true);
            }
        } else {
            if r.weak == 0 {
                return Ok(());
            }
            r.weak -= 1;
        }
        if self
            .get_ref(proc, desc, false)
            .is_some_and(|r| r.strong == 0 && r.weak == 0)
        {
            self.cleanup_ref(proc, desc);
        }
        Ok(())
    }

    /// `binder_cleanup_ref_olocked` and `binder_free_ref`: removes reference `desc`, its counts
    /// from its node, and its death notice.
    pub(crate) fn cleanup_ref(&mut self, proc: u64, desc: u32) {
        let Some(r) = self.procs.get_mut(&proc).and_then(|p| p.refs.remove(&desc)) else {
            return;
        };
        if let Some(p) = self.procs.get_mut(&proc) {
            p.refs_by_node.remove(&r.node);
        }
        if r.strong > 0 {
            self.dec_node_nilocked(r.node, true, true);
        }
        if let Some(n) = self.nodes.get_mut(&r.node) {
            n.refs.remove(&(proc, desc));
        }
        if self.dec_node_nilocked(r.node, false, true) {
            self.free_node(r.node);
        }
        if let Some(d) = r.death {
            self.dequeue_anywhere(Work::Death(d));
            self.deaths.remove(&d);
        }
    }

    /// `BC_REQUEST_DEATH_NOTIFICATION`.
    pub(crate) fn request_death(&mut self, proc: u64, desc: u32, cookie: u64) {
        let Some(r) = self.get_ref(proc, desc, false) else {
            return;
        };
        if r.death.is_some() {
            return;
        }
        let dead = self.nodes.get(&r.node).is_none_or(|n| n.proc.is_none());
        let d = self.new_id();
        self.deaths.insert(
            d,
            Death {
                cookie,
                kind: DeathKind::Dead,
                queued: None,
            },
        );
        if let Some(r) = self
            .procs
            .get_mut(&proc)
            .and_then(|p| p.refs.get_mut(&desc))
        {
            r.death = Some(d);
        }
        if dead {
            self.enqueue(Queue::Proc(proc), Work::Death(d), true);
        }
    }

    /// `BC_CLEAR_DEATH_NOTIFICATION`, from thread `th`.
    pub(crate) fn clear_death(&mut self, proc: u64, th: u64, desc: u32, cookie: u64) {
        let Some(d) = self.get_ref(proc, desc, false).and_then(|r| r.death) else {
            return;
        };
        let Some(death) = self.deaths.get_mut(&d) else {
            return;
        };
        if death.cookie != cookie {
            return;
        }
        if let Some(r) = self
            .procs
            .get_mut(&proc)
            .and_then(|p| p.refs.get_mut(&desc))
        {
            r.death = None;
        }
        let Some(death) = self.deaths.get_mut(&d) else {
            return;
        };
        if death.queued.is_none() {
            death.kind = DeathKind::Clear;
            self.queue_to_looper(proc, th, Work::Death(d));
        } else {
            death.kind = DeathKind::DeadAndClear;
        }
    }

    /// `BC_DEAD_BINDER_DONE`.
    pub(crate) fn dead_binder_done(&mut self, proc: u64, th: u64, cookie: u64) {
        let Some(p) = self.procs.get(&proc) else {
            return;
        };
        let found = p.delivered_death.iter().find_map(|w| match *w {
            Work::Death(d) if self.deaths.get(&d).is_some_and(|x| x.cookie == cookie) => Some(d),
            _ => None,
        });
        let Some(d) = found else {
            return;
        };
        self.dequeue(Queue::Delivered(proc), Work::Death(d));
        if let Some(death) = self.deaths.get_mut(&d)
            && death.kind == DeathKind::DeadAndClear
        {
            death.kind = DeathKind::Clear;
            self.queue_to_looper(proc, th, Work::Death(d));
        }
    }

    /// Work for a looper thread goes on its own list, otherwise on the process's.
    fn queue_to_looper(&mut self, proc: u64, th: u64, w: Work) {
        use crate::uapi::looper::{ENTERED, REGISTERED};
        let is_looper = self
            .threads
            .get(&th)
            .is_some_and(|t| t.looper & (REGISTERED | ENTERED) != 0);
        if is_looper {
            self.enqueue(Queue::Thread(th), w, true);
        } else {
            self.enqueue(Queue::Proc(proc), w, true);
        }
    }
}
