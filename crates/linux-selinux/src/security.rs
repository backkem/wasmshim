//! The security server's state: the loaded policy, `enforce`, the security identifiers (SIDs)
//! of contexts that something carries, and the access vector cache (AVC).

use std::collections::BTreeMap;

use wasmshim_linux_abi::Errno;

use crate::classes::{self, Class, Mapped};
use crate::context;
use crate::policy::{
    self, AVTAB_CHANGE, AVTAB_MEMBER, AVTAB_TRANSITION, Context, Ocon, Policy, Unknown,
};
use crate::services;

/// A security identifier: a number for a context the kernel holds.
pub type Sid = u32;

/// The initial SIDs, by the numbers and names policies give them (`sid` and `sidorder`).
pub mod isid {
    use super::Sid;
    /// The kernel's own context, and every process's before a policy is loaded.
    pub const KERNEL: Sid = 1;
    /// The security server's own object (class `security`).
    pub const SECURITY: Sid = 2;
    /// What carries no label, or one the policy does not know.
    pub const UNLABELED: Sid = 3;
    /// A file with no label of its own.
    pub const FILE: Sid = 5;
    /// The first process's, under a policy that says so.
    pub const INIT: Sid = 7;
    /// The null device the kernel itself opens.
    pub const DEVNULL: Sid = 27;
    /// The highest initial SID.
    pub const MAX: Sid = 27;

    /// The name of an initial SID, for those the kernel names.
    pub fn name(sid: Sid) -> Option<&'static str> {
        Some(match sid {
            1 => "kernel",
            2 => "security",
            3 => "unlabeled",
            5 => "file",
            7 => "init",
            8 => "any_socket",
            9 => "port",
            10 => "netif",
            11 => "netmsg",
            12 => "node",
            27 => "devnull",
            _ => return None,
        })
    }
}

/// The most SIDs beyond the initial ones. Linux's table grows until memory runs out; this one
/// refuses a new context past this many with `ENOMEM`, the error Linux gives then.
pub const SIDS_MAX: usize = 65_536;

/// The most bytes the contexts beyond the initial ones may take, as [`Security`] counts them (a
/// fixed part and each word of 64 categories): a policy may give a context any number of
/// categories. Past it, as past [`SIDS_MAX`], `ENOMEM`.
pub const SIDS_BYTES_MAX: usize = 64 << 20;

/// What a context costs the table.
fn context_bytes(c: &Context) -> usize {
    64 + 16 * (c.range.low.cats.words() + c.range.high.cats.words())
}

/// What an entry costs the table.
fn entry_bytes(e: &Entry) -> usize {
    match e {
        Entry::Mapped(c) => context_bytes(c),
        Entry::Unmapped(s) => 64 + s.len(),
    }
}

/// The most decisions the cache holds; it starts again empty when full.
pub const AVC_MAX: usize = 512;

/// Linux's `AVD_FLAGS_PERMISSIVE`: the source's domain is permissive.
pub const AVD_FLAGS_PERMISSIVE: u32 = 1;

/// A decision for a process, in the policy's bits (`struct av_decision`), as `access` writes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AvDecision {
    /// What is allowed.
    pub allowed: u32,
    /// What the decision covers (all).
    pub decided: u32,
    /// What is audited when granted.
    pub auditallow: u32,
    /// What is audited when refused.
    pub auditdeny: u32,
    /// The policy's sequence number when decided.
    pub seqno: u32,
    /// [`AVD_FLAGS_PERMISSIVE`] or 0.
    pub flags: u32,
}

/// A line for the audit log: what was decided, and between which contexts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Audit {
    /// Refused (as opposed to granted and audited).
    pub denied: bool,
    /// The permissions, by name.
    pub perms: Vec<&'static str>,
    /// The source's context.
    pub scontext: Vec<u8>,
    /// The target's context.
    pub tcontext: Vec<u8>,
    /// The class, by name.
    pub tclass: &'static str,
    /// Whether the refusal was let through (not `enforce`, or a permissive domain).
    pub permissive: bool,
}

impl Audit {
    /// The line as Linux writes it after `audit(...): `, `extra` the fields of the object
    /// (` path="/a" dev="x" ino=1`, each with its leading space).
    pub fn line(&self, pid: u32, comm: &[u8], extra: &str) -> String {
        let mut s = String::from(if self.denied {
            "avc:  denied  {"
        } else {
            "avc:  granted  {"
        });
        for p in &self.perms {
            s.push(' ');
            s.push_str(p);
        }
        s.push_str(" } for  pid=");
        s.push_str(&pid.to_string());
        s.push_str(" comm=");
        s.push_str(&untrusted(comm));
        s.push_str(extra);
        s.push_str(" scontext=");
        s.push_str(&String::from_utf8_lossy(&self.scontext));
        s.push_str(" tcontext=");
        s.push_str(&String::from_utf8_lossy(&self.tcontext));
        s.push_str(" tclass=");
        s.push_str(self.tclass);
        s.push_str(if self.permissive {
            " permissive=1"
        } else {
            " permissive=0"
        });
        s
    }
}

/// A string from outside as the audit log writes it: quoted when it holds no quote, space or
/// control character, else in upper-case hexadecimal.
pub fn untrusted(b: &[u8]) -> String {
    if b.iter().any(|&c| c == b'"' || c <= b' ' || c >= 0x7f) {
        b.iter().map(|c| format!("{c:02X}")).collect()
    } else {
        format!("\"{}\"", String::from_utf8_lossy(b))
    }
}

/// The answer to a kernel check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    /// Whether to go on.
    pub allowed: bool,
    /// The line to log, if the policy audits this.
    pub audit: Option<Audit>,
}

/// What a policy has for objects of a file system (`fs_use_*`), by its behaviour's number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FsUse {
    /// Labels in extended attributes (`fs_use_xattr`); the SID is the file system's.
    Xattr(Sid),
    /// Labels by transition from the creator (`fs_use_trans`), from this SID.
    Trans(Sid),
    /// The creator's own label (`fs_use_task`).
    Task(Sid),
}

/// A label the table holds: in the loaded policy's terms, or a string it does not know.
#[derive(Clone, Debug)]
enum Entry {
    Mapped(Context),
    Unmapped(Vec<u8>),
}

#[derive(Clone, Debug)]
struct Loaded {
    bytes: Vec<u8>,
    policy: Policy,
    map: Vec<Mapped>,
    isids: Vec<Option<Context>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AvcEntry {
    allowed: u32,
    auditallow: u32,
    auditdeny: u32,
    permissive: bool,
}

/// The security server.
#[derive(Clone, Debug)]
pub struct Security {
    loaded: Option<Loaded>,
    enforcing: bool,
    /// The status page's `sequence`: even, two more for each change.
    sequence: u32,
    policyload: u32,
    /// The AVC's sequence, handed out with decisions.
    seqno: u32,
    sids: Vec<Entry>,
    /// What `sids` costs, by [`entry_bytes`].
    sid_bytes: usize,
    by_context: BTreeMap<Context, Sid>,
    avc: BTreeMap<(Sid, Sid, Class), AvcEntry>,
}

impl Default for Security {
    fn default() -> Self {
        Self::new()
    }
}

/// The policy's bits of a check of `class`, from the class's own bits.
fn to_policy(m: &Mapped, perms: u32) -> u32 {
    (0..32)
        .filter(|i| perms & (1 << i) != 0)
        .fold(0, |a, i| a | m.bits[i as usize])
}

impl Security {
    /// The state before a policy is loaded: `enforce` off, as a Linux booted without
    /// `enforcing=1`.
    pub fn new() -> Self {
        Self {
            loaded: None,
            enforcing: false,
            sequence: 0,
            policyload: 0,
            seqno: 0,
            sids: Vec::new(),
            sid_bytes: 0,
            by_context: BTreeMap::new(),
            avc: BTreeMap::new(),
        }
    }

    /// Whether a policy is loaded.
    pub fn initialized(&self) -> bool {
        self.loaded.is_some()
    }

    /// `enforce`.
    pub fn enforcing(&self) -> bool {
        self.enforcing
    }

    /// The status page's `sequence`.
    pub fn sequence(&self) -> u32 {
        self.sequence
    }

    /// How many policies have been loaded.
    pub fn policyload(&self) -> u32 {
        self.policyload
    }

    /// Whether what the policy does not name is refused (`handle_unknown` deny or reject).
    pub fn deny_unknown(&self) -> bool {
        self.loaded
            .as_ref()
            .is_some_and(|l| l.policy.unknown != Unknown::Allow)
    }

    /// Whether a policy that lacks a class the kernel checks is refused (`handle_unknown`
    /// reject).
    pub fn reject_unknown(&self) -> bool {
        self.loaded
            .as_ref()
            .is_some_and(|l| l.policy.unknown == Unknown::Reject)
    }

    /// Whether the policy has MLS (or none is loaded: `mls` then reads 1, as Linux's does).
    pub fn mls(&self) -> bool {
        self.loaded.as_ref().is_none_or(|l| l.policy.mls)
    }

    /// The loaded policy's bytes (`/sys/fs/selinux/policy`).
    pub fn policy_bytes(&self) -> Option<&[u8]> {
        self.loaded.as_ref().map(|l| l.bytes.as_slice())
    }

    /// The loaded policy.
    pub fn policy(&self) -> Option<&Policy> {
        self.loaded.as_ref().map(|l| &l.policy)
    }

    /// Whether the policy has capability `cap` (its bit number).
    pub fn policycap(&self, cap: u32) -> bool {
        self.loaded
            .as_ref()
            .is_some_and(|l| l.policy.polcaps.get(cap))
    }

    /// Sets `enforce`, as a write to `/sys/fs/selinux/enforce` does.
    pub fn set_enforcing(&mut self, on: bool) {
        if on != self.enforcing {
            self.enforcing = on;
            self.sequence = self.sequence.wrapping_add(2);
            self.avc.clear();
        }
    }

    /// Loads a binary policy, as a write to `/sys/fs/selinux/load` does: `EINVAL` when the
    /// bytes are not one. The contexts held are carried over by their names; one the new
    /// policy does not have is kept as a string and checked as unlabeled.
    pub fn load_policy(&mut self, bytes: &[u8]) -> Result<(), Errno> {
        let (policy, used) = policy::read_counting(bytes).map_err(|_| Errno::EINVAL)?;
        if used != bytes.len() {
            return Err(Errno::EINVAL);
        }
        let map = classes::map(&policy);
        if policy.unknown == Unknown::Reject && map.iter().any(|m| m.value == 0) {
            return Err(Errno::EINVAL);
        }
        let mut isids = vec![None; isid::MAX as usize + 1];
        for o in &policy.ocons[policy::OCON_ISID] {
            if let Ocon::Isid { sid, context } = o
                && let Some(slot) = isids.get_mut(*sid as usize)
            {
                *slot = Some(context.clone());
            }
        }
        if isids[isid::KERNEL as usize].is_none() || isids[isid::UNLABELED as usize].is_none() {
            return Err(Errno::EINVAL);
        }
        let new = Loaded {
            bytes: bytes.to_vec(),
            policy,
            map,
            isids,
        };
        let old = self.loaded.take();
        let mut by_context = BTreeMap::new();
        let mut bytes = 0usize;
        for (i, e) in self.sids.iter_mut().enumerate() {
            let text = match (&*e, &old) {
                (Entry::Mapped(c), Some(o)) => context::format(&o.policy, c),
                (Entry::Mapped(_), None) => continue,
                (Entry::Unmapped(s), _) => s.clone(),
            };
            // A context the new policy gives more categories than the bound leaves room for
            // stays a string, as one it lacks does.
            let room = |c: &Context| bytes.saturating_add(context_bytes(c)) <= SIDS_BYTES_MAX;
            *e = match context::parse(&new.policy, &text, None) {
                Ok(c) if context::valid(&new.policy, &c) && room(&c) => {
                    by_context
                        .entry(c.clone())
                        .or_insert(isid::MAX + 1 + i as u32);
                    Entry::Mapped(c)
                }
                _ => Entry::Unmapped(text),
            };
            bytes = bytes.saturating_add(entry_bytes(e));
        }
        self.by_context = by_context;
        self.sid_bytes = bytes;
        self.loaded = Some(new);
        self.policyload = self.policyload.wrapping_add(1);
        self.sequence = self.sequence.wrapping_add(2);
        self.seqno = self.seqno.wrapping_add(1);
        self.avc.clear();
        Ok(())
    }

    /// The context a SID stands for, as a string without its NUL.
    pub fn sid_to_context(&self, sid: Sid) -> Vec<u8> {
        let Some(l) = &self.loaded else {
            return isid::name(sid).unwrap_or("kernel").as_bytes().to_vec();
        };
        if sid <= isid::MAX {
            let c = l.isids.get(sid as usize).and_then(Option::as_ref);
            return c.map_or_else(
                || isid::name(sid).unwrap_or("unlabeled").as_bytes().to_vec(),
                |c| context::format(&l.policy, c),
            );
        }
        match self.sids.get((sid - isid::MAX - 1) as usize) {
            Some(Entry::Mapped(c)) => context::format(&l.policy, c),
            Some(Entry::Unmapped(s)) => s.clone(),
            None => self.sid_to_context(isid::UNLABELED),
        }
    }

    /// The context a check uses for a SID: an unmapped one's is the unlabeled SID's.
    fn context_of(&self, sid: Sid) -> Option<&Context> {
        let l = self.loaded.as_ref()?;
        if sid <= isid::MAX {
            return l
                .isids
                .get(sid as usize)
                .and_then(Option::as_ref)
                .or_else(|| l.isids[isid::UNLABELED as usize].as_ref());
        }
        match self.sids.get((sid - isid::MAX - 1) as usize) {
            Some(Entry::Mapped(c)) => Some(c),
            _ => l.isids[isid::UNLABELED as usize].as_ref(),
        }
    }

    /// The SID of a context, kept for something that carries it: `EINVAL` when the policy
    /// has no such valid context, `ENOMEM` when the table is full. Before a policy is loaded
    /// an initial SID's name gives it, and anything else the kernel's.
    pub fn context_to_sid(&mut self, s: &[u8]) -> Result<Sid, Errno> {
        let s = context::text(s);
        let Some(l) = &self.loaded else {
            return Ok((1..=isid::MAX)
                .find(|&i| isid::name(i).is_some_and(|n| n.as_bytes() == s))
                .unwrap_or(isid::KERNEL));
        };
        let c = context::parse(&l.policy, s, None).map_err(|_| Errno::EINVAL)?;
        if !context::valid(&l.policy, &c) {
            return Err(Errno::EINVAL);
        }
        self.intern(c)
    }

    /// The SID of a file's label as its extended attribute holds it: the unlabeled SID when
    /// the policy does not know it, and `default`'s range when it has none.
    pub fn label_to_sid(&mut self, s: &[u8], default: Sid) -> Sid {
        let Some(l) = &self.loaded else {
            return isid::FILE;
        };
        let d = self.context_of(default).cloned();
        match context::parse(&l.policy, s, d.as_ref()) {
            Ok(c) if context::valid(&l.policy, &c) => self.intern(c).unwrap_or(isid::UNLABELED),
            _ => isid::UNLABELED,
        }
    }

    fn intern(&mut self, c: Context) -> Result<Sid, Errno> {
        if let Some(l) = &self.loaded
            && let Some(i) = l.isids.iter().position(|x| x.as_ref() == Some(&c))
        {
            return Ok(i as Sid);
        }
        if let Some(&sid) = self.by_context.get(&c) {
            return Ok(sid);
        }
        let cost = context_bytes(&c);
        if self.sids.len() >= SIDS_MAX || self.sid_bytes.saturating_add(cost) > SIDS_BYTES_MAX {
            return Err(Errno::ENOMEM);
        }
        self.sid_bytes += cost;
        let sid = isid::MAX + 1 + self.sids.len() as u32;
        self.by_context.insert(c.clone(), sid);
        self.sids.push(Entry::Mapped(c));
        Ok(sid)
    }

    /// How many SIDs beyond the initial ones are held.
    pub fn sids_held(&self) -> usize {
        self.sids.len()
    }

    /// A context in the policy's own form, if it is valid (`check_context`, and what
    /// `context` writes back), keeping nothing.
    pub fn canonical(&self, s: &[u8]) -> Result<Vec<u8>, Errno> {
        let Some(l) = &self.loaded else {
            return Ok(context::text(s).to_vec());
        };
        let c = context::parse(&l.policy, s, None).map_err(|_| Errno::EINVAL)?;
        if !context::valid(&l.policy, &c) {
            return Err(Errno::EINVAL);
        }
        Ok(context::format(&l.policy, &c))
    }

    /// A decision for a process, in the policy's class and bits (`access`), keeping nothing.
    pub fn compute_av_user(&self, s: &[u8], t: &[u8], tclass: u16) -> Result<AvDecision, Errno> {
        let Some(l) = &self.loaded else {
            return Ok(AvDecision {
                allowed: !0,
                decided: !0,
                auditallow: 0,
                auditdeny: !0,
                seqno: self.seqno,
                flags: 0,
            });
        };
        let p = &l.policy;
        let sc = context::parse(p, s, None).map_err(|_| Errno::EINVAL)?;
        let tc = context::parse(p, t, None).map_err(|_| Errno::EINVAL)?;
        if !context::valid(p, &sc) || !context::valid(p, &tc) {
            return Err(Errno::EINVAL);
        }
        let flags = if p.permissive.get(sc.ty) {
            AVD_FLAGS_PERMISSIVE
        } else {
            0
        };
        if tclass == 0 {
            let allowed = if p.unknown == Unknown::Allow { !0 } else { 0 };
            return Ok(AvDecision {
                allowed,
                decided: !0,
                auditallow: 0,
                auditdeny: !0,
                seqno: self.seqno,
                flags,
            });
        }
        let av = services::compute_av(p, &sc, &tc, u32::from(tclass));
        Ok(AvDecision {
            allowed: av.allowed,
            decided: !0,
            auditallow: av.auditallow,
            auditdeny: av.auditdeny,
            seqno: self.seqno,
            flags,
        })
    }

    /// The context of a new object or process by the policy's rules (`create`, `member` and
    /// `relabel`, as `kind` says), in the policy's class, keeping nothing. Not valid under the
    /// policy: `EACCES` with `enforce` on, the context itself with it off.
    pub fn compute_user(
        &self,
        s: &[u8],
        t: &[u8],
        tclass: u16,
        kind: Kind,
        name: Option<&[u8]>,
    ) -> Result<Vec<u8>, Errno> {
        let Some(l) = &self.loaded else {
            return Ok(context::text(s).to_vec());
        };
        let p = &l.policy;
        let sc = context::parse(p, s, None).map_err(|_| Errno::EINVAL)?;
        let tc = context::parse(p, t, None).map_err(|_| Errno::EINVAL)?;
        if !context::valid(p, &sc) || !context::valid(p, &tc) {
            return Err(Errno::EINVAL);
        }
        let sock = services::is_socket_class(p, u32::from(tclass));
        let n = services::compute_sid(p, &sc, &tc, u32::from(tclass), kind.spec(), name, sock)
            .map_err(|()| Errno::EACCES)?;
        if !context::valid(p, &n) && self.enforcing {
            return Err(Errno::EACCES);
        }
        Ok(context::format(p, &n))
    }

    /// The SID of a new process (class `process`) or object of `class` made by `source` in or
    /// from `target`, by the policy's rules, kept: `EACCES` when it is not valid and `enforce`
    /// is on, `ENOMEM` when the table is full. Before a policy: the object's own initial SID.
    pub fn compute_sid(
        &mut self,
        source: Sid,
        target: Sid,
        class: Class,
        kind: Kind,
        name: Option<&[u8]>,
    ) -> Result<Sid, Errno> {
        let Some(l) = &self.loaded else {
            return Ok(if class == Class::Process {
                source
            } else {
                isid::FILE
            });
        };
        let m = &l.map[class.index()];
        let (Some(s), Some(t)) = (self.context_of(source), self.context_of(target)) else {
            return Err(Errno::EINVAL);
        };
        let p = &l.policy;
        let n = if m.value == 0 {
            // A class the policy lacks: the source's context for a process, the target's
            // type under the object role for an object.
            let mut n = s.clone();
            if class != Class::Process {
                n.role = context::OBJECT_R;
                n.ty = t.ty;
                n.range = policy::Range {
                    low: s.range.low.clone(),
                    high: s.range.low.clone(),
                };
            }
            n
        } else {
            let sock = services::is_socket_class(p, m.value);
            services::compute_sid(p, s, t, m.value, kind.spec(), name, sock)
                .map_err(|()| Errno::EACCES)?
        };
        if !context::valid(p, &n) && self.enforcing {
            return Err(Errno::EACCES);
        }
        self.intern(n)
    }

    /// Whether `source` may do `perms` (bits of `class`'s own numbering) to `target`, through
    /// the cache. A refusal with `enforce` off or by a permissive domain is let through and
    /// remembered, so it is audited once until the cache is emptied.
    pub fn has_perm(&mut self, source: Sid, target: Sid, class: Class, perms: u32) -> Decision {
        self.check(source, target, class, perms, 0)
    }

    /// [`Security::has_perm`] for `access(2)`: a refusal is audited only if the policy would also
    /// audit a refusal of `audit_access` (`audit_access`, bits of `class`'s own numbering) for
    /// the pair, so that a policy's `dontaudit` of `audit_access` quiets what a program's probes
    /// of `access(2)` are refused (general knowledge, gk: the SELinux permission's purpose).
    pub fn has_perm_access(
        &mut self,
        source: Sid,
        target: Sid,
        class: Class,
        perms: u32,
        audit_access: u32,
    ) -> Decision {
        self.check(source, target, class, perms, audit_access)
    }

    /// What [`Security::has_perm`] would refuse of `perms`, without asking it: the line it would
    /// write (its permissions the refused ones), computed from the policy each time, and whether the policy audits the refusal
    /// (`false` for a `dontaudit`). Nothing of the server changes (its cache is not touched, a
    /// permissive refusal is not remembered), so a kernel may ask what it does not enforce and
    /// report the answer. `None` when nothing is refused, no policy is loaded, or `perms` is
    /// empty.
    pub fn would_refuse(
        &self,
        source: Sid,
        target: Sid,
        class: Class,
        perms: u32,
    ) -> Option<(Audit, bool)> {
        if perms == 0 || self.loaded.is_none() {
            return None;
        }
        // Computed afresh: the cache's entry of a permissive pair holds what it let through.
        let entry = self.compute_entry(source, target, class);
        let denied = perms & !entry.allowed;
        if denied == 0 {
            return None;
        }
        let audit = Audit {
            denied: true,
            perms: classes::names(class, denied),
            scontext: self.sid_to_context(source),
            tcontext: self.sid_to_context(target),
            tclass: class.name(),
            permissive: !self.enforcing || entry.permissive,
        };
        Some((audit, denied & entry.auditdeny != 0))
    }

    /// The AVC's sequence number: it changes whenever a decision may (a policy loaded, a
    /// boolean set).
    pub fn seqno(&self) -> u32 {
        self.seqno
    }

    fn check(
        &mut self,
        source: Sid,
        target: Sid,
        class: Class,
        perms: u32,
        audit_access: u32,
    ) -> Decision {
        // A check of no permission is a mistake of the kernel's (Linux's `avc_has_perm` stops
        // on it): it is refused, never allowed.
        if perms == 0 {
            return Decision {
                allowed: false,
                audit: None,
            };
        }
        if self.loaded.is_none() {
            return Decision {
                allowed: true,
                audit: None,
            };
        }
        let key = (source, target, class);
        let entry = match self.avc.get(&key) {
            Some(e) => *e,
            None => {
                let e = self.compute_entry(source, target, class);
                if self.avc.len() >= AVC_MAX {
                    self.avc.clear();
                }
                self.avc.insert(key, e);
                e
            }
        };
        let denied = perms & !entry.allowed;
        let permissive = !self.enforcing || entry.permissive;
        let audited = if denied != 0 {
            if entry.auditdeny & audit_access == audit_access {
                denied & entry.auditdeny
            } else {
                0
            }
        } else {
            perms & entry.auditallow
        };
        if denied != 0
            && permissive
            && let Some(e) = self.avc.get_mut(&key)
        {
            e.allowed |= denied;
        }
        let audit = (audited != 0).then(|| Audit {
            denied: denied != 0,
            perms: classes::names(class, audited),
            scontext: self.sid_to_context(source),
            tcontext: self.sid_to_context(target),
            tclass: class.name(),
            permissive: denied != 0 && permissive,
        });
        Decision {
            allowed: denied == 0 || permissive,
            audit,
        }
    }

    fn compute_entry(&self, source: Sid, target: Sid, class: Class) -> AvcEntry {
        let (Some(l), Some(s), Some(t)) = (
            &self.loaded,
            self.context_of(source),
            self.context_of(target),
        ) else {
            return AvcEntry {
                allowed: !0,
                auditallow: 0,
                auditdeny: 0,
                permissive: false,
            };
        };
        let p = &l.policy;
        let m = &l.map[class.index()];
        let allow_unknown = p.unknown == Unknown::Allow;
        let permissive = p.permissive.get(s.ty);
        if m.value == 0 {
            return AvcEntry {
                allowed: if allow_unknown { !0 } else { 0 },
                auditallow: 0,
                auditdeny: !0,
                permissive,
            };
        }
        let av = services::compute_av(p, s, t, m.value);
        let mut e = AvcEntry {
            allowed: 0,
            auditallow: 0,
            auditdeny: 0,
            permissive,
        };
        for (i, &b) in m.bits.iter().enumerate() {
            let bit = 1u32 << i;
            if b == 0 {
                // A permission the policy lacks.
                if allow_unknown {
                    e.allowed |= bit;
                }
                e.auditdeny |= bit;
                continue;
            }
            if av.allowed & b != 0 {
                e.allowed |= bit;
            }
            if av.auditallow & b != 0 {
                e.auditallow |= bit;
            }
            if av.auditdeny & b != 0 {
                e.auditdeny |= bit;
            }
        }
        e
    }

    /// The policy's bits for a check of `class` (for a caller comparing with `access`).
    pub fn policy_bits(&self, class: Class, perms: u32) -> Option<u32> {
        self.loaded
            .as_ref()
            .map(|l| to_policy(&l.map[class.index()], perms))
    }

    /// Whether the policy has `class` and every permission in `perms`.
    pub fn knows(&self, class: Class, perms: u32) -> bool {
        self.loaded.as_ref().is_some_and(|l| {
            let m = &l.map[class.index()];
            m.value != 0 && (0..32).all(|i| perms & (1 << i) == 0 || m.bits[i] != 0)
        })
    }

    /// The label of a path in a file system labelled by the policy's `genfscon`, kept:
    /// the longest path of the file system's that `path` starts with and whose class is
    /// `class` or any. `None` when the policy has no rule for it.
    pub fn genfs_sid(&mut self, fstype: &[u8], path: &[u8], class: Class) -> Option<Sid> {
        let l = self.loaded.as_ref()?;
        let value = l.map[class.index()].value;
        let g = l.policy.genfs.iter().find(|g| g.fstype == fstype)?;
        let (_, _, c) = g
            .paths
            .iter()
            .find(|(p, cl, _)| path.starts_with(p) && (*cl == 0 || *cl == value))?;
        let c = c.clone();
        self.intern(c).ok()
    }

    /// How the policy labels a file system's objects (`fs_use_xattr`, `_trans`, `_task`).
    pub fn fs_use(&mut self, fstype: &[u8]) -> Option<FsUse> {
        let l = self.loaded.as_ref()?;
        let (behavior, c) = l.policy.ocons[policy::OCON_FSUSE]
            .iter()
            .find_map(|o| match o {
                Ocon::FsUse {
                    behavior,
                    name,
                    context,
                } if name == fstype => Some((*behavior, context.clone())),
                _ => None,
            })?;
        let sid = self.intern(c).ok()?;
        match behavior {
            1 => Some(FsUse::Xattr(sid)),
            2 => Some(FsUse::Trans(sid)),
            3 => Some(FsUse::Task(sid)),
            _ => None,
        }
    }

    /// Whether a SID's type is permissive in the policy.
    pub fn permissive(&self, sid: Sid) -> bool {
        match (&self.loaded, self.context_of(sid)) {
            (Some(l), Some(c)) => l.policy.permissive.get(c.ty),
            _ => false,
        }
    }

    /// The policy's classes, each with its value and its permissions with theirs
    /// (`/sys/fs/selinux/class`).
    pub fn classes(&self) -> Vec<PolicyClass> {
        let Some(l) = &self.loaded else {
            return Vec::new();
        };
        let p = &l.policy;
        p.classes
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let mut perms: Vec<(Vec<u8>, u32)> = c
                    .perms
                    .by_name
                    .iter()
                    .map(|(n, &v)| (n.clone(), v))
                    .collect();
                if let Some(common) = c.common.and_then(|v| p.commons.get(v as usize - 1)) {
                    perms.extend(common.perms.by_name.iter().map(|(n, &v)| (n.clone(), v)));
                }
                perms.sort();
                (c.name.clone(), i as u32 + 1, perms)
            })
            .collect()
    }

    /// The policy's booleans with their states.
    pub fn bools(&self) -> Vec<(Vec<u8>, bool)> {
        self.loaded
            .as_ref()
            .map(|l| {
                l.policy
                    .bools
                    .iter()
                    .map(|b| (b.name.clone(), b.state))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Sets booleans by their value (as `commit_pending_bools` commits them): the
    /// conditional rules follow, and the cache is emptied.
    pub fn set_bools(&mut self, states: &[(u32, bool)]) -> Result<(), Errno> {
        let l = self.loaded.as_mut().ok_or(Errno::EINVAL)?;
        for &(v, on) in states {
            let b = v
                .checked_sub(1)
                .and_then(|i| l.policy.bools.get_mut(i as usize))
                .ok_or(Errno::EINVAL)?;
            b.state = on;
        }
        let p = &mut l.policy;
        p.cond_state = p
            .conds
            .iter()
            .map(|c| policy::cond_eval(&p.bools, &c.expr))
            .collect();
        self.seqno = self.seqno.wrapping_add(1);
        self.avc.clear();
        Ok(())
    }

    /// The initial SIDs the kernel names, with their contexts (`initial_contexts`).
    pub fn initial_contexts(&self) -> Vec<(&'static str, Vec<u8>)> {
        (1..=isid::MAX)
            .filter_map(|s| isid::name(s).map(|n| (n, self.sid_to_context(s))))
            .collect()
    }
}

/// A class of the policy's: its name, its value, and its permissions with their values.
pub type PolicyClass = (Vec<u8>, u32, Vec<(Vec<u8>, u32)>);

/// Which of a policy's type rules a new context comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kind {
    /// `type_transition`: a new process or object.
    Transition,
    /// `type_member`: a member of a polyinstantiated object.
    Member,
    /// `type_change`: a relabel.
    Change,
}

impl Kind {
    fn spec(self) -> u16 {
        match self {
            Self::Transition => AVTAB_TRANSITION,
            Self::Member => AVTAB_MEMBER,
            Self::Change => AVTAB_CHANGE,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Save and load.

/// The version of the saved form.
const VERSION: u32 = 1;

/// Why bytes are not a security server's state.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LoadError {
    /// Another version of the form.
    Version(u32),
    /// They end early, or say something no state says.
    Malformed(&'static str),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Version(v) => write!(f, "selinux state of version {v}, not {VERSION}"),
            Self::Malformed(what) => write!(f, "selinux state malformed: {what}"),
        }
    }
}

impl std::error::Error for LoadError {}

struct W(Vec<u8>);

impl W {
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.0.extend_from_slice(b);
    }
}

struct Rd<'a>(&'a [u8]);

impl Rd<'_> {
    fn u32(&mut self) -> Result<u32, LoadError> {
        let (h, t) = self
            .0
            .split_first_chunk::<4>()
            .ok_or(LoadError::Malformed("ends early"))?;
        self.0 = t;
        Ok(u32::from_le_bytes(*h))
    }
    fn bytes(&mut self) -> Result<Vec<u8>, LoadError> {
        let n = self.u32()? as usize;
        if n > self.0.len() {
            return Err(LoadError::Malformed("ends early"));
        }
        let (h, t) = self.0.split_at(n);
        self.0 = t;
        Ok(h.to_vec())
    }
}

impl Security {
    /// The state as bytes: the policy as loaded, the booleans' states, `enforce`, the
    /// counters, each SID's context by its string, and the cache.
    pub fn save(&self) -> Vec<u8> {
        let mut w = W(Vec::new());
        w.u32(VERSION);
        w.u32(u32::from(self.enforcing));
        w.u32(self.sequence);
        w.u32(self.policyload);
        w.u32(self.seqno);
        match &self.loaded {
            None => w.u32(0),
            Some(l) => {
                w.u32(1);
                w.bytes(&l.bytes);
                w.u32(l.policy.bools.len() as u32);
                for b in &l.policy.bools {
                    w.u32(u32::from(b.state));
                }
            }
        }
        w.u32(self.sids.len() as u32);
        for (i, e) in self.sids.iter().enumerate() {
            match e {
                Entry::Mapped(_) => {
                    w.u32(0);
                    w.bytes(&self.sid_to_context(isid::MAX + 1 + i as u32));
                }
                Entry::Unmapped(s) => {
                    w.u32(1);
                    w.bytes(s);
                }
            }
        }
        w.u32(self.avc.len() as u32);
        for (&(s, t, c), e) in &self.avc {
            w.u32(s);
            w.u32(t);
            w.u32(c.index() as u32);
            w.u32(e.allowed);
            w.u32(e.auditallow);
            w.u32(e.auditdeny);
            w.u32(u32::from(e.permissive));
        }
        w.0
    }

    /// The state [`Security::save`] wrote.
    pub fn load(bytes: &[u8]) -> Result<Self, LoadError> {
        let mut r = Rd(bytes);
        let v = r.u32()?;
        if v != VERSION {
            return Err(LoadError::Version(v));
        }
        let mut s = Self::new();
        let flag = |v: u32| match v {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(LoadError::Malformed("a flag")),
        };
        let enforcing = flag(r.u32()?)?;
        let (sequence, policyload, seqno) = (r.u32()?, r.u32()?, r.u32()?);
        if flag(r.u32()?)? {
            let policy = r.bytes()?;
            s.load_policy(&policy)
                .map_err(|_| LoadError::Malformed("the policy"))?;
            let n = r.u32()?;
            let mut states = Vec::new();
            for v in 1..=n {
                states.push((v, flag(r.u32()?)?));
            }
            if states.len() != s.bools().len() {
                return Err(LoadError::Malformed("the booleans"));
            }
            s.set_bools(&states)
                .map_err(|_| LoadError::Malformed("the booleans"))?;
        }
        let n = r.u32()? as usize;
        if n > SIDS_MAX {
            return Err(LoadError::Malformed("too many SIDs"));
        }
        for i in 0..n {
            let mapped = !flag(r.u32()?)?;
            let text = r.bytes()?;
            let entry = match (&s.loaded, mapped) {
                (Some(l), true) => {
                    let c = context::parse(&l.policy, &text, None)
                        .map_err(|_| LoadError::Malformed("a SID's context"))?;
                    if s.by_context
                        .insert(c.clone(), isid::MAX + 1 + i as u32)
                        .is_some()
                    {
                        return Err(LoadError::Malformed("a context held twice"));
                    }
                    Entry::Mapped(c)
                }
                (None, true) => return Err(LoadError::Malformed("a SID without a policy")),
                (_, false) => Entry::Unmapped(text),
            };
            s.sid_bytes = s.sid_bytes.saturating_add(entry_bytes(&entry));
            if s.sid_bytes > SIDS_BYTES_MAX {
                return Err(LoadError::Malformed("SIDs past their bound"));
            }
            s.sids.push(entry);
        }
        let n = r.u32()? as usize;
        if n > AVC_MAX {
            return Err(LoadError::Malformed("too many cached decisions"));
        }
        for _ in 0..n {
            let (src, tgt, c) = (r.u32()?, r.u32()?, r.u32()?);
            let class = *classes::CLASSES
                .get(c as usize)
                .ok_or(LoadError::Malformed("a class"))?;
            let e = AvcEntry {
                allowed: r.u32()?,
                auditallow: r.u32()?,
                auditdeny: r.u32()?,
                permissive: flag(r.u32()?)?,
            };
            s.avc.insert((src, tgt, class), e);
        }
        if !r.0.is_empty() {
            return Err(LoadError::Malformed("bytes after the end"));
        }
        s.enforcing = enforcing;
        s.sequence = sequence;
        s.policyload = policyload;
        s.seqno = seqno;
        Ok(s)
    }
}
