//! A writer of small binary policies, for tests (here and, through the feature `testing`, of
//! the crates that embed this one): the layout the reader reads, version 33, with MLS (one
//! sensitivity `s0`, categories `c0`...).

#![allow(clippy::type_complexity)]

use crate::policy::MAGIC;

/// A constraint's term: `(kind, attr, op, names)`, names for kind 5 only.
pub type Term = (u32, u32, u32, Vec<u32>);

/// What a policy holds, by values (1-based, in the order given).
#[derive(Clone)]
pub struct Spec {
    pub config: u32,
    pub polcaps: Vec<u32>,
    /// Bits are type values.
    pub permissive: Vec<u32>,
    pub commons: Vec<(&'static str, Vec<&'static str>)>,
    /// `(name, common value or 0, own perms, constraints: (perms, terms))`.
    pub classes: Vec<(&'static str, u32, Vec<&'static str>, Vec<(u32, Vec<Term>)>)>,
    /// `(name, types)`; the first must be `object_r`.
    pub roles: Vec<(&'static str, Vec<u32>)>,
    /// `(name, attribute, bounds)`.
    pub types: Vec<(&'static str, bool, u32)>,
    /// `(name, roles)`; each user's range is `s0-s0:c0.c<last>`.
    pub users: Vec<(&'static str, Vec<u32>)>,
    pub bools: Vec<(&'static str, bool)>,
    pub cats: u32,
    /// `(source, target, class, specified, datum)`.
    pub rules: Vec<(u16, u16, u16, u16, u32)>,
    /// `(state, expr (kind, bool), true rules, false rules)`.
    pub conds: Vec<(
        Vec<(u32, u32)>,
        Vec<(u16, u16, u16, u16, u32)>,
        Vec<(u16, u16, u16, u16, u32)>,
    )>,
    /// `(role, type, class, new role)`.
    pub role_trans: Vec<(u32, u32, u32, u32)>,
    pub role_allow: Vec<(u32, u32)>,
    /// `(name, target type, class, source types, new type)`.
    pub filename_trans: Vec<(&'static str, u32, u32, Vec<u32>, u32)>,
    /// `(sid, user, role, type)`, at `s0`.
    pub isids: Vec<(u32, u32, u32, u32)>,
    /// `(behaviour, fs, user, role, type)`.
    pub fs_use: Vec<(u32, &'static str, u32, u32, u32)>,
    /// `(fs, path, class, user, role, type)`.
    pub genfs: Vec<(&'static str, &'static str, u32, u32, u32, u32)>,
    /// Each type's attributes, by value.
    pub type_attr: Vec<Vec<u32>>,
}

struct W(Vec<u8>);

impl W {
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn raw(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }
    /// An ebitmap of the given bits.
    fn bits(&mut self, bits: &[u32]) {
        let mut words: std::collections::BTreeMap<u32, u64> = Default::default();
        for &b in bits {
            *words.entry(b / 64 * 64).or_default() |= 1 << (b % 64);
        }
        let high = words.keys().next_back().map_or(0, |s| s + 64);
        self.u32(64);
        self.u32(high);
        self.u32(words.len() as u32);
        for (s, w) in words {
            self.u32(s);
            self.0.extend_from_slice(&w.to_le_bytes());
        }
    }
    fn level(&mut self, cats: &[u32]) {
        self.u32(1);
        self.bits(cats);
    }
    fn range(&mut self, high_cats: &[u32]) {
        self.u32(2);
        self.u32(1);
        self.u32(1);
        self.bits(&[]);
        self.bits(high_cats);
    }
    fn context(&mut self, u: u32, r: u32, t: u32) {
        self.u32(u);
        self.u32(r);
        self.u32(t);
        self.u32(1);
        self.u32(1);
        self.bits(&[]);
    }
    fn rule(&mut self, r: &(u16, u16, u16, u16, u32)) {
        self.u16(r.0);
        self.u16(r.1);
        self.u16(r.2);
        self.u16(r.3);
        self.u32(r.4);
    }
}

/// The policy's bytes.
pub fn write(s: &Spec) -> Vec<u8> {
    let mut w = W(Vec::new());
    w.u32(MAGIC);
    w.u32(8);
    w.raw(b"SE Linux");
    w.u32(33);
    w.u32(s.config);
    w.u32(8);
    w.u32(9);
    w.bits(&s.polcaps);
    w.bits(&s.permissive);

    w.u32(s.commons.len() as u32);
    w.u32(s.commons.len() as u32);
    for (i, (name, perms)) in s.commons.iter().enumerate() {
        w.u32(name.len() as u32);
        w.u32(i as u32 + 1);
        w.u32(perms.len() as u32);
        w.u32(perms.len() as u32);
        w.raw(name.as_bytes());
        for (j, p) in perms.iter().enumerate() {
            w.u32(p.len() as u32);
            w.u32(j as u32 + 1);
            w.raw(p.as_bytes());
        }
    }

    w.u32(s.classes.len() as u32);
    w.u32(s.classes.len() as u32);
    for (i, (name, common, perms, cons)) in s.classes.iter().enumerate() {
        let cname = if *common == 0 {
            ""
        } else {
            s.commons[*common as usize - 1].0
        };
        let base = if *common == 0 {
            0
        } else {
            s.commons[*common as usize - 1].1.len()
        };
        w.u32(name.len() as u32);
        w.u32(cname.len() as u32);
        w.u32(i as u32 + 1);
        w.u32((base + perms.len()) as u32);
        w.u32(perms.len() as u32);
        w.u32(cons.len() as u32);
        w.raw(name.as_bytes());
        w.raw(cname.as_bytes());
        for (j, p) in perms.iter().enumerate() {
            w.u32(p.len() as u32);
            w.u32((base + j + 1) as u32);
            w.raw(p.as_bytes());
        }
        for (perms, terms) in cons {
            w.u32(*perms);
            w.u32(terms.len() as u32);
            for (kind, attr, op, names) in terms {
                w.u32(*kind);
                w.u32(*attr);
                w.u32(*op);
                if *kind == 5 {
                    w.bits(names);
                    w.bits(&[]);
                    w.bits(&[]);
                    w.u32(0);
                }
            }
        }
        w.u32(0); // validatetrans
        w.u32(0);
        w.u32(0);
        w.u32(0);
        w.u32(0);
    }

    w.u32(s.roles.len() as u32);
    w.u32(s.roles.len() as u32);
    for (i, (name, types)) in s.roles.iter().enumerate() {
        w.u32(name.len() as u32);
        w.u32(i as u32 + 1);
        w.u32(0);
        w.raw(name.as_bytes());
        w.bits(&[i as u32]);
        let t: Vec<u32> = types.iter().map(|t| t - 1).collect();
        w.bits(&t);
    }

    w.u32(s.types.len() as u32);
    w.u32(s.types.len() as u32);
    for (i, (name, attr, bounds)) in s.types.iter().enumerate() {
        w.u32(name.len() as u32);
        w.u32(i as u32 + 1);
        w.u32(if *attr { 3 } else { 1 });
        w.u32(*bounds);
        w.raw(name.as_bytes());
    }

    let all_cats: Vec<u32> = (0..s.cats).collect();
    w.u32(s.users.len() as u32);
    w.u32(s.users.len() as u32);
    for (i, (name, roles)) in s.users.iter().enumerate() {
        w.u32(name.len() as u32);
        w.u32(i as u32 + 1);
        w.u32(0);
        w.raw(name.as_bytes());
        let r: Vec<u32> = roles.iter().map(|r| r - 1).collect();
        w.bits(&r);
        w.range(&all_cats);
        w.level(&[]);
    }

    w.u32(s.bools.len() as u32);
    w.u32(s.bools.len() as u32);
    for (i, (name, state)) in s.bools.iter().enumerate() {
        w.u32(i as u32 + 1);
        w.u32(u32::from(*state));
        w.u32(name.len() as u32);
        w.raw(name.as_bytes());
    }

    w.u32(1);
    w.u32(1);
    w.u32(2);
    w.u32(0);
    w.raw(b"s0");
    w.level(&all_cats);

    w.u32(s.cats);
    w.u32(s.cats);
    for c in 0..s.cats {
        let name = format!("c{c}");
        w.u32(name.len() as u32);
        w.u32(c + 1);
        w.u32(0);
        w.raw(name.as_bytes());
    }

    w.u32(s.rules.len() as u32);
    for r in &s.rules {
        w.rule(r);
    }

    w.u32(s.conds.len() as u32);
    for (expr, t, f) in &s.conds {
        w.u32(0);
        w.u32(expr.len() as u32);
        for (k, b) in expr {
            w.u32(*k);
            w.u32(*b);
        }
        for list in [t, f] {
            w.u32(list.len() as u32);
            for r in list {
                w.rule(r);
            }
        }
    }

    w.u32(s.role_trans.len() as u32);
    for (r, t, c, n) in &s.role_trans {
        w.u32(*r);
        w.u32(*t);
        w.u32(*n);
        w.u32(*c);
    }
    w.u32(s.role_allow.len() as u32);
    for (a, b) in &s.role_allow {
        w.u32(*a);
        w.u32(*b);
    }

    w.u32(s.filename_trans.len() as u32);
    for (name, ttype, class, stypes, otype) in &s.filename_trans {
        w.u32(name.len() as u32);
        w.raw(name.as_bytes());
        w.u32(*ttype);
        w.u32(*class);
        w.u32(1);
        let st: Vec<u32> = stypes.iter().map(|t| t - 1).collect();
        w.bits(&st);
        w.u32(*otype);
    }

    // Object contexts: initial SIDs, then file systems' uses; the other kinds empty.
    w.u32(s.isids.len() as u32);
    for (sid, u, r, t) in &s.isids {
        w.u32(*sid);
        w.context(*u, *r, *t);
    }
    for _ in 1..5 {
        w.u32(0);
    }
    w.u32(s.fs_use.len() as u32);
    for (b, fs, u, r, t) in &s.fs_use {
        w.u32(*b);
        w.u32(fs.len() as u32);
        w.raw(fs.as_bytes());
        w.context(*u, *r, *t);
    }
    for _ in 6..9 {
        w.u32(0);
    }

    let mut fss: Vec<&str> = s.genfs.iter().map(|g| g.0).collect();
    fss.dedup();
    w.u32(fss.len() as u32);
    for fs in fss {
        w.u32(fs.len() as u32);
        w.raw(fs.as_bytes());
        let paths: Vec<_> = s.genfs.iter().filter(|g| g.0 == fs).collect();
        w.u32(paths.len() as u32);
        for (_, path, class, u, r, t) in paths {
            w.u32(path.len() as u32);
            w.raw(path.as_bytes());
            w.u32(*class);
            w.context(*u, *r, *t);
        }
    }

    w.u32(0); // range transitions

    for i in 0..s.types.len() {
        let a: Vec<u32> = s
            .type_attr
            .get(i)
            .map_or(Vec::new(), |v| v.iter().map(|a| a - 1).collect());
        w.bits(&a);
    }
    w.0
}

/// The policy most tests use: user `u`, roles `object_r` and `r`, classes `process`, `file`,
/// `security`, `binder` and `dir`; types `kernel` (1), `init` (2), `init_exec` (3), `sm` (4),
/// `sm_exec` (5), `file_t` (6), `domain` (7, an attribute of 1, 2 and 4), `other` (8),
/// `unlabeled` (9), `bounded` (10, bounded by `init`).
pub fn base() -> Spec {
    let process = vec![
        "fork",
        "transition",
        "sigchld",
        "sigkill",
        "sigstop",
        "signull",
        "signal",
        "ptrace",
        "getsched",
        "setsched",
        "getsession",
        "getpgid",
        "setpgid",
        "getcap",
        "setcap",
        "share",
        "getattr",
        "setexec",
        "setfscreate",
        "noatsecure",
        "siginh",
        "setrlimit",
        "rlimitinh",
        "dyntransition",
    ];
    Spec {
        config: 1, // MLS, deny unknown
        polcaps: vec![1],
        permissive: vec![],
        commons: vec![(
            "file",
            vec!["ioctl", "read", "write", "create", "getattr", "execute"],
        )],
        classes: vec![
            (
                "security",
                0,
                vec!["compute_av", "load_policy", "setenforce"],
                vec![],
            ),
            ("process", 0, process, vec![]),
            ("file", 1, vec!["execute_no_trans", "entrypoint"], vec![]),
            (
                "binder",
                0,
                vec!["impersonate", "call", "set_context_mgr", "transfer"],
                vec![],
            ),
            ("dir", 1, vec!["search"], vec![]),
        ],
        roles: vec![("object_r", vec![]), ("r", vec![1, 2, 4, 8, 10])],
        types: vec![
            ("kernel", false, 0),
            ("init", false, 0),
            ("init_exec", false, 0),
            ("sm", false, 0),
            ("sm_exec", false, 0),
            ("file_t", false, 0),
            ("domain", true, 0),
            ("other", false, 0),
            ("unlabeled", false, 0),
            ("bounded", false, 2),
        ],
        users: vec![("u", vec![2])],
        bools: vec![],
        cats: 4,
        rules: vec![
            // domain may search files and read them; init reads and executes init_exec.
            (7, 6, 3, 1, 0b10 | 0b10000),
            (2, 3, 3, 1, 0b10 | 0b100000 | (1 << 7)),
            (2, 5, 3, 1, 0b10 | 0b100000),
            (2, 4, 2, 1, 0b10),
            (2, 2, 2, 1, 1 << 23),
            (1, 3, 3, 1, 0b10 | 0b100000 | (1 << 7)),
            (1, 2, 2, 1, 0b10),
            (4, 5, 3, 1, 1 << 7),
            (4, 4, 4, 1, 0b100),
            (2, 4, 4, 1, 0b10),
            // init's calls to other are not audited when refused; its calls to sm are when granted.
            (2, 8, 4, 4, !0b10),
            (2, 4, 4, 2, 0b10),
            // The transitions: kernel runs init_exec into init, init runs sm_exec into sm.
            (1, 3, 2, 0x10, 2),
            (2, 5, 2, 0x10, 4),
            // Files init makes under file_t are init_exec.
            (2, 6, 3, 0x10, 3),
            // bounded may do what init may, and more.
            (10, 4, 4, 1, 0b10 | 0b100),
        ],
        conds: vec![],
        role_trans: vec![],
        role_allow: vec![],
        filename_trans: vec![("special", 6, 3, vec![2], 5)],
        isids: vec![
            (1, 1, 2, 1),
            (2, 1, 1, 1),
            (3, 1, 1, 9),
            (5, 1, 1, 6),
            (27, 1, 1, 6),
        ],
        fs_use: vec![(1, "ext4", 1, 1, 6), (2, "tmpfs", 1, 1, 6)],
        genfs: vec![("proc", "/", 0, 1, 1, 6), ("proc", "/sys", 0, 1, 1, 8)],
        type_attr: vec![vec![7], vec![7], vec![], vec![7]],
    }
}
