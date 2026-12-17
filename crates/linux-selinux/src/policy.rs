//! The binary policy, as `/sys/fs/selinux/load` takes it and Linux's `policydb_read` reads it:
//! versions 20 to 33 (`POLICYDB_VERSION_AVTAB` to `POLICYDB_VERSION_COMP_FTRANS`), the kernel's
//! form (not a module's).
//!
//! Written from the format as the policy files show it and libsepol's headers name its
//! constants. Every value a rule names is checked against its table, every count against
//! the bytes left, and nothing input can make panics or allocates beyond the input's size.

use std::collections::{BTreeMap, BTreeSet};

use crate::ebitmap::Ebitmap;
use crate::read::{Bad, Reader};

/// `SELINUX_MAGIC`, the first word of a kernel policy.
pub const MAGIC: u32 = 0xf97c_ff8c;
/// The lowest version read here (`POLICYDB_VERSION_AVTAB`).
pub const VERSION_MIN: u32 = 20;
/// The highest version Linux 6.6 takes (`POLICYDB_VERSION_COMP_FTRANS`).
pub const VERSION_MAX: u32 = 33;

const V_RANGETRANS: u32 = 21;
const V_POLCAP: u32 = 22;
const V_PERMISSIVE: u32 = 23;
const V_BOUNDARY: u32 = 24;
const V_FILENAME_TRANS: u32 = 25;
const V_ROLETRANS: u32 = 26;
const V_NEW_OBJECT_DEFAULTS: u32 = 27;
const V_DEFAULT_TYPE: u32 = 28;
const V_CONSTRAINT_NAMES: u32 = 29;
const V_XPERMS_IOCTL: u32 = 30;
const V_INFINIBAND: u32 = 31;
const V_COMP_FTRANS: u32 = 33;

/// `POLICYDB_CONFIG_MLS`.
const CONFIG_MLS: u32 = 1;
/// `REJECT_UNKNOWN` and `ALLOW_UNKNOWN` of the configuration word.
const CONFIG_REJECT_UNKNOWN: u32 = 2;
const CONFIG_ALLOW_UNKNOWN: u32 = 4;

/// What the policy says of a class or permission the kernel knows and it does not
/// (`handle_unknown`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unknown {
    /// Denied (`handleunknown deny`).
    Deny,
    /// The policy is refused at load (`reject`).
    Reject,
    /// Allowed (`allow`).
    Allow,
}

/// A common's or a class's permission names, by value (1 to 32).
#[derive(Clone, Debug, Default)]
pub struct Perms {
    pub by_name: BTreeMap<Vec<u8>, u32>,
}

/// `struct common_datum`.
#[derive(Clone, Debug)]
pub struct Common {
    pub name: Vec<u8>,
    pub perms: Perms,
}

/// One node of a constraint's expression (`struct constraint_expr`), in postfix order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cexpr {
    Not,
    And,
    Or,
    /// Compares two attributes of the contexts (`CEXPR_ATTR`): `attr` names which, `op` how.
    Attr {
        attr: u32,
        op: u32,
    },
    /// Compares one attribute with a set of names (`CEXPR_NAMES`): values are bit numbers.
    Names {
        attr: u32,
        op: u32,
        names: Ebitmap,
    },
}

pub const CEXPR_USER: u32 = 1;
pub const CEXPR_ROLE: u32 = 2;
pub const CEXPR_TYPE: u32 = 4;
pub const CEXPR_TARGET: u32 = 8;
pub const CEXPR_XTARGET: u32 = 16;
pub const CEXPR_L1L2: u32 = 32;
pub const CEXPR_L1H2: u32 = 64;
pub const CEXPR_H1L2: u32 = 128;
pub const CEXPR_H1H2: u32 = 256;
pub const CEXPR_L1H1: u32 = 512;
pub const CEXPR_L2H2: u32 = 1024;
pub const CEXPR_EQ: u32 = 1;
pub const CEXPR_NEQ: u32 = 2;
pub const CEXPR_DOM: u32 = 3;
pub const CEXPR_DOMBY: u32 = 4;
pub const CEXPR_INCOMP: u32 = 5;

/// `struct constraint_node`: the permissions it covers and its expression.
#[derive(Clone, Debug)]
pub struct Constraint {
    pub perms: u32,
    pub expr: Vec<Cexpr>,
}

/// `struct class_datum`.
#[derive(Clone, Debug)]
pub struct Class {
    pub name: Vec<u8>,
    /// Its common's value, if it inherits one.
    pub common: Option<u32>,
    pub perms: Perms,
    pub constraints: Vec<Constraint>,
    pub validatetrans: Vec<Constraint>,
    pub default_user: u32,
    pub default_role: u32,
    pub default_range: u32,
    pub default_type: u32,
}

/// `struct role_datum`.
#[derive(Clone, Debug)]
pub struct Role {
    pub name: Vec<u8>,
    pub bounds: u32,
    pub dominates: Ebitmap,
    pub types: Ebitmap,
}

/// `struct type_datum`.
#[derive(Clone, Debug)]
pub struct Type {
    pub name: Vec<u8>,
    /// A type, as opposed to an attribute or an alias.
    pub primary: bool,
    pub attribute: bool,
    pub bounds: u32,
}

/// An MLS level: a sensitivity (by value) and categories (bit numbers).
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Level {
    pub sens: u32,
    pub cats: Ebitmap,
}

/// An MLS range.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Range {
    pub low: Level,
    pub high: Level,
}

/// `struct user_datum`.
#[derive(Clone, Debug)]
pub struct User {
    pub name: Vec<u8>,
    pub bounds: u32,
    pub roles: Ebitmap,
    pub range: Range,
    pub default_level: Level,
}

/// `struct cond_bool_datum`.
#[derive(Clone, Debug)]
pub struct Bool {
    pub name: Vec<u8>,
    pub state: bool,
}

/// A sensitivity (`struct level_datum`): its name and whether it is an alias.
#[derive(Clone, Debug)]
pub struct Sens {
    pub name: Vec<u8>,
    pub alias: bool,
    pub level: Level,
}

/// A category (`struct cat_datum`).
#[derive(Clone, Debug)]
pub struct Cat {
    pub name: Vec<u8>,
    pub value: u32,
    pub alias: bool,
}

/// `struct avtab_key`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AvKey {
    // Ordered by class first, so that the rules of one class lie together.
    pub class: u16,
    pub source: u16,
    pub target: u16,
    pub specified: u16,
}

pub const AVTAB_ALLOWED: u16 = 0x0001;
pub const AVTAB_AUDITALLOW: u16 = 0x0002;
pub const AVTAB_AUDITDENY: u16 = 0x0004;
pub const AVTAB_AV: u16 = AVTAB_ALLOWED | AVTAB_AUDITALLOW | AVTAB_AUDITDENY;
pub const AVTAB_TRANSITION: u16 = 0x0010;
pub const AVTAB_MEMBER: u16 = 0x0020;
pub const AVTAB_CHANGE: u16 = 0x0040;
pub const AVTAB_TYPE: u16 = AVTAB_TRANSITION | AVTAB_MEMBER | AVTAB_CHANGE;
pub const AVTAB_XPERMS_ALLOWED: u16 = 0x0100;
pub const AVTAB_XPERMS_AUDITALLOW: u16 = 0x0200;
pub const AVTAB_XPERMS_DONTAUDIT: u16 = 0x0400;
pub const AVTAB_XPERMS: u16 =
    AVTAB_XPERMS_ALLOWED | AVTAB_XPERMS_AUDITALLOW | AVTAB_XPERMS_DONTAUDIT;
pub const AVTAB_ENABLED: u16 = 0x8000;

/// Extended permissions of one rule (`struct avtab_extended_perms`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Xperms {
    /// `AVTAB_XPERMS_IOCTLFUNCTION` (1) or `_IOCTLDRIVER` (2).
    pub kind: u8,
    pub driver: u8,
    pub perms: [u32; 8],
}

/// What a rule gives (`struct avtab_datum`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AvDatum {
    /// Permission bits, or (type rules) the new type.
    Data(u32),
    /// Extended permissions: every rule of one key, in the policy's order.
    Xperms(Vec<Xperms>),
}

/// The rules of a policy, keyed as Linux keys them: one sorted vector (12 bytes a rule), the
/// rules of one class together, and the extended permissions beside it, several to a key.
#[derive(Clone, Debug, Default)]
pub struct Avtab {
    rules: Vec<(AvKey, u32)>,
    xperms: BTreeMap<AvKey, Vec<Xperms>>,
}

impl Avtab {
    /// Adds a rule; [`Avtab::finish`] sorts and refuses a key given twice.
    fn push(&mut self, mut key: AvKey, datum: AvDatum) {
        key.specified &= !AVTAB_ENABLED;
        match datum {
            AvDatum::Data(d) => self.rules.push((key, d)),
            AvDatum::Xperms(x) => self.xperms.entry(key).or_default().extend(x),
        }
    }

    /// Sorts the rules; a second rule of one key is refused, as Linux refuses it.
    fn finish(&mut self) -> Result<(), Bad> {
        self.rules.sort_unstable();
        if self.rules.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(Bad("avtab: a rule given twice"));
        }
        Ok(())
    }

    /// The rule of `key` (its `specified` one kind).
    pub fn get(&self, key: &AvKey) -> Option<u32> {
        self.rules
            .binary_search_by(|r| r.0.cmp(key))
            .ok()
            .map(|i| self.rules[i].1)
    }

    /// Every rule of a class, in key order.
    pub fn class(&self, class: u16) -> &[(AvKey, u32)] {
        let lo = self.rules.partition_point(|r| r.0.class < class);
        let hi = self.rules.partition_point(|r| r.0.class <= class);
        &self.rules[lo..hi]
    }

    /// How many rules there are, extended permissions apart.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.xperms.is_empty()
    }

    /// Every rule but extended permissions.
    pub fn rules(&self) -> &[(AvKey, u32)] {
        &self.rules
    }

    /// The extended permissions, by key.
    pub fn xperms(&self) -> &BTreeMap<AvKey, Vec<Xperms>> {
        &self.xperms
    }
}

/// One term of a boolean's expression (`struct cond_expr_node`), postfix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CondExpr {
    pub kind: u32,
    pub bool: u32,
}

/// `struct cond_node`: an expression and the rules it turns on and off.
#[derive(Clone, Debug)]
pub struct Cond {
    pub expr: Vec<CondExpr>,
    pub when_true: Vec<(AvKey, AvDatum)>,
    pub when_false: Vec<(AvKey, AvDatum)>,
}

/// A context as the policy stores one (values, not names).
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Context {
    pub user: u32,
    pub role: u32,
    pub ty: u32,
    pub range: Range,
}

/// `OCON_*`: the kinds of object contexts.
pub const OCON_ISID: usize = 0;
pub const OCON_FS: usize = 1;
pub const OCON_PORT: usize = 2;
pub const OCON_NETIF: usize = 3;
pub const OCON_NODE: usize = 4;
pub const OCON_FSUSE: usize = 5;
pub const OCON_NODE6: usize = 6;
pub const OCON_IBPKEY: usize = 7;
pub const OCON_IBENDPORT: usize = 8;

/// One object context (`struct ocontext`): what it is for and its contexts.
#[derive(Clone, Debug)]
pub enum Ocon {
    Isid {
        sid: u32,
        context: Context,
    },
    Fs {
        name: Vec<u8>,
        context: Context,
        default: Context,
    },
    Port {
        protocol: u32,
        low: u32,
        high: u32,
        context: Context,
    },
    Netif {
        name: Vec<u8>,
        context: Context,
        default: Context,
    },
    Node {
        addr: u32,
        mask: u32,
        context: Context,
    },
    FsUse {
        behavior: u32,
        name: Vec<u8>,
        context: Context,
    },
    Node6 {
        addr: [u32; 4],
        mask: [u32; 4],
        context: Context,
    },
    IbPkey {
        prefix: u64,
        low: u32,
        high: u32,
        context: Context,
    },
    IbEndport {
        name: Vec<u8>,
        port: u32,
        context: Context,
    },
}

/// A file system's labels by path (`struct genfs`): longest prefix first, as Linux keeps them.
#[derive(Clone, Debug)]
pub struct Genfs {
    pub fstype: Vec<u8>,
    /// `(path, class or 0 for any, context)`.
    pub paths: Vec<(Vec<u8>, u32, Context)>,
}

/// A transition by name's key: the target type, the class and the name.
pub type NameKey = (u32, u32, Vec<u8>);

/// A whole policy, read.
#[derive(Clone, Debug)]
pub struct Policy {
    pub version: u32,
    pub mls: bool,
    pub unknown: Unknown,
    /// The configuration word as written (Linux reads only its MLS and unknown bits).
    pub config: u32,
    pub polcaps: Ebitmap,
    pub permissive: Ebitmap,
    /// Each table holds the datum of value `v` at index `v - 1`.
    pub commons: Vec<Common>,
    pub classes: Vec<Class>,
    pub roles: Vec<Role>,
    pub types: Vec<Type>,
    pub users: Vec<User>,
    pub bools: Vec<Bool>,
    pub sens: Vec<Sens>,
    pub cats: Vec<Cat>,
    /// Names to values, per table (types include attributes and aliases).
    pub class_names: BTreeMap<Vec<u8>, u32>,
    pub role_names: BTreeMap<Vec<u8>, u32>,
    pub type_names: BTreeMap<Vec<u8>, u32>,
    pub user_names: BTreeMap<Vec<u8>, u32>,
    pub bool_names: BTreeMap<Vec<u8>, u32>,
    pub sens_names: BTreeMap<Vec<u8>, u32>,
    pub cat_names: BTreeMap<Vec<u8>, u32>,
    /// The sensitivity of each level value, `sens_order[v - 1]` the level named by value `v`.
    pub te: Avtab,
    pub conds: Vec<Cond>,
    pub role_trans: BTreeMap<(u32, u32, u32), u32>,
    pub role_allow: BTreeSet<(u32, u32)>,
    /// `(target type, class, name)` to the source types and the new type of each rule.
    pub filename_trans: BTreeMap<NameKey, Vec<(Ebitmap, u32)>>,
    pub ocons: [Vec<Ocon>; 9],
    pub genfs: Vec<Genfs>,
    pub range_trans: BTreeMap<(u32, u32, u32), Range>,
    /// For each type (index `type - 1`), the attributes it has and itself, as bit numbers.
    pub type_attr: Vec<Ebitmap>,
    /// The class `process`'s value, and its `transition` and `dyntransition` bits.
    pub process_class: u32,
    pub process_trans_perms: u32,
    /// Each conditional's value under the booleans' states.
    pub cond_state: Vec<bool>,
}

impl Policy {
    /// Reads a policy, as `/sys/fs/selinux/load` takes it.
    pub fn read(bytes: &[u8]) -> Result<Policy, Bad> {
        let mut r = Reader::new(bytes);
        let p = read_policy(&mut r)?;
        Ok(p)
    }

    /// The name of a value of a table, for messages.
    pub fn type_name(&self, ty: u32) -> &[u8] {
        name_of(&self.types, ty, |t| &t.name)
    }
}

fn name_of<T>(table: &[T], value: u32, f: impl Fn(&T) -> &Vec<u8>) -> &[u8] {
    value
        .checked_sub(1)
        .and_then(|i| table.get(i as usize))
        .map_or(b"?", |t| f(t).as_slice())
}

/// The fixed part of each table's header: how many values it has and how many entries follow.
struct Table {
    nprim: u32,
    nel: u32,
}

fn table(r: &mut Reader<'_>, min_entry: usize) -> Result<Table, Bad> {
    let nprim = r.u32()?;
    let nel = r.u32()?;
    r.room(nel, min_entry)?;
    Ok(Table { nprim, nel })
}

/// Puts the datum of `value` at its place in a table of `nprim` values, refusing a value out
/// of range or given twice, and a name given twice.
fn place<T>(
    slots: &mut [Option<T>],
    names: &mut BTreeMap<Vec<u8>, u32>,
    name: Vec<u8>,
    value: u32,
    datum: T,
) -> Result<(), Bad> {
    let i = value
        .checked_sub(1)
        .map(|i| i as usize)
        .filter(|&i| i < slots.len())
        .ok_or(Bad("a symbol's value out of range"))?;
    if slots[i].is_some() {
        return Err(Bad("two symbols of one value"));
    }
    if names.insert(name, value).is_some() {
        return Err(Bad("a symbol defined twice"));
    }
    slots[i] = Some(datum);
    Ok(())
}

/// The datum of every value, or a refusal if one was not given.
fn filled<T>(slots: Vec<Option<T>>) -> Result<Vec<T>, Bad> {
    slots
        .into_iter()
        .collect::<Option<Vec<T>>>()
        .ok_or(Bad("a value with no symbol"))
}

/// Room for `nprim` values: never more than the entries that can follow, so a large count
/// cannot allocate beyond the input.
fn slots<T>(t: &Table, r: &Reader<'_>) -> Result<Vec<Option<T>>, Bad> {
    // Every value needs an entry of at least 8 bytes, unless aliases share them (types, and
    // MLS's levels and categories): those tables are bounded by what is left as well.
    r.room(t.nprim, 4)?;
    let mut v = Vec::new();
    v.resize_with(t.nprim as usize, || None);
    Ok(v)
}

fn perms(r: &mut Reader<'_>, nprim: u32, nel: u32) -> Result<Perms, Bad> {
    if nprim > 32 || nel > nprim {
        return Err(Bad("more than 32 permissions"));
    }
    let mut p = Perms::default();
    let mut seen = 0u32;
    for _ in 0..nel {
        let len = r.u32()?;
        let value = r.u32()?;
        let name = r.name(len)?;
        if value == 0 || value > nprim || seen & (1 << (value - 1)) != 0 {
            return Err(Bad("a permission's value out of range"));
        }
        seen |= 1 << (value - 1);
        if p.by_name.insert(name, value).is_some() {
            return Err(Bad("a permission defined twice"));
        }
    }
    Ok(p)
}

/// The deepest stack a constraint's expression may need (`CEXPR_MAXDEPTH`).
pub const CEXPR_MAXDEPTH: u32 = 5;

/// The most terms a constraint's expression may have. Linux sets no such bound; the image's
/// longest has 13. It keeps one check's cost bounded by more than the policy's size.
pub const CEXPR_MAXLEN: u32 = 1024;

fn constraints(
    r: &mut Reader<'_>,
    n: u32,
    version: u32,
    xtarget: bool,
) -> Result<Vec<Constraint>, Bad> {
    r.room(n, 8)?;
    let mut out = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let perms = r.u32()?;
        let nexpr = r.u32()?;
        if nexpr > CEXPR_MAXLEN {
            return Err(Bad("constraint: expression too long"));
        }
        r.room(nexpr, 12)?;
        let mut expr = Vec::with_capacity(nexpr as usize);
        let mut depth: i64 = -1;
        for _ in 0..nexpr {
            let kind = r.u32()?;
            let attr = r.u32()?;
            let op = r.u32()?;
            let e = match kind {
                1 => {
                    if depth < 0 {
                        return Err(Bad("constraint: not with nothing to negate"));
                    }
                    Cexpr::Not
                }
                2 | 3 => {
                    if depth < 1 {
                        return Err(Bad("constraint: and/or with one operand"));
                    }
                    depth -= 1;
                    if kind == 2 { Cexpr::And } else { Cexpr::Or }
                }
                4 | 5 => {
                    if depth == i64::from(CEXPR_MAXDEPTH - 1) {
                        return Err(Bad("constraint: expression too deep"));
                    }
                    depth += 1;
                    if !(1..=5).contains(&op) {
                        return Err(Bad("constraint: unknown operator"));
                    }
                    if (attr & CEXPR_XTARGET) != 0 && !xtarget {
                        return Err(Bad("constraint: a third context outside validatetrans"));
                    }
                    if kind == 4 {
                        let known = [
                            CEXPR_USER, CEXPR_ROLE, CEXPR_TYPE, CEXPR_L1L2, CEXPR_L1H2, CEXPR_H1L2,
                            CEXPR_H1H2, CEXPR_L1H1, CEXPR_L2H2,
                        ];
                        if !known.contains(&attr) {
                            return Err(Bad("constraint: unknown attribute"));
                        }
                        Cexpr::Attr { attr, op }
                    } else {
                        let who = attr & !(CEXPR_TARGET | CEXPR_XTARGET);
                        if ![CEXPR_USER, CEXPR_ROLE, CEXPR_TYPE].contains(&who)
                            || attr & CEXPR_TARGET != 0 && attr & CEXPR_XTARGET != 0
                            || op > CEXPR_NEQ
                        {
                            return Err(Bad(
                                "constraint: names of no single kind, or compared by order",
                            ));
                        }
                        let names = Ebitmap::read(r)?;
                        if version >= V_CONSTRAINT_NAMES {
                            // The type set the names came from: kept by Linux for messages.
                            Ebitmap::read(r)?;
                            Ebitmap::read(r)?;
                            r.u32()?;
                        }
                        Cexpr::Names { attr, op, names }
                    }
                }
                _ => return Err(Bad("constraint: unknown expression")),
            };
            expr.push(e);
        }
        if depth != 0 {
            return Err(Bad("constraint: expression leaves no single result"));
        }
        out.push(Constraint { perms, expr });
    }
    Ok(out)
}

fn level(r: &mut Reader<'_>) -> Result<Level, Bad> {
    let sens = r.u32()?;
    let cats = Ebitmap::read(r)?;
    Ok(Level { sens, cats })
}

/// `mls_read_range_helper`: one or two sensitivities, then one or two category maps.
fn range(r: &mut Reader<'_>) -> Result<Range, Bad> {
    let items = r.u32()?;
    if items == 0 || items > 2 {
        return Err(Bad("mls: a range of neither one nor two levels"));
    }
    let low_sens = r.u32()?;
    let high_sens = if items > 1 { r.u32()? } else { low_sens };
    let low_cats = Ebitmap::read(r)?;
    let high_cats = if items > 1 {
        Ebitmap::read(r)?
    } else {
        low_cats.clone()
    };
    Ok(Range {
        low: Level {
            sens: low_sens,
            cats: low_cats,
        },
        high: Level {
            sens: high_sens,
            cats: high_cats,
        },
    })
}

fn context(r: &mut Reader<'_>, mls: bool) -> Result<Context, Bad> {
    let user = r.u32()?;
    let role = r.u32()?;
    let ty = r.u32()?;
    let range = if mls { range(r)? } else { Range::default() };
    Ok(Context {
        user,
        role,
        ty,
        range,
    })
}

/// Reads one rule (`avtab_read_item`, the form of version 20 and later).
fn av_item(r: &mut Reader<'_>, version: u32) -> Result<(AvKey, AvDatum), Bad> {
    let key = AvKey {
        source: r.u16()?,
        target: r.u16()?,
        class: r.u16()?,
        specified: r.u16()?,
    };
    let spec = key.specified & (AVTAB_AV | AVTAB_TYPE | AVTAB_XPERMS);
    if spec.count_ones() != 1 || key.specified & !(spec | AVTAB_ENABLED) != 0 {
        return Err(Bad("avtab: a rule of no kind, or of more than one"));
    }
    if spec & AVTAB_XPERMS != 0 {
        if version < V_XPERMS_IOCTL {
            return Err(Bad("avtab: extended permissions before version 30"));
        }
        let kind = r.u8()?;
        let driver = r.u8()?;
        // Kinds other than the ioctl ones (1, 2), such as netlink messages (3), are kept and
        // ignored by the decisions here, as by a Linux that does not know them.
        let mut perms = [0; 8];
        for p in &mut perms {
            *p = r.u32()?;
        }
        Ok((
            key,
            AvDatum::Xperms(vec![Xperms {
                kind,
                driver,
                perms,
            }]),
        ))
    } else {
        Ok((key, AvDatum::Data(r.u32()?)))
    }
}

/// Checks a rule's types, class and (type rules) new type against the tables.
fn av_valid(p: &Policy, key: &AvKey, datum: &AvDatum) -> Result<(), Bad> {
    let ntypes = p.types.len() as u32;
    if key.source == 0
        || u32::from(key.source) > ntypes
        || key.target == 0
        || u32::from(key.target) > ntypes
        || key.class == 0
        || usize::from(key.class) > p.classes.len()
    {
        return Err(Bad("avtab: a rule names no such type or class"));
    }
    if key.specified & AVTAB_TYPE != 0
        && let AvDatum::Data(t) = datum
        && (*t == 0 || *t > ntypes)
    {
        return Err(Bad("avtab: a type rule's new type does not exist"));
    }
    Ok(())
}

/// The deepest stack a boolean's expression may need (`COND_EXPR_MAXDEPTH`).
const COND_MAXDEPTH: u32 = 10;

fn read_policy(r: &mut Reader<'_>) -> Result<Policy, Bad> {
    if r.u32()? != MAGIC {
        return Err(Bad("policydb magic number does not match"));
    }
    let len = r.u32()?;
    if r.take(len as usize).ok() != Some(b"SE Linux".as_slice()) {
        return Err(Bad("policydb string does not match"));
    }
    let version = r.u32()?;
    let config = r.u32()?;
    let sym_num = r.u32()?;
    let ocon_num = r.u32()?;
    if !(VERSION_MIN..=VERSION_MAX).contains(&version) {
        return Err(Bad("policydb version not supported"));
    }
    let mls = config & CONFIG_MLS != 0;
    let unknown = if config & CONFIG_REJECT_UNKNOWN != 0 {
        Unknown::Reject
    } else if config & CONFIG_ALLOW_UNKNOWN != 0 {
        Unknown::Allow
    } else {
        Unknown::Deny
    };
    let want_ocon = if version >= V_INFINIBAND { 9 } else { 7 };
    if sym_num != 8 || ocon_num != want_ocon {
        return Err(Bad("policydb table sizes do not match the version"));
    }
    let polcaps = if version >= V_POLCAP {
        Ebitmap::read(r)?
    } else {
        Ebitmap::new()
    };
    let permissive = if version >= V_PERMISSIVE {
        Ebitmap::read(r)?
    } else {
        Ebitmap::new()
    };

    // Commons.
    let t = table(r, 16)?;
    let mut common_names = BTreeMap::new();
    let mut commons = slots(&t, r)?;
    for _ in 0..t.nel {
        let len = r.u32()?;
        let value = r.u32()?;
        let nprim = r.u32()?;
        let nel = r.u32()?;
        let name = r.name(len)?;
        let perms = perms(r, nprim, nel)?;
        place(
            &mut commons,
            &mut common_names,
            name.clone(),
            value,
            Common { name, perms },
        )?;
    }
    let commons = filled(commons)?;

    // Classes.
    let t = table(r, 24)?;
    let mut class_names = BTreeMap::new();
    let mut classes = slots(&t, r)?;
    for _ in 0..t.nel {
        let len = r.u32()?;
        let len2 = r.u32()?;
        let value = r.u32()?;
        let nprim = r.u32()?;
        let nel = r.u32()?;
        let ncons = r.u32()?;
        let name = r.name(len)?;
        let common = if len2 > 0 {
            let cname = r.name(len2)?;
            Some(
                *common_names
                    .get(&cname)
                    .ok_or(Bad("class: its common does not exist"))?,
            )
        } else {
            None
        };
        if let Some(c) = common {
            // The class's own permissions follow its common's.
            let cn = commons[c as usize - 1].perms.by_name.len() as u32;
            if nprim < cn {
                return Err(Bad("class: fewer permissions than its common"));
            }
        }
        let perms = perms(r, nprim, nel)?;
        let cons = constraints(r, ncons, version, false)?;
        let vt = {
            let n = r.u32()?;
            constraints(r, n, version, true)?
        };
        let (mut du, mut dr, mut dg, mut dt) = (0, 0, 0, 0);
        if version >= V_NEW_OBJECT_DEFAULTS {
            du = r.u32()?;
            dr = r.u32()?;
            dg = r.u32()?;
        }
        if version >= V_DEFAULT_TYPE {
            dt = r.u32()?;
        }
        place(
            &mut classes,
            &mut class_names,
            name.clone(),
            value,
            Class {
                name,
                common,
                perms,
                constraints: cons,
                validatetrans: vt,
                default_user: du,
                default_role: dr,
                default_range: dg,
                default_type: dt,
            },
        )?;
    }
    let classes = filled(classes)?;

    // Roles.
    let t = table(r, 8)?;
    let mut role_names = BTreeMap::new();
    let mut roles = slots(&t, r)?;
    for _ in 0..t.nel {
        let len = r.u32()?;
        let value = r.u32()?;
        let bounds = if version >= V_BOUNDARY { r.u32()? } else { 0 };
        let name = r.name(len)?;
        let dominates = Ebitmap::read(r)?;
        let types = Ebitmap::read(r)?;
        if name == b"object_r" && value != 1 {
            return Err(Bad("role object_r has a value other than 1"));
        }
        place(
            &mut roles,
            &mut role_names,
            name.clone(),
            value,
            Role {
                name,
                bounds,
                dominates,
                types,
            },
        )?;
    }
    let roles = filled(roles)?;

    // Types, attributes and aliases: an alias names the value of its type.
    let t = table(r, 12)?;
    let mut type_names = BTreeMap::new();
    let mut types: Vec<Option<Type>> = slots(&t, r)?;
    for _ in 0..t.nel {
        let len = r.u32()?;
        let value = r.u32()?;
        let (primary, attribute, bounds) = if version >= V_BOUNDARY {
            let props = r.u32()?;
            let bounds = r.u32()?;
            (props & 1 != 0, props & 2 != 0, bounds)
        } else {
            (r.u32()? != 0, false, 0)
        };
        let name = r.name(len)?;
        if primary {
            place(
                &mut types,
                &mut type_names,
                name.clone(),
                value,
                Type {
                    name,
                    primary,
                    attribute,
                    bounds,
                },
            )?;
        } else {
            // An alias: its name, the value of the type it stands for.
            if value == 0 || value > t.nprim {
                return Err(Bad("a type alias's value out of range"));
            }
            if type_names.insert(name, value).is_some() {
                return Err(Bad("a symbol defined twice"));
            }
        }
    }
    let types = filled(types)?;

    // Users.
    let t = table(r, 12)?;
    let mut user_names = BTreeMap::new();
    let mut users = slots(&t, r)?;
    for _ in 0..t.nel {
        let len = r.u32()?;
        let value = r.u32()?;
        let bounds = if version >= V_BOUNDARY { r.u32()? } else { 0 };
        let name = r.name(len)?;
        let roles_ = Ebitmap::read(r)?;
        let (range_, default_level) = if mls {
            (range(r)?, level(r)?)
        } else {
            (Range::default(), Level::default())
        };
        place(
            &mut users,
            &mut user_names,
            name.clone(),
            value,
            User {
                name,
                bounds,
                roles: roles_,
                range: range_,
                default_level,
            },
        )?;
    }
    let users = filled(users)?;

    // Booleans.
    let t = table(r, 12)?;
    let mut bool_names = BTreeMap::new();
    let mut bools = slots(&t, r)?;
    for _ in 0..t.nel {
        let value = r.u32()?;
        let state = r.u32()?;
        let len = r.u32()?;
        let name = r.name(len)?;
        if state > 1 {
            return Err(Bad("a boolean's state is neither 0 nor 1"));
        }
        place(
            &mut bools,
            &mut bool_names,
            name.clone(),
            value,
            Bool {
                name,
                state: state == 1,
            },
        )?;
    }
    let bools = filled(bools)?;

    // Sensitivities: each value once as itself; aliases repeat a level.
    let t = table(r, 8)?;
    let mut sens_names = BTreeMap::new();
    let mut sens: Vec<Option<Sens>> = slots(&t, r)?;
    for _ in 0..t.nel {
        let len = r.u32()?;
        let alias = r.u32()? != 0;
        let name = r.name(len)?;
        let lv = level(r)?;
        if alias {
            if lv.sens == 0 || lv.sens > t.nprim {
                return Err(Bad("a sensitivity alias out of range"));
            }
            if sens_names.insert(name, lv.sens).is_some() {
                return Err(Bad("a symbol defined twice"));
            }
        } else {
            let v = lv.sens;
            place(
                &mut sens,
                &mut sens_names,
                name.clone(),
                v,
                Sens {
                    name,
                    alias,
                    level: lv,
                },
            )?;
        }
    }
    let sens = filled(sens)?;

    // Categories.
    let t = table(r, 12)?;
    let mut cat_names = BTreeMap::new();
    let mut cats: Vec<Option<Cat>> = slots(&t, r)?;
    for _ in 0..t.nel {
        let len = r.u32()?;
        let value = r.u32()?;
        let alias = r.u32()? != 0;
        let name = r.name(len)?;
        if alias {
            if value == 0 || value > t.nprim {
                return Err(Bad("a category alias out of range"));
            }
            if cat_names.insert(name, value).is_some() {
                return Err(Bad("a symbol defined twice"));
            }
        } else {
            place(
                &mut cats,
                &mut cat_names,
                name.clone(),
                value,
                Cat { name, value, alias },
            )?;
        }
    }
    let cats = filled(cats)?;

    let mut p = Policy {
        version,
        mls,
        unknown,
        config,
        polcaps,
        permissive,
        commons,
        classes,
        roles,
        types,
        users,
        bools,
        sens,
        cats,
        class_names,
        role_names,
        type_names,
        user_names,
        bool_names,
        sens_names,
        cat_names,
        te: Avtab::default(),
        conds: Vec::new(),
        role_trans: BTreeMap::new(),
        role_allow: BTreeSet::new(),
        filename_trans: BTreeMap::new(),
        ocons: Default::default(),
        genfs: Vec::new(),
        range_trans: BTreeMap::new(),
        type_attr: Vec::new(),
        process_class: 0,
        process_trans_perms: 0,
        cond_state: Vec::new(),
    };

    // The rules.
    let n = r.u32()?;
    if n == 0 {
        return Err(Bad("avtab: table is empty"));
    }
    r.room(n, 12)?;
    for _ in 0..n {
        let (key, datum) = av_item(r, version)?;
        av_valid(&p, &key, &datum)?;
        p.te.push(key, datum);
    }
    p.te.finish()?;

    // Rules under booleans.
    let n = r.u32()?;
    r.room(n, 16)?;
    for _ in 0..n {
        let _state = r.u32()?;
        let nexpr = r.u32()?;
        r.room(nexpr, 8)?;
        let mut expr = Vec::with_capacity(nexpr as usize);
        let mut depth: i64 = -1;
        for _ in 0..nexpr {
            let kind = r.u32()?;
            let b = r.u32()?;
            match kind {
                1 => {
                    if b == 0 || b as usize > p.bools.len() {
                        return Err(Bad("conditional: no such boolean"));
                    }
                    if depth == i64::from(COND_MAXDEPTH - 1) {
                        return Err(Bad("conditional: expression too deep"));
                    }
                    depth += 1;
                }
                2 => {
                    if depth < 0 {
                        return Err(Bad("conditional: not with nothing to negate"));
                    }
                }
                3..=7 => {
                    if depth < 1 {
                        return Err(Bad("conditional: operator with one operand"));
                    }
                    depth -= 1;
                }
                _ => return Err(Bad("conditional: unknown expression")),
            }
            expr.push(CondExpr { kind, bool: b });
        }
        if depth != 0 {
            return Err(Bad("conditional: expression leaves no single result"));
        }
        let mut lists = [Vec::new(), Vec::new()];
        for list in &mut lists {
            let len = r.u32()?;
            r.room(len, 12)?;
            for _ in 0..len {
                let (key, datum) = av_item(r, version)?;
                av_valid(&p, &key, &datum)?;
                if key.specified & AVTAB_XPERMS != 0 {
                    return Err(Bad("conditional: extended permissions under a boolean"));
                }
                if key.specified & AVTAB_TYPE != 0 {
                    let mut k = key;
                    k.specified &= !AVTAB_ENABLED;
                    if p.te.get(&k).is_some() {
                        return Err(Bad("conditional: a type rule given outside it too"));
                    }
                }
                list.push((key, datum));
            }
        }
        let [when_true, when_false] = lists;
        p.conds.push(Cond {
            expr,
            when_true,
            when_false,
        });
    }

    // Role transitions and allows.
    let n = r.u32()?;
    r.room(n, 12)?;
    let process = p
        .class_names
        .get(b"process".as_slice())
        .copied()
        .unwrap_or(0);
    for _ in 0..n {
        let role = r.u32()?;
        let ty = r.u32()?;
        let new_role = r.u32()?;
        let class = if version >= V_ROLETRANS {
            r.u32()?
        } else {
            process
        };
        if !valid(role, p.roles.len())
            || !valid(ty, p.types.len())
            || !valid(new_role, p.roles.len())
            || !valid(class, p.classes.len())
        {
            return Err(Bad("role_trans: no such role, type or class"));
        }
        if p.role_trans.insert((role, ty, class), new_role).is_some() {
            return Err(Bad("role_trans: a rule given twice"));
        }
    }
    let n = r.u32()?;
    r.room(n, 8)?;
    for _ in 0..n {
        let role = r.u32()?;
        let new_role = r.u32()?;
        if !valid(role, p.roles.len()) || !valid(new_role, p.roles.len()) {
            return Err(Bad("role_allow: no such role"));
        }
        p.role_allow.insert((role, new_role));
    }

    // Transitions by name.
    if version >= V_FILENAME_TRANS {
        let n = r.u32()?;
        r.room(n, 16)?;
        for _ in 0..n {
            let len = r.u32()?;
            let name = r.name(len)?;
            if version < V_COMP_FTRANS {
                let stype = r.u32()?;
                let ttype = r.u32()?;
                let class = r.u32()?;
                let otype = r.u32()?;
                ftrans_check(&p, &[stype, ttype, otype], class)?;
                let mut s = Ebitmap::new();
                s.set(stype - 1, true);
                p.filename_trans
                    .entry((ttype, class, name))
                    .or_default()
                    .push((s, otype));
            } else {
                let ttype = r.u32()?;
                let class = r.u32()?;
                let ndatum = r.u32()?;
                r.room(ndatum, 16)?;
                if ndatum == 0 {
                    return Err(Bad("filename_trans: no rule"));
                }
                let mut rules = Vec::with_capacity(ndatum as usize);
                for _ in 0..ndatum {
                    let stypes = Ebitmap::read(r)?;
                    let otype = r.u32()?;
                    if stypes.end() > p.types.len() as u32 {
                        return Err(Bad("filename_trans: no such source type"));
                    }
                    ftrans_check(&p, &[ttype, otype], class)?;
                    rules.push((stypes, otype));
                }
                if p.filename_trans
                    .insert((ttype, class, name), rules)
                    .is_some()
                {
                    return Err(Bad("filename_trans: a key given twice"));
                }
            }
        }
    }

    // Object contexts.
    for kind in 0..ocon_num as usize {
        let n = r.u32()?;
        r.room(n, 12)?;
        for _ in 0..n {
            let o = match kind {
                OCON_ISID => {
                    let sid = r.u32()?;
                    let context = context(r, mls)?;
                    Ocon::Isid { sid, context }
                }
                OCON_FS | OCON_NETIF => {
                    let len = r.u32()?;
                    let name = r.name(len)?;
                    let a = context(r, mls)?;
                    let b = context(r, mls)?;
                    if kind == OCON_FS {
                        Ocon::Fs {
                            name,
                            context: a,
                            default: b,
                        }
                    } else {
                        Ocon::Netif {
                            name,
                            context: a,
                            default: b,
                        }
                    }
                }
                OCON_PORT => {
                    let protocol = r.u32()?;
                    let low = r.u32()?;
                    let high = r.u32()?;
                    let context = context(r, mls)?;
                    Ocon::Port {
                        protocol,
                        low,
                        high,
                        context,
                    }
                }
                OCON_NODE => {
                    let addr = r.u32()?;
                    let mask = r.u32()?;
                    let context = context(r, mls)?;
                    Ocon::Node {
                        addr,
                        mask,
                        context,
                    }
                }
                OCON_FSUSE => {
                    let behavior = r.u32()?;
                    let len = r.u32()?;
                    let name = r.name(len)?;
                    let context = context(r, mls)?;
                    Ocon::FsUse {
                        behavior,
                        name,
                        context,
                    }
                }
                OCON_NODE6 => {
                    let mut addr = [0; 4];
                    let mut mask = [0; 4];
                    for a in &mut addr {
                        *a = r.u32()?;
                    }
                    for m in &mut mask {
                        *m = r.u32()?;
                    }
                    let context = context(r, mls)?;
                    Ocon::Node6 {
                        addr,
                        mask,
                        context,
                    }
                }
                OCON_IBPKEY => {
                    let hi = r.u32()?;
                    let lo = r.u32()?;
                    // The subnet prefix is stored as Linux keeps it: big-endian, in two words.
                    let prefix = (u64::from(u32::from_be(hi)) << 32) | u64::from(u32::from_be(lo));
                    let low = r.u32()?;
                    let high = r.u32()?;
                    if low > 0xffff || high > 0xffff {
                        return Err(Bad("ibpkey: a key out of range"));
                    }
                    let context = context(r, mls)?;
                    Ocon::IbPkey {
                        prefix,
                        low,
                        high,
                        context,
                    }
                }
                _ => {
                    let len = r.u32()?;
                    let port = r.u32()?;
                    let name = r.name(len)?;
                    if port == 0 || port > 0xff {
                        return Err(Bad("ibendport: a port out of range"));
                    }
                    let context = context(r, mls)?;
                    Ocon::IbEndport {
                        name,
                        port,
                        context,
                    }
                }
            };
            p.ocons[kind].push(o);
        }
    }

    // File systems labelled by path.
    let n = r.u32()?;
    r.room(n, 8)?;
    for _ in 0..n {
        let len = r.u32()?;
        let fstype = r.name(len)?;
        let m = r.u32()?;
        r.room(m, 12)?;
        let mut paths: Vec<(Vec<u8>, u32, Context)> = Vec::with_capacity(m as usize);
        for _ in 0..m {
            let len = r.u32()?;
            let path = r.name(len)?;
            let class = r.u32()?;
            let ctx = context(r, mls)?;
            paths.push((path, class, ctx));
        }
        // Longest path first, as Linux orders them, so a lookup takes the first prefix. A path
        // given twice for one class is found next to itself once sorted.
        paths.sort_by(|a, b| {
            b.0.len()
                .cmp(&a.0.len())
                .then(a.0.cmp(&b.0))
                .then(a.1.cmp(&b.1))
        });
        if paths
            .windows(2)
            .any(|w| w[0].0 == w[1].0 && w[0].1 == w[1].1)
        {
            return Err(Bad("genfs: a path given twice"));
        }
        p.genfs.push(Genfs { fstype, paths });
    }
    p.genfs.sort_by(|a, b| a.fstype.cmp(&b.fstype));
    if p.genfs.windows(2).any(|w| w[0].fstype == w[1].fstype) {
        return Err(Bad("genfs: a file system given twice"));
    }

    // Range transitions.
    if mls {
        let n = r.u32()?;
        r.room(n, 12)?;
        for _ in 0..n {
            let source = r.u32()?;
            let target = r.u32()?;
            let class = if version >= V_RANGETRANS {
                r.u32()?
            } else {
                process
            };
            let rng = range(r)?;
            if !valid(source, p.types.len())
                || !valid(target, p.types.len())
                || !valid(class, p.classes.len())
            {
                return Err(Bad("range_trans: no such type or class"));
            }
            if p.range_trans.insert((source, target, class), rng).is_some() {
                return Err(Bad("range_trans: a rule given twice"));
            }
        }
    }

    // Each type's attributes, and the type itself.
    let n = p.types.len();
    r.room(n as u32, 12)?;
    let mut type_attr = Vec::with_capacity(n);
    for i in 0..n {
        let mut e = Ebitmap::read(r)?;
        if e.end() > n as u32 {
            return Err(Bad("type_attr_map: no such attribute"));
        }
        e.set(i as u32, true);
        type_attr.push(e);
    }
    p.type_attr = type_attr;
    finish(&mut p)?;
    Ok(p)
}

fn valid(v: u32, n: usize) -> bool {
    v != 0 && (v as usize) <= n
}

fn ftrans_check(p: &Policy, types: &[u32], class: u32) -> Result<(), Bad> {
    if types.iter().all(|&t| valid(t, p.types.len())) && valid(class, p.classes.len()) {
        Ok(())
    } else {
        Err(Bad("filename_trans: no such type or class"))
    }
}

/// How far a reader got: the policy and the bytes it took.
pub fn read_counting(bytes: &[u8]) -> Result<(Policy, usize), Bad> {
    let mut r = Reader::new(bytes);
    let p = read_policy(&mut r)?;
    Ok((p, r.read()))
}

/// What Linux checks once the whole policy is read, and what the decisions need ready: the
/// class `process` (required), bounds no deeper than four and without loops, every context the
/// policy itself holds valid, and each conditional's value.
fn finish(p: &mut Policy) -> Result<(), Bad> {
    p.process_class = *p
        .class_names
        .get(b"process".as_slice())
        .ok_or(Bad("process class is required, not defined in policy"))?;
    let process = &p.classes[p.process_class as usize - 1];
    p.process_trans_perms = ["transition", "dyntransition"]
        .iter()
        .filter_map(|n| perm_bit(p, process, n.as_bytes()))
        .fold(0, |a, b| a | b);

    // Bounds: each a type (not an attribute), each chain ending within the limit.
    for (i, t) in p.types.iter().enumerate() {
        let mut b = t.bounds;
        let mut depth = 0;
        while b != 0 {
            let Some(bt) = b.checked_sub(1).and_then(|j| p.types.get(j as usize)) else {
                return Err(Bad("typebounds: no such type"));
            };
            if bt.attribute || t.attribute {
                return Err(Bad("typebounds: an attribute bounds or is bounded"));
            }
            depth += 1;
            if depth > crate::services::BOUNDS_MAXDEPTH || b == i as u32 + 1 {
                return Err(Bad("typebounds: too deep or looped boundary"));
            }
            b = bt.bounds;
        }
    }
    for u in &p.users {
        if u.bounds != 0 && u.bounds as usize > p.users.len() {
            return Err(Bad("userbounds: no such user"));
        }
    }
    for r in &p.roles {
        if r.bounds != 0 && r.bounds as usize > p.roles.len() {
            return Err(Bad("rolebounds: no such role"));
        }
    }

    // MLS: each sensitivity's categories exist; each user's range and default level are valid
    // and the level within the range; each range transition's range is valid.
    if p.mls {
        let ncats = p.cats.len() as u32;
        if p.sens.iter().any(|s| s.level.cats.end() > ncats) {
            return Err(Bad("mls: a sensitivity allows no such category"));
        }
        for u in &p.users {
            let level_range = crate::policy::Range {
                low: u.default_level.clone(),
                high: u.default_level.clone(),
            };
            if !crate::context::range_valid(p, &u.range)
                || !crate::context::range_valid(p, &level_range)
                || !crate::context::range_contains(&u.range, &level_range)
            {
                return Err(Bad("mls: a user's range or default level is not valid"));
            }
        }
        if p.range_trans
            .values()
            .any(|r| !crate::context::range_valid(p, r))
        {
            return Err(Bad("range_trans: a range that is not valid"));
        }
    }

    // Every context the policy holds.
    let ctx_ok = |c: &Context| crate::context::valid(p, c);
    for list in &p.ocons {
        for o in list {
            let ok = match o {
                Ocon::Isid { sid, context } => *sid != 0 && ctx_ok(context),
                Ocon::Fs {
                    context, default, ..
                }
                | Ocon::Netif {
                    context, default, ..
                } => ctx_ok(context) && ctx_ok(default),
                Ocon::Port { context, .. }
                | Ocon::Node { context, .. }
                | Ocon::FsUse { context, .. }
                | Ocon::Node6 { context, .. }
                | Ocon::IbPkey { context, .. }
                | Ocon::IbEndport { context, .. } => ctx_ok(context),
            };
            if !ok {
                return Err(Bad("an object context that is not valid"));
            }
        }
    }
    for g in &p.genfs {
        for (_, class, c) in &g.paths {
            if !ctx_ok(c) || (*class != 0 && *class as usize > p.classes.len()) {
                return Err(Bad("genfs: a context or class that is not valid"));
            }
        }
    }

    p.cond_state = p
        .conds
        .iter()
        .map(|c| cond_eval(&p.bools, &c.expr))
        .collect();
    Ok(())
}

/// The bit of a permission of a class (its own or its common's), if it has it.
pub(crate) fn perm_bit(p: &Policy, class: &Class, name: &[u8]) -> Option<u32> {
    let v = class.perms.by_name.get(name).copied().or_else(|| {
        class
            .common
            .and_then(|c| p.commons.get(c as usize - 1))
            .and_then(|c| c.perms.by_name.get(name).copied())
    })?;
    Some(1 << (v - 1))
}

/// A boolean expression's value (postfix; its form was checked at load).
pub(crate) fn cond_eval(bools: &[Bool], expr: &[CondExpr]) -> bool {
    let mut stack = [false; COND_MAXDEPTH as usize];
    let mut sp = 0usize;
    for e in expr {
        if e.kind == 1 {
            if sp >= stack.len() {
                return false;
            }
            stack[sp] = bools.get(e.bool as usize - 1).is_some_and(|b| b.state);
            sp += 1;
        } else if e.kind == 2 {
            let Some(top) = sp.checked_sub(1) else {
                return false;
            };
            stack[top] = !stack[top];
        } else {
            if sp < 2 {
                return false;
            }
            sp -= 1;
            let (a, b) = (stack[sp - 1], stack[sp]);
            stack[sp - 1] = match e.kind {
                3 => a || b,
                4 => a && b,
                5 => a != b,
                6 => a == b,
                _ => a != b,
            };
        }
    }
    sp == 1 && stack[0]
}
