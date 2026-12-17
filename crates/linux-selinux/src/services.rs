//! The decisions, over contexts as the policy's values: what a source may do to a target of a
//! class (`context_struct_compute_av`), and the context of a new process or object
//! (`security_compute_sid`).

use crate::context::{self, OBJECT_R};
use crate::ebitmap::Ebitmap;
use crate::policy::*;

/// An access decision in the policy's own permission bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Av {
    pub allowed: u32,
    pub auditallow: u32,
    pub auditdeny: u32,
}

/// The deepest chain of type bounds a policy may have (`POLICYDB_BOUNDS_MAXDEPTH`).
pub(crate) const BOUNDS_MAXDEPTH: u32 = 4;

/// How a decision looked up its rules: each attribute pair by search, or every rule of the
/// class once. Kept for the tests, which hold both to the same answer and count the work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) enum Walk {
    /// Choose the cheaper.
    Auto,
    Pairs,
    Rules,
}

/// What `source` may do to `target` of policy class `class`.
pub(crate) fn compute_av(p: &Policy, s: &Context, t: &Context, class: u32) -> Av {
    compute_av_with(p, s, t, class, Walk::Auto, &mut 0)
}

/// [`compute_av`], choosing how rules are looked up, and adding the rules looked at to `work`.
pub(crate) fn compute_av_with(
    p: &Policy,
    s: &Context,
    t: &Context,
    class: u32,
    walk: Walk,
    work: &mut u64,
) -> Av {
    av_inner(p, s, t, class, walk, work, 0)
}

#[allow(clippy::too_many_arguments)]
fn av_inner(
    p: &Policy,
    s: &Context,
    t: &Context,
    class: u32,
    walk: Walk,
    work: &mut u64,
    depth: u32,
) -> Av {
    let mut av = Av {
        allowed: 0,
        auditallow: 0,
        auditdeny: !0,
    };
    let Some(cl) = class.checked_sub(1).and_then(|i| p.classes.get(i as usize)) else {
        return av;
    };
    let (Some(sa), Some(ta)) = (attrs(p, s.ty), attrs(p, t.ty)) else {
        return av;
    };
    if let Ok(c16) = u16::try_from(class) {
        let rules = p.te.class(c16);
        let pairs = u64::from(sa.len()) * u64::from(ta.len());
        // A search costs about log2(rules) steps, three of them a pair (one for each kind of
        // rule). Past that, reading the class's rules once is cheaper, and bounds the check
        // by the policy's size however many attributes the types have.
        let search = pairs.saturating_mul(3 * u64::from(64 - (p.te.len() as u64).leading_zeros()));
        let by_pairs = match walk {
            Walk::Auto => search <= rules.len() as u64,
            Walk::Pairs => true,
            Walk::Rules => false,
        };
        if by_pairs {
            for sb in sa.iter() {
                for tb in ta.iter() {
                    let (Ok(source), Ok(target)) = (u16::try_from(sb + 1), u16::try_from(tb + 1))
                    else {
                        continue;
                    };
                    for spec in [AVTAB_ALLOWED, AVTAB_AUDITALLOW, AVTAB_AUDITDENY] {
                        *work += 1;
                        let key = AvKey {
                            class: c16,
                            source,
                            target,
                            specified: spec,
                        };
                        if let Some(d) = p.te.get(&key) {
                            combine(&mut av, spec, d);
                        }
                    }
                }
            }
        } else {
            for (k, d) in rules {
                *work += 1;
                if k.specified & AVTAB_AV != 0
                    && sa.get(u32::from(k.source) - 1)
                    && ta.get(u32::from(k.target) - 1)
                {
                    combine(&mut av, k.specified, *d);
                }
            }
        }
        for (cond, on) in p.conds.iter().zip(&p.cond_state) {
            let list = if *on {
                &cond.when_true
            } else {
                &cond.when_false
            };
            for (k, d) in list {
                *work += 1;
                if let AvDatum::Data(d) = d
                    && k.class == c16
                    && k.specified & AVTAB_AV != 0
                    && sa.get(u32::from(k.source) - 1)
                    && ta.get(u32::from(k.target) - 1)
                {
                    combine(&mut av, k.specified & AVTAB_AV, *d);
                }
            }
        }
    }
    // What a constraint's expression refuses is taken away (the MLS rules among them).
    for c in &cl.constraints {
        *work += c.expr.len() as u64;
        if c.perms & av.allowed != 0 && !eval(p, s, t, None, &c.expr) {
            av.allowed &= !c.perms;
        }
    }
    // A change of role needs a role allow rule.
    if class == p.process_class
        && av.allowed & p.process_trans_perms != 0
        && s.role != t.role
        && !p.role_allow.contains(&(s.role, t.role))
    {
        av.allowed &= !p.process_trans_perms;
    }
    bounded(p, s, t, class, &mut av, walk, work, depth);
    av
}

fn attrs(p: &Policy, ty: u32) -> Option<&Ebitmap> {
    ty.checked_sub(1).and_then(|i| p.type_attr.get(i as usize))
}

fn combine(av: &mut Av, spec: u16, d: u32) {
    if spec & AVTAB_ALLOWED != 0 {
        av.allowed |= d;
    } else if spec & AVTAB_AUDITALLOW != 0 {
        av.auditallow |= d;
    } else if spec & AVTAB_AUDITDENY != 0 {
        av.auditdeny &= d;
    }
}

/// A bounded type may do nothing its bounding type may not (`type_attribute_bounds_av`): the
/// rest is taken away. Chains are at most [`BOUNDS_MAXDEPTH`] long, checked at load.
#[allow(clippy::too_many_arguments)]
fn bounded(
    p: &Policy,
    s: &Context,
    t: &Context,
    class: u32,
    av: &mut Av,
    walk: Walk,
    work: &mut u64,
    depth: u32,
) {
    let bound = |ty: u32| {
        ty.checked_sub(1)
            .and_then(|i| p.types.get(i as usize))
            .map_or(0, |t| t.bounds)
    };
    let sb = bound(s.ty);
    if sb == 0 || depth >= BOUNDS_MAXDEPTH {
        return;
    }
    let mut lo_s = s.clone();
    lo_s.ty = sb;
    let mut lo_t = t.clone();
    let tb = bound(t.ty);
    if tb != 0 {
        lo_t.ty = tb;
    }
    let lo = av_inner(p, &lo_s, &lo_t, class, walk, work, depth + 1);
    av.allowed &= lo.allowed;
}

/// Evaluates a constraint's expression (postfix, at most [`CEXPR_MAXDEPTH`] deep, checked at
/// load) on a source, a target and, for validatetrans, a third context.
pub(crate) fn eval(
    p: &Policy,
    s: &Context,
    t: &Context,
    x: Option<&Context>,
    expr: &[Cexpr],
) -> bool {
    let mut stack = [false; CEXPR_MAXDEPTH as usize];
    let mut sp = 0usize;
    for e in expr {
        let v = match e {
            Cexpr::Not => {
                let Some(top) = sp.checked_sub(1) else {
                    return false;
                };
                stack[top] = !stack[top];
                continue;
            }
            Cexpr::And | Cexpr::Or => {
                if sp < 2 {
                    return false;
                }
                sp -= 1;
                let (a, b) = (stack[sp - 1], stack[sp]);
                stack[sp - 1] = if *e == Cexpr::And { a && b } else { a || b };
                continue;
            }
            Cexpr::Attr { attr, op } => attr_eval(p, s, t, *attr, *op),
            Cexpr::Names { attr, op, names } => {
                let c = if attr & CEXPR_TARGET != 0 {
                    t
                } else if attr & CEXPR_XTARGET != 0 {
                    match x {
                        Some(x) => x,
                        None => return false,
                    }
                } else {
                    s
                };
                let val = if attr & CEXPR_USER != 0 {
                    c.user
                } else if attr & CEXPR_ROLE != 0 {
                    c.role
                } else {
                    c.ty
                };
                let has = val.checked_sub(1).is_some_and(|b| names.get(b));
                if *op == CEXPR_EQ { has } else { !has }
            }
        };
        if sp >= stack.len() {
            return false;
        }
        stack[sp] = v;
        sp += 1;
    }
    sp == 1 && stack[0]
}

fn attr_eval(p: &Policy, s: &Context, t: &Context, attr: u32, op: u32) -> bool {
    let levels = match attr {
        CEXPR_USER => return eq_op(s.user == t.user, op),
        CEXPR_TYPE => return eq_op(s.ty == t.ty, op),
        CEXPR_ROLE => {
            let dom = |a: u32, b: u32| {
                a.checked_sub(1)
                    .and_then(|i| p.roles.get(i as usize))
                    .is_some_and(|r| b.checked_sub(1).is_some_and(|b| r.dominates.get(b)))
            };
            return match op {
                CEXPR_EQ => s.role == t.role,
                CEXPR_NEQ => s.role != t.role,
                CEXPR_DOM => dom(s.role, t.role),
                CEXPR_DOMBY => dom(t.role, s.role),
                CEXPR_INCOMP => !dom(s.role, t.role) && !dom(t.role, s.role),
                _ => false,
            };
        }
        CEXPR_L1L2 => (&s.range.low, &t.range.low),
        CEXPR_L1H2 => (&s.range.low, &t.range.high),
        CEXPR_H1L2 => (&s.range.high, &t.range.low),
        CEXPR_H1H2 => (&s.range.high, &t.range.high),
        CEXPR_L1H1 => (&s.range.low, &s.range.high),
        CEXPR_L2H2 => (&t.range.low, &t.range.high),
        _ => return false,
    };
    let (a, b) = levels;
    match op {
        CEXPR_EQ => a == b,
        CEXPR_NEQ => a != b,
        CEXPR_DOM => context::dominates(a, b),
        CEXPR_DOMBY => context::dominates(b, a),
        CEXPR_INCOMP => !context::dominates(a, b) && !context::dominates(b, a),
        _ => false,
    }
}

fn eq_op(eq: bool, op: u32) -> bool {
    match op {
        CEXPR_EQ => eq,
        CEXPR_NEQ => !eq,
        _ => false,
    }
}

/// `DEFAULT_SOURCE` and `DEFAULT_TARGET` of a class's `default_user`, `_role` and `_type`.
const DEFAULT_SOURCE: u32 = 1;
const DEFAULT_TARGET: u32 = 2;

/// The context the policy gives a new process (`AVTAB_TRANSITION`, class `process`) or object
/// (`AVTAB_TRANSITION`), a member (`AVTAB_MEMBER`) or a relabel (`AVTAB_CHANGE`), before its
/// validity is asked. `sock` says the class is a socket's, which takes the source's role and
/// type as a process does. `Err` when a range cannot be made (`glblub` of disjoint ranges).
pub(crate) fn compute_sid(
    p: &Policy,
    s: &Context,
    t: &Context,
    class: u32,
    spec: u16,
    name: Option<&[u8]>,
    sock: bool,
) -> Result<Context, ()> {
    let cl = class.checked_sub(1).and_then(|i| p.classes.get(i as usize));
    let process = class == p.process_class || sock;
    // A member takes the target's user; a new object or relabel the source's, unless the class
    // says the target's.
    let user = if spec == AVTAB_MEMBER || cl.is_some_and(|c| c.default_user == DEFAULT_TARGET) {
        t.user
    } else {
        s.user
    };
    let role = match cl.map(|c| c.default_role) {
        Some(DEFAULT_SOURCE) => s.role,
        Some(DEFAULT_TARGET) => t.role,
        _ if process => s.role,
        _ => OBJECT_R,
    };
    let ty = match cl.map(|c| c.default_type) {
        Some(DEFAULT_SOURCE) => s.ty,
        Some(DEFAULT_TARGET) => t.ty,
        _ if process => s.ty,
        _ => t.ty,
    };
    let mut n = Context {
        user,
        role,
        ty,
        range: Range::default(),
    };
    if let (Ok(c16), Ok(st), Ok(tt)) = (
        u16::try_from(class),
        u16::try_from(s.ty),
        u16::try_from(t.ty),
    ) {
        let key = AvKey {
            class: c16,
            source: st,
            target: tt,
            specified: spec,
        };
        if let Some(d) = p.te.get(&key) {
            n.ty = d;
        } else if let Some(d) = cond_type(p, &key) {
            n.ty = d;
        }
    }
    if let Some(name) = name
        && let Some(rules) = p.filename_trans.get(&(t.ty, class, name.to_vec()))
        && let Some((_, o)) = rules.iter().find(|(st, _)| st.get(s.ty.wrapping_sub(1)))
    {
        n.ty = *o;
    }
    if spec & AVTAB_TRANSITION != 0
        && let Some(r) = p.role_trans.get(&(s.role, t.ty, class))
    {
        n.role = *r;
    }
    if p.mls {
        n.range = mls_compute(p, s, t, class, spec, cl, process)?;
    }
    Ok(n)
}

fn cond_type(p: &Policy, key: &AvKey) -> Option<u32> {
    for (cond, on) in p.conds.iter().zip(&p.cond_state) {
        let list = if *on {
            &cond.when_true
        } else {
            &cond.when_false
        };
        for (k, d) in list {
            let mut k = *k;
            k.specified &= !AVTAB_ENABLED;
            if k == *key
                && let AvDatum::Data(d) = d
            {
                return Some(*d);
            }
        }
    }
    None
}

/// `mls_compute_sid`: a range transition rule, else the class's default range, else the
/// source's range for a process or socket and its low level for anything else.
fn mls_compute(
    p: &Policy,
    s: &Context,
    t: &Context,
    class: u32,
    spec: u16,
    cl: Option<&Class>,
    process: bool,
) -> Result<Range, ()> {
    let low = |c: &Context| Range {
        low: c.range.low.clone(),
        high: c.range.low.clone(),
    };
    let high = |c: &Context| Range {
        low: c.range.high.clone(),
        high: c.range.high.clone(),
    };
    if spec == AVTAB_TRANSITION {
        if let Some(r) = p.range_trans.get(&(s.ty, t.ty, class)) {
            return Ok(r.clone());
        }
        match cl.map_or(0, |c| c.default_range) {
            1 => return Ok(low(s)),
            2 => return Ok(high(s)),
            3 => return Ok(s.range.clone()),
            4 => return Ok(low(t)),
            5 => return Ok(high(t)),
            6 => return Ok(t.range.clone()),
            7 => return glblub(&s.range, &t.range),
            _ => {}
        }
    }
    Ok(if spec != AVTAB_MEMBER && process {
        s.range.clone()
    } else {
        low(s)
    })
}

/// The greatest lower bound of the lows and the least upper bound of the highs
/// (`DEFAULT_GLBLUB`), or `Err` when that is no range.
fn glblub(a: &Range, b: &Range) -> Result<Range, ()> {
    let low = Level {
        sens: a.low.sens.max(b.low.sens),
        cats: a.low.cats.and(&b.low.cats),
    };
    let high = Level {
        sens: a.high.sens.min(b.high.sens),
        cats: a.high.cats.and(&b.high.cats),
    };
    if context::dominates(&high, &low) {
        Ok(Range { low, high })
    } else {
        Err(())
    }
}

/// Whether class `value` of the policy is a socket's (Linux's `security_is_socket_class`):
/// every socket class the kernel knows is named `socket` or `<kind>_socket`.
pub(crate) fn is_socket_class(p: &Policy, value: u32) -> bool {
    let Some(c) = value.checked_sub(1).and_then(|i| p.classes.get(i as usize)) else {
        return false;
    };
    c.name == b"socket" || c.name.ends_with(b"_socket")
}
