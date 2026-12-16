//! Security contexts between their strings (`u:r:init:s0`, `u:object_r:x:s0-s0:c0.c1023`) and
//! the policy's values, and whether one is valid under the policy (`policydb_context_isvalid`).

use crate::ebitmap::Ebitmap;
use crate::policy::{Context, Level, Policy, Range};

/// The role every object has (`OBJECT_R_VAL`).
pub(crate) const OBJECT_R: u32 = 1;

/// Why a context string names nothing in the policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Malformed;

/// The string's part before its first NUL: Linux copies what it is given and ends it there.
pub(crate) fn text(s: &[u8]) -> &[u8] {
    match s.iter().position(|&b| b == 0) {
        Some(i) => &s[..i],
        None => s,
    }
}

/// Reads a context's names into values (`string_to_context_struct`), without asking whether
/// the result is valid. A missing MLS part takes `default`'s range when one is given (a file's
/// label read with its file system's default), and is malformed otherwise.
pub(crate) fn parse(p: &Policy, s: &[u8], default: Option<&Context>) -> Result<Context, Malformed> {
    let s = text(s);
    let mut parts = s.splitn(4, |&b| b == b':');
    let user = parts.next().ok_or(Malformed)?;
    let role = parts.next().ok_or(Malformed)?;
    let ty = parts.next().ok_or(Malformed)?;
    let rest = parts.next();
    let user = *p.user_names.get(user).ok_or(Malformed)?;
    let role = *p.role_names.get(role).ok_or(Malformed)?;
    let ty = *p.type_names.get(ty).ok_or(Malformed)?;
    if p.types[ty as usize - 1].attribute {
        return Err(Malformed);
    }
    let range = match (p.mls, rest) {
        (false, None) => Range::default(),
        (false, Some(_)) => match default {
            // A label written under an MLS policy, read under one without: its range dropped.
            Some(_) => Range::default(),
            None => return Err(Malformed),
        },
        (true, None) => match default {
            Some(d) => d.range.clone(),
            None => return Err(Malformed),
        },
        (true, Some(r)) => parse_range(p, r)?,
    };
    Ok(Context {
        user,
        role,
        ty,
        range,
    })
}

fn parse_range(p: &Policy, s: &[u8]) -> Result<Range, Malformed> {
    let mut halves = s.splitn(2, |&b| b == b'-');
    let low = parse_level(p, halves.next().ok_or(Malformed)?)?;
    let high = match halves.next() {
        Some(h) => parse_level(p, h)?,
        None => low.clone(),
    };
    Ok(Range { low, high })
}

fn parse_level(p: &Policy, s: &[u8]) -> Result<Level, Malformed> {
    let mut parts = s.splitn(2, |&b| b == b':');
    let sens = *p
        .sens_names
        .get(parts.next().ok_or(Malformed)?)
        .ok_or(Malformed)?;
    let mut cats = Ebitmap::new();
    if let Some(list) = parts.next() {
        for item in list.split(|&b| b == b',') {
            let mut ends = item.splitn(2, |&b| b == b'.');
            let first = *p
                .cat_names
                .get(ends.next().ok_or(Malformed)?)
                .ok_or(Malformed)?;
            match ends.next() {
                None => cats.set(first - 1, true),
                Some(last) => {
                    let last = *p.cat_names.get(last).ok_or(Malformed)?;
                    if first >= last {
                        return Err(Malformed);
                    }
                    for c in first..=last {
                        cats.set(c - 1, true);
                    }
                }
            }
        }
    }
    Ok(Level { sens, cats })
}

/// The context's string, as Linux writes it (`context_struct_to_string`), without a NUL.
pub(crate) fn format(p: &Policy, c: &Context) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(name(&p.users, c.user, |u| &u.name));
    out.push(b':');
    out.extend_from_slice(name(&p.roles, c.role, |r| &r.name));
    out.push(b':');
    out.extend_from_slice(name(&p.types, c.ty, |t| &t.name));
    if p.mls {
        out.push(b':');
        format_level(p, &c.range.low, &mut out);
        if c.range.high != c.range.low {
            out.push(b'-');
            format_level(p, &c.range.high, &mut out);
        }
    }
    out
}

fn name<T>(table: &[T], value: u32, f: impl Fn(&T) -> &Vec<u8>) -> &[u8] {
    value
        .checked_sub(1)
        .and_then(|i| table.get(i as usize))
        .map_or(b"?".as_slice(), |t| f(t).as_slice())
}

/// A level as Linux writes it: the sensitivity, then the categories, a run of two or more as
/// `first.last`, the runs separated by commas.
fn format_level(p: &Policy, l: &Level, out: &mut Vec<u8>) {
    out.extend_from_slice(name(&p.sens, l.sens, |s| &s.name));
    let cat = |b: u32| name(&p.cats, b + 1, |c| &c.name);
    let mut run: Option<(u32, u32)> = None;
    let mut first = true;
    let close = |out: &mut Vec<u8>, r: (u32, u32), first: &mut bool| {
        out.push(if *first { b':' } else { b',' });
        *first = false;
        out.extend_from_slice(cat(r.0));
        if r.1 != r.0 {
            out.push(b'.');
            out.extend_from_slice(cat(r.1));
        }
    };
    for b in l.cats.iter() {
        run = match run {
            Some((h, t)) if b == t + 1 => Some((h, b)),
            Some(r) => {
                close(out, r, &mut first);
                Some((b, b))
            }
            None => Some((b, b)),
        };
    }
    if let Some(r) = run {
        close(out, r, &mut first);
    }
}

/// Whether `a` dominates `b`: a sensitivity at least `b`'s and every category of `b`'s.
pub(crate) fn dominates(a: &Level, b: &Level) -> bool {
    a.sens >= b.sens && a.cats.contains(&b.cats)
}

/// A level the policy defines: a sensitivity it has, and only categories that sensitivity
/// allows (`mls_level_isvalid`).
fn level_valid(p: &Policy, l: &Level) -> bool {
    match l.sens.checked_sub(1).and_then(|i| p.sens.get(i as usize)) {
        Some(s) => s.level.cats.contains(&l.cats) && l.cats.end() <= p.cats.len() as u32,
        None => false,
    }
}

/// A range of two valid levels, the high dominating the low (`mls_range_isvalid`).
pub(crate) fn range_valid(p: &Policy, r: &Range) -> bool {
    level_valid(p, &r.low) && level_valid(p, &r.high) && dominates(&r.high, &r.low)
}

/// Whether `outer` holds `inner` (`mls_range_contains`).
pub(crate) fn range_contains(outer: &Range, inner: &Range) -> bool {
    dominates(&inner.low, &outer.low) && dominates(&outer.high, &inner.high)
}

/// Whether a context is valid under the policy (`policydb_context_isvalid`): its user, role
/// and type exist; unless it is an object's (`object_r`), the role may have the type and the
/// user the role, and the user's range holds the context's.
pub(crate) fn valid(p: &Policy, c: &Context) -> bool {
    let (Some(role), Some(user), Some(_)) = (
        c.role.checked_sub(1).and_then(|i| p.roles.get(i as usize)),
        c.user.checked_sub(1).and_then(|i| p.users.get(i as usize)),
        c.ty.checked_sub(1).and_then(|i| p.types.get(i as usize)),
    ) else {
        return false;
    };
    if c.role != OBJECT_R && (!role.types.get(c.ty - 1) || !user.roles.get(c.role - 1)) {
        return false;
    }
    if !p.mls {
        return true;
    }
    if !range_valid(p, &c.range) {
        return false;
    }
    c.role == OBJECT_R || range_contains(&user.range, &c.range)
}
