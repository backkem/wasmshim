//! POSIX access control lists as extended attributes (`system.posix_acl_access` and
//! `system.posix_acl_default`, acl(5)): their bytes checked as Linux's
//! `posix_acl_from_xattr` and `posix_acl_valid` check them, kept in a canonical form, and the
//! permission bits an access list gives the inode's mode. `access(2)` checks an access list
//! ([`permits`]) as it checks the permission bits; nothing else does yet, as nothing else
//! checks the bits (`docs/design/personality.md`), and a new file does not inherit its
//! directory's default list.
//!
//! The form, from Linux's uapi header `posix_acl_xattr.h` (general knowledge, gk): a 4-byte
//! little-endian version, 2, then entries of 8 bytes each: a tag (`u16`), permissions (`u16`,
//! `rwx` as 4, 2, 1) and an id (`u32`, a user or group for `ACL_USER` and `ACL_GROUP`).

use wasmshim_linux_abi::Errno;

/// The attribute of an inode's access list.
pub const ACCESS: &[u8] = b"system.posix_acl_access";
/// The attribute of a directory's default list.
pub const DEFAULT: &[u8] = b"system.posix_acl_default";

const VERSION: u32 = 2;
const USER_OBJ: u16 = 0x01;
const USER: u16 = 0x02;
const GROUP_OBJ: u16 = 0x04;
const GROUP: u16 = 0x08;
const MASK: u16 = 0x10;
const OTHER: u16 = 0x20;
/// The id written for an entry that names no one.
const UNDEFINED_ID: u32 = u32::MAX;

/// One entry of a list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    tag: u16,
    perm: u16,
    id: u32,
}

/// A list's entries from its attribute's bytes: `None` for an empty list (no entries, which
/// removes the attribute). `EOPNOTSUPP` for another version, `EINVAL` for bytes that are no
/// list or a list `posix_acl_valid` refuses: a tag it does not know, permissions beyond `rwx`,
/// the entries out of order (the owner, named users, the owning group, named groups, the
/// mask, others; named entries in any order of their ids and an id named twice kept as given,
/// as a reference arm64 machine, Linux 6.12, keeps them), one of the three required missing, or named entries
/// without a mask.
fn parse(bytes: &[u8]) -> Result<Option<Vec<Entry>>, Errno> {
    let (head, body) = bytes.split_first_chunk::<4>().ok_or(Errno::EINVAL)?;
    if u32::from_le_bytes(*head) != VERSION {
        return Err(Errno::EOPNOTSUPP);
    }
    if body.len() % 8 != 0 {
        return Err(Errno::EINVAL);
    }
    if body.is_empty() {
        return Ok(None);
    }
    let entries: Vec<Entry> = body
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| Entry {
            tag: u16::from_le_bytes([c[0], c[1]]),
            perm: u16::from_le_bytes([c[2], c[3]]),
            id: u32::from_le_bytes([c[4], c[5], c[6], c[7]]),
        })
        .collect();
    // `posix_acl_valid`: the state is the tag expected next; 0 once `ACL_OTHER` is seen.
    let mut state = USER_OBJ;
    let mut needs_mask = false;
    for e in &entries {
        if e.perm & !7 != 0 {
            return Err(Errno::EINVAL);
        }
        state = match (e.tag, state) {
            (USER_OBJ, USER_OBJ) => USER,
            (USER, USER) | (GROUP, GROUP) => {
                // `u32::MAX` is no id (gk).
                if e.id == UNDEFINED_ID {
                    return Err(Errno::EINVAL);
                }
                needs_mask = true;
                state
            }
            (GROUP_OBJ, USER) => GROUP,
            (MASK, GROUP) => OTHER,
            (OTHER, OTHER) => 0,
            (OTHER, GROUP) if !needs_mask => 0,
            _ => return Err(Errno::EINVAL),
        };
    }
    if state != 0 {
        return Err(Errno::EINVAL);
    }
    Ok(Some(entries))
}

/// The canonical bytes of `entries`: an entry that names no one has the undefined id, as
/// Linux's `posix_acl_to_xattr` writes it.
fn bytes(entries: &[Entry]) -> Vec<u8> {
    let mut out = VERSION.to_le_bytes().to_vec();
    for e in entries {
        let id = if matches!(e.tag, USER | GROUP) {
            e.id
        } else {
            UNDEFINED_ID
        };
        out.extend(e.tag.to_le_bytes());
        out.extend(e.perm.to_le_bytes());
        out.extend(id.to_le_bytes());
    }
    out
}

/// The permission bits (`0o777`) an access list gives: the owner's, the mask's (or the owning
/// group's without one) and the others'.
fn mode_bits(entries: &[Entry]) -> u32 {
    let perm = |tag| {
        entries
            .iter()
            .find(|e| e.tag == tag)
            .map_or(0, |e| u32::from(e.perm))
    };
    let group = if entries.iter().any(|e| e.tag == MASK) {
        perm(MASK)
    } else {
        perm(GROUP_OBJ)
    };
    (perm(USER_OBJ) << 6) | (group << 3) | perm(OTHER)
}

/// What setting attribute `name` (one of [`ACCESS`] and [`DEFAULT`]) to `value` does to an
/// inode of mode `mode`.
#[derive(Debug, PartialEq, Eq)]
pub struct Set {
    /// The attribute's new value: `None` removes it.
    pub value: Option<Vec<u8>>,
    /// The inode's new permission bits (`0o777`), for an access list.
    pub perm: Option<u32>,
}

/// Checks a value of attribute `name` for an inode (`dir` if it is a directory) and says what
/// setting it does: an access list sets the permission bits and is kept only if it says more
/// than they can (a named entry or a mask), as Linux's `posix_acl_update_mode` keeps it; a
/// default list is a directory's only (`EACCES` for another inode, as Linux answers one with a
/// list). An empty value or a list of no entries removes it.
pub fn set(name: &[u8], value: &[u8], dir: bool) -> Result<Set, Errno> {
    let entries = if value.is_empty() {
        None
    } else {
        parse(value)?
    };
    if name == DEFAULT {
        if !dir {
            return if entries.is_some() {
                Err(Errno::EACCES)
            } else {
                Ok(Set {
                    value: None,
                    perm: None,
                })
            };
        }
        return Ok(Set {
            value: entries.as_deref().map(bytes),
            perm: None,
        });
    }
    let Some(entries) = entries else {
        return Ok(Set {
            value: None,
            perm: None,
        });
    };
    let more = entries.iter().any(|e| matches!(e.tag, USER | GROUP | MASK));
    Ok(Set {
        value: more.then(|| bytes(&entries)),
        perm: Some(mode_bits(&entries)),
    })
}

/// An access list rewritten for new permission bits `perm`, as Linux's `posix_acl_chmod` does:
/// the owner's, the mask's (or the owning group's without one) and the others' entries take
/// them. `None` for bytes that are no list (none is kept).
pub fn chmod(value: &[u8], perm: u32) -> Option<Vec<u8>> {
    let mut entries = parse(value).ok()??;
    let has_mask = entries.iter().any(|e| e.tag == MASK);
    for e in &mut entries {
        let shift = match e.tag {
            USER_OBJ => 6,
            MASK => 3,
            GROUP_OBJ if !has_mask => 3,
            OTHER => 0,
            _ => continue,
        };
        e.perm = ((perm >> shift) & 7) as u16;
    }
    Some(bytes(&entries))
}

/// Whether access list `value` grants `want` (`rwx` as 4, 2, 1) to a caller that is not the
/// file's owner (the owner's entry is its mode's owner bits, which decide first): acl(5)'s
/// access check. A named user entry of `uid` decides, within the mask; else the owning group's
/// entry (if `in_group(owning group)`, that is `owning_group`) and the named group entries of
/// the caller's groups: granted if one of them grants all of `want` within the mask, refused
/// if any matched and none does; else the others' entry. `None` for bytes that are no list.
pub fn permits(
    value: &[u8],
    uid: u32,
    owning_group: bool,
    in_group: impl Fn(u32) -> bool,
    want: u32,
) -> Option<bool> {
    let entries = parse(value).ok()??;
    let mask = entries
        .iter()
        .find(|e| e.tag == MASK)
        .map_or(7, |e| u32::from(e.perm));
    let grants = |e: &Entry, masked: bool| {
        let perm = u32::from(e.perm) & if masked { mask } else { 7 };
        want & !perm == 0
    };
    if let Some(e) = entries.iter().find(|e| e.tag == USER && e.id == uid) {
        return Some(grants(e, true));
    }
    let mut matched = false;
    for e in &entries {
        let member = match e.tag {
            GROUP_OBJ => owning_group,
            GROUP => in_group(e.id),
            _ => false,
        };
        if member {
            if grants(e, true) {
                return Some(true);
            }
            matched = true;
        }
    }
    if matched {
        return Some(false);
    }
    let other = entries.iter().find(|e| e.tag == OTHER)?;
    Some(grants(other, false))
}

/// Whether `name` is one of the two lists' attributes.
pub fn is_acl(name: &[u8]) -> bool {
    name == ACCESS || name == DEFAULT
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(entries: &[(u16, u16, u32)]) -> Vec<u8> {
        bytes(
            &entries
                .iter()
                .map(|&(tag, perm, id)| Entry { tag, perm, id })
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn a_list_sets_the_mode_and_is_kept_if_it_says_more() {
        let plain = list(&[(USER_OBJ, 7, 0), (GROUP_OBJ, 5, 0), (OTHER, 0, 0)]);
        assert_eq!(
            set(ACCESS, &plain, false),
            Ok(Set {
                value: None,
                perm: Some(0o750)
            })
        );
        let named = list(&[
            (USER_OBJ, 7, 0),
            (USER, 6, 1000),
            (GROUP_OBJ, 5, 0),
            (GROUP, 7, 1077),
            (MASK, 6, 0),
            (OTHER, 1, 0),
        ]);
        let s = set(ACCESS, &named, false).unwrap();
        assert_eq!(s.perm, Some(0o761));
        assert_eq!(s.value.as_deref(), Some(&named[..]));
        // chmod rewrites the owner, the mask and the others; named entries keep theirs.
        let changed = chmod(&named, 0o640).unwrap();
        assert_eq!(set(ACCESS, &changed, false).unwrap().perm, Some(0o640));
        assert_eq!(&changed[12..20], &named[12..20]);
        // A default list: a directory's only.
        assert_eq!(set(DEFAULT, &named, false), Err(Errno::EACCES));
        assert_eq!(set(DEFAULT, &named, true).unwrap().value, Some(named));
        assert_eq!(set(DEFAULT, b"", false).unwrap().value, None);
    }

    #[test]
    fn a_list_out_of_order_or_short_is_refused() {
        let bad: [&[(u16, u16, u32)]; 6] = [
            &[(USER_OBJ, 7, 0), (OTHER, 0, 0)],
            &[(GROUP_OBJ, 7, 0), (USER_OBJ, 7, 0), (OTHER, 0, 0)],
            &[
                (USER_OBJ, 7, 0),
                (USER, 7, 5),
                (GROUP_OBJ, 7, 0),
                (OTHER, 0, 0),
            ],
            &[(USER_OBJ, 8, 0), (GROUP_OBJ, 7, 0), (OTHER, 0, 0)],
            &[
                (USER_OBJ, 7, 0),
                (GROUP_OBJ, 7, 0),
                (OTHER, 0, 0),
                (OTHER, 0, 0),
            ],
            &[
                (USER_OBJ, 7, 0),
                (GROUP_OBJ, 7, 0),
                (0x40, 7, 0),
                (OTHER, 0, 0),
            ],
        ];
        for b in bad {
            assert_eq!(set(ACCESS, &list(b), false), Err(Errno::EINVAL), "{b:?}");
        }
        assert_eq!(set(ACCESS, &[2, 0, 0], false), Err(Errno::EINVAL));
        assert_eq!(set(ACCESS, &[2, 0, 0, 0, 1], false), Err(Errno::EINVAL));
        assert_eq!(set(ACCESS, &[1, 0, 0, 0], false), Err(Errno::EOPNOTSUPP));
    }
}
