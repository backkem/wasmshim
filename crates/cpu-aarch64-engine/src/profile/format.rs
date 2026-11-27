//! The profile file: a [`Profile`] as one deterministic CBOR map (`wasmshim-cbor`).
//!
//! | key | value |
//! |---|---|
//! | `"format"` | [`FORMAT`] |
//! | `"version"` | [`VERSION`] |
//! | `"pages"` | the pages, keys strictly increasing, each a map: |
//! | &nbsp;&nbsp;`"key"` | the page's content key (16 bytes, [`page_key`] of `"bytes"`) |
//! | &nbsp;&nbsp;`"bytes"` | the page (4096 bytes) |
//! | &nbsp;&nbsp;`"entries"` | its hot block entries: page offsets, multiples of 4, strictly increasing |
//! | &nbsp;&nbsp;`"heat"` | the block entries counted in it ([`Profile::heat`]; absent when the profile has none for it) |
//!
//! One profile has one byte form: a [`Profile`] keeps its entries sorted, the map keys are in
//! the deterministic order, and the heat of a key the profile holds no page for is not written
//! (it has nothing to rank). The file is untrusted input: [`Profile::decode`] accepts exactly
//! what [`Profile::encode`] writes and returns an error for anything else (another format or
//! version, a field missing, extra or of the wrong shape, a key that is not its page's).

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use wasmshim_aarch64_translate::aot::{PageKey, PageProfile, page_key};
use wasmshim_cbor::{DecodeError, Value};

use super::Profile;

/// The format's name (`"format"`).
pub const FORMAT: &str = "aarch64-profile";

/// The format's version (`"version"`). A reader knows exactly this one.
pub const VERSION: u64 = 1;

/// Bytes per page.
const PAGE: usize = 4096;

/// Why bytes are not a profile file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProfileError {
    /// Not deterministic CBOR.
    Cbor(DecodeError),
    /// Not a profile file (no `"format"`, or another one).
    Format,
    /// A version this reader does not know.
    Version { found: u64, want: u64 },
    /// A field is missing, extra or of the wrong shape.
    Malformed(&'static str),
    /// Page keys do not strictly increase.
    PageOrder,
    /// A page's key is not the key of its bytes.
    KeyMismatch,
}

impl core::fmt::Display for ProfileError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Cbor(e) => write!(f, "not a profile file: {e}"),
            Self::Format => write!(f, "not a profile file (format `{FORMAT}`)"),
            Self::Version { found, want } => {
                write!(f, "profile version {found}, this reader knows {want}")
            }
            Self::Malformed(what) => write!(f, "malformed profile: {what}"),
            Self::PageOrder => f.write_str("malformed profile: page keys do not strictly increase"),
            Self::KeyMismatch => {
                f.write_str("malformed profile: a page's key is not its content's")
            }
        }
    }
}

impl core::error::Error for ProfileError {}

fn text(s: &str) -> Value {
    Value::Text(String::from(s))
}

/// The fields of map `v`, which must be exactly `required` plus any of `optional`.
fn fields<'a>(
    v: &'a Value,
    required: &[&str],
    optional: &[&str],
    what: &'static str,
) -> Result<BTreeMap<&'a str, &'a Value>, ProfileError> {
    let Value::Map(entries) = v else {
        return Err(ProfileError::Malformed(what));
    };
    let mut out = BTreeMap::new();
    for (k, v) in entries {
        let k = k
            .as_text()
            .filter(|k| required.contains(k) || optional.contains(k))
            .ok_or(ProfileError::Malformed(what))?;
        out.insert(k, v);
    }
    if required.iter().any(|k| !out.contains_key(k)) {
        return Err(ProfileError::Malformed(what));
    }
    Ok(out)
}

impl Profile {
    /// The profile file of this profile (see the [module docs](self)).
    pub fn encode(&self) -> Vec<u8> {
        let pages = self
            .pages
            .iter()
            .map(|(key, p)| {
                let mut entries = p.entries.clone();
                entries.sort_unstable();
                entries.dedup();
                let mut fields = alloc::vec![
                    (text("key"), Value::Bytes(key.to_vec())),
                    (text("bytes"), Value::Bytes(p.bytes.clone())),
                    (
                        text("entries"),
                        Value::Array(entries.into_iter().map(|e| Value::Uint(e.into())).collect()),
                    ),
                ];
                if let Some(&heat) = self.heat.get(key) {
                    fields.push((text("heat"), Value::Uint(heat)));
                }
                Value::Map(fields)
            })
            .collect();
        Value::Map(alloc::vec![
            (text("format"), text(FORMAT)),
            (text("version"), Value::Uint(VERSION)),
            (text("pages"), Value::Array(pages)),
        ])
        .encode()
    }

    /// Reads a profile file. Anything [`encode`](Self::encode) would not write is an error.
    pub fn decode(bytes: &[u8]) -> Result<Profile, ProfileError> {
        let root = wasmshim_cbor::decode(bytes).map_err(ProfileError::Cbor)?;
        if root.get("format").and_then(Value::as_text) != Some(FORMAT) {
            return Err(ProfileError::Format);
        }
        let top = fields(
            &root,
            &["format", "version", "pages"],
            &[],
            "the top-level map",
        )?;
        let version = top["version"]
            .as_uint()
            .ok_or(ProfileError::Malformed("version"))?;
        if version != VERSION {
            return Err(ProfileError::Version {
                found: version,
                want: VERSION,
            });
        }
        let Value::Array(pages) = top["pages"] else {
            return Err(ProfileError::Malformed("pages"));
        };
        let mut profile = Profile::default();
        let mut last: Option<PageKey> = None;
        for page in pages {
            let f = fields(page, &["key", "bytes", "entries"], &["heat"], "a page")?;
            let key: PageKey = f["key"]
                .as_bytes()
                .and_then(|k| k.try_into().ok())
                .ok_or(ProfileError::Malformed("a page's key"))?;
            if last.is_some_and(|l| l >= key) {
                return Err(ProfileError::PageOrder);
            }
            last = Some(key);
            let bytes = f["bytes"]
                .as_bytes()
                .filter(|b| b.len() == PAGE)
                .ok_or(ProfileError::Malformed("a page's bytes"))?;
            if page_key(bytes) != key {
                return Err(ProfileError::KeyMismatch);
            }
            let Value::Array(list) = f["entries"] else {
                return Err(ProfileError::Malformed("a page's entries"));
            };
            let mut entries: Vec<u16> = Vec::with_capacity(list.len());
            for e in list {
                let e = e
                    .as_uint()
                    .and_then(|e| u16::try_from(e).ok())
                    .filter(|&e| usize::from(e) < PAGE && e % 4 == 0)
                    .ok_or(ProfileError::Malformed(
                        "an entry is not an instruction offset in its page",
                    ))?;
                if entries.last().is_some_and(|&l| l >= e) {
                    return Err(ProfileError::Malformed(
                        "a page's entries do not strictly increase",
                    ));
                }
                entries.push(e);
            }
            if let Some(h) = f.get("heat") {
                let h = h
                    .as_uint()
                    .ok_or(ProfileError::Malformed("a page's heat"))?;
                profile.heat.insert(key, h);
            }
            profile.pages.insert(
                key,
                PageProfile {
                    bytes: bytes.to_vec(),
                    entries,
                },
            );
        }
        Ok(profile)
    }
}
