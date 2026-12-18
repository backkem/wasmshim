//! One snapshot container for every saved machine: a Linux checkpoint, or the state of any
//! other emulated machine an embedder chooses to save. A snapshot is one deterministic CBOR map
//! (`wasmshim-cbor`):
//!
//! | key | value |
//! |---|---|
//! | `"format"` | the container format: [`DEFAULT_FORMAT`], or the name an embedder gives its own (`Snapshot::new_in`) |
//! | `"kind"` | the kind of state, named by whoever saves it (`"linux"`, ...) |
//! | `"version"` | the kind's own body version |
//! | `"meta"` | text → scalar: what the state is valid for (an image, a program) |
//! | `"body"` | the kind's own state, without bulk memory |
//! | `"pages"` | `[key, digest]` pairs, keys strictly increasing: bulk memory by reference |
//! | `"chunks"` | digest → bytes, each referenced chunk once (absent in a manifest) |
//! | `"encoding"` | `"deflate"`: `body` and every chunk are raw DEFLATE (RFC 1951) of their bytes (absent: as they are) |
//!
//! A chunk is named by the SHA-256 of its bytes (one content-addressing scheme). The
//! snapshot's identity ([`Snapshot::id`]) is the SHA-256 of its manifest (the encoding without
//! `"chunks"`), so it is the same whether the chunks travel inline or live in a store.
//!
//! The compact encoding ([`Snapshot::encode_deflated`]) is a property of the
//! bytes on disk and on the wire only: a chunk keeps the name of its plain bytes and the
//! identity is that of the plain manifest, so a snapshot is the same snapshot in either
//! encoding.
//!
//! A snapshot as large as the memory that holds it can be held compact ([`Snapshot::compact`],
//! [`Snapshot::decode_compact`]: each chunk deflated, as the compact encoding writes it, and
//! inflated when read, [`Snapshot::chunk`]), take its pages in any order
//! ([`Snapshot::put_page`]) and be written out in pieces ([`Snapshot::write_deflated`]).
//!
//! The container never interprets a body. Decoding is strict: anything the encoder would not
//! produce, a missing, corrupt or unreferenced chunk, or another kind or version is an error.

#![no_std]

extern crate alloc;

mod sha256;

use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

pub use sha256::sha256;
use wasmshim_cbor::Value;

/// A chunk's name: the SHA-256 of its bytes.
pub type Digest = [u8; 32];

/// The container format this crate writes and reads unless told another name: an embedder that
/// keeps states under its own name (states it already saved) passes that name to
/// [`Snapshot::new_in`] and [`Snapshot::decode_in`]. The format names the container, never a
/// body: the bytes are the same layout under any name.
pub const DEFAULT_FORMAT: &str = "snapshot/1";

/// The compact encoding's name (`"encoding"`), and its DEFLATE level: fixed, since the bytes it
/// writes are pinned (one snapshot, one compact byte form).
const DEFLATE: &str = "deflate";
const DEFLATE_LEVEL: u8 = 6;
/// The most a deflated field may inflate to (a bound for untrusted bytes).
const INFLATE_LIMIT: usize = 1 << 31;
/// The most all deflated fields of one snapshot may inflate to together: more than a 32-bit
/// host can hold, so every snapshot such a host could load still loads, while a small file can
/// no longer demand 2 GiB for every chunk it lists before the hashes are checked.
const INFLATE_TOTAL: u64 = 1 << 32;

/// `bytes` deflated, held in no more than it takes (the compressor's buffer doubles as it goes,
/// to twice a page's size for a page that does not compress).
fn deflate(bytes: &[u8]) -> Vec<u8> {
    let mut out = miniz_oxide::deflate::compress_to_vec(bytes, DEFLATE_LEVEL);
    out.shrink_to_fit();
    out
}

/// Inflates one field to at most [`INFLATE_LIMIT`] bytes and at most `*left`, which it then
/// reduces by what it produced.
fn inflate(bytes: &[u8], left: &mut u64) -> Result<Vec<u8>, Error> {
    let limit = usize::try_from(*left).map_or(INFLATE_LIMIT, |l| l.min(INFLATE_LIMIT));
    let out = miniz_oxide::inflate::decompress_to_vec_with_limit(bytes, limit)
        .map_err(|_| Error::Malformed("a deflated field"))?;
    *left -= out.len() as u64;
    Ok(out)
}

/// A reader's look at a snapshot's kind, version and `meta` before the rest is read
/// ([`Snapshot::decode_compact_checked`]): its refusal, in its own words.
pub type HeaderCheck<'c> =
    dyn FnMut(&str, u64, &BTreeMap<String, Value>) -> Result<(), String> + 'c;

/// Why a snapshot cannot be read or used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not deterministic CBOR.
    Cbor,
    /// Not this container (or another container format).
    Format,
    /// A field is missing or has the wrong shape.
    Malformed(&'static str),
    /// Page keys must strictly increase.
    PageOrder,
    /// A chunk a page names is not there.
    MissingChunk(Digest),
    /// A chunk's bytes do not hash to its name.
    CorruptChunk(Digest),
    /// A chunk no page names.
    UnusedChunk(Digest),
    /// The snapshot is of another kind.
    Kind { found: String, want: &'static str },
    /// The kind's body version is not the one this reader knows.
    Version { found: u64, want: u64 },
    /// The reader refused what the snapshot says it is (its kind, version or `meta`), in its own
    /// words, before the body and the chunks were read ([`Snapshot::decode_compact_checked`]).
    Refused(String),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        /// The first bytes of a chunk's name, enough to find it.
        fn short(d: &Digest) -> impl core::fmt::Display + '_ {
            struct Short<'a>(&'a Digest);
            impl core::fmt::Display for Short<'_> {
                fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                    self.0[..6].iter().try_for_each(|b| write!(f, "{b:02x}"))
                }
            }
            Short(d)
        }
        match self {
            Self::Cbor => f.write_str("not deterministic CBOR"),
            Self::Format => f.write_str("not a snapshot of this container format"),
            Self::Malformed(what) => write!(f, "malformed snapshot: {what}"),
            Self::PageOrder => f.write_str("page keys do not strictly increase"),
            Self::MissingChunk(d) => write!(f, "chunk {}… is missing", short(d)),
            Self::CorruptChunk(d) => write!(f, "chunk {}… does not hash to its name", short(d)),
            Self::UnusedChunk(d) => write!(f, "chunk {}… is named by no page", short(d)),
            Self::Kind { found, want } => write!(f, "a `{found}` snapshot, not `{want}`"),
            Self::Version { found, want } => {
                write!(f, "body version {found}, this reader knows {want}")
            }
            Self::Refused(why) => f.write_str(why),
        }
    }
}

impl core::error::Error for Error {}

/// A chunk as the snapshot holds it: its bytes, or (a compact snapshot's) their raw DEFLATE
/// with the plain length.
#[derive(Clone, Debug)]
enum Held {
    Plain(Vec<u8>),
    Deflated(Vec<u8>, usize),
}

impl Held {
    /// The plain bytes' length.
    fn len(&self) -> usize {
        match self {
            Self::Plain(b) => b.len(),
            Self::Deflated(_, n) => *n,
        }
    }

    /// The plain bytes, inflated if held deflated (`None` if they do not inflate to their
    /// length, which a chunk this crate holds never does: it was checked when it came in).
    fn plain(&self) -> Option<Cow<'_, [u8]>> {
        match self {
            Self::Plain(b) => Some(Cow::Borrowed(b)),
            Self::Deflated(z, n) => {
                let mut left = *n as u64;
                inflate(z, &mut left)
                    .ok()
                    .filter(|b| b.len() == *n)
                    .map(Cow::Owned)
            }
        }
    }

    /// The bytes as the compact encoding writes them.
    fn deflated(&self) -> Cow<'_, [u8]> {
        match self {
            Self::Plain(b) => Cow::Owned(deflate(b)),
            Self::Deflated(z, _) => Cow::Borrowed(z),
        }
    }
}

/// A saved machine.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    /// The container format's name (`"format"`).
    pub format: String,
    pub kind: String,
    pub version: u64,
    /// What the state is only valid for, as scalars (integers, text, bytes, booleans).
    pub meta: BTreeMap<String, Value>,
    pub body: Vec<u8>,
    pages: BTreeMap<u64, Digest>,
    chunks: BTreeMap<Digest, Held>,
    /// Chunks added are held deflated ([`Snapshot::compact`]).
    compact: bool,
}

/// Two snapshots are equal when they say the same: a chunk is its name (checked against its
/// bytes when it came in), however it is held.
impl PartialEq for Snapshot {
    fn eq(&self, other: &Self) -> bool {
        self.format == other.format
            && self.kind == other.kind
            && self.version == other.version
            && self.meta == other.meta
            && self.body == other.body
            && self.pages == other.pages
            && self.chunks.keys().eq(other.chunks.keys())
    }
}

impl Eq for Snapshot {}

impl Snapshot {
    /// An empty snapshot of `kind`, body version `version`, in the [`DEFAULT_FORMAT`].
    pub fn new(kind: &str, version: u64) -> Self {
        Self::new_in(DEFAULT_FORMAT, kind, version)
    }

    /// An empty snapshot of `kind`, body version `version`, in container format `format`.
    pub fn new_in(format: &str, kind: &str, version: u64) -> Self {
        Self {
            format: String::from(format),
            kind: String::from(kind),
            version,
            ..Self::default()
        }
    }

    /// The same snapshot holding its chunks deflated, as [`Snapshot::encode_deflated`] writes
    /// them, and every chunk added after: bulk memory then takes its compressed size, at the
    /// cost of deflating a chunk when it comes in and inflating it when it is read
    /// ([`Snapshot::chunk`]). For a saved machine as large as the memory that saves it.
    pub fn compact(mut self) -> Self {
        self.compact = true;
        for held in self.chunks.values_mut() {
            if let Held::Plain(b) = held {
                *held = Held::Deflated(deflate(b), b.len());
            }
        }
        self
    }

    /// Checks the kind and version before a reader looks at the body.
    pub fn expect(&self, kind: &'static str, version: u64) -> Result<(), Error> {
        if self.kind != kind {
            return Err(Error::Kind {
                found: self.kind.clone(),
                want: kind,
            });
        }
        if self.version != version {
            return Err(Error::Version {
                found: self.version,
                want: version,
            });
        }
        Ok(())
    }

    /// Adds page `key` with `bytes`; keys must strictly increase. Equal contents share one
    /// chunk.
    pub fn add_page(&mut self, key: u64, bytes: &[u8]) -> Result<(), Error> {
        if self.pages.last_key_value().is_some_and(|(&k, _)| k >= key) {
            return Err(Error::PageOrder);
        }
        self.put_page(key, bytes)
    }

    /// Adds page `key` with `bytes`, in any order of keys, each key once ([`Error::PageOrder`]
    /// for a key given again). Equal contents share one chunk.
    pub fn put_page(&mut self, key: u64, bytes: &[u8]) -> Result<(), Error> {
        if self.pages.contains_key(&key) {
            return Err(Error::PageOrder);
        }
        let d = sha256(bytes);
        let compact = self.compact;
        self.chunks.entry(d).or_insert_with(|| {
            if compact {
                Held::Deflated(deflate(bytes), bytes.len())
            } else {
                Held::Plain(bytes.to_vec())
            }
        });
        self.pages.insert(key, d);
        Ok(())
    }

    /// The pages in key order with their bytes (`None` while a chunk is not loaded, a manifest,
    /// or is held deflated: [`Snapshot::page_chunks`] and [`Snapshot::chunk`] read those).
    pub fn pages(&self) -> impl Iterator<Item = (u64, Option<&[u8]>)> + '_ {
        self.pages.iter().map(|(k, d)| {
            let bytes = match self.chunks.get(d) {
                Some(Held::Plain(b)) => Some(b.as_slice()),
                _ => None,
            };
            (*k, bytes)
        })
    }

    /// The pages in key order with the names of their chunks.
    pub fn page_chunks(&self) -> impl Iterator<Item = (u64, &Digest)> + '_ {
        self.pages.iter().map(|(k, d)| (*k, d))
    }

    /// The bytes of chunk `d`, inflated if it is held deflated; `None` if it is not here.
    pub fn chunk(&self, d: &Digest) -> Option<Cow<'_, [u8]>> {
        self.chunks.get(d)?.plain()
    }

    /// The number of pages.
    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    /// The distinct chunks (by name) and their total size in bytes.
    pub fn chunk_stats(&self) -> (usize, usize) {
        (self.chunks.len(), self.chunks.values().map(Held::len).sum())
    }

    /// Every chunk a page names is present.
    pub fn is_complete(&self) -> bool {
        self.pages.values().all(|d| self.chunks.contains_key(d))
    }

    /// Writes the encoding to `out` in pieces, in order: the chunks (if `chunks`) and the body
    /// raw DEFLATE (if `deflated`). The map is written by hand in the encoder's order (keys
    /// sorted by their encoded bytes) so that no piece is larger than one field.
    fn write_with(&self, chunks: bool, deflated: bool, out: &mut dyn FnMut(&[u8])) {
        let head = |major: u8, n: usize| {
            let mut h = Vec::new();
            wasmshim_cbor::write_head(&mut h, major, n as u64);
            h
        };
        let bytes = |b: &[u8]| {
            let mut v = head(2, b.len());
            v.extend_from_slice(b);
            v
        };
        let meta = Value::Map(
            self.meta
                .iter()
                .map(|(k, v)| (Value::Text(k.clone()), v.clone()))
                .collect(),
        )
        .encode();
        let mut pages = head(4, self.pages.len());
        for (k, d) in &self.pages {
            pages.extend(head(4, 2));
            Value::Uint(*k).write(&mut pages);
            pages.extend(bytes(d));
        }
        let body = if deflated {
            bytes(&deflate(&self.body))
        } else {
            bytes(&self.body)
        };
        // `None`: the chunks, written last of all in pieces.
        let mut entries: Vec<(Vec<u8>, Option<Vec<u8>>)> = alloc::vec![
            (
                Value::text("format").encode(),
                Some(Value::Text(self.format.clone()).encode())
            ),
            (
                Value::text("kind").encode(),
                Some(Value::Text(self.kind.clone()).encode())
            ),
            (
                Value::text("version").encode(),
                Some(Value::Uint(self.version).encode())
            ),
            (Value::text("meta").encode(), Some(meta)),
            (Value::text("body").encode(), Some(body)),
            (Value::text("pages").encode(), Some(pages)),
        ];
        if deflated {
            entries.push((
                Value::text("encoding").encode(),
                Some(Value::text(DEFLATE).encode()),
            ));
        }
        if chunks {
            entries.push((Value::text("chunks").encode(), None));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        out(&head(5, entries.len()));
        for (key, value) in &entries {
            out(key);
            match value {
                Some(v) => out(v),
                None => {
                    out(&head(5, self.chunks.len()));
                    for (d, held) in &self.chunks {
                        out(&bytes(d));
                        let field = if deflated {
                            held.deflated()
                        } else {
                            // A chunk held deflated inflates (it was checked when it came in).
                            held.plain().unwrap_or_default()
                        };
                        out(&head(2, field.len()));
                        out(&field);
                    }
                }
            }
        }
    }

    fn encode_with(&self, chunks: bool, deflated: bool) -> Vec<u8> {
        let mut v = Vec::new();
        self.write_with(chunks, deflated, &mut |b| v.extend_from_slice(b));
        v
    }

    /// The whole snapshot, chunks inline.
    pub fn encode(&self) -> Vec<u8> {
        self.encode_with(true, false)
    }

    /// The whole snapshot, chunks inline, compact: the body and every chunk deflated. The same
    /// snapshot as [`Snapshot::encode`]'s (same chunk names, same identity).
    pub fn encode_deflated(&self) -> Vec<u8> {
        self.encode_with(true, true)
    }

    /// [`Snapshot::encode_deflated`]'s bytes handed to `out` in pieces, in order, none larger
    /// than one chunk or the body or the page list: for a saved machine written to a file as it
    /// is encoded, without its whole encoding in memory.
    pub fn write_deflated(&self, out: &mut dyn FnMut(&[u8])) {
        self.write_with(true, true, out);
    }

    /// The manifest: everything but the chunks (plain).
    pub fn manifest(&self) -> Vec<u8> {
        self.encode_with(false, false)
    }

    /// The snapshot's identity: the SHA-256 of its manifest.
    pub fn id(&self) -> Digest {
        sha256(&self.manifest())
    }

    /// The manifest and the chunks, for a content-addressed store.
    pub fn split(&self) -> (Vec<u8>, BTreeMap<Digest, Vec<u8>>) {
        let chunks = self
            .chunks
            .iter()
            .filter_map(|(d, h)| Some((*d, h.plain()?.into_owned())))
            .collect();
        (self.manifest(), chunks)
    }

    /// Reads a snapshot in the [`DEFAULT_FORMAT`] (a whole one, or a manifest whose chunks then
    /// are absent).
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        Self::decode_in(DEFAULT_FORMAT, bytes)
    }

    /// Reads a snapshot in container format `format` (any other is [`Error::Format`]).
    pub fn decode_in(format: &str, bytes: &[u8]) -> Result<Self, Error> {
        Self::decode_limited(format, bytes, INFLATE_TOTAL, false, &mut |_, _, _| Ok(()))
    }

    /// [`Snapshot::decode_compact_in`] in the [`DEFAULT_FORMAT`].
    pub fn decode_compact(bytes: &[u8]) -> Result<Self, Error> {
        Self::decode_compact_in(DEFAULT_FORMAT, bytes)
    }

    /// [`Snapshot::decode_in`] for a [`Snapshot::compact`] snapshot: the chunks of the compact
    /// encoding stay deflated (each inflated once, to check its name).
    pub fn decode_compact_in(format: &str, bytes: &[u8]) -> Result<Self, Error> {
        Self::decode_limited(format, bytes, INFLATE_TOTAL, true, &mut |_, _, _| Ok(()))
    }

    /// [`Snapshot::decode_compact`], with `check` asked about the snapshot's kind, version and
    /// `meta` as soon as they are read: a snapshot it refuses ([`Error::Refused`]) is refused before
    /// its body is inflated or a chunk is inflated and hashed.
    pub fn decode_compact_checked(
        bytes: &[u8],
        check: &mut HeaderCheck<'_>,
    ) -> Result<Self, Error> {
        Self::decode_limited(DEFAULT_FORMAT, bytes, INFLATE_TOTAL, true, check)
    }

    /// [`Snapshot::decode_in`], deflated fields inflating to at most `total` bytes in all; a
    /// `compact` reader keeps the chunks of a deflated encoding deflated.
    fn decode_limited(
        format: &str,
        bytes: &[u8],
        total: u64,
        compact: bool,
        check: &mut HeaderCheck<'_>,
    ) -> Result<Self, Error> {
        let v = wasmshim_cbor::decode(bytes).map_err(|_| Error::Cbor)?;
        let Value::Map(entries) = v else {
            return Err(Error::Format);
        };
        let known = [
            "format", "kind", "version", "meta", "body", "pages", "chunks", "encoding",
        ];
        let mut fields: BTreeMap<String, Value> = BTreeMap::new();
        for (k, val) in entries {
            match k {
                Value::Text(t) if known.contains(&t.as_str()) => {
                    fields.insert(t, val);
                }
                _ => return Err(Error::Malformed("an unknown field")),
            }
        }
        if fields.get("format").and_then(Value::as_text) != Some(format) {
            return Err(Error::Format);
        }
        let deflated = match fields.get("encoding") {
            None => false,
            Some(e) if e.as_text() == Some(DEFLATE) => true,
            Some(_) => return Err(Error::Malformed("encoding")),
        };
        let mut left = total;
        let kind = fields
            .get("kind")
            .and_then(Value::as_text)
            .ok_or(Error::Malformed("kind"))?;
        let kind = String::from(kind);
        let version = fields
            .get("version")
            .and_then(Value::as_uint)
            .ok_or(Error::Malformed("version"))?;
        let mut meta = BTreeMap::new();
        match fields.remove("meta") {
            Some(Value::Map(m)) => {
                for (k, val) in m {
                    let Value::Text(k) = k else {
                        return Err(Error::Malformed("meta key"));
                    };
                    if matches!(val, Value::Array(_) | Value::Map(_)) {
                        return Err(Error::Malformed("meta value"));
                    }
                    meta.insert(k, val);
                }
            }
            _ => return Err(Error::Malformed("meta")),
        }
        check(&kind, version, &meta).map_err(Error::Refused)?;
        let body = match fields.remove("body") {
            Some(Value::Bytes(b)) if deflated => inflate(&b, &mut left)?,
            Some(Value::Bytes(b)) => b,
            _ => return Err(Error::Malformed("body")),
        };
        let mut pages = BTreeMap::new();
        match fields.remove("pages") {
            Some(Value::Array(ps)) => {
                for p in ps {
                    let Value::Array(pair) = p else {
                        return Err(Error::Malformed("page"));
                    };
                    let [Value::Uint(k), Value::Bytes(d)] = pair.as_slice() else {
                        return Err(Error::Malformed("page"));
                    };
                    let d: Digest = d
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::Malformed("digest"))?;
                    if pages.last_key_value().is_some_and(|(&last, _)| last >= *k) {
                        return Err(Error::PageOrder);
                    }
                    pages.insert(*k, d);
                }
            }
            _ => return Err(Error::Malformed("pages")),
        }
        let mut chunks = BTreeMap::new();
        match fields.remove("chunks") {
            None => {}
            Some(Value::Map(cs)) => {
                for (d, b) in cs {
                    let (Value::Bytes(d), Value::Bytes(b)) = (d, b) else {
                        return Err(Error::Malformed("chunk"));
                    };
                    let d: Digest = d
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::Malformed("digest"))?;
                    let held = if deflated {
                        let plain = inflate(&b, &mut left)?;
                        if sha256(&plain) != d {
                            return Err(Error::CorruptChunk(d));
                        }
                        if compact {
                            Held::Deflated(b, plain.len())
                        } else {
                            Held::Plain(plain)
                        }
                    } else {
                        if sha256(&b) != d {
                            return Err(Error::CorruptChunk(d));
                        }
                        Held::Plain(b)
                    };
                    chunks.insert(d, held);
                }
                let named: alloc::collections::BTreeSet<&Digest> = pages.values().collect();
                if let Some(d) = chunks.keys().find(|d| !named.contains(d)) {
                    return Err(Error::UnusedChunk(*d));
                }
                if let Some(d) = pages.values().find(|d| !chunks.contains_key(*d)) {
                    return Err(Error::MissingChunk(*d));
                }
            }
            Some(_) => return Err(Error::Malformed("chunks")),
        }
        Ok(Self {
            format: String::from(format),
            kind,
            version,
            meta,
            body,
            pages,
            chunks,
            compact,
        })
    }

    /// A whole snapshot from its manifest (in the [`DEFAULT_FORMAT`]) and a store: `get` returns
    /// a chunk's bytes by name.
    pub fn join(
        manifest: &[u8],
        get: impl FnMut(&Digest) -> Option<Vec<u8>>,
    ) -> Result<Self, Error> {
        Self::join_in(DEFAULT_FORMAT, manifest, get)
    }

    /// [`Snapshot::join`] for container format `format`.
    pub fn join_in(
        format: &str,
        manifest: &[u8],
        mut get: impl FnMut(&Digest) -> Option<Vec<u8>>,
    ) -> Result<Self, Error> {
        let mut s = Self::decode_in(format, manifest)?;
        if !s.chunks.is_empty() {
            return Err(Error::Malformed("a manifest with chunks"));
        }
        for d in s.pages.values() {
            if s.chunks.contains_key(d) {
                continue;
            }
            let b = get(d).ok_or(Error::MissingChunk(*d))?;
            if sha256(&b) != *d {
                return Err(Error::CorruptChunk(*d));
            }
            s.chunks.insert(*d, Held::Plain(b));
        }
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Snapshot {
        let mut s = Snapshot::new("linux", 1);
        s.meta.insert("image".into(), Value::text("conformance"));
        s.meta.insert("pages".into(), Value::Uint(3));
        s.body = b"WNCK body".to_vec();
        s.add_page(0x1000, &[1; 4096]).unwrap();
        s.add_page(0x5000, &[2; 4096]).unwrap();
        s.add_page(0x9000, &[1; 4096]).unwrap(); // the same bytes as 0x1000
        s
    }

    /// A reader that refuses what a snapshot says it is refuses it before reading its body or
    /// its chunks: a damaged chunk is never met; one that accepts reads the whole snapshot.
    #[test]
    fn a_checked_read_refuses_before_the_body() {
        let mut bytes = sample().compact().encode_deflated();
        let mut seen = None;
        let back = Snapshot::decode_compact_checked(&bytes, &mut |kind, version, meta| {
            seen = Some((String::from(kind), version, meta.get("image").cloned()));
            Ok(())
        })
        .unwrap();
        assert_eq!(back, sample());
        assert_eq!(
            seen,
            Some(("linux".into(), 1, Some(Value::text("conformance"))))
        );
        // A chunk missing: refused by its reader before the chunks are looked at.
        let mut short = sample().compact();
        let first = *short.chunks.keys().next().unwrap();
        short.chunks.remove(&first);
        bytes = short.encode_deflated();
        let refused = Snapshot::decode_compact_checked(&bytes, &mut |_, v, _| {
            Err(alloc::format!("version {v} is not mine"))
        });
        assert_eq!(refused, Err(Error::Refused("version 1 is not mine".into())));
        assert!(Snapshot::decode_compact(&bytes).is_err());
    }

    #[test]
    fn round_trips_and_dedups() {
        let s = sample();
        assert_eq!(s.chunk_stats(), (2, 8192));
        let bytes = s.encode();
        let d = Snapshot::decode(&bytes).unwrap();
        assert_eq!(d, s);
        assert_eq!(d.encode(), bytes, "one byte form");
        d.expect("linux", 1).unwrap();
        assert!(d.expect("gb", 1).is_err());
        assert!(d.expect("linux", 2).is_err());
        let pages: Vec<_> = d.pages().map(|(k, b)| (k, b.unwrap()[0])).collect();
        assert_eq!(pages, [(0x1000, 1), (0x5000, 2), (0x9000, 1)]);
    }

    #[test]
    fn identity_does_not_depend_on_where_chunks_live() {
        let s = sample();
        let (manifest, chunks) = s.split();
        let m = Snapshot::decode(&manifest).unwrap();
        assert!(!m.is_complete());
        assert_eq!(m.id(), s.id());
        let j = Snapshot::join(&manifest, |d| chunks.get(d).cloned()).unwrap();
        assert_eq!(j, s);
        assert_eq!(
            Snapshot::join(&manifest, |_| None),
            Err(Error::MissingChunk(sha256(&[1; 4096])))
        );
        assert!(matches!(
            Snapshot::join(&manifest, |_| Some(alloc::vec![0; 4096])),
            Err(Error::CorruptChunk(_))
        ));
        let mut other = s.clone();
        other.body.push(0);
        assert_ne!(other.id(), s.id());
    }

    #[test]
    fn the_compact_encoding_is_the_same_snapshot() {
        let mut s = sample();
        s.body = alloc::vec![7; 10_000];
        let plain = s.encode();
        let compact = s.encode_deflated();
        assert!(
            compact.len() < plain.len() / 4,
            "{} vs {}",
            compact.len(),
            plain.len()
        );
        let d = Snapshot::decode(&compact).unwrap();
        assert_eq!(d, s, "the same snapshot");
        assert_eq!(d.id(), s.id(), "the same identity");
        assert_eq!(d.encode_deflated(), compact, "one compact byte form");
        assert_eq!(d.encode(), plain);
        // Another encoding name, or a deflated field that does not inflate, is refused.
        let mut v = wasmshim_cbor::decode(&compact).unwrap();
        if let Value::Map(entries) = &mut v {
            for (k, val) in entries.iter_mut() {
                if k.as_text() == Some("encoding") {
                    *val = Value::text("zstd");
                }
            }
        }
        assert_eq!(
            Snapshot::decode(&v.encode()),
            Err(Error::Malformed("encoding"))
        );
        let mut v = wasmshim_cbor::decode(&compact).unwrap();
        if let Value::Map(entries) = &mut v {
            for (k, val) in entries.iter_mut() {
                if k.as_text() == Some("body") {
                    *val = Value::Bytes(alloc::vec![0xff, 0xff, 0xff]);
                }
            }
        }
        assert_eq!(
            Snapshot::decode(&v.encode()),
            Err(Error::Malformed("a deflated field"))
        );
    }

    #[test]
    fn deflated_fields_share_one_inflate_budget() {
        let mut s = sample();
        s.body = alloc::vec![7; 10_000];
        let compact = s.encode_deflated();
        // The body and the two distinct 4 KiB chunks: 18_192 bytes in all.
        let plain = 10_000 + 2 * 4096;
        let d =
            Snapshot::decode_limited(
                DEFAULT_FORMAT,
                &compact,
                plain,
                false,
                &mut |_, _, _| Ok(()),
            )
            .unwrap();
        assert_eq!(d, s, "a budget of exactly the plain size");
        // One byte less: the last chunk no longer fits, though every field alone would.
        assert_eq!(
            Snapshot::decode_limited(
                DEFAULT_FORMAT,
                &compact,
                plain - 1,
                false,
                &mut |_, _, _| Ok(())
            ),
            Err(Error::Malformed("a deflated field"))
        );
        // The plain encoding is bounded by its own size: no budget applies.
        assert_eq!(
            Snapshot::decode_limited(DEFAULT_FORMAT, &s.encode(), 0, false, &mut |_, _, _| Ok(()))
                .unwrap(),
            s
        );
    }

    #[test]
    fn decoding_is_strict() {
        let s = sample();
        let bytes = s.encode();
        for n in 0..bytes.len() {
            assert!(
                Snapshot::decode(&bytes[..n]).is_err(),
                "prefix of {n} bytes"
            );
        }
        // A flipped byte inside a chunk's contents: corrupt.
        let mut bad = bytes.clone();
        let at = bad.len() - 10;
        bad[at] ^= 1;
        assert!(Snapshot::decode(&bad).is_err());
        let mut out_of_order = Snapshot::new("x", 1);
        out_of_order.add_page(2, b"a").unwrap();
        assert_eq!(out_of_order.add_page(2, b"b"), Err(Error::PageOrder));
        assert_eq!(Snapshot::decode(b"\xa0"), Err(Error::Format));
    }

    /// Snapshots of every shape the tests make up: up to `n` pages at scattered keys, their
    /// contents from a handful of patterns (so some repeat) and random bytes, a body and meta.
    fn made_up(seed: u64, n: usize) -> Snapshot {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut s = Snapshot::new("made-up", seed);
        s.meta.insert("seed".into(), Value::Uint(seed));
        s.body = (0..next() % 5000).map(|_| next() as u8 % 3).collect();
        let pages = next() as usize % (n + 1);
        for _ in 0..pages {
            let key = next() % 4096 * 4096;
            let page: Vec<u8> = match next() % 4 {
                0 => alloc::vec![0; 4096],
                1 => alloc::vec![(key >> 12) as u8 % 4; 4096],
                2 => (0..4096).map(|i| (i % 251) as u8).collect(),
                _ => (0..4096).map(|_| next() as u8).collect(),
            };
            let _ = s.put_page(key, &page);
        }
        s
    }

    /// The streamed bytes are the compact encoding's, however the chunks are held; a compact
    /// decoding is the same snapshot, reads the same pages and encodes the same bytes.
    #[test]
    fn the_streamed_encoding_is_the_compact_one() {
        for seed in 0..64 {
            let s = made_up(seed, 40);
            let want = s.encode_deflated();
            let c = s.clone().compact();
            for held in [&s, &c] {
                let mut got = Vec::new();
                let mut pieces = 0;
                held.write_deflated(&mut |b| {
                    got.extend_from_slice(b);
                    pieces += 1;
                });
                assert_eq!(got, want, "seed {seed}");
                assert!(pieces > 1 || s.chunks.is_empty(), "seed {seed}: one piece");
                assert_eq!(held.encode(), s.encode(), "seed {seed}: the plain encoding");
                assert_eq!(held.id(), s.id(), "seed {seed}");
                assert_eq!(held.split(), s.split(), "seed {seed}");
                assert_eq!(held.chunk_stats(), s.chunk_stats(), "seed {seed}");
            }
            assert_eq!(c, s, "seed {seed}: compact holding is the same snapshot");
            let d = Snapshot::decode_compact(&want).unwrap();
            assert_eq!(d, s, "seed {seed}");
            assert_eq!(d.encode_deflated(), want, "seed {seed}");
            for ((k, a), (l, b)) in s.page_chunks().zip(d.page_chunks()) {
                assert_eq!((k, a), (l, b));
                assert_eq!(s.chunk(a), d.chunk(b), "seed {seed}: page {k:#x}");
                assert_eq!(d.chunk(b).map(|c| sha256(&c)), Some(*b));
            }
            assert!(
                d.pages().all(|(_, b)| b.is_none()),
                "a compact snapshot's pages are read by chunk"
            );
        }
    }

    /// Pages put in any order are the pages added in order; a key given twice is refused.
    #[test]
    fn pages_put_in_any_order_are_the_same_snapshot() {
        let s = sample();
        let mut p = Snapshot::new("linux", 1);
        p.meta = s.meta.clone();
        p.body = s.body.clone();
        p.put_page(0x9000, &[1; 4096]).unwrap();
        p.put_page(0x1000, &[1; 4096]).unwrap();
        p.put_page(0x5000, &[2; 4096]).unwrap();
        assert_eq!(p, s);
        assert_eq!(p.encode(), s.encode());
        assert_eq!(p.put_page(0x5000, &[3; 4096]), Err(Error::PageOrder));
        let mut c = Snapshot::new("linux", 1).compact();
        c.meta = s.meta.clone();
        c.body = s.body.clone();
        for (k, b) in s.pages() {
            c.put_page(k, b.unwrap()).unwrap();
        }
        assert_eq!(c.encode_deflated(), s.encode_deflated());
    }
}
