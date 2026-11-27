//! The profile file: one byte form per profile, read back exactly, and anything else an error.

use wasmshim_aarch64_engine::profile::format::{FORMAT, VERSION};
use wasmshim_aarch64_engine::profile::{Profile, ProfileError};
use wasmshim_aarch64_translate::aot::page_key;
use wasmshim_cbor::Value;

/// A page of distinct bytes per `seed`.
fn page(seed: u8) -> Vec<u8> {
    (0..4096u32)
        .map(|i| (i as u8).wrapping_mul(seed | 1) ^ seed)
        .collect()
}

/// Two pages, entries recorded out of order and twice, heat on one page only.
fn sample() -> Profile {
    let mut p = Profile::default();
    for offset in [0x40, 0x8, 0xffc, 0x40] {
        p.record(&page(1), offset);
    }
    p.record(&page(2), 0);
    p.heat.insert(page_key(&page(1)), 1234);
    p
}

#[test]
fn a_profile_reads_back_as_written() {
    let p = sample();
    assert_eq!(
        p.pages[&page_key(&page(1))].entries,
        [0x8, 0x40, 0xffc],
        "kept sorted"
    );
    let bytes = p.encode();
    let back = Profile::decode(&bytes).unwrap();
    assert_eq!(back, p);
    assert_eq!(back.encode(), bytes, "one byte form");
    // The empty profile too.
    let empty = Profile::default();
    assert_eq!(Profile::decode(&empty.encode()).unwrap(), empty);
}

#[test]
fn merge_order_does_not_change_the_file() {
    let mut a = Profile::default();
    a.record(&page(3), 0x100);
    a.heat.insert(page_key(&page(3)), 7);
    let b = sample();
    let mut ab = a.clone();
    ab.merge(&b);
    let mut ba = b.clone();
    ba.merge(&a);
    assert_eq!(ab.encode(), ba.encode());
    assert_eq!(ab.pages.len(), 3);
}

/// The file of `sample()` with `edit` applied to its top-level map's entries.
fn edited(edit: impl FnOnce(&mut Vec<(Value, Value)>)) -> Vec<u8> {
    let Ok(Value::Map(mut top)) = wasmshim_cbor::decode(&sample().encode()) else {
        panic!("a map");
    };
    edit(&mut top);
    Value::Map(top).encode()
}

/// `edited`, on the fields of the first page.
fn page_edited(edit: impl FnOnce(&mut Vec<(Value, Value)>)) -> Vec<u8> {
    edited(|top| {
        let (_, Value::Array(pages)) = top
            .iter_mut()
            .find(|(k, _)| k.as_text() == Some("pages"))
            .unwrap()
        else {
            panic!("pages");
        };
        let Value::Map(fields) = &mut pages[0] else {
            panic!("a page");
        };
        edit(fields);
    })
}

fn set(fields: &mut Vec<(Value, Value)>, key: &str, value: Value) {
    fields.retain(|(k, _)| k.as_text() != Some(key));
    fields.push((Value::text(key), value));
}

fn remove(fields: &mut Vec<(Value, Value)>, key: &str) {
    fields.retain(|(k, _)| k.as_text() != Some(key));
}

fn entries(list: &[u64]) -> Value {
    Value::Array(list.iter().map(|&e| Value::Uint(e)).collect())
}

#[test]
fn malformed_files_are_errors() {
    use ProfileError::*;
    let malformed = |what: &'static str| -> Result<Profile, ProfileError> { Err(Malformed(what)) };
    let cases: Vec<(&str, Vec<u8>, Result<Profile, ProfileError>)> = vec![
        (
            "empty",
            vec![],
            Err(Cbor(wasmshim_cbor::DecodeError::Truncated)),
        ),
        (
            "not CBOR",
            b"\xff\xff".to_vec(),
            Err(Cbor(wasmshim_cbor::DecodeError::NotDeterministic)),
        ),
        ("not a map", Value::Uint(1).encode(), Err(Format)),
        (
            "another format",
            edited(|t| set(t, "format", Value::text("snapshot/1"))),
            Err(Format),
        ),
        ("no format", edited(|t| remove(t, "format")), Err(Format)),
        (
            "another version",
            edited(|t| set(t, "version", Value::Uint(VERSION + 1))),
            Err(Version {
                found: VERSION + 1,
                want: VERSION,
            }),
        ),
        (
            "a text version",
            edited(|t| set(t, "version", Value::text("1"))),
            malformed("version"),
        ),
        (
            "no pages",
            edited(|t| remove(t, "pages")),
            malformed("the top-level map"),
        ),
        (
            "an extra field",
            edited(|t| set(t, "extra", Value::Null)),
            malformed("the top-level map"),
        ),
        (
            "pages not an array",
            edited(|t| set(t, "pages", Value::Null)),
            malformed("pages"),
        ),
        (
            "a page not a map",
            edited(|t| set(t, "pages", Value::Array(vec![Value::Uint(0)]))),
            malformed("a page"),
        ),
        (
            "a page twice",
            edited(|t| {
                let (_, Value::Array(pages)) = t
                    .iter_mut()
                    .find(|(k, _)| k.as_text() == Some("pages"))
                    .unwrap()
                else {
                    panic!()
                };
                pages.push(pages[pages.len() - 1].clone());
            }),
            Err(PageOrder),
        ),
        (
            "pages out of order",
            edited(|t| {
                let (_, Value::Array(pages)) = t
                    .iter_mut()
                    .find(|(k, _)| k.as_text() == Some("pages"))
                    .unwrap()
                else {
                    panic!()
                };
                pages.reverse();
            }),
            Err(PageOrder),
        ),
        (
            "a short key",
            page_edited(|f| set(f, "key", Value::Bytes(vec![0; 15]))),
            malformed("a page's key"),
        ),
        (
            "another page's key",
            page_edited(|f| set(f, "key", Value::Bytes(vec![0; 16]))),
            Err(KeyMismatch),
        ),
        (
            "a short page",
            page_edited(|f| set(f, "bytes", Value::Bytes(vec![0; 4095]))),
            malformed("a page's bytes"),
        ),
        (
            "changed bytes",
            page_edited(|f| {
                let (_, Value::Bytes(b)) = f
                    .iter_mut()
                    .find(|(k, _)| k.as_text() == Some("bytes"))
                    .unwrap()
                else {
                    panic!()
                };
                b[100] ^= 1;
            }),
            Err(KeyMismatch),
        ),
        (
            "no entries",
            page_edited(|f| remove(f, "entries")),
            malformed("a page"),
        ),
        (
            "an extra page field",
            page_edited(|f| set(f, "hot", Value::Null)),
            malformed("a page"),
        ),
        (
            "entries not an array",
            page_edited(|f| set(f, "entries", Value::Uint(0))),
            malformed("a page's entries"),
        ),
        (
            "a misaligned entry",
            page_edited(|f| set(f, "entries", entries(&[2]))),
            malformed("an entry is not an instruction offset in its page"),
        ),
        (
            "an entry past the page",
            page_edited(|f| set(f, "entries", entries(&[4096]))),
            malformed("an entry is not an instruction offset in its page"),
        ),
        (
            "a huge entry",
            page_edited(|f| set(f, "entries", entries(&[u64::MAX]))),
            malformed("an entry is not an instruction offset in its page"),
        ),
        (
            "entries out of order",
            page_edited(|f| set(f, "entries", entries(&[8, 4]))),
            malformed("a page's entries do not strictly increase"),
        ),
        (
            "an entry twice",
            page_edited(|f| set(f, "entries", entries(&[4, 4]))),
            malformed("a page's entries do not strictly increase"),
        ),
        (
            "a text heat",
            page_edited(|f| set(f, "heat", Value::text("hot"))),
            malformed("a page's heat"),
        ),
    ];
    for (what, bytes, want) in cases {
        assert_eq!(Profile::decode(&bytes), want, "{what}");
    }
    // Map keys out of the deterministic order (shorter keys first) are not this encoding.
    let mut swapped = vec![0xa3];
    for (k, v) in [
        ("version", Value::Uint(VERSION)),
        ("pages", Value::Array(vec![])),
        ("format", Value::text(FORMAT)),
    ] {
        swapped.extend(Value::text(k).encode());
        swapped.extend(v.encode());
    }
    assert_eq!(
        Profile::decode(&swapped),
        Err(Cbor(wasmshim_cbor::DecodeError::MapOrder))
    );
}

#[test]
fn no_truncation_or_flipped_byte_panics() {
    let bytes = sample().encode();
    for n in 0..bytes.len() {
        assert!(Profile::decode(&bytes[..n]).is_err(), "truncated to {n}");
    }
    for at in 0..bytes.len() {
        for bit in [0x01, 0x80] {
            let mut b = bytes.clone();
            b[at] ^= bit;
            // Some flips still decode (a heat or an entry changed): those read back as
            // they were written.
            if let Ok(p) = Profile::decode(&b) {
                assert_eq!(p.encode(), b, "flip at {at}");
            }
        }
    }
}
