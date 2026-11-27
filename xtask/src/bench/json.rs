//! A small JSON writer that keeps object keys in the order given (the bench file lists
//! deterministic fields before measurements).

use std::fmt::Write as _;

/// A JSON value.
#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(u64),
    /// A finite number; NaN and infinities are written as `null`.
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    /// Keys in output order.
    Obj(Vec<(String, Json)>),
}

impl Json {
    /// An object from `(key, value)` pairs, in that order.
    pub fn obj<const N: usize>(pairs: [(&str, Json); N]) -> Self {
        Json::Obj(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
    }

    pub fn str(s: impl Into<String>) -> Self {
        Json::Str(s.into())
    }

    /// `Null` for `None`.
    pub fn opt<T>(v: Option<T>, f: impl FnOnce(T) -> Json) -> Self {
        v.map_or(Json::Null, f)
    }

    /// Pretty-printed, two spaces per level, with a final newline.
    pub fn pretty(&self) -> String {
        let mut s = String::new();
        self.write(&mut s, 0);
        s.push('\n');
        s
    }

    fn write(&self, out: &mut String, depth: usize) {
        let pad = |out: &mut String, d: usize| {
            out.push('\n');
            out.push_str(&"  ".repeat(d));
        };
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Json::Int(n) => {
                let _ = write!(out, "{n}");
            }
            Json::Num(x) if x.is_finite() => {
                // `{x:?}` is the shortest form that reads back as the same number.
                let _ = write!(out, "{x:?}");
            }
            Json::Num(_) => out.push_str("null"),
            Json::Str(s) => string(out, s),
            Json::Arr(items) if items.is_empty() => out.push_str("[]"),
            Json::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    pad(out, depth + 1);
                    item.write(out, depth + 1);
                }
                pad(out, depth);
                out.push(']');
            }
            Json::Obj(pairs) if pairs.is_empty() => out.push_str("{}"),
            Json::Obj(pairs) => {
                out.push('{');
                for (i, (k, v)) in pairs.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    pad(out, depth + 1);
                    string(out, k);
                    out.push_str(": ");
                    v.write(out, depth + 1);
                }
                pad(out, depth);
                out.push('}');
            }
        }
    }
}

/// `s` as a JSON string literal (RFC 8259 section 7).
fn string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_keep_their_order_and_strings_are_escaped() {
        let v = Json::obj([
            ("z", Json::Int(1)),
            (
                "a",
                Json::Arr(vec![Json::Num(0.5), Json::Num(f64::NAN), Json::Null]),
            ),
            ("s", Json::str("a\"b\\c\n\u{1}")),
            ("e", Json::Obj(Vec::new())),
            ("b", Json::Bool(false)),
        ]);
        assert_eq!(
            v.pretty(),
            "{\n  \"z\": 1,\n  \"a\": [\n    0.5,\n    null,\n    null\n  ],\n  \
             \"s\": \"a\\\"b\\\\c\\n\\u0001\",\n  \"e\": {},\n  \"b\": false\n}\n"
        );
        assert_eq!(Json::Num(2.0).pretty(), "2.0\n");
        assert_eq!(Json::opt(None::<u64>, Json::Int), Json::Null);
    }
}
