//! The browser page's runs: what `cargo xtask web` profiles to ship a node with translated code
//! for them (`cargo xtask profile --web`).
//!
//! The page is the one list. Its example buttons carry their command lines in `data-command`
//! attributes and its Shell button its command line in `data-shell` (`web/page/index.html`);
//! the page splits them into arguments ([`split_args`], as `splitArgs` in `web/src/main.ts`
//! does) and its test runs every button. A visitor's shell session cannot be known, so the
//! shell is profiled with a fixed stand-in ([`SHELL_SESSION`]): commands a visitor would
//! plausibly type.

use std::path::Path;

use anyhow::{Context as _, Result, bail};

use crate::profile::{Run, Set};

/// The page, relative to the workspace root.
pub const PAGE: &str = "web/page/index.html";

/// The default cap on the page's translated pages (`cargo xtask web --max-pages N`).
pub const MAX_PAGES: usize = 24;

/// What a visitor plausibly types into the page's shell, a line at a time.
pub const SHELL_SESSION: &[&str] = &[
    "ls /",
    "echo hello $((6 * 7))",
    "cat /etc/os-release",
    "uname -a",
    "for i in 1 2 3; do echo line $i; done",
    "ls -l /bin | head -n 5",
    "cd /tmp && echo note > f && cat f && rm f",
    "seq 100 | sort -r | head -n 3",
    "exit",
];

/// The values of every `attr="..."` in `html`, in order, with HTML's character references for
/// quotes, `&`, `<` and `>` resolved.
pub fn attribute_values(html: &str, attr: &str) -> Result<Vec<String>> {
    let open = format!("{attr}=\"");
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(at) = rest.find(&open) {
        let value = &rest[at + open.len()..];
        let end = value
            .find('"')
            .with_context(|| format!("an unterminated {attr} attribute"))?;
        out.push(
            value[..end]
                .replace("&quot;", "\"")
                .replace("&#39;", "'")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&amp;", "&"),
        );
        rest = &value[end..];
    }
    Ok(out)
}

/// Splits a command line as the page does (`splitArgs` in `web/src/main.ts`): single quotes keep
/// everything literally, double quotes keep spaces (a backslash escapes `"`, `\`, `$` and a
/// backtick inside them), a backslash outside quotes escapes the next character, no expansion.
pub fn split_args(line: &str) -> Result<Vec<String>> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut word = false;
    let mut it = line.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\'' => {
                loop {
                    match it.next() {
                        Some('\'') => break,
                        Some(d) => cur.push(d),
                        None => bail!("{line}: an unterminated single quote"),
                    }
                }
                word = true;
            }
            '"' => {
                loop {
                    match it.next() {
                        Some('"') => break,
                        Some('\\') if it.peek().is_some_and(|n| "\"\\$`".contains(*n)) => {
                            cur.extend(it.next());
                        }
                        Some(d) => cur.push(d),
                        None => bail!("{line}: an unterminated double quote"),
                    }
                }
                word = true;
            }
            '\\' if it.peek().is_some() => {
                cur.extend(it.next());
                word = true;
            }
            c if c.is_whitespace() => {
                if word {
                    args.push(std::mem::take(&mut cur));
                }
                word = false;
            }
            c => {
                cur.push(c);
                word = true;
            }
        }
    }
    if word {
        args.push(cur);
    }
    Ok(args)
}

/// A file-name-safe name for example `index` with arguments `args`.
fn name(index: usize, args: &[String]) -> String {
    let mut words: Vec<&str> = args
        .iter()
        .skip(1)
        .map(String::as_str)
        .filter(|a| !a.starts_with('-'))
        .take(2)
        .collect();
    if words.is_empty() {
        // The program alone: its file name.
        words.extend(args[0].rsplit('/').next());
    }
    let slug: String = words
        .join("-")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(24)
        .collect();
    format!("{:02}-{}", index + 1, slug.trim_matches('-'))
}

/// The page's runs from its HTML: every example button, then the shell with its stand-in
/// session.
pub fn runs(html: &str) -> Result<Vec<Run>> {
    let mut runs = Vec::new();
    for (i, command) in attribute_values(html, "data-command")?.iter().enumerate() {
        let args = split_args(command)?;
        if args.is_empty() {
            bail!("an empty data-command");
        }
        runs.push(Run {
            name: name(i, &args),
            args,
            stdin: Vec::new(),
        });
    }
    if runs.is_empty() {
        bail!("no data-command buttons");
    }
    let shell = match attribute_values(html, "data-shell")?.as_slice() {
        [one] => split_args(one)?,
        other => bail!("{} data-shell attributes, not one", other.len()),
    };
    let mut args = vec!["--console".to_owned()];
    args.extend(shell);
    let stdin: String = SHELL_SESSION.iter().map(|l| format!("{l}\n")).collect();
    runs.push(Run {
        name: "shell".into(),
        args,
        stdin: stdin.into_bytes(),
    });
    Ok(runs)
}

/// The page's set (`target/aot/web/`).
pub fn set(root: &Path) -> Result<Set> {
    let page = root.join(PAGE);
    let html = std::fs::read_to_string(&page).with_context(|| page.display().to_string())?;
    Ok(Set {
        name: "web",
        recipe: crate::WEB_IMAGE,
        // The page serves the run-time tier: what the profile did not cover is translated in
        // the tab. Natively (the check) `wasmshim-run` declines it.
        features: &["jit"],
        runs: runs(&html).with_context(|| page.display().to_string())?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn command_lines_split_as_the_page_splits_them() {
        let cases: &[(&str, &[&str])] = &[
            ("/bin/toybox uname -a", &["/bin/toybox", "uname", "-a"]),
            (
                "/bin/toybox sh -c 'echo hello; ls /'",
                &["/bin/toybox", "sh", "-c", "echo hello; ls /"],
            ),
            ("  a   b  ", &["a", "b"]),
            (r#"a "b c" d"#, &["a", "b c", "d"]),
            (r#""a\"b\$c\x""#, &[r#"a"b$c\x"#]),
            (r"a\ b c\'d", &["a b", "c'd"]),
            ("''", &[""]),
            ("a'b'\"c\"", &["abc"]),
            ("", &[]),
        ];
        for (line, want) in cases {
            assert_eq!(split_args(line).unwrap(), s(want), "{line}");
        }
        assert!(split_args("a 'b").is_err());
        assert!(split_args("a \"b").is_err());
    }

    #[test]
    fn the_page_s_buttons_are_its_runs() {
        assert_eq!(name(6, &s(&["/bin/toybox"])), "07-toybox");
        let html = r#"<button data-command="/bin/toybox uname -a">uname</button>
            <button data-command="/bin/toybox sh -c 'echo &quot;hi&quot; &amp;&amp; ls'">x</button>
            <button id="shell" data-shell="/bin/toybox sh -i">Shell</button>"#;
        let runs = runs(html).unwrap();
        assert_eq!(runs.len(), 3);
        assert_eq!(runs[0].name, "01-uname");
        assert_eq!(runs[0].args, s(&["/bin/toybox", "uname", "-a"]));
        assert_eq!(
            runs[1].args,
            s(&["/bin/toybox", "sh", "-c", "echo \"hi\" && ls"])
        );
        assert_eq!(runs[1].name, "02-sh-echo--hi-----ls");
        assert_eq!(runs[2].name, "shell");
        assert_eq!(runs[2].args, s(&["--console", "/bin/toybox", "sh", "-i"]));
        assert!(runs[2].stdin.ends_with(b"exit\n"));
        assert!(super::runs("<p></p>").is_err(), "no buttons");
        assert!(super::runs(r#"<b data-command="x">"#).is_err(), "no shell");
    }

    #[test]
    fn the_page_in_this_tree_parses() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let set = set(root).unwrap();
        assert!(set.runs.len() >= 2);
        let mut names: Vec<&str> = set.runs.iter().map(|r| r.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), set.runs.len(), "unique names");
    }
}
