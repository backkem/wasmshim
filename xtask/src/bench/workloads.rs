//! The fixed workload set: programs of the toybox image (`images/toybox.toml`).
//!
//! Each is deterministic by construction (no randomness, no clock, no input) and sized to run
//! for roughly 0.5 to 5 seconds interpreted on a current desktop, so that medians mean
//! something and a full bench stays a few minutes. Each also checks its own output against
//! what the host computes or what the script fixes, so a run that agrees across engines but
//! is wrong everywhere still fails.

use anyhow::{Result, anyhow};
use wasmshim_image_pack::tar::{self, Member};

/// The image every workload runs on.
pub const RECIPE: &str = "toybox";

/// What a workload's standard output must be.
#[derive(Clone, Copy, Debug)]
pub enum Expect {
    /// Exactly this text.
    Stdout(&'static str),
    /// `sha256sum` lines for the image's file at `path`, `times` times.
    Sha256Sum { path: &'static str, times: usize },
}

/// One workload.
#[derive(Clone, Copy, Debug)]
pub struct Workload {
    pub name: &'static str,
    /// One line on what it exercises.
    pub what: &'static str,
    /// The guest's command line.
    pub argv: &'static [&'static str],
    pub expect: Expect,
    /// The least share of its instructions the ahead-of-time node must run translated (the
    /// share is deterministic for a build; this is about two points below what it measures).
    pub min_translated: f64,
}

const SH: &str = "/bin/toybox";

/// The set, in the order the table lists it. `start` comes first: it is the floor (booting the
/// node, mounting the image, loading toybox) that every other workload pays too.
pub const WORKLOADS: &[Workload] = &[
    Workload {
        name: "start",
        what: "toybox true: the cost of starting a program, paid by every workload",
        argv: &[SH, "true"],
        expect: Expect::Stdout(""),
        min_translated: 0.97,
    },
    Workload {
        name: "shell-loop",
        what: "1000 rounds of shell arithmetic and the test builtin, no fork",
        argv: &[
            SH,
            "sh",
            "-c",
            "i=0; s=0; while [ $i -lt 1000 ]; do s=$(( (s * 31 + i) % 1000003 )); \
             i=$((i + 1)); done; echo $s",
        ],
        // `tests::the_shell_loop_s_result`.
        expect: Expect::Stdout("729977\n"),
        min_translated: 0.97,
    },
    Workload {
        name: "sort",
        what: "sort of 10000 generated lines (seq, rev) in a four-process pipeline",
        argv: &[
            SH,
            "sh",
            "-c",
            "toybox seq 10000 | toybox rev | toybox sort | toybox sha256sum",
        ],
        // `tests::the_sorted_lines_digest`.
        expect: Expect::Stdout(
            "3e2943fd5d7e1f31433fd1f7c34011cbcccd82df046419fa80f93069bc416670  -\n",
        ),
        min_translated: 0.97,
    },
    Workload {
        name: "sha256sum",
        what: "sha256sum of the toybox binary (0.9 MB), three times",
        argv: &[SH, "sha256sum", "/bin/toybox", "/bin/toybox", "/bin/toybox"],
        expect: Expect::Sha256Sum {
            path: "/bin/toybox",
            times: 3,
        },
        min_translated: 0.97,
    },
    Workload {
        name: "fork-wait",
        what: "a shell loop that forks, execs toybox true and waits for it, 1000 times",
        argv: &[
            SH,
            "sh",
            "-c",
            "i=0; while [ $i -lt 1000 ]; do toybox true; i=$((i + 1)); done; echo $i",
        ],
        expect: Expect::Stdout("1000\n"),
        min_translated: 0.97,
    },
];

/// The cheapest workload, which also primes the compile cache.
pub fn start() -> &'static Workload {
    &WORKLOADS[0]
}

impl Expect {
    /// The expected standard output, from the image where it depends on it.
    pub fn stdout(&self, image: &[u8]) -> Result<String> {
        match *self {
            Expect::Stdout(s) => Ok(s.to_owned()),
            Expect::Sha256Sum { path, times } => {
                let want = path.trim_start_matches('/');
                let data = tar::read_all(image)?
                    .into_iter()
                    .find_map(|(name, member)| match member {
                        Member::File { data, .. }
                            if name.trim_start_matches("./").trim_start_matches('/') == want =>
                        {
                            Some(data)
                        }
                        _ => None,
                    })
                    .ok_or_else(|| anyhow!("{path}: no such file in the image"))?;
                let line = format!("{}  {path}\n", wasmshim_image_pack::sha256_hex(&data));
                Ok(line.repeat(times))
            }
        }
    }
}

/// The workloads named in `names` (all of them when empty), in the set's order.
pub fn select(names: &[String]) -> Result<Vec<&'static Workload>> {
    if let Some(unknown) = names
        .iter()
        .find(|n| !WORKLOADS.iter().any(|w| w.name == n.as_str()))
    {
        let known: Vec<_> = WORKLOADS.iter().map(|w| w.name).collect();
        return Err(anyhow!(
            "unknown workload {unknown} (known: {})",
            known.join(", ")
        ));
    }
    Ok(WORKLOADS
        .iter()
        .filter(|w| names.is_empty() || names.iter().any(|n| n == w.name))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasmshim_image_pack::tar::TarWriter;

    #[test]
    fn names_are_unique_and_select_keeps_the_set_s_order() {
        let mut names: Vec<_> = WORKLOADS.iter().map(|w| w.name).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), WORKLOADS.len());
        assert_eq!(start().name, "start");
        let picked = select(&["fork-wait".into(), "start".into()]).unwrap();
        assert_eq!(
            picked.iter().map(|w| w.name).collect::<Vec<_>>(),
            ["start", "fork-wait"]
        );
        assert_eq!(select(&[]).unwrap().len(), WORKLOADS.len());
        let e = select(&["nope".into()]).unwrap_err().to_string();
        assert!(
            e.starts_with("unknown workload nope (known: start, "),
            "{e}"
        );
    }

    fn expected(name: &str) -> &'static str {
        match select(&[name.into()]).unwrap()[0].expect {
            Expect::Stdout(s) => s,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_shell_loop_s_result() {
        let mut s: u64 = 0;
        for i in 0..1000 {
            s = (s * 31 + i) % 1_000_003;
        }
        assert_eq!(expected("shell-loop"), format!("{s}\n"));
    }

    #[test]
    fn the_sorted_lines_digest() {
        // `seq 10000 | rev | sort` in the C locale: byte order.
        let mut lines: Vec<String> = (1..=10000)
            .map(|n: u32| n.to_string().chars().rev().collect())
            .collect();
        lines.sort();
        let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
        let sum = wasmshim_image_pack::sha256_hex(text.as_bytes());
        assert_eq!(expected("sort"), format!("{sum}  -\n"));
    }

    #[test]
    fn the_sha256sum_expectation_comes_from_the_image() {
        let mut t = TarWriter::new();
        let file = Member::File {
            mode: 0o755,
            data: b"abc".to_vec(),
        };
        t.add("bin/toybox", &file).unwrap();
        let image = t.finish();
        let e = Expect::Sha256Sum {
            path: "/bin/toybox",
            times: 2,
        };
        // SHA-256("abc"), FIPS 180-2 appendix B.1.
        let line =
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  /bin/toybox\n";
        assert_eq!(e.stdout(&image).unwrap(), line.repeat(2));
        let missing = Expect::Sha256Sum {
            path: "/bin/nope",
            times: 1,
        };
        assert!(missing.stdout(&image).is_err());
    }
}
