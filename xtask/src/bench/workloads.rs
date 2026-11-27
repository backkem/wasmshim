//! The fixed workload sets: programs of the toybox image (`images/toybox.toml`, the default set)
//! and of a Debian image with glibc and OpenSSL (`images/debian-openssl.toml`, `--set openssl`).
//!
//! Each workload is deterministic by construction (no host randomness, no clock, no input:
//! `wasmshim-run`'s random streams are seeded and its clocks virtual) and sized to run for
//! roughly 0.5 to 6 seconds interpreted on a current desktop, so that medians mean something
//! and a full bench stays a few minutes. Each also checks its own output against what the host
//! computes or what the script fixes, so a run that agrees across engines but is wrong
//! everywhere still fails. What depends on the guest's random stream (keys, ciphertext) goes
//! to standard error: compared across engines like everything else, but not pinned here.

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

/// The image of the OpenSSL set.
pub const OPENSSL_RECIPE: &str = "debian-openssl";

/// dash, the image's `/bin/sh` (toybox's shell keeps a pipeline stage's `2>&1` while it forks
/// the next stage, so `x 2>&1 | y` never ends there).
const DASH: &str = "/bin/sh";

/// A self-signed P-256 key and certificate in `/tmp` (`k.pem`, `c.pem`), made from the guest's
/// seeded random stream: test material, made again by every run and never kept.
macro_rules! test_key {
    () => {
        "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
         -keyout k.pem -out c.pem -subj /CN=test-only -days 1 2>/dev/null\n"
    };
}

/// The OpenSSL set: OpenSSL 3.5 and xz on glibc, dynamically linked, as a distribution ships
/// them. The expected outputs are digests of buffers of zeros or of `seq` output, which the
/// host computes (`tests::the_openssl_set_s_digests`).
pub const OPENSSL: &[Workload] = &[
    Workload {
        name: "start",
        what: "openssl info -cpusettings: loading glibc, libssl and libcrypto, and which code \
               OpenSSL picked for this CPU",
        argv: &["/usr/bin/openssl", "info", "-cpusettings"],
        // The `OPENSSL_armcap` bits: 0x7d is NEON, AES, SHA-1, SHA-256, PMULL and SHA-512, all
        // that `AT_HWCAP` advertises of what OpenSSL reads.
        expect: Expect::Stdout("OPENSSL_armcap=0x7d\n"),
        min_translated: 0.97,
    },
    Workload {
        name: "sha512",
        what: "openssl dgst -sha512 of 8 MiB",
        argv: &[
            DASH,
            "-c",
            "toybox truncate -s 8M /tmp/buf && openssl dgst -sha512 -r /tmp/buf",
        ],
        expect: Expect::Stdout(
            "cf76cca4e0f874d508f7e40fb84abc5789ca5f96c1e54e064f3be302766a59fc\
             15a2efb7ffcc9692d13b906b2fe5a0215520d5e232ac69c754f2addb069580de *\
             /tmp/buf\n",
        ),
        min_translated: 0.97,
    },
    Workload {
        name: "sha256",
        what: "openssl dgst -sha256 of 4 MiB",
        argv: &[
            DASH,
            "-c",
            "toybox truncate -s 4M /tmp/buf && openssl dgst -sha256 -r /tmp/buf",
        ],
        expect: Expect::Stdout(
            "bb9f8df61474d25e71fa00722318cd387396ca1736605e1248821cc0de3d3af8 */tmp/buf\n",
        ),
        min_translated: 0.97,
    },
    Workload {
        name: "aes-gcm",
        what: "openssl cms: 512 KiB encrypted with AES-256-GCM to an EC key, and decrypted",
        argv: &[
            DASH,
            "-c",
            concat!(
                "set -e; cd /tmp\n",
                test_key!(),
                "toybox truncate -s 512K buf\n",
                "openssl cms -encrypt -aes-256-gcm -recip c.pem -binary -in buf -outform DER \
                 -out enc\n",
                "toybox sha256sum enc >&2\n",
                "openssl cms -decrypt -inform DER -in enc -recip c.pem -inkey k.pem -binary \
                 | toybox sha256sum\n",
            ),
        ],
        expect: Expect::Stdout(
            "07854d2fef297a06ba81685e660c332de36d5d18d546927d30daad6d7fda1541  -\n",
        ),
        min_translated: 0.97,
    },
    Workload {
        name: "tls",
        what: "a TLS 1.3 handshake and a 512 KiB transfer over loopback (openssl s_server and \
               s_client)",
        argv: &[
            DASH,
            "-c",
            concat!(
                "set -e; cd /tmp\n",
                test_key!(),
                "toybox truncate -s 512K data\n",
                "openssl s_server -accept 127.0.0.1:4433 -key k.pem -cert c.pem -WWW \
                 -naccept 1 -quiet -ciphersuites TLS_AES_256_GCM_SHA384 &\n",
                "toybox sleep 1\n",
                "printf 'GET /data HTTP/1.0\\r\\n\\r\\n' | openssl s_client -connect \
                 127.0.0.1:4433 -quiet -ign_eof -ciphersuites TLS_AES_256_GCM_SHA384 \
                 2>/dev/null > got\n",
                "wait\n",
                "toybox head -n 1 got\n",
                "toybox tail -c 524288 got | toybox sha256sum\n",
            ),
        ],
        expect: Expect::Stdout(
            "HTTP/1.0 200 ok\r\n\
             07854d2fef297a06ba81685e660c332de36d5d18d546927d30daad6d7fda1541  -\n",
        ),
        min_translated: 0.96,
    },
    Workload {
        name: "xz-threads",
        what: "xz -T4: 48 KiB compressed in 16 KiB blocks on four threads, and decompressed",
        argv: &[
            DASH,
            "-c",
            "set -e; cd /tmp\n\
             toybox seq 10000 > in\n\
             xz -T4 --block-size=16384 -c in > in.xz\n\
             toybox sha256sum in.xz >&2\n\
             xz -dc in.xz | toybox sha256sum\n",
        ],
        expect: Expect::Stdout(
            "8060aa0ac20a3e5db2b67325c98a0122f2d09a612574458225dcb9a086f87cc3  -\n",
        ),
        min_translated: 0.97,
    },
];

/// How a set's ahead-of-time node is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Translated {
    /// Every code page of the image's programs (`cargo xtask aot <recipe>`).
    Sweep,
    /// The hot code of a profile of the set's own runs (`profile::node`, into
    /// `target/aot/<dir>/`): most of a large image's library code is code these runs never
    /// reach (sweeping this image would translate 3200 pages into 250 MiB of Wasm).
    Profile(&'static str),
}

/// A workload set: an image and the programs run on it.
#[derive(Debug)]
pub struct Set {
    pub name: &'static str,
    pub recipe: &'static str,
    pub workloads: &'static [Workload],
    pub translated: Translated,
}

/// The sets; the first is the default.
pub const SETS: &[Set] = &[
    Set {
        name: "toybox",
        recipe: RECIPE,
        workloads: WORKLOADS,
        translated: Translated::Sweep,
    },
    Set {
        name: "openssl",
        recipe: OPENSSL_RECIPE,
        workloads: OPENSSL,
        translated: Translated::Profile("bench-openssl"),
    },
];

/// The set called `name`.
pub fn set(name: &str) -> Result<&'static Set> {
    SETS.iter().find(|s| s.name == name).ok_or_else(|| {
        let known: Vec<_> = SETS.iter().map(|s| s.name).collect();
        anyhow!("unknown workload set {name} (known: {})", known.join(", "))
    })
}

impl Set {
    /// The cheapest workload, which also primes the compile cache.
    pub fn start(&self) -> &'static Workload {
        &self.workloads[0]
    }

    /// The workloads named in `names` (all of them when empty), in the set's order.
    pub fn select(&self, names: &[String]) -> Result<Vec<&'static Workload>> {
        select_from(self.workloads, names)
    }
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

fn select_from(set: &'static [Workload], names: &[String]) -> Result<Vec<&'static Workload>> {
    if let Some(unknown) = names
        .iter()
        .find(|n| !set.iter().any(|w| w.name == n.as_str()))
    {
        let known: Vec<_> = set.iter().map(|w| w.name).collect();
        return Err(anyhow!(
            "unknown workload {unknown} (known: {})",
            known.join(", ")
        ));
    }
    Ok(set
        .iter()
        .filter(|w| names.is_empty() || names.iter().any(|n| n == w.name))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasmshim_image_pack::tar::TarWriter;

    fn select(names: &[String]) -> Result<Vec<&'static Workload>> {
        SETS[0].select(names)
    }

    fn start() -> &'static Workload {
        SETS[0].start()
    }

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

    fn openssl_expected(name: &str) -> &'static str {
        match set("openssl").unwrap().select(&[name.into()]).unwrap()[0].expect {
            Expect::Stdout(s) => s,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_openssl_set_s_digests() {
        use sha2::Digest as _;
        let zeros = |n: usize| vec![0u8; n];
        let sha256 = |b: &[u8]| wasmshim_image_pack::sha256_hex(b);
        let sha512: String = sha2::Sha512::digest(zeros(8 << 20))
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            openssl_expected("sha512"),
            format!(
                "{sha512} */tmp/buf
"
            )
        );
        assert_eq!(
            openssl_expected("sha256"),
            format!(
                "{} */tmp/buf
",
                sha256(&zeros(4 << 20))
            )
        );
        let half_mib = format!(
            "{}  -
",
            sha256(&zeros(512 << 10))
        );
        assert_eq!(openssl_expected("aes-gcm"), half_mib);
        assert_eq!(
            openssl_expected("tls"),
            format!("HTTP/1.0 200 ok\r\n{half_mib}")
        );
        let seq: String = (1..=10000)
            .map(|n| {
                format!(
                    "{n}
"
                )
            })
            .collect();
        assert_eq!(
            openssl_expected("xz-threads"),
            format!(
                "{}  -
",
                sha256(seq.as_bytes())
            )
        );
    }

    #[test]
    fn sets_are_found_by_name_and_names_are_unique_in_each() {
        assert_eq!(SETS[0].name, "toybox");
        assert_eq!(set("openssl").unwrap().recipe, "debian-openssl");
        let e = set("nope").unwrap_err().to_string();
        assert_eq!(e, "unknown workload set nope (known: toybox, openssl)");
        for s in SETS {
            let mut names: Vec<_> = s.workloads.iter().map(|w| w.name).collect();
            names.sort();
            names.dedup();
            assert_eq!(names.len(), s.workloads.len(), "{}", s.name);
            assert_eq!(s.start().name, "start", "{}", s.name);
        }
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
