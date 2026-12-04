//! What `wasmshim-run` and the node print on stderr at the end of a run.
//!
//! ```text
//! [linux] stats: retired=N elapsed=Nns mips=F blob-reads=N blob-bytes=N      (node, --stats)
//! [linux] engine: translated=N interpreted=N calls=N steps=N blocks=N        (node, --stats, two-tier engine only)
//! [linux] waits: ... and [linux] waits by time asked: ...                   (node, --stats: the node's waits)
//! [linux] dispatch: ...                                                    (node, --stats, two-tier engine only)
//! wasmshim-run: load=Fs (cache hit|compiled|compiled, no cache) instantiate=Fs run=Fs virtual=Nns exit=N|trap
//! ```
//!
//! Everything else on stderr is the guest's.

use anyhow::{Context as _, Result, anyhow, bail};

/// How `wasmshim-run` got the compiled node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Load {
    /// Loaded from the compile cache.
    CacheHit,
    /// Compiled, and written to the cache.
    Compiled,
    /// Compiled with the cache off (`--no-cache`).
    CompiledNoCache,
}

impl Load {
    pub fn as_str(self) -> &'static str {
        match self {
            Load::CacheHit => "cache hit",
            Load::Compiled => "compiled",
            Load::CompiledNoCache => "compiled, no cache",
        }
    }
}

/// `wasmshim-run`'s timing line.
#[derive(Clone, Debug, PartialEq)]
pub struct Timing {
    /// Seconds to read and compile (or deserialize) the node.
    pub load: f64,
    pub how: Load,
    /// Seconds to instantiate it.
    pub instantiate: f64,
    /// Seconds from instantiation to exit.
    pub run: f64,
    /// Virtual nanoseconds at exit.
    pub virtual_ns: u64,
    /// The guest's exit status; `None` for a trap.
    pub exit: Option<u8>,
}

/// The node's `--stats` lines.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Instructions retired by every guest thread.
    pub retired: u64,
    /// Instructions retired inside translated code and in the interpreter; `None` for a node
    /// that does not run the two-tier engine (it prints no `engine:` line).
    pub engine: Option<(u64, u64)>,
}

/// The value of `key=` among the space-separated fields of `s`.
fn field<'a>(s: &'a str, key: &str) -> Result<&'a str> {
    s.split_ascii_whitespace()
        .find_map(|tok| tok.strip_prefix(key)?.strip_prefix('='))
        .ok_or_else(|| anyhow!("no {key}= in {s:?}"))
}

fn number<T: std::str::FromStr>(s: &str, key: &str, unit: &str) -> Result<T>
where
    T::Err: std::error::Error + Send + Sync + 'static,
{
    let v = field(s, key)?;
    v.strip_suffix(unit)
        .ok_or_else(|| anyhow!("{key}={v}: expected a value in {unit:?}"))?
        .parse()
        .with_context(|| format!("{key}={v}"))
}

/// Parses the timing line (without its `wasmshim-run: ` prefix).
pub fn timing(line: &str) -> Result<Timing> {
    let how = line
        .split_once('(')
        .and_then(|(_, rest)| rest.split_once(')'))
        .map(|(how, _)| how)
        .ok_or_else(|| anyhow!("no (cache hit|compiled) in {line:?}"))?;
    let how = match how {
        "cache hit" => Load::CacheHit,
        "compiled" => Load::Compiled,
        "compiled, no cache" => Load::CompiledNoCache,
        other => bail!("unknown load kind {other:?} in {line:?}"),
    };
    let exit = match field(line, "exit")? {
        "trap" => None,
        n => Some(n.parse().with_context(|| format!("exit={n}"))?),
    };
    Ok(Timing {
        load: number(line, "load", "s")?,
        how,
        instantiate: number(line, "instantiate", "s")?,
        run: number(line, "run", "s")?,
        virtual_ns: number(line, "virtual", "ns")?,
        exit,
    })
}

/// What one run left on stderr: the timing line, the stats, and the guest's own lines.
#[derive(Clone, Debug, PartialEq)]
pub struct Stderr {
    pub timing: Timing,
    pub stats: Stats,
    /// The guest's stderr: every other line, in order.
    pub guest: String,
}

/// Lines of the node that carry nothing the bench reads: the run-time tier's report, and what
/// `--stats` adds on the node's waits and the dispatcher's counters (host-clock figures and
/// counters that differ between variants by design).
const OTHER_NODE_LINES: [&str; 3] = ["[linux] jit: ", "[linux] waits", "[linux] dispatch: "];

/// Splits a run's stderr into the lines `wasmshim-run` and `--stats` print and the guest's.
/// The last line of each kind counts (a guest could print one that looks like it earlier).
pub fn stderr(text: &str) -> Result<Stderr> {
    let mut time = None;
    let mut retired = None;
    let mut engine = None;
    let mut guest = String::new();
    for line in text.split_inclusive('\n') {
        let bare = line.trim_end_matches(['\r', '\n']);
        if let Some(rest) = bare
            .strip_prefix("wasmshim-run: ")
            .filter(|r| r.starts_with("load="))
        {
            time = Some(timing(rest).context("wasmshim-run's timing line")?);
        } else if let Some(rest) = bare.strip_prefix("[linux] stats: ") {
            retired = Some(number(rest, "retired", "")?);
        } else if let Some(rest) = bare.strip_prefix("[linux] engine: ") {
            engine = Some((
                number(rest, "translated", "")?,
                number(rest, "interpreted", "")?,
            ));
        } else if !OTHER_NODE_LINES.iter().any(|p| bare.starts_with(p)) {
            guest.push_str(line);
        }
    }
    Ok(Stderr {
        timing: time.ok_or_else(|| anyhow!("no `wasmshim-run: load=...` timing line"))?,
        stats: Stats {
            retired: retired
                .ok_or_else(|| anyhow!("no `[linux] stats:` line (the node runs with --stats)"))?,
            engine,
        },
        guest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_timing_line_parses_every_load_kind() {
        let t = timing(
            "load=0.012345s (cache hit) instantiate=0.000100s run=1.500000s virtual=1234ns exit=0",
        )
        .unwrap();
        assert_eq!(
            t,
            Timing {
                load: 0.012345,
                how: Load::CacheHit,
                instantiate: 0.0001,
                run: 1.5,
                virtual_ns: 1234,
                exit: Some(0),
            }
        );
        let t = timing("load=2.5s (compiled) instantiate=0s run=0s virtual=0ns exit=3").unwrap();
        assert_eq!((t.how, t.exit), (Load::Compiled, Some(3)));
        let t =
            timing("load=2.5s (compiled, no cache) instantiate=0s run=0s virtual=0ns exit=trap")
                .unwrap();
        assert_eq!((t.how, t.exit), (Load::CompiledNoCache, None));
    }

    #[test]
    fn a_malformed_timing_line_is_an_error() {
        // No load kind, an unknown one, a missing field, a bad unit, a bad number.
        for bad in [
            "load=1s instantiate=0s run=0s virtual=0ns exit=0",
            "load=1s (warm) instantiate=0s run=0s virtual=0ns exit=0",
            "load=1s (compiled) instantiate=0s run=0s exit=0",
            "load=1s (compiled) instantiate=0s run=0s virtual=7 exit=0",
            "load=1s (compiled) instantiate=0s run=xs virtual=0ns exit=0",
            "load=1s (compiled) instantiate=0s run=0s virtual=0ns exit=300",
        ] {
            assert!(timing(bad).is_err(), "{bad}");
        }
    }

    const TIMING: &str =
        "wasmshim-run: load=0.5s (cache hit) instantiate=0.01s run=2s virtual=99ns exit=0\n";

    #[test]
    fn stderr_separates_the_runner_s_lines_from_the_guest_s() {
        let text = format!(
            "guest says\n[linux] stats: retired=42 elapsed=99ns mips=424.2 blob-reads=1 \
             blob-bytes=2\n[linux] engine: translated=40 interpreted=2 calls=1 steps=0 \
             blocks=3\n[linux] jit: hot=0\n[linux] waits: yield=1/0ms deadline=0/0ms \
             input=0/0ms\n[linux] waits by time asked: <=1ms 0: 0/0ms\n[linux] dispatch: \
             budget-exits=0 fills=0\nand more\r\n{TIMING}"
        );
        let s = stderr(&text).unwrap();
        assert_eq!(s.stats.retired, 42);
        assert_eq!(s.stats.engine, Some((40, 2)));
        assert_eq!(s.timing.virtual_ns, 99);
        assert_eq!(s.guest, "guest says\nand more\r\n");
    }

    #[test]
    fn the_interpreter_prints_no_engine_line() {
        let text = format!("[linux] stats: retired=7 elapsed=7ns mips=1000.0\n{TIMING}");
        let s = stderr(&text).unwrap();
        assert_eq!(
            s.stats,
            Stats {
                retired: 7,
                engine: None
            }
        );
        assert_eq!(s.guest, "");
    }

    #[test]
    fn missing_lines_are_errors() {
        assert!(
            stderr("[linux] stats: retired=7\n").is_err(),
            "no timing line"
        );
        assert!(stderr(TIMING).is_err(), "no stats line");
    }
}
