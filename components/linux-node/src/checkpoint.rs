//! What a saved machine is bound to (`--checkpoint-out`, `--restore`): the node writes into a
//! checkpoint's `meta` the machine it was made for, and a restore is refused, in words naming
//! each difference, when this run would make another.
//!
//! The machine is what shapes it beyond the image's own files and the program: the
//! personality's features, the image, and the options that make the machine (its memory, its
//! disk held in memory, its clock's rate and quantum, the devices attached at boot, what
//! `uname`, `/proc/cmdline`, `/proc/bootconfig` and netlink report). What the run then did
//! (the program, its input) is the checkpoint's own. Three keys are the saved run's state, not
//! its machine: [`AT`], [`RANDOM_BLOCKS`] and [`RANDOM_LEFT`].

use std::collections::BTreeMap;
use std::fmt::Write as _;

use wasmshim_cbor::Value;

use crate::Options;

/// The node's layout of a checkpoint's `meta`, its keys and what each says. Bound as the rest.
pub const META_FORMAT: u64 = 1;

/// The node's clock at the save, in nanoseconds: a restored node's clock goes on from it.
pub const AT: &str = "at";
/// The blocks of randomness the saved run drew from its host (one `get-random-bytes` call of the
/// same size each): a restored node makes as many calls first, so the host's stream goes on from
/// where the saved run's stood.
pub const RANDOM_BLOCKS: &str = "random-blocks";
/// The bytes of the last block the saved run had not yet handed the guest: a restored guest gets
/// them first. Machines restored from one checkpoint get the same ones, as they share the rest
/// of the saved machine's state.
pub const RANDOM_LEFT: &str = "random-left";

/// The saved run's state in a checkpoint's `meta` ([`state`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Saved {
    /// [`AT`].
    pub at: u64,
    /// [`RANDOM_BLOCKS`].
    pub random_blocks: u64,
    /// [`RANDOM_LEFT`].
    pub random_left: Vec<u8>,
}

/// The machine `opts` makes, over an image of `image_size` bytes, as `meta`.
pub fn machine(opts: &Options, image_size: u64) -> BTreeMap<String, Value> {
    let c = &opts.config;
    let text = |s: &str| Value::Text(s.to_owned());
    let mut m = BTreeMap::new();
    let mut put = |k: &str, v: Value| {
        m.insert(k.to_owned(), v);
    };
    put("meta-format", Value::Uint(META_FORMAT));
    put("features", text(&wasmshim_linux::features().join(",")));
    put("image", text(opts.image_id.as_deref().unwrap_or("")));
    put("image-size", Value::Uint(image_size));
    put("memory", Value::Uint(c.memory));
    let disk: Vec<String> = c
        .disk
        .iter()
        .map(|p| format!("{}={}", p.name, p.size))
        .collect();
    put("disk", text(&disk.join(",")));
    put("ps-per-insn", Value::Uint(c.ps_per_insn));
    put("quantum", Value::Uint(c.quantum));
    let drm = opts.drm.map(|(w, h, hz)| format!("{w}x{h}@{hz}"));
    put("drm", text(drm.as_deref().unwrap_or("")));
    let touch = opts.touch.map(|(w, h)| format!("{w}x{h}"));
    put("touch", text(touch.as_deref().unwrap_or("")));
    put("keys", Value::Bool(opts.keys));
    put("hostname", text(&c.hostname));
    put("kernel-release", text(&c.kernel_release));
    put("kernel-version", text(&c.kernel_version));
    put("kernel-builder", text(&c.kernel_builder));
    put("cmdline", text(&c.cmdline));
    let mut boot = String::new();
    for (key, values) in &c.bootconfig {
        for v in values {
            let _ = writeln!(boot, "{key}={v}");
        }
    }
    put("bootconfig", text(&boot));
    let mut ifaces = String::new();
    for i in &c.interfaces {
        let mac: Vec<String> = i.mac.iter().map(|b| format!("{b:02x}")).collect();
        let _ = write!(ifaces, "{},mac={},mtu={}", i.name, mac.join(":"), i.mtu);
        for (addr, prefix) in &i.addrs {
            let _ = write!(ifaces, ",addr={addr}/{prefix}");
        }
        ifaces.push('\n');
    }
    put("iface", text(&ifaces));
    put("host-loopback", Value::Bool(c.host_loopback));
    m
}

/// A value as the refusal shows it.
fn show(v: Option<&Value>) -> String {
    match v {
        None => "none".into(),
        Some(Value::Text(s)) if s.is_empty() => "none".into(),
        Some(Value::Text(s)) => format!("{s:?}"),
        Some(Value::Uint(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(v) => format!("{v:?}"),
    }
}

/// Whether a checkpoint whose `meta` is `saved` was made for the machine `ours` describes:
/// `Err` names every difference, the snapshot's value and this run's.
pub fn check(
    saved: &BTreeMap<String, Value>,
    ours: &BTreeMap<String, Value>,
) -> Result<(), String> {
    let mut keys: Vec<&String> = saved.keys().chain(ours.keys()).collect();
    keys.sort();
    keys.dedup();
    let differ: Vec<String> = keys
        .into_iter()
        .filter(|k| ![AT, RANDOM_BLOCKS, RANDOM_LEFT].contains(&k.as_str()))
        .filter(|k| saved.get(*k) != ours.get(*k))
        .map(|k| {
            format!(
                "{k} (the snapshot's {}, this run's {})",
                show(saved.get(k)),
                show(ours.get(k))
            )
        })
        .collect();
    if differ.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "the snapshot was made for another machine: {}",
            differ.join("; ")
        ))
    }
}

/// The saved run's state in `meta`: its clock and where its randomness stood ([`AT`],
/// [`RANDOM_BLOCKS`], [`RANDOM_LEFT`]).
pub fn state(saved: &BTreeMap<String, Value>) -> Result<Saved, String> {
    let get = |k: &str| match saved.get(k) {
        Some(Value::Uint(n)) => Ok(*n),
        _ => Err(format!("the snapshot does not say its {k}")),
    };
    let random_left = match saved.get(RANDOM_LEFT) {
        Some(Value::Bytes(b)) => b.clone(),
        _ => return Err(format!("the snapshot does not say its {RANDOM_LEFT}")),
    };
    Ok(Saved {
        at: get(AT)?,
        random_blocks: get(RANDOM_BLOCKS)?,
        random_left,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_args;

    fn meta(args: &[&str]) -> BTreeMap<String, Value> {
        let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        machine(&parse_args(&args).unwrap(), 1 << 30)
    }

    /// The same options make the same machine, whatever the program and the saved run's state.
    #[test]
    fn the_same_machine_is_accepted() {
        let mut saved = meta(&["--memory", "2G", "--image-id", "sha256:ab", "/init"]);
        saved.insert(AT.into(), Value::Uint(7));
        saved.insert(RANDOM_BLOCKS.into(), Value::Uint(3));
        saved.insert(RANDOM_LEFT.into(), Value::Bytes(vec![9; 5]));
        let ours = meta(&["--memory", "2G", "--image-id", "sha256:ab", "/bin/sh"]);
        assert_eq!(check(&saved, &ours), Ok(()));
        let s = state(&saved).unwrap();
        assert_eq!((s.at, s.random_blocks, s.random_left), (7, 3, vec![9; 5]));
        assert!(state(&ours).is_err());
    }

    /// Each option that shapes the machine is bound: another value is refused, naming it with
    /// both values, and every difference is named.
    #[test]
    fn another_machine_is_refused_naming_each_difference() {
        // Options before the program; a later one of the same name wins.
        let base = ["--image-id", "sha256:ab", "--ns-per-insn", "1", "/init"];
        let saved = meta(&base);
        let cases: [(&[&str], &str); 8] = [
            (&["--memory", "5G"], "memory (the snapshot's"),
            (
                &["--disk", "a=1M"],
                "disk (the snapshot's none, this run's \"a=1048576\")",
            ),
            (
                &["--ns-per-insn", "0.5"],
                "ps-per-insn (the snapshot's 1000, this run's 500)",
            ),
            (&["--quantum", "7"], "quantum"),
            (
                &["--image-id", "sha256:cd"],
                "image (the snapshot's \"sha256:ab\", this run's \"sha256:cd\")",
            ),
            (&["--hostname", "other"], "hostname"),
            (&["--cmdline", "quiet"], "cmdline"),
            (&["--bootconfig", "a.b=c"], "bootconfig"),
        ];
        for (extra, named) in cases {
            let mut args: Vec<&str> = base[..4].to_vec();
            args.extend(extra);
            args.push("/init");
            let e = check(&saved, &meta(&args))
                .err()
                .unwrap_or_else(|| panic!("{extra:?} refused"));
            assert!(e.contains(named), "{extra:?}: {e}");
            assert!(
                e.starts_with("the snapshot was made for another machine: "),
                "{e}"
            );
        }
        let e = check(
            &saved,
            &meta(&["--memory", "5G", "--hostname", "x", "/init"]),
        )
        .unwrap_err();
        assert!(
            e.contains("memory") && e.contains("hostname") && e.contains("image"),
            "{e}"
        );
    }

    /// A snapshot that lacks a key, or has one this node does not write, is another machine.
    #[test]
    fn a_key_missing_or_unknown_is_refused() {
        let ours = meta(&["/init"]);
        let mut saved = ours.clone();
        saved.remove("memory");
        assert!(
            check(&saved, &ours)
                .unwrap_err()
                .contains("memory (the snapshot's none")
        );
        let mut saved = ours.clone();
        saved.insert("gpu".into(), Value::Bool(true));
        assert!(
            check(&saved, &ours)
                .unwrap_err()
                .contains("gpu (the snapshot's true, this run's none)")
        );
    }
}
