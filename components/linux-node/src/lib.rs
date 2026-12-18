//! `wasmshim-linux-node`: the Linux personality with the A64 interpreter, as a WASI 0.3 command.
//!
//! The pure parts (option parsing, the chunk cache in front of `linux:host/blob`, the
//! interpreter frontend) live here and are unit-tested in wasmtime; the WASI glue is in
//! `component.rs`.

#![deny(unsafe_code)]

pub mod checkpoint;
#[cfg(not(test))]
mod component;
pub mod dns;
#[cfg(not(test))]
mod fdtrace;
#[cfg(all(not(test), feature = "jit"))]
mod jit;
#[cfg(all(not(test), feature = "engine-link"))]
pub mod link;
#[cfg(all(not(test), feature = "net"))]
pub mod net;

#[cfg(not(test))]
pub use component::{
    Loop, NodeExt, Plain, Restorer, SHIFT, Stdio, blob_read, blob_size, device_now, run,
    run_program,
};

use std::collections::BTreeMap;

use wasmshim_linux::{Blob, BlobError, Config, Frontend};

/// The run-time tier's default caps (`--jit-max-records`, `--jit-max-funcs`): the engine's.
pub const DEFAULT_JIT_MAX_RECORDS: u32 = 1 << 16;
pub const DEFAULT_JIT_MAX_FUNCS: u32 = 1 << 20;

/// Default guest environment.
pub const DEFAULT_ENV: &[&str] = &[
    "PATH=/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin",
    "HOME=/root",
    "TERM=dumb",
    "LANG=C",
];

/// Parsed command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    pub config: ConfigOpts,
    /// Name of the root filesystem blob.
    pub image: String,
    /// Print retired instructions, virtual time and MIPS to stderr at exit.
    pub stats: bool,
    /// `--trace-fds COMM`: the descriptor calls of the processes whose `comm` (or pid) is
    /// `COMM`, one line each on stderr (`fdtrace.rs`).
    pub trace_fds: Option<String>,
    /// `--report-refusals`: report-only permission checks (the personality's `refusals.rs`):
    /// a `dac:` or `selinux:` line on stderr for each distinct check Linux would refuse that
    /// the node lets through, and their counts at exit. `--report-refusals-split UID` (which
    /// turns it on too) counts those of user ids from `UID` apart.
    pub report_refusals: Option<Option<u32>>,
    /// `--stats-every MS` (measuring): also a `tick` line on stderr at most every `MS`
    /// milliseconds of the host's monotonic clock while the guest runs: the clock, the retired
    /// instructions and the engine's split so far. Idle stretches print nothing. Each second also
    /// the threads (with where each one's pc is), memory, syscalls and, on the two-tier engine,
    /// the instructions interpreted since by mapping (`docs/design/node.md`).
    pub stats_every: Option<u64>,
    /// The execution engine (`--engine`).
    pub engine: EngineChoice,
    /// `--jit-threshold N`: a block trigger besides the policy's, the interpreted executions
    /// of a block before the run-time tier translates its page; `0` turns the tier off. None
    /// by default (the default policy triggers on a page's interpreted instructions). Only a
    /// build with the `jit` feature has the tier; others ignore it.
    pub jit_threshold: Option<u32>,
    /// `--jit-max-records N`, `--jit-max-funcs N`: the run-time tier keeps at most this many
    /// live records in the node's memory (page states and cached translations) and live
    /// functions in its host's table; past them it evicts idle translations, and while every
    /// one is in use, new code runs interpreted.
    pub jit_max_records: u32,
    pub jit_max_funcs: u32,
    /// `--jit-policy KEY=N,...`: the rest of the run-time tier's policy (experiments; see
    /// [`parse_policy`]). Its threshold and caps come from the options above.
    pub jit_policy: wasmshim_aarch64_engine::jit::Policy,
    /// `--jit-log`: at exit, one `jit-page` diagnostic line per page the tier compiled (its
    /// bytes in hex, then its entries), the input to time the translator with. Only a build with
    /// the `jit-model` feature accepts it.
    pub jit_log: bool,
    /// `--profile-out PATH`: when the guest exits, write a profile there (a WASI path), as a
    /// profile file (`wasmshim_aarch64_engine::profile::format`): with `--engine profile`, the
    /// blocks the run showed hot; with the two-tier engine, the code pages it still ran in the
    /// interpreter, whole (`wasmshim_aarch64_engine::dispatch::interpreted_profile`). Only a
    /// build with the `profile-out` feature accepts it.
    pub profile_out: Option<String>,
    /// `--drm WxH[@HZ]`: a DRM/KMS display of that mode is attached at boot (`/dev/dri/card0`;
    /// 60 Hz unless given). The node takes its frames and keeps its latest picture. Only a build
    /// with the `drm` feature accepts it.
    pub drm: Option<(u32, u32, u32)>,
    /// `--touch WxH`: a multi-touch screen of that many pixels is attached at boot (the first
    /// `/dev/input/event<n>`). Only a build with the `evdev` feature accepts it.
    pub touch: Option<(u32, u32)>,
    /// `--keys`: buttons are attached at boot (after the touch screen): power and the volume keys.
    /// Only a build with the `evdev` feature accepts it.
    pub keys: bool,
    /// `--input SCRIPT`: taps, swipes and keys for those devices at virtual times
    /// (`wasmshim_linux_evdev::script`), commands between `;` or on lines of their own.
    pub input: Option<String>,
    /// `--type MS=TEXT` (repeated): `TEXT` and Enter typed at the machine's standard input at `MS`
    /// milliseconds of virtual time ([`parse_typed`]); after `--restore`, since the restore.
    pub typed: Vec<Typed>,
    /// `--display-out PATH`: with `--drm`, the display's latest picture is written there (a WASI
    /// path, in a directory the host preopened) as a binary PPM whenever it changes.
    pub display_out: Option<String>,
    /// `--checkpoint-at MS`: once the node's clock reads `MS` milliseconds, the machine is
    /// checked for a checkpoint: what keeps it from one (one `checkpoint:` line on standard error
    /// each), then the checkpoint itself, its size and how long it took; saved with
    /// `--checkpoint-out`.
    pub checkpoint_at: Option<u64>,
    /// `--checkpoint-when PATH`: the same, at the first look after the embedder made file `PATH`
    /// (a WASI path, in a directory the host preopened; looked for every 100 ms of the node's
    /// clock). The instant is the embedder's: a run is replayed up to it, not past it.
    pub checkpoint_when: Option<String>,
    /// `--checkpoint-on TEXT`: the same, at the end of the run slice in which the guest wrote `TEXT`
    /// to its standard output (the first time it does): an instant of the guest's, so a run with
    /// input at virtual times (`--type`) saves the same machine at any host speed.
    pub checkpoint_on: Option<String>,
    /// `--checkpoint-out PATH`: the checkpoint is saved there (a WASI path, in a directory the
    /// host preopened), with what it was made for ([`checkpoint`]). Only a build with the
    /// `checkpoint` feature accepts it.
    pub checkpoint_out: Option<String>,
    /// `--checkpoint-stop`: the run ends, with status 0, once the checkpoint is saved.
    pub checkpoint_stop: bool,
    /// `--restore PATH`: the machine is the one saved there, not a boot: the program is not
    /// started (and may be left out), and the run goes on from the instant of the save. Refused,
    /// in words, if the checkpoint was made for another machine ([`checkpoint::check`]). Only a
    /// build with the `checkpoint` feature accepts it.
    pub restore: Option<String>,
    /// `--image-id TEXT`: what the embedder names the image by (`sha256:<hex>`, say): a
    /// checkpoint is bound to it.
    pub image_id: Option<String>,
    /// `--disk-load NAME=PATH` (repeatable): partition `NAME` of the disk holds the bytes of
    /// file `PATH` (a WASI path, in a directory the host preopened) from the start, booted or
    /// restored, zeros after them (`Kernel::load_partition`). Only a build with the
    /// `checkpoint` feature accepts it.
    pub disk_load: Vec<(String, String)>,
    /// `--console`: stdio is a terminal of this size (columns, rows).
    pub console: Option<(u16, u16)>,
    /// `--console-hints`: the console signals a waiting reader in band.
    pub console_hints: bool,
    /// `--console-loglevel N`: the kernel log's records below level `N` go to standard error
    /// (Linux's `loglevel=`); 0, none, by default. A restored machine keeps the level it was
    /// saved with (the guest may have set it, `syslog(2)`) unless this is given.
    pub console_loglevel: Option<u32>,
    /// `--console-rate BYTES`: the console's line speed, in bytes a second of the node's clock
    /// ([`ConsoleLine`]); a writer blocks while [`CONSOLE_QUEUE`] bytes wait. None by default:
    /// the console takes every write at once.
    pub console_rate: Option<u64>,
    /// `--dns-stub ADDR`: the DNS stub ([`dns`]) answers the guest's UDP queries to this address
    /// (a bare IP address means port 53) from the embedder's name lookup. Only a build with the
    /// `net` feature accepts it.
    pub dns_stub: Option<std::net::SocketAddr>,
    pub env: Vec<String>,
    /// The guest program and its arguments (`argv[0]` is the path to execute).
    pub argv: Vec<String>,
}

/// The [`Config`] fields settable from the command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigOpts {
    pub trace: bool,
    pub hostname: String,
    /// `--ns-per-insn N`, in picoseconds.
    pub ps_per_insn: u64,
    pub quantum: u64,
    pub host_loopback: bool,
    /// `--iface`: interfaces besides `lo` that netlink reports.
    pub interfaces: Vec<wasmshim_linux::NetInterface>,
    /// `--kernel-release`, `--kernel-version`, `--kernel-builder`: what `uname` and
    /// `/proc/version` report.
    pub kernel_release: String,
    pub kernel_version: String,
    pub kernel_builder: String,
    /// `--cmdline TEXT`: `/proc/cmdline`.
    pub cmdline: String,
    /// `--bootconfig KEY=VALUE` (repeatable; a key given again gets one more value):
    /// `/proc/bootconfig`.
    pub bootconfig: Vec<(String, Vec<String>)>,
    /// `--disk NAME=SIZE[,NAME=SIZE...]` (repeatable): the disk held in memory and its named
    /// partitions.
    pub disk: Vec<wasmshim_linux::DiskPartition>,
    /// `--memory SIZE`: the machine's memory, `MemTotal`.
    pub memory: u64,
}

impl ConfigOpts {
    /// The personality configuration.
    pub fn to_config(&self) -> Config {
        Config {
            hostname: self.hostname.clone(),
            quantum: self.quantum,
            ps_per_insn: self.ps_per_insn,
            trace: self.trace,
            host_loopback: self.host_loopback,
            interfaces: self.interfaces.clone(),
            kernel_release: self.kernel_release.clone(),
            kernel_version: self.kernel_version.clone(),
            kernel_builder: self.kernel_builder.clone(),
            cmdline: self.cmdline.clone(),
            bootconfig: self.bootconfig.clone(),
            disk: self.disk.clone(),
            memory: self.memory,
            ..Config::default()
        }
    }
}

/// `--cmdline`: at most 2047 bytes (`COMMAND_LINE_SIZE`, 2048 on arm64, with its NUL), one line.
pub fn parse_cmdline(s: &str) -> Result<String, String> {
    if s.len() > 2047 {
        return Err("--cmdline: longer than 2047 bytes".into());
    }
    if s.contains(['\n', '\0']) {
        return Err("--cmdline: one line, no NUL".into());
    }
    Ok(s.to_owned())
}

/// `--bootconfig KEY=VALUE`: a key of words of letters, digits, `_` and `-` joined by dots, and a
/// value of one line that does not hold both kinds of quote (bootconfig's syntax could not say
/// it); a key given again gets one more value. At most 32 KiB in all (`XBC_DATA_MAX`).
pub fn add_bootconfig(keys: &mut Vec<(String, Vec<String>)>, s: &str) -> Result<(), String> {
    let (key, val) = s
        .split_once('=')
        .ok_or(format!("--bootconfig: expected KEY=VALUE, got {s}"))?;
    let word = |w: &str| {
        !w.is_empty()
            && w.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    };
    if !key.split('.').all(word) {
        return Err(format!("--bootconfig: {key} is not a key"));
    }
    if val.contains(['\n', '\0']) || (val.contains('"') && val.contains('\'')) {
        return Err(format!(
            "--bootconfig: the value of {key} cannot be written"
        ));
    }
    match keys.iter_mut().find(|(k, _)| k == key) {
        Some((_, values)) => values.push(val.to_owned()),
        None => keys.push((key.to_owned(), vec![val.to_owned()])),
    }
    let total: usize = keys
        .iter()
        .map(|(k, v)| k.len() + v.iter().map(|x| x.len() + 4).sum::<usize>() + 4)
        .sum();
    if total > 32 * 1024 {
        return Err("--bootconfig: more than 32 KiB".into());
    }
    Ok(())
}

/// `--dns-stub`: `ADDR` (port 53), `ADDR:PORT` or `[ADDR6]:PORT`.
pub fn parse_stub(s: &str) -> Result<std::net::SocketAddr, String> {
    let addr = match s.parse::<std::net::IpAddr>() {
        Ok(ip) => std::net::SocketAddr::new(ip, 53),
        Err(_) => s
            .parse::<std::net::SocketAddr>()
            .map_err(|_| format!("--dns-stub: expected ADDR or ADDR:PORT, got {s}"))?,
    };
    if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
        return Err(format!("--dns-stub: {s} cannot be listened at"));
    }
    Ok(addr)
}

/// The console size when `--console` names none: columns, rows.
pub const DEFAULT_CONSOLE: (u16, u16) = (80, 24);

/// `COLSxROWS` (terminal geometry order, like `80x24`).
pub fn parse_size(s: &str) -> Result<(u16, u16), String> {
    let (c, r) = s
        .split_once('x')
        .ok_or(format!("--console-size: expected COLSxROWS, got {s}"))?;
    let num = |v: &str| {
        v.parse::<u16>()
            .ok()
            .filter(|&n| n > 0)
            .ok_or(format!("--console-size: bad number {v}"))
    };
    Ok((num(c)?, num(r)?))
}

/// One `--type`: bytes typed at a virtual time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Typed {
    /// Milliseconds of virtual time since boot (since the restore after `--restore`).
    pub ms: u64,
    /// The bytes, escapes undone.
    pub bytes: Vec<u8>,
    /// Enter follows them (`\c` at the end leaves it out): a newline on the plain standard
    /// input, a carriage return on a `--console` terminal.
    pub enter: bool,
}

/// Parses `--type`'s `MS=TEXT`. `TEXT` takes the escapes `\\`, `\n`, `\r`, `\t`, `\e` (escape)
/// and `\xHH`; a `\c` at its end leaves out the Enter that otherwise follows it.
pub fn parse_typed(s: &str) -> Result<Typed, String> {
    let (ms, text) = s
        .split_once('=')
        .ok_or_else(|| format!("--type: expected MS=TEXT, got {s}"))?;
    let ms = ms
        .parse::<u64>()
        .map_err(|_| format!("--type: not a time in milliseconds: {ms}"))?;
    let (text, enter) = match text.strip_suffix("\\c") {
        Some(t) => (t, false),
        None => (text, true),
    };
    let mut bytes = Vec::new();
    let mut chars = text.bytes();
    while let Some(b) = chars.next() {
        if b != b'\\' {
            bytes.push(b);
            continue;
        }
        let e = chars.next().ok_or("--type: a `\\` at the end")?;
        bytes.push(match e {
            b'\\' => b'\\',
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'e' => 0x1b,
            b'x' => {
                let hex = [chars.next().unwrap_or(b'-'), chars.next().unwrap_or(b'-')];
                hex.iter()
                    .all(u8::is_ascii_hexdigit)
                    .then(|| std::str::from_utf8(&hex).ok())
                    .flatten()
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                    .ok_or("--type: `\\x` takes two hexadecimal digits")?
            }
            _ => return Err(format!("--type: no escape `\\{}`", e as char)),
        });
    }
    Ok(Typed { ms, bytes, enter })
}

/// Parses `--drm`'s `WxH[@HZ]`: width and height from 1 to 8192, a refresh rate from 1 to 240
/// Hz (60 by default).
pub fn parse_mode(s: &str) -> Result<(u32, u32, u32), String> {
    let bad = || format!("--drm: expected WxH or WxH@HZ, got {s}");
    let (size, hz) = s.split_once('@').unwrap_or((s, "60"));
    let (w, h) = size.split_once('x').ok_or_else(bad)?;
    let num = |v: &str, max: u32| {
        v.parse::<u32>()
            .ok()
            .filter(|n| (1..=max).contains(n))
            .ok_or_else(bad)
    };
    Ok((num(w, 8192)?, num(h, 8192)?, num(hz, 240)?))
}

/// `--ns-per-insn N`: nanoseconds with at most three decimals (`1`, `0.1`, `0.25`), in picoseconds.
pub fn parse_ns_per_insn(s: &str) -> Result<u64, String> {
    let bad = || format!("--ns-per-insn: {s} is not nanoseconds to at most three decimals");
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    if frac.len() > 3
        || (whole.is_empty() && frac.is_empty())
        || !whole
            .bytes()
            .chain(frac.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return Err(bad());
    }
    let whole: u64 = if whole.is_empty() {
        0
    } else {
        whole.parse().map_err(|_| bad())?
    };
    let frac: u64 = if frac.is_empty() {
        0
    } else {
        format!("{frac:0<3}").parse().map_err(|_| bad())?
    };
    whole
        .checked_mul(1000)
        .and_then(|ps| ps.checked_add(frac))
        .ok_or_else(bad)
}

/// Parses `args` (without the component's own `argv[0]`).
pub fn parse_args(args: &[String]) -> Result<Options, String> {
    let d = Config::default();
    let mut o = Options {
        config: ConfigOpts {
            trace: false,
            hostname: d.hostname,
            ps_per_insn: d.ps_per_insn,
            quantum: d.quantum,
            host_loopback: d.host_loopback,
            interfaces: Vec::new(),
            kernel_release: d.kernel_release,
            kernel_version: d.kernel_version,
            kernel_builder: d.kernel_builder,
            cmdline: d.cmdline,
            bootconfig: d.bootconfig,
            disk: d.disk,
            memory: d.memory,
        },
        image: "rootfs".into(),
        stats: false,
        trace_fds: None,
        report_refusals: None,
        stats_every: None,
        engine: EngineChoice::Auto,
        jit_threshold: None,
        jit_max_records: DEFAULT_JIT_MAX_RECORDS,
        jit_max_funcs: DEFAULT_JIT_MAX_FUNCS,
        jit_policy: wasmshim_aarch64_engine::jit::Policy::default(),
        jit_log: false,
        profile_out: None,
        drm: None,
        touch: None,
        keys: false,
        input: None,
        typed: Vec::new(),
        display_out: None,
        checkpoint_at: None,
        checkpoint_when: None,
        checkpoint_on: None,
        checkpoint_out: None,
        checkpoint_stop: false,
        restore: None,
        image_id: None,
        disk_load: Vec::new(),
        console: None,
        console_hints: false,
        console_loglevel: None,
        console_rate: None,
        dns_stub: None,
        env: Vec::new(),
        argv: Vec::new(),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = |name: &str| it.next().cloned().ok_or(format!("{name} needs a value"));
        match a.as_str() {
            "--trace" => o.config.trace = true,
            "--stats" => o.stats = true,
            "--trace-fds" => o.trace_fds = Some(value("--trace-fds")?),
            "--report-refusals" => {
                o.report_refusals.get_or_insert(None);
            }
            "--report-refusals-split" => {
                let uid = value("--report-refusals-split")?
                    .parse()
                    .map_err(|e| format!("--report-refusals-split: {e}"))?;
                o.report_refusals = Some(Some(uid));
            }
            "--stats-every" => {
                o.stats_every = Some(
                    value("--stats-every")?
                        .parse()
                        .map_err(|e| format!("--stats-every: {e}"))?,
                );
            }
            "--console" => {
                o.console.get_or_insert(DEFAULT_CONSOLE);
            }
            "--console-hints" => o.console_hints = true,
            "--console-loglevel" => {
                o.console_loglevel = Some(
                    value("--console-loglevel")?
                        .parse()
                        .ok()
                        .filter(|n| *n <= 8)
                        .ok_or("--console-loglevel: expected a level from 0 to 8")?,
                );
            }
            "--console-rate" => o.console_rate = Some(parse_rate(&value("--console-rate")?)?),
            "--console-size" => {
                o.console = Some(parse_size(&value("--console-size")?)?);
            }
            "--host-loopback" => o.config.host_loopback = true,
            "--hostname" => o.config.hostname = value("--hostname")?,
            "--kernel-release" => o.config.kernel_release = value("--kernel-release")?,
            "--kernel-version" => o.config.kernel_version = value("--kernel-version")?,
            "--kernel-builder" => o.config.kernel_builder = value("--kernel-builder")?,
            "--cmdline" => o.config.cmdline = parse_cmdline(&value("--cmdline")?)?,
            "--bootconfig" => add_bootconfig(&mut o.config.bootconfig, &value("--bootconfig")?)?,
            "--memory" => o.config.memory = wasmshim_linux::parse_memory(&value("--memory")?)?,
            "--disk" => {
                let mut disk = o.config.disk.clone();
                disk.extend(wasmshim_linux::DiskPartition::parse_list(&value(
                    "--disk",
                )?)?);
                wasmshim_linux::DiskPartition::check(&disk)?;
                o.config.disk = disk;
            }
            "--iface" => o
                .config
                .interfaces
                .push(wasmshim_linux::NetInterface::parse(&value("--iface")?)?),
            "--image" => o.image = value("--image")?,
            "--engine" => {
                o.engine = match value("--engine")?.as_str() {
                    "auto" => EngineChoice::Auto,
                    "interp" => EngineChoice::Interp,
                    "dbt" => EngineChoice::Dbt,
                    "profile" => EngineChoice::Profile,
                    "link" => EngineChoice::Link,
                    e => {
                        return Err(format!(
                            "--engine: unknown engine {e} (auto, interp, dbt, profile, link)"
                        ));
                    }
                }
            }
            "--env" => o.env.push(value("--env")?),
            "--profile-out" => {
                if !cfg!(feature = "profile-out") {
                    return Err(
                        "--profile-out: this node is built without the `profile-out` \
                                feature (`cargo xtask build --profiler` builds one with it)"
                            .into(),
                    );
                }
                o.profile_out = Some(value("--profile-out")?);
            }
            "--drm" => {
                if !cfg!(feature = "drm") {
                    return Err("--drm: this node is built without the `drm` feature".into());
                }
                o.drm = Some(parse_mode(&value("--drm")?)?);
            }
            "--touch" | "--keys" | "--input" if !cfg!(feature = "evdev") => {
                return Err(format!(
                    "{a}: this node is built without the `evdev` feature"
                ));
            }
            "--touch" => {
                let v = value("--touch")?;
                // A size only: a rate (`--drm`'s `@HZ`) means nothing to a touch screen.
                let (w, h, _) = parse_mode(&v)
                    .ok()
                    .filter(|_| !v.contains('@'))
                    .ok_or_else(|| "--touch: expected WxH, from 1 to 8192 each".to_owned())?;
                o.touch = Some((w, h));
            }
            "--keys" => o.keys = true,
            "--input" => o.input = Some(value("--input")?),
            "--type" => o.typed.push(parse_typed(&value("--type")?)?),
            "--display-out" => o.display_out = Some(value("--display-out")?),
            "--checkpoint-at" => {
                o.checkpoint_at = Some(
                    value("--checkpoint-at")?
                        .parse()
                        .map_err(|e| format!("--checkpoint-at: {e}"))?,
                );
            }
            "--checkpoint-when" => o.checkpoint_when = Some(value("--checkpoint-when")?),
            "--checkpoint-on" => {
                let text = value("--checkpoint-on")?;
                if text.is_empty() {
                    return Err("--checkpoint-on: an empty text".into());
                }
                o.checkpoint_on = Some(text);
            }
            "--checkpoint-out" | "--restore" => {
                if !cfg!(feature = "checkpoint") {
                    return Err(format!(
                        "{a}: this node is built without the `checkpoint` feature"
                    ));
                }
                let path = value(a)?;
                if a == "--restore" {
                    o.restore = Some(path);
                } else {
                    o.checkpoint_out = Some(path);
                }
            }
            "--checkpoint-stop" => o.checkpoint_stop = true,
            "--image-id" => o.image_id = Some(value("--image-id")?),
            "--disk-load" => {
                if !cfg!(feature = "checkpoint") {
                    return Err(
                        "--disk-load: this node is built without the `checkpoint` feature".into(),
                    );
                }
                let v = value("--disk-load")?;
                let (name, path) = v
                    .split_once('=')
                    .ok_or_else(|| format!("--disk-load {v}: NAME=PATH"))?;
                o.disk_load.push((name.to_owned(), path.to_owned()));
            }
            "--dns-stub" => {
                if !cfg!(feature = "net") {
                    return Err("--dns-stub: this node is built without the `net` feature".into());
                }
                o.dns_stub = Some(parse_stub(&value("--dns-stub")?)?);
            }
            "--jit-threshold" => {
                o.jit_threshold = Some(
                    value("--jit-threshold")?
                        .parse()
                        .map_err(|e| format!("--jit-threshold: {e}"))?,
                );
            }
            "--jit-max-records" | "--jit-max-funcs" => {
                let n: u32 = value(a)?.parse().map_err(|e| format!("{a}: {e}"))?;
                // A plan needs room for two records (a page state and a translation).
                if n < 2 {
                    return Err(format!("{a} must be at least 2"));
                }
                if a == "--jit-max-records" {
                    o.jit_max_records = n;
                } else {
                    o.jit_max_funcs = n;
                }
            }
            "--jit-policy" => parse_policy(&value("--jit-policy")?, &mut o.jit_policy)?,
            "--jit-log" => {
                if !cfg!(feature = "jit-model") {
                    return Err(
                        "--jit-log: this node is built without the `jit-model` feature".into(),
                    );
                }
                o.jit_log = true;
            }
            "--ns-per-insn" => o.config.ps_per_insn = parse_ns_per_insn(&value("--ns-per-insn")?)?,
            "--quantum" => {
                o.config.quantum = value("--quantum")?
                    .parse()
                    .map_err(|e| format!("--quantum: {e}"))?;
                if o.config.quantum == 0 {
                    return Err("--quantum must be positive".into());
                }
            }
            "--" => {
                o.argv.extend(it.by_ref().cloned());
                break;
            }
            s if s.starts_with("--") => return Err(format!("unknown option {s}")),
            _ => {
                o.argv.push(a.clone());
                o.argv.extend(it.by_ref().cloned());
                break;
            }
        }
    }
    if o.profile_out.is_some() && o.engine == EngineChoice::Interp {
        return Err(
            "--profile-out needs --engine profile, or the two-tier engine (which writes the pages it interpreted)"
                .into(),
        );
    }
    if o.input.is_some() && o.touch.is_none() && !o.keys {
        return Err("--input needs --touch or --keys".into());
    }
    if o.display_out.is_some() && o.drm.is_none() {
        return Err("--display-out needs --drm".into());
    }
    if o.console_rate.is_some() && o.console.is_none() {
        return Err("--console-rate needs --console".into());
    }
    if o.checkpoint_when.is_some() && o.checkpoint_out.is_none() {
        return Err("--checkpoint-when needs --checkpoint-out".into());
    }
    if o.checkpoint_on.is_some() && o.checkpoint_out.is_none() {
        return Err("--checkpoint-on needs --checkpoint-out".into());
    }
    if o.checkpoint_stop && o.checkpoint_out.is_none() {
        return Err("--checkpoint-stop needs --checkpoint-out".into());
    }
    if o.checkpoint_out.is_some()
        && o.checkpoint_at.is_none()
        && o.checkpoint_when.is_none()
        && o.checkpoint_on.is_none()
    {
        return Err(
            "--checkpoint-out needs --checkpoint-at, --checkpoint-when or --checkpoint-on".into(),
        );
    }
    if o.restore.is_some() && o.console.is_some() {
        return Err("--restore: a console terminal is not checkpointed yet".into());
    }
    if o.restore.is_some() && (!o.argv.is_empty() || !o.env.is_empty()) {
        return Err(
            "--restore: the saved machine goes on with its own programs and environment: give no \
             program and no --env"
                .into(),
        );
    }
    if (o.restore.is_some() || o.checkpoint_out.is_some()) && o.image_id.is_none() {
        return Err(
            "--checkpoint-out and --restore need --image-id: a checkpoint is bound to the image by \
             it (wasmshim-run gives it)"
                .into(),
        );
    }
    if o.argv.is_empty() && o.restore.is_none() {
        return Err("usage: linux-node [options] [--] PROGRAM [ARGS...]".into());
    }
    if o.env.is_empty() {
        o.env = DEFAULT_ENV.iter().map(|s| (*s).to_owned()).collect();
    }
    Ok(o)
}

/// `--jit-policy`: comma-separated `KEY=N` into `p` (`wasmshim_translate::tier::Policy`;
/// each with its default): `page-insns` (interpreted instructions that make a page hot; 0: no
/// page trigger; 16000), `rent` (interpreted instructions in a page per instruction its
/// translation would translate, before it is translated; 0: off; 1000), `rent-base`
/// (instructions charged to every translation besides those; 64), `warm` (executions in the
/// counting window that make a block of a hot page part of its translation; 64),
/// `retranslations` (translations of one page version, at most 255; 8), `incremental` (1: a
/// retranslation translates only new entries; 1), `probe` (1: a page's first execution looks
/// for a cached translation; 1), `budget` (retired instructions per instruction translated;
/// 0: none; 0).
pub fn parse_policy(s: &str, p: &mut wasmshim_aarch64_engine::jit::Policy) -> Result<(), String> {
    for kv in s.split(',').filter(|kv| !kv.is_empty()) {
        let (k, v) = kv
            .split_once('=')
            .ok_or(format!("--jit-policy: expected KEY=N, got {kv}"))?;
        let n: u32 = v.parse().map_err(|e| format!("--jit-policy {k}: {e}"))?;
        let flag = || match n {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(format!("--jit-policy {k}: 0 or 1")),
        };
        match k {
            "warm" => p.warm = n,
            "retranslations" => {
                p.retranslations =
                    u8::try_from(n).map_err(|_| format!("--jit-policy {k}: at most 255"))?;
            }
            "page-insns" => p.page_insns = n,
            "incremental" => p.incremental = flag()?,
            "budget" => p.budget = n,
            "probe" => p.probe = flag()?,
            "rent" => p.rent = n,
            "rent-base" => p.rent_base = n,
            _ => return Err(format!("--jit-policy: unknown key {k}")),
        }
    }
    Ok(())
}

/// Which execution engine runs guest code. Every engine retires exactly the same
/// instructions, so the choice changes only wall-clock time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineChoice {
    /// `dbt` when translated code is linked into this build, else `interp`.
    Auto,
    /// The `wasmshim-aarch64` interpreter alone.
    Interp,
    /// The two-tier engine: ahead-of-time translated code where it has some, the interpreter
    /// elsewhere.
    Dbt,
    /// The interpreter, counting block entries: hot code pages are recorded for ahead-of-time
    /// translation. An embedder reads the profile with [`profile`]; a `profile-out` build
    /// writes it to a file (`--profile-out`).
    Profile,
    /// The two-tier engine in the host, through `wasmshim:engine/link` (feature `engine-link`):
    /// its run-time tier translates what ahead-of-time translation did not cover. `auto` in a
    /// build with the feature.
    Link,
}

thread_local! {
    /// The profiler of an `--engine profile` run.
    static PROFILER: std::cell::RefCell<Option<wasmshim_aarch64_engine::profile::Profiler>> =
        const { std::cell::RefCell::new(None) };
}

/// The profile so far of an `--engine profile` run (`None` with another engine).
pub fn profile() -> Option<wasmshim_aarch64_engine::profile::Profile> {
    PROFILER.with(|p| p.borrow().as_ref().map(|p| p.profile()))
}

/// The frontend for `choice`, and the engine counters when it is the two-tier engine in this
/// node. `link` (and `auto` in a build with `engine-link`) whose engine the host cannot run
/// falls back to the interpreter here; [`try_frontend`] says why instead.
pub fn frontend(
    choice: EngineChoice,
) -> (
    Box<dyn Frontend>,
    Option<wasmshim_aarch64_engine::local::SharedTier>,
) {
    try_frontend(choice).unwrap_or_else(|_| (Box::new(InterpFrontend), None))
}

/// Whether `choice` runs the engine in the host (`link`, or `auto` in a build with `engine-link`).
pub fn is_link(choice: EngineChoice) -> bool {
    choice == EngineChoice::Link || (cfg!(feature = "engine-link") && choice == EngineChoice::Auto)
}

/// [`frontend`], or why the engine in the host cannot run.
pub fn try_frontend(
    choice: EngineChoice,
) -> Result<
    (
        Box<dyn Frontend>,
        Option<wasmshim_aarch64_engine::local::SharedTier>,
    ),
    String,
> {
    if is_link(choice) {
        #[cfg(all(not(test), feature = "engine-link"))]
        return Ok((Box::new(link::LinkFrontend::new(link::remote()?)), None));
        #[cfg(any(test, not(feature = "engine-link")))]
        return Err("--engine link: this node is built without `engine-link`".into());
    }
    let dbt = match choice {
        EngineChoice::Link => false,
        EngineChoice::Auto => {
            wasmshim_aarch64_engine::local::has_translations()
                || wasmshim_aarch64_engine::jit::stats().is_some()
        }
        EngineChoice::Interp => false,
        EngineChoice::Dbt => true,
        EngineChoice::Profile => {
            let p = wasmshim_aarch64_engine::profile::Profiler::new(
                wasmshim_aarch64_engine::profile::DEFAULT_THRESHOLD,
            );
            PROFILER.with(|slot| *slot.borrow_mut() = Some(p.clone()));
            return Ok((Box::new(ProfFrontend(p)), None));
        }
    };
    Ok(if dbt {
        let tier = wasmshim_aarch64_engine::local::SharedTier::default();
        (Box::new(DbtFrontend { tier: tier.clone() }), Some(tier))
    } else {
        (Box::new(InterpFrontend), None)
    })
}

/// The two-tier engine in-process (`wasmshim-aarch64-engine`).
pub struct DbtFrontend {
    tier: wasmshim_aarch64_engine::local::SharedTier,
}

impl Frontend for DbtFrontend {
    fn new_cpu(&self) -> Box<dyn wasmshim_cpu::GuestCpu> {
        Box::new(wasmshim_aarch64_engine::local::DbtCpu::new(
            self.tier.clone(),
        ))
    }
    fn new_memory(&self) -> Box<dyn wasmshim_cpu::GuestMemory> {
        wasmshim_aarch64_engine::local::new_memory()
    }
    /// `stat:engine`: the engine's counters, read as they are (no engine change).
    fn counters(&self) -> Vec<(&'static str, u64)> {
        let s = self.tier.borrow().stats;
        #[allow(unused_mut)]
        let mut v = vec![
            // Instructions retired inside translated regions.
            ("insns-translated", s.insns_jit),
            // Instructions the interpreter ran: untranslated blocks, the one instruction of a
            // slow-path memory access (EXIT_MEM), the tail of a budget.
            ("insns-interpreted", s.insns_interp),
            // Region entries from the dispatcher (transitions into translated code).
            ("region-calls", s.jit_calls),
            // Slow-path steps (`jit_step` from translated code, and EXIT_MEM).
            ("steps", s.steps),
            ("interpreted-blocks", s.interp_blocks),
            ("budget-exits", s.budget_exits),
            // Returns to the dispatcher to continue elsewhere (`EXIT_JUMP`: translated code's
            // chain-table lookup failed), by the target's chain entry: none (never dispatched,
            // untranslated, or its slot taken), from an older code epoch, or current.
            ("exit-jumps", s.exit_jumps),
            ("exit-jumps-absent", s.jumps_absent),
            // Of those, the ones whose target has a translation (a chain slot holding another
            // PC, or a first dispatch); the rest run interpreted.
            ("exit-jumps-absent-translated", s.jumps_absent_translated),
            ("exit-jumps-stale", s.jumps_stale),
            ("exit-jumps-current", s.jumps_current),
            // Code-epoch moves seen by the dispatcher (each makes every chain entry stale).
            ("epoch-moves", s.epoch_moves),
            // Translated code's misses in the software TLB (`jit_fill`).
            ("tlb-fills", wasmshim_aarch64_engine::dispatch::fills()),
            // At an instruction-exact stop: 1 if the thread was inside a translated region.
            ("last-cut-translated", s.last_cut_translated),
        ];
        #[cfg(feature = "step-stats")]
        v.extend(step_stats());
        v
    }
}

/// Feature `step-stats` (dev diagnostics): the slow-path steps by class, and the
/// 24 most frequent stepped shapes as `shape:<shape>` counters.
#[cfg(feature = "step-stats")]
fn step_stats() -> Vec<(&'static str, u64)> {
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    // Counter names must be 'static: each shape's name is leaked once.
    static NAMES: Mutex<BTreeMap<String, &'static str>> = Mutex::new(BTreeMap::new());
    let (classes, v) = wasmshim_aarch64_engine::dispatch::step_stats();
    let mut out = vec![
        ("steps-memory", classes[0]),
        ("steps-simd-fp", classes[1]),
        ("steps-simd-memory", classes[2]),
        ("steps-atomic", classes[3]),
        ("steps-system", classes[4]),
        ("steps-other", classes[5]),
    ];
    let mut names = NAMES.lock().unwrap_or_else(|e| e.into_inner());
    // The interpreted blocks (`iblock:<pc> n<executions> key:<page key>`), the 16 top ones.
    let (blocks, keys) = wasmshim_aarch64_engine::dispatch::interp_blocks();
    for (pc, insns, n) in blocks.into_iter().take(16) {
        let key: String = keys
            .get(&(pc >> 12))
            .map(|k| k.iter().map(|b| format!("{b:02x}")).collect())
            .unwrap_or_default();
        let s = format!("iblock:{pc:x} n{n} key:{key}");
        let name = *names
            .entry(s.clone())
            .or_insert_with(|| Box::leak(s.into_boxed_str()));
        out.push((name, insns));
    }
    // Where the interpreter ran (`ipage:<page> v<versions> b<blocks>`), the 16 top pages.
    for (vpn, insns, blocks, versions, translated) in
        wasmshim_aarch64_engine::dispatch::interp_pages()
            .into_iter()
            .take(16)
    {
        let s = format!("ipage:{:x} v{versions} b{blocks} t{translated}", vpn << 12);
        let name = *names
            .entry(s.clone())
            .or_insert_with(|| Box::leak(s.into_boxed_str()));
        out.push((name, insns));
    }
    for (s, n) in v.into_iter().take(24) {
        let name = *names
            .entry(s.clone())
            .or_insert_with(|| Box::leak(format!("shape:{s}").into_boxed_str()));
        out.push((name, n));
    }
    out
}

/// The profiling interpreter on engine address spaces (`--engine profile`).
pub struct ProfFrontend(wasmshim_aarch64_engine::profile::Profiler);

impl Frontend for ProfFrontend {
    fn new_cpu(&self) -> Box<dyn wasmshim_cpu::GuestCpu> {
        Box::new(self.0.cpu())
    }
    fn new_memory(&self) -> Box<dyn wasmshim_cpu::GuestMemory> {
        wasmshim_aarch64_engine::local::new_memory()
    }
}

/// The interpreter frontend: `wasmshim-aarch64` on a `PagedMemory`.
pub struct InterpFrontend;

impl Frontend for InterpFrontend {
    fn new_cpu(&self) -> Box<dyn wasmshim_cpu::GuestCpu> {
        Box::new(wasmshim_aarch64::Cpu::new())
    }
    fn new_memory(&self) -> Box<dyn wasmshim_cpu::GuestMemory> {
        Box::new(wasmshim_cpu::PagedMemory::new())
    }
}

/// Bytes per cached chunk: one host crossing serves many guest reads. Small enough that the
/// pages a program touches here and there (file mappings are filled page by page)
/// do not drag in much more of the file than they use.
pub const CHUNK: u64 = 32 << 10;
/// Chunks kept (an 8 MiB window).
const MAX_CHUNKS: usize = 256;
/// Reads at least this long go to the host in one call, past the cache.
const DIRECT: usize = 4 * CHUNK as usize;

/// A read-only blob behind a chunk cache. `fetch(offset, len)` is the (expensive) host read.
pub struct CachedBlob<F> {
    len: u64,
    fetch: F,
    /// Chunks by index, with the tick of their last use.
    chunks: BTreeMap<u64, (Vec<u8>, u64)>,
    tick: u64,
}

impl<F: FnMut(u64, u32) -> Result<Vec<u8>, BlobError>> CachedBlob<F> {
    pub fn new(len: u64, fetch: F) -> Self {
        Self {
            len,
            fetch,
            chunks: BTreeMap::new(),
            tick: 0,
        }
    }

    fn chunk(&mut self, index: u64) -> Result<&[u8], BlobError> {
        self.tick += 1;
        if !self.chunks.contains_key(&index) {
            let start = index * CHUNK;
            let len = CHUNK.min(self.len - start) as u32;
            let data = (self.fetch)(start, len)?;
            if data.len() != len as usize {
                return Err(BlobError::Host);
            }
            if self.chunks.len() >= MAX_CHUNKS {
                // Evict the least recently used chunk (a scan, only when full).
                if let Some(old) = self.chunks.iter().min_by_key(|(_, c)| c.1).map(|(&i, _)| i) {
                    self.chunks.remove(&old);
                }
            }
            self.chunks.insert(index, (data, self.tick));
        }
        let tick = self.tick;
        let entry = self.chunks.get_mut(&index).ok_or(BlobError::Host)?;
        entry.1 = tick;
        Ok(&entry.0)
    }
}

impl<F: FnMut(u64, u32) -> Result<Vec<u8>, BlobError>> Blob for CachedBlob<F> {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), BlobError> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(BlobError::OutOfRange)?;
        if end > self.len {
            return Err(BlobError::OutOfRange);
        }
        if buf.len() >= DIRECT {
            let len = u32::try_from(buf.len()).map_err(|_| BlobError::OutOfRange)?;
            let data = (self.fetch)(offset, len)?;
            if data.len() != buf.len() {
                return Err(BlobError::Host);
            }
            buf.copy_from_slice(&data);
            return Ok(());
        }
        let mut done = 0usize;
        while done < buf.len() {
            let at = offset + done as u64;
            let (index, within) = (at / CHUNK, (at % CHUNK) as usize);
            let chunk = self.chunk(index)?;
            let n = (chunk.len() - within).min(buf.len() - done);
            buf[done..done + n].copy_from_slice(&chunk[within..within + n]);
            done += n;
        }
        Ok(())
    }
}

/// A level-triggered broadcast notifier for async tasks inside one instance (the network
/// pumps and the run loop), following these driver rules:
///
/// * level-triggered: a waiter that saw generation `g` completes as soon as the generation is
///   not `g`, however many notifies happened and whoever else waited;
/// * the waker is registered again at every poll (never a stale waker);
/// * a waiter that is dropped before completing removes itself (a cancelled wait never leaves
///   a waker behind, which could wake a finished task).
#[derive(Default)]
pub struct Notify {
    generation: std::cell::Cell<u64>,
    next_key: std::cell::Cell<u64>,
    waiters: std::cell::RefCell<BTreeMap<u64, std::task::Waker>>,
}

impl Notify {
    /// The current generation.
    pub fn generation(&self) -> u64 {
        self.generation.get()
    }

    /// Bumps the generation and wakes every waiter.
    pub fn notify(&self) {
        self.generation.set(self.generation.get().wrapping_add(1));
        let waiters = std::mem::take(&mut *self.waiters.borrow_mut());
        for w in waiters.into_values() {
            w.wake();
        }
    }

    /// Completes once the generation differs from `seen`.
    pub fn changed(&self, seen: u64) -> Changed<'_> {
        Changed {
            notify: self,
            seen,
            key: None,
        }
    }

    /// Waiters currently registered (for tests and diagnostics).
    pub fn waiters(&self) -> usize {
        self.waiters.borrow().len()
    }
}

/// The future of [`Notify::changed`].
pub struct Changed<'a> {
    notify: &'a Notify,
    seen: u64,
    key: Option<u64>,
}

impl std::future::Future for Changed<'_> {
    type Output = ();

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        let n = self.notify;
        if n.generation.get() != self.seen {
            if let Some(k) = self.key.take() {
                n.waiters.borrow_mut().remove(&k);
            }
            return std::task::Poll::Ready(());
        }
        let key = match self.key {
            Some(k) => k,
            None => {
                let k = n.next_key.get();
                n.next_key.set(k.wrapping_add(1));
                self.key = Some(k);
                k
            }
        };
        n.waiters.borrow_mut().insert(key, cx.waker().clone());
        std::task::Poll::Pending
    }
}

impl Drop for Changed<'_> {
    fn drop(&mut self) {
        if let Some(k) = self.key.take() {
            self.notify.waiters.borrow_mut().remove(&k);
        }
    }
}

/// Deadlines with a timer in flight. Timers are never cancelled: a new
/// timer is armed only when none is due at or before the requested instant; a timer that
/// fires for a deadline nobody waits for any more causes one harmless spurious wake-up.
#[derive(Default)]
pub struct Timers {
    armed: std::cell::RefCell<std::collections::BTreeSet<u64>>,
}

impl Timers {
    /// Whether a timer must be armed for `deadline` (given the current time `now`); if so,
    /// records it as armed.
    pub fn arm(&self, now: u64, deadline: u64) -> bool {
        let mut armed = self.armed.borrow_mut();
        if armed.range(now..=deadline).next().is_some() {
            return false;
        }
        armed.insert(deadline);
        true
    }

    /// The timer for `deadline` fired.
    pub fn fired(&self, deadline: u64) {
        self.armed.borrow_mut().remove(&deadline);
    }

    /// Timers in flight.
    pub fn len(&self) -> usize {
        self.armed.borrow().len()
    }

    /// No timer in flight.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The DNS stub's lookups in flight ([`dns`]), by the kernel socket that asked: a socket with
/// one cannot be checkpointed, since a restore would bring back a socket whose answer never
/// comes.
#[derive(Default)]
pub struct Lookups {
    by_socket: std::cell::RefCell<BTreeMap<u64, usize>>,
}

impl Lookups {
    /// Socket `id` asked; its answer is on the way.
    pub fn begin(&self, id: u64) {
        *self.by_socket.borrow_mut().entry(id).or_default() += 1;
    }

    /// One of socket `id`'s answers was queued (or dropped with the socket).
    pub fn end(&self, id: u64) {
        let mut l = self.by_socket.borrow_mut();
        if let Some(n) = l.get_mut(&id) {
            *n -= 1;
            if *n == 0 {
                l.remove(&id);
            }
        }
    }

    /// Why socket `id` cannot be checkpointed now, if it cannot.
    pub fn blocks_checkpoint(&self, id: u64) -> Option<&'static str> {
        self.by_socket
            .borrow()
            .contains_key(&id)
            .then_some("a query to the DNS stub is waiting for the embedder's lookup")
    }
}

/// Under a real clock, a deadline at most this far ahead is waited out by yielding to the host,
/// not on a host timer ([`pause`]). A quantum's charge is at most `quantum x ps_per_insn / 1000` ns
/// (100 µs with the defaults); a host timer may take ten milliseconds and more to fire.
pub(crate) const SHORT_WAIT_NS: u64 = 1_000_000;

/// How the run loop waits for the kernel's deadline ([`pause`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pause {
    /// Let the host and the node's pumps run, and come back at once.
    Yield,
    /// Sleep on a host timer until this node instant (or until an event comes first).
    Until(u64),
    /// No deadline: wait for input, a socket or a device.
    Events,
}

/// How to wait for `until` (a node instant, or none) at node instant `now`.
///
/// A deadline that is due is a yield. A future deadline is a host timer, unless the clock is
/// real (`real_clock`, [`ClockKind`]) and the deadline is at most [`SHORT_WAIT_NS`] ahead: then
/// it is a yield too, and the loop comes back, finds the deadline still ahead or past, and
/// yields again or runs. Such a deadline is nearly always the charge of a quantum that
/// translated code retired faster than `ps_per_insn` paces it. Yielding keeps that pace, where a
/// timer would oversleep it by the host timer's granularity. A virtual clock moves only when the
/// node waits, so there every future deadline stays a timer, as before.
pub(crate) fn pause(until: Option<u64>, now: u64, real_clock: bool) -> Pause {
    match until {
        Some(t) if t <= now => Pause::Yield,
        Some(t) if real_clock && t - now <= SHORT_WAIT_NS => Pause::Yield,
        Some(t) => Pause::Until(t),
        None => Pause::Events,
    }
}

/// Whether the node's clock is real, as the run loop has seen it.
///
/// A virtual clock (`wasmshim-run`'s, the page's) moves only while every task of the node
/// waits. So if the clock moved across a stretch in which the node did not wait (one
/// `Kernel::run`), it is taken as real. A real clock that has not been seen to move yet is
/// taken as virtual: the node then waits on timers, as it always did.
///
/// The guess is checked at every yield it causes. A yield for a deadline still ahead after which
/// the clock has not moved ([`Self::yielded`]) means the clock does not run by itself: it is
/// taken as virtual from then on, for the rest of the run, and the node waits on timers as it
/// did before. So the node yields at most once, ever, on a clock that stands still. The
/// verdict is final, not undone by the next run that sees the clock move: a host whose clock
/// moves while the node runs but not while it yields (a clock charged per host call, or by fuel)
/// would otherwise alternate one run and one yield, creeping to the deadline a host call at a
/// time. A real clock too coarse to move across a yield loses short-deadline yields for the run
/// the same way, and only those.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ClockKind {
    real: bool,
    /// Seen to stand still across a yield: never taken as real again.
    refuted: bool,
}

impl ClockKind {
    /// The clock read `before` and `after` a stretch in which the node did not wait.
    pub(crate) fn observe(&mut self, before: u64, after: u64) {
        if after > before && !self.refuted {
            self.real = true;
        }
    }

    /// The clock read `before` and `after` a yield for a deadline that was still ahead: if it
    /// did not move, the clock is not taken as real again in this run.
    pub(crate) fn yielded(&mut self, before: u64, after: u64) {
        if after <= before {
            self.real = false;
            self.refuted = true;
        }
    }

    /// `true` while the clock is taken as real: seen to move while the node did not wait, and
    /// never seen to stand still across a yield.
    pub(crate) fn real(self) -> bool {
        self.real
    }
}

/// What `--console-rate` bounds the console's output queue at: a writer blocks once this much
/// waits to go down the line (about Linux's tty output buffer).
pub const CONSOLE_QUEUE: usize = 4096;

/// The console's line speed (`--console-rate`), on the node's clock: what a serial console's
/// baud rate is. Without it the console is infinitely fast (every write handed to the host at
/// once, at the instant it is made), which is where it departs from any real terminal: a guest
/// that writes megabytes in one system call (`yes`, `cat /dev/zero`) moves them in no time.
///
/// A token bucket: the line earns `rate` bytes a second, holds at most a burst of 20 ms of
/// them, and an idle line earns nothing past that burst. Over any span of the node's clock it
/// carries at most `burst + rate x span` bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsoleLine {
    rate: u64,
    burst: u64,
    /// The node instant the bucket was last filled to.
    at: u64,
    /// Earned and not yet spent, in byte-nanoseconds (bytes x 1e9), at most `burst x 1e9`.
    earned: u128,
}

const NS: u128 = 1_000_000_000;

impl ConsoleLine {
    /// A line of `rate` bytes a second (positive), full at node instant `now`.
    pub fn new(rate: u64, now: u64) -> Self {
        let rate = rate.max(1);
        let burst = (rate / 50).max(1);
        Self {
            rate,
            burst,
            at: now,
            earned: u128::from(burst) * NS,
        }
    }

    /// The most bytes it carries at once (20 ms of its speed).
    pub fn burst(&self) -> u64 {
        self.burst
    }

    fn fill(&mut self, now: u64) {
        if now > self.at {
            let more = u128::from(self.rate) * u128::from(now - self.at);
            self.earned = (self.earned + more).min(u128::from(self.burst) * NS);
            self.at = now;
        }
    }

    /// How many of `pending` bytes go down the line at node instant `now`; they are spent.
    pub fn take(&mut self, now: u64, pending: usize) -> usize {
        self.fill(now);
        let n = (self.earned / NS).min(pending as u128);
        self.earned -= n * NS;
        // `n` is at most `pending`, a usize.
        usize::try_from(n).unwrap_or(pending)
    }

    /// When the line can next carry the front of `pending` bytes (as much of it as a burst
    /// holds), as a node instant; `None` with nothing pending.
    pub fn due(&self, pending: usize) -> Option<u64> {
        if pending == 0 {
            return None;
        }
        let need = (pending as u128).min(u128::from(self.burst)) * NS;
        if self.earned >= need {
            return Some(self.at);
        }
        let wait = (need - self.earned).div_ceil(u128::from(self.rate));
        Some(
            self.at
                .saturating_add(u64::try_from(wait).unwrap_or(u64::MAX)),
        )
    }
}

/// `--console-rate`: a positive number of bytes a second.
pub fn parse_rate(s: &str) -> Result<u64, String> {
    match s.parse::<u64>() {
        Ok(0) | Err(_) => Err(format!(
            "--console-rate: expected a positive number of bytes a second, got {s}"
        )),
        Ok(n) => Ok(n),
    }
}

/// Looks for a text in what the guest writes to its standard output, across writes
/// (`--checkpoint-on`).
#[cfg_attr(test, derive(Debug))]
pub(crate) struct OutputWatch {
    text: Vec<u8>,
    /// The last bytes written, fewer than `text`'s: a text split between writes is still found.
    tail: Vec<u8>,
    seen: bool,
}

impl OutputWatch {
    /// A watch for `text`, which is not empty.
    pub(crate) fn new(text: &[u8]) -> Self {
        Self {
            text: text.to_vec(),
            tail: Vec::new(),
            seen: false,
        }
    }

    /// The guest wrote `data`.
    pub(crate) fn wrote(&mut self, data: &[u8]) {
        if self.seen || self.text.is_empty() {
            return;
        }
        let mut joined = std::mem::take(&mut self.tail);
        joined.extend_from_slice(data);
        if joined.windows(self.text.len()).any(|w| w == self.text) {
            self.seen = true;
            return;
        }
        let keep = joined.len().min(self.text.len() - 1);
        self.tail = joined.split_off(joined.len() - keep);
    }

    /// Whether the text was written.
    pub(crate) fn seen(&self) -> bool {
        self.seen
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rate_is_nanoseconds_to_three_decimals() {
        for (s, ps) in [
            ("1", 1000),
            ("0", 0),
            ("0.1", 100),
            (".25", 250),
            ("2.5", 2500),
            ("3.", 3000),
        ] {
            assert_eq!(parse_ns_per_insn(s), Ok(ps), "{s}");
        }
        for s in [
            "",
            ".",
            "0.0001",
            "-1",
            "1e3",
            "0.1.2",
            " 1",
            "99999999999999999999",
        ] {
            assert!(parse_ns_per_insn(s).is_err(), "{s}");
        }
    }

    /// Under a virtual clock every future deadline is a host timer, whatever its distance: the
    /// node waits exactly as it did before real clocks were told apart. Under a real clock a
    /// deadline up to `SHORT_WAIT_NS` ahead is a yield, a farther one a timer; a due deadline
    /// is a yield under both, and no deadline waits for events under both.
    #[test]
    fn short_deadlines_yield_only_under_a_real_clock() {
        let now = 5_000_000_000u64;
        for ahead in [1, 1_000, 100_000, SHORT_WAIT_NS, SHORT_WAIT_NS + 1, 1 << 40] {
            let t = now + ahead;
            assert_eq!(
                pause(Some(t), now, false),
                Pause::Until(t),
                "virtual, {ahead} ahead"
            );
            let real = if ahead <= SHORT_WAIT_NS {
                Pause::Yield
            } else {
                Pause::Until(t)
            };
            assert_eq!(pause(Some(t), now, true), real, "real, {ahead} ahead");
        }
        for real_clock in [false, true] {
            assert_eq!(pause(Some(now), now, real_clock), Pause::Yield);
            assert_eq!(pause(Some(0), now, real_clock), Pause::Yield);
            assert_eq!(pause(None, now, real_clock), Pause::Events);
        }
    }

    /// The run loop's choices for one deadline `ahead` of the clock, against a clock that moves
    /// `in_run` across each `Kernel::run` and `in_yield` across each yield: how many yields
    /// it made before the deadline was due or the loop chose a timer, and whether it chose one.
    fn waits_for(ahead: u64, in_run: u64, in_yield: u64) -> (u32, bool) {
        let mut clock = ClockKind::default();
        let (mut now, mut yields) = (0u64, 0u32);
        loop {
            let before = now;
            now += in_run;
            clock.observe(before, now);
            match pause(Some(ahead), now, clock.real()) {
                Pause::Yield if ahead <= now => return (yields, false),
                Pause::Yield => {
                    yields += 1;
                    let before = now;
                    now += in_yield;
                    clock.yielded(before, now);
                }
                Pause::Until(_) => return (yields, true),
                Pause::Events => unreachable!("a deadline was given"),
            }
        }
    }

    /// The node never spins on a clock that stands still across a yield. A clock that moves
    /// inside a run but not across a yield (charged per host call, or by fuel) is yielded to
    /// once and then waited on with a timer, as before the yields existed; a virtual clock,
    /// which moves in neither, is never yielded to; a real clock is yielded to until the
    /// deadline is due.
    #[test]
    fn a_clock_that_stands_still_across_a_yield_gets_a_timer() {
        for ahead in [10, 50_000, SHORT_WAIT_NS] {
            assert_eq!(
                waits_for(ahead, 1, 0),
                (1, true),
                "moves only in runs, {ahead} ahead"
            );
            assert_eq!(waits_for(ahead, 0, 0), (0, true), "virtual, {ahead} ahead");
            let (yields, timer) = waits_for(ahead, 3, 5);
            assert!(
                !timer && yields >= 1,
                "real, {ahead} ahead: {yields} yields"
            );
        }
        // Refuted for the run: a later run that sees the clock move does not make it real.
        let mut clock = ClockKind::default();
        clock.observe(0, 1);
        clock.yielded(1, 1);
        clock.observe(1, 2);
        assert!(!clock.real());
        assert_eq!(pause(Some(10), 2, clock.real()), Pause::Until(10));
    }

    /// A clock is known as real once it moved across a stretch in which the node did not
    /// wait, and stays so; one that never moved there (a virtual clock) is never taken as real.
    #[test]
    fn a_clock_is_real_once_it_moves_while_the_node_runs() {
        let mut virtual_clock = ClockKind::default();
        for t in [0, 0, 7, 7, 1 << 40] {
            virtual_clock.observe(t, t);
        }
        assert!(!virtual_clock.real());
        let mut real = ClockKind::default();
        real.observe(10, 10);
        assert!(!real.real());
        real.observe(10, 11);
        assert!(real.real());
        real.observe(20, 20);
        assert!(real.real());
    }

    /// A console line carries at most `burst + rate x span` bytes over any span, and all of
    /// what waits, given time; `due` names the instant `take` gives something.
    #[test]
    fn a_console_line_keeps_its_speed() {
        for &(rate, writes) in &[
            (1_000u64, 7usize),
            (262_144, 40_000),
            (3, 1),
            (1_000_000, 100),
        ] {
            let mut line = ConsoleLine::new(rate, 0);
            let mut now = 0u64;
            let mut pending = 0usize;
            let mut carried: Vec<(u64, usize)> = Vec::new();
            let mut written = 0usize;
            // A writer that tops the queue up to CONSOLE_QUEUE whenever it can, 200 times.
            for _ in 0..200 {
                let add = (CONSOLE_QUEUE - pending).min(writes);
                pending += add;
                written += add;
                let n = line.take(now, pending);
                pending -= n;
                if n > 0 {
                    carried.push((now, n));
                }
                // A due instant is when the line gives something (or now, if it can at once).
                let Some(due) = line.due(pending) else {
                    now += 1_000_000;
                    continue;
                };
                assert!(due >= now);
                now = due;
                let before = line;
                let n = line.take(now, pending);
                assert!(n > 0, "due at {now} gives nothing ({before:?})");
                pending -= n;
                carried.push((now, n));
            }
            for (i, &(t0, _)) in carried.iter().enumerate() {
                let mut sum = 0u128;
                for &(t, n) in &carried[i..] {
                    sum += n as u128;
                    let span = u128::from(t - t0);
                    assert!(
                        sum <= u128::from(line.burst()) + u128::from(rate) * span / NS,
                        "rate {rate}: {sum} bytes from {t0} to {t}"
                    );
                }
            }
            let total: usize = carried.iter().map(|c| c.1).sum();
            assert_eq!(total + pending, written);
        }
        assert_eq!(ConsoleLine::new(5, 0).due(0), None);
        assert!(parse_rate("0").is_err() && parse_rate("x").is_err());
        assert_eq!(parse_rate("262144"), Ok(262_144));
    }

    fn poll_once<F: std::future::Future>(f: std::pin::Pin<&mut F>) -> std::task::Poll<F::Output> {
        f.poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
    }

    #[test]
    fn notify_is_level_triggered_and_cancel_safe() {
        let n = Notify::default();
        let g = n.generation();
        let mut a = Box::pin(n.changed(g));
        assert!(poll_once(a.as_mut()).is_pending());
        assert!(
            poll_once(a.as_mut()).is_pending(),
            "re-registers, still one waiter"
        );
        assert_eq!(n.waiters(), 1);
        {
            let mut b = Box::pin(n.changed(g));
            assert!(poll_once(b.as_mut()).is_pending());
            assert_eq!(n.waiters(), 2);
        }
        assert_eq!(n.waiters(), 1, "a dropped waiter removes itself");
        n.notify();
        n.notify();
        assert!(poll_once(a.as_mut()).is_ready());
        // A waiter created after the change completes at once (level, not edge).
        assert!(poll_once(Box::pin(n.changed(g)).as_mut()).is_ready());
        assert_eq!(n.waiters(), 0);
    }

    #[test]
    fn timers_are_armed_once_and_never_cancelled() {
        let t = Timers::default();
        assert!(t.arm(0, 100));
        assert!(!t.arm(0, 100), "already armed");
        assert!(!t.arm(0, 150), "an earlier timer wakes us first");
        assert!(t.arm(0, 50), "an earlier deadline needs its own timer");
        t.fired(50);
        assert!(!t.arm(60, 120));
        t.fired(100);
        assert!(t.arm(110, 120));
        assert_eq!(t.len(), 1);
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn typed_input() {
        let t = |s: &str| parse_typed(s);
        assert_eq!(
            t("1500=echo hi"),
            Ok(Typed {
                ms: 1500,
                bytes: b"echo hi".to_vec(),
                enter: true
            })
        );
        assert_eq!(
            t(r"0=a\\b\tc\x41\e\c").map(|t| (t.bytes, t.enter)),
            Ok((b"a\\b\tcA\x1b".to_vec(), false))
        );
        assert_eq!(t("5=x=y").map(|t| t.bytes), Ok(b"x=y".to_vec()));
        for bad in [
            "echo", "x=echo", "-1=a", r"1=a\", r"1=\x4", r"1=\x+1", r"1=\q",
        ] {
            assert!(t(bad).is_err(), "{bad}");
        }
        let o = parse_args(&s(&["--type", "10=a", "--type", "20=b", "/bin/sh"])).unwrap();
        assert_eq!(o.typed.iter().map(|t| t.ms).collect::<Vec<_>>(), [10, 20]);
    }

    #[test]
    fn options() {
        let o = parse_args(&s(&["--trace", "--env", "A=1", "/bin/sh", "-c", "--trace"])).unwrap();
        assert!(o.config.trace);
        assert_eq!(o.env, ["A=1"]);
        assert_eq!(o.argv, ["/bin/sh", "-c", "--trace"]);
        let o = parse_args(&s(&["--", "--weird"])).unwrap();
        assert_eq!(o.argv, ["--weird"]);
        assert_eq!(o.report_refusals, None);
        let o = parse_args(&s(&["--report-refusals", "/bin/true"])).unwrap();
        assert_eq!(o.report_refusals, Some(None));
        let o = parse_args(&s(&["--report-refusals-split", "10000", "/bin/true"])).unwrap();
        assert_eq!(o.report_refusals, Some(Some(10000)));
        assert!(parse_args(&s(&["--report-refusals-split", "x", "/bin/true"])).is_err());
        assert!(o.env.iter().any(|e| e.starts_with("PATH=")));
        assert!(parse_args(&s(&["--bogus", "x"])).is_err());
        assert_eq!(parse_mode("720x1280"), Ok((720, 1280, 60)));
        assert_eq!(parse_mode("64x32@30"), Ok((64, 32, 30)));
        for bad in ["0x1", "8193x1", "1x1@0", "1x", "x1", "720"] {
            assert!(parse_mode(bad).is_err(), "{bad}");
        }
        if cfg!(feature = "evdev") {
            assert!(parse_args(&s(&["--touch", "100x100", "/init"])).is_ok());
            let rate = parse_args(&s(&["--touch", "100x100@30", "/init"]));
            assert!(rate.is_err(), "a rate on --touch is refused");
        }
        assert!(parse_args(&s(&["--display-out", "/d/p", "/init"])).is_err());
        assert!(parse_args(&s(&[])).is_err());
        assert_eq!(parse_args(&s(&["/init"])).unwrap().console_loglevel, None);
        let o = parse_args(&s(&["--console-loglevel", "8", "/init"])).unwrap();
        assert_eq!(o.console_loglevel, Some(8));
        assert!(parse_args(&s(&["--console-loglevel", "9", "/init"])).is_err());
        let o = parse_args(&s(&[
            "--cmdline",
            "console=hvc0 quiet",
            "--bootconfig",
            "a.b=1",
            "--bootconfig",
            "a.b=2",
            "--bootconfig",
            "c=",
            "/init",
        ]))
        .unwrap();
        assert_eq!(o.config.cmdline, "console=hvc0 quiet");
        let c = o.config.to_config();
        assert_eq!(
            c.bootconfig,
            [
                ("a.b".to_owned(), vec!["1".to_owned(), "2".to_owned()]),
                ("c".to_owned(), vec![String::new()]),
            ]
        );
        for bad in ["a..b=1", "=1", "a b=1", "nokey", "a=\"'"] {
            assert!(
                parse_args(&s(&["--bootconfig", bad, "/init"])).is_err(),
                "{bad}"
            );
        }
        assert!(parse_args(&s(&["--cmdline", &"x".repeat(2048), "/init"])).is_err());
        assert!(parse_args(&s(&["--cmdline", "a\nb", "/init"])).is_err());
        let o = parse_args(&s(&[
            "--jit-max-records",
            "64",
            "--jit-max-funcs",
            "256",
            "/bin/sh",
        ]))
        .unwrap();
        assert_eq!((o.jit_max_records, o.jit_max_funcs), (64, 256));
        let o = parse_args(&s(&["/bin/sh"])).unwrap();
        assert_eq!(
            (o.jit_max_records, o.jit_max_funcs),
            (DEFAULT_JIT_MAX_RECORDS, DEFAULT_JIT_MAX_FUNCS)
        );
        assert!(parse_args(&s(&["--jit-max-funcs", "1", "/bin/sh"])).is_err());
        assert!(parse_args(&s(&["--jit-max-records", "x", "/bin/sh"])).is_err());
        let o = parse_args(&s(&[
            "--jit-policy",
            "page-insns=16000,rent=2000,warm=64,incremental=1,probe=1,budget=8000,retranslations=4",
            "/bin/sh",
        ]))
        .unwrap();
        let p = o.jit_policy;
        assert_eq!(
            (
                p.page_insns,
                p.rent,
                p.warm,
                p.incremental,
                p.probe,
                p.budget,
                p.retranslations
            ),
            (16000, 2000, 64, true, true, 8000, 4)
        );
        assert_eq!(
            parse_args(&s(&["/bin/sh"])).unwrap().jit_policy,
            wasmshim_aarch64_engine::jit::Policy::default()
        );
        for bad in ["warm", "probe=2", "retranslations=256", "frob=1", "warm=x"] {
            assert!(
                parse_args(&s(&["--jit-policy", bad, "/bin/sh"])).is_err(),
                "{bad}"
            );
        }
        assert_eq!(parse_args(&s(&["/bin/sh"])).unwrap().console, None);
        let o = parse_args(&s(&["--console", "/bin/sh"])).unwrap();
        assert_eq!(o.console, Some((80, 24)));
        let o = parse_args(&s(&["--console-size", "132x43", "/bin/sh"])).unwrap();
        assert_eq!(o.console, Some((132, 43)));
        assert!(parse_args(&s(&["--console-size", "80", "/bin/sh"])).is_err());
        assert_eq!(o.console_rate, None);
        let o = parse_args(&s(&["--console", "--console-rate", "262144", "/bin/sh"])).unwrap();
        assert_eq!(o.console_rate, Some(262_144));
        assert!(
            parse_args(&s(&["--console-rate", "262144", "/bin/sh"])).is_err(),
            "needs --console"
        );
        assert!(parse_args(&s(&["--console", "--console-rate", "0", "/bin/sh"])).is_err());
        let o = parse_args(&s(&["--engine", "profile", "/bin/sh"])).unwrap();
        assert_eq!(o.engine, EngineChoice::Profile);
        assert_eq!(o.profile_out, None);
    }

    #[test]
    fn profile_out_needs_the_feature_and_a_recording_engine() {
        let profiled = parse_args(&s(&[
            "--engine",
            "profile",
            "--profile-out",
            "/out/p",
            "/bin/sh",
        ]));
        if cfg!(feature = "profile-out") {
            assert_eq!(profiled.unwrap().profile_out.as_deref(), Some("/out/p"));
        } else {
            let e = profiled.unwrap_err();
            assert!(e.contains("without the `profile-out` feature"), "{e}");
        }
        if cfg!(feature = "profile-out") {
            // The two-tier engine records what it interpreted; the interpreter alone has
            // nothing to record.
            let auto = parse_args(&s(&["--profile-out", "/out/p", "/bin/sh"])).unwrap();
            assert_eq!(auto.profile_out.as_deref(), Some("/out/p"));
            let e = parse_args(&s(&[
                "--engine",
                "interp",
                "--profile-out",
                "/out/p",
                "/bin/sh",
            ]))
            .unwrap_err();
            assert!(
                e.starts_with("--profile-out needs --engine profile, or the two-tier"),
                "{e}"
            );
        }
    }

    /// A socket with a lookup in flight refuses a checkpoint until every answer it waits for
    /// is in; other sockets are not affected.
    #[test]
    fn a_lookup_in_flight_blocks_its_socket_checkpoint() {
        let l = Lookups::default();
        assert_eq!(l.blocks_checkpoint(7), None);
        l.begin(7);
        l.begin(7);
        assert!(
            l.blocks_checkpoint(7)
                .is_some_and(|w| w.contains("DNS stub"))
        );
        assert_eq!(l.blocks_checkpoint(8), None);
        l.end(7);
        assert!(l.blocks_checkpoint(7).is_some());
        l.end(7);
        assert_eq!(l.blocks_checkpoint(7), None);
        // An end without a begin changes nothing.
        l.end(9);
        assert_eq!(l.blocks_checkpoint(9), None);
    }

    #[test]
    fn dns_stub_needs_net_and_an_address_to_listen_at() {
        let stub = parse_args(&s(&["--dns-stub", "127.0.0.53", "/bin/sh"]));
        if cfg!(feature = "net") {
            assert_eq!(
                stub.unwrap().dns_stub,
                Some("127.0.0.53:53".parse().unwrap())
            );
        } else {
            let e = stub.unwrap_err();
            assert!(e.contains("without the `net` feature"), "{e}");
        }
        assert_eq!(
            parse_stub("127.0.0.53:5353"),
            Ok("127.0.0.53:5353".parse().unwrap())
        );
        assert_eq!(parse_stub("[::1]:53"), Ok("[::1]:53".parse().unwrap()));
        assert_eq!(parse_stub("::1"), Ok("[::1]:53".parse().unwrap()));
        for bad in ["0.0.0.0", "127.0.0.53:0", "224.0.0.251", "resolver", ""] {
            assert!(parse_stub(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn cache_serves_reads_across_chunks() {
        let data: Vec<u8> = (0..(3 * CHUNK + 10)).map(|i| (i % 251) as u8).collect();
        let mut fetches = 0;
        let mut blob = CachedBlob::new(data.len() as u64, |off, len| {
            fetches += 1;
            Ok(data[off as usize..off as usize + len as usize].to_vec())
        });
        let mut buf = vec![0u8; 100];
        blob.read_at(CHUNK - 50, &mut buf).unwrap();
        assert_eq!(
            &buf[..],
            &data[(CHUNK - 50) as usize..(CHUNK + 50) as usize]
        );
        blob.read_at(CHUNK + 5, &mut buf).unwrap();
        assert!(blob.read_at(3 * CHUNK, &mut buf).is_err());
        drop(blob);
        assert_eq!(fetches, 2);
    }

    /// The checkpoint options: what each needs, a restore without a program, and a node built
    /// without the `checkpoint` feature refusing the two that read or write files.
    #[test]
    fn checkpoint_options() {
        let p = |v: &[&str]| parse_args(&s(v));
        let o = p(&[
            "--checkpoint-at",
            "1500",
            "--image-id",
            "sha256:ab",
            "/init",
        ])
        .unwrap();
        assert_eq!(
            (o.checkpoint_at, o.image_id.as_deref()),
            (Some(1500), Some("sha256:ab"))
        );
        assert!(p(&["--checkpoint-when", "/c/now", "/init"]).is_err());
        assert!(p(&["--checkpoint-on", "@@save", "/init"]).is_err());
        assert!(p(&["--checkpoint-stop", "/init"]).is_err());
        let save = p(&[
            "--image-id",
            "i",
            "--checkpoint-out",
            "/c/s",
            "--checkpoint-when",
            "/c/now",
            "--checkpoint-stop",
            "/init",
        ]);
        let restore = p(&["--image-id", "i", "--restore", "/c/s"]);
        if cfg!(feature = "checkpoint") {
            let o = save.unwrap();
            assert_eq!(o.checkpoint_out.as_deref(), Some("/c/s"));
            assert_eq!(o.checkpoint_when.as_deref(), Some("/c/now"));
            assert!(o.checkpoint_stop);
            let on = p(&[
                "--image-id",
                "i",
                "--checkpoint-out",
                "/c/s",
                "--checkpoint-on",
                "@@save",
                "/init",
            ])
            .unwrap();
            assert_eq!(on.checkpoint_on.as_deref(), Some("@@save"));
            assert!(p(&["--checkpoint-out", "/c/s", "--checkpoint-on", "", "/init"]).is_err());
            assert!(
                p(&["--checkpoint-out", "/c/s", "/init"]).is_err(),
                "no trigger"
            );
            let o = restore.unwrap();
            assert_eq!((o.restore.as_deref(), o.argv.len()), (Some("/c/s"), 0));
            assert!(p(&["--console", "--image-id", "i", "--restore", "/c/s"]).is_err());
            assert!(
                p(&["--image-id", "i", "--restore", "/c/s", "/init"]).is_err(),
                "a program"
            );
            assert!(
                p(&["--image-id", "i", "--restore", "/c/s", "--env", "A=1"]).is_err(),
                "an environment"
            );
            assert!(
                p(&["--restore", "/c/s"])
                    .unwrap_err()
                    .contains("--image-id"),
                "no image named"
            );
        } else {
            assert!(save.unwrap_err().contains("`checkpoint` feature"));
            assert!(restore.unwrap_err().contains("`checkpoint` feature"));
        }
    }

    #[test]
    fn the_checkpoint_text_is_found_across_writes_and_once() {
        let mut w = OutputWatch::new(b"@@begin 7\n");
        for part in [&b"x@@beg"[..], b"in 7", b"\n"] {
            assert!(!w.seen());
            w.wrote(part);
        }
        assert!(w.seen());
        let mut w = OutputWatch::new(b"@@begin 7\n");
        w.wrote(b"@@begin 17\n@@begin 7");
        assert!(!w.seen(), "a longer number is not the text");
        for b in b"\n" {
            w.wrote(&[*b]);
        }
        assert!(w.seen());
    }
}
