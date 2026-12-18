//! WASI glue: the [`Host`] over WASI 0.3, the run loop ([`run`]), its extension points
//! ([`NodeExt`]) and, with the default feature `export`, `wasi:cli/run@0.3.0`.
//!
//! An embedder that needs more than the plain node (another socket provider's extensions,
//! devices, a debugger, a paused start) builds its own component on this crate with
//! `default-features = false`, implements [`NodeExt`] and exports `wasi:cli/run` itself, calling
//! [`run`].

#![allow(unsafe_code)] // generated bindings

use std::cell::RefCell;
use std::io::{Read as _, Write as _};
use std::rc::Rc;

use wasip3::clocks::{monotonic_clock, system_clock};
use wasmshim_linux::{Arch, BlobError, Config, Frontend, Host, Kernel, RunStatus, Spawn, vfs::Vfs};

use crate::{CachedBlob, Options, Pause, parse_args};

#[cfg(not(feature = "blob-words"))]
wit_bindgen::generate!({ world: "node-host", path: "../../wit/linux-host" });
#[cfg(feature = "blob-words")]
wit_bindgen::generate!({ world: "node-host-words", path: "../../wit/linux-host" });

use linux::host::blob;

/// Reads `len` bytes of blob `name` at `offset`. With `blob-words` (a node composed with its
/// image provider) the bytes cross the component boundary as words: the adapter between two
/// components copies a list element by element, so bytes would cost one loop turn each.
pub fn blob_read(name: &str, offset: u64, len: u32) -> Result<Vec<u8>, BlobError> {
    #[cfg(feature = "blob-words")]
    let read = {
        linux::host::blob_words::read_words(name, offset, len).map(|words| {
            let mut bytes = Vec::with_capacity(words.len() * 8);
            for w in words {
                bytes.extend_from_slice(&w.to_le_bytes());
            }
            bytes.truncate(len as usize);
            bytes
        })
    };
    #[cfg(not(feature = "blob-words"))]
    let read = blob::read(name, offset, len);
    read.map_err(|e| match e {
        blob::Error::OutOfRange => BlobError::OutOfRange,
        _ => BlobError::Host,
    })
}

/// The size of blob `name`.
pub fn blob_size(name: &str) -> Result<u64, String> {
    blob::size(name).map_err(|e| format!("{e:?}"))
}

// Only a Wasm build exports (a native build of the cdylib cannot carry WIT export names).
#[cfg(all(feature = "export", target_family = "wasm"))]
wasip3::cli::command::export!(Node);

/// Exit status when the node itself fails (bad options, no image, guest deadlock).
const NODE_FAILURE: u8 = 125;

thread_local! {
    /// The node's clock minus the host's: zero, unless the node was restored from a state,
    /// whose instant its clock then reads at the moment of the restore.
    pub static SHIFT: std::cell::Cell<i64> = const { std::cell::Cell::new(0) };
    /// The node's wall clock minus the host's: zero, unless the node was restored from a state,
    /// whose wall time it then reads at the moment of the restore (the clock goes on from the save,
    /// as the monotonic one does).
    static WALL_SHIFT: std::cell::Cell<i64> = const { std::cell::Cell::new(0) };
    /// The bytes of randomness drawn from the host so far ([`draw_random`]).
    static RANDOM_BYTES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// `--checkpoint-on`: the guest's output watched for its text ([`crate::OutputWatch`]).
    static OUTPUT_WATCH: std::cell::RefCell<Option<crate::OutputWatch>> = const { std::cell::RefCell::new(None) };
}

/// Whether the guest wrote `--checkpoint-on`'s text (once: the watch ends with it).
fn output_seen() -> bool {
    OUTPUT_WATCH.with(|w| {
        let mut w = w.borrow_mut();
        let seen = w.as_ref().is_some_and(crate::OutputWatch::seen);
        if seen {
            *w = None;
        }
        seen
    })
}

fn shifted(t: u64, by: i64) -> u64 {
    (i128::from(t) + i128::from(by)).clamp(0, i128::from(u64::MAX)) as u64
}

/// The host's wall clock, in nanoseconds since the Unix epoch.
fn host_wall() -> u64 {
    let t = system_clock::now();
    (t.seconds as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::from(t.nanoseconds))
}

/// The node's wall clock: the host's, plus [`WALL_SHIFT`].
fn wall_now() -> u64 {
    shifted(host_wall(), WALL_SHIFT.with(std::cell::Cell::get))
}

/// The node's monotonic clock: the host's, plus [`SHIFT`].
pub fn device_now() -> u64 {
    shifted(monotonic_clock::now(), SHIFT.with(std::cell::Cell::get))
}

/// A node instant on the host's clock.
fn host_time(t: u64) -> u64 {
    shifted(t, -SHIFT.with(std::cell::Cell::get))
}

/// Fills `buf` from the host's randomness, one `get-random-bytes` call of its size, as the guest
/// asked: the guest's bytes are the host's, call by call, as they were before checkpoints. The
/// bytes drawn are counted. Wasmtime makes each byte of `get-random-bytes` by one draw of its
/// generator, whatever the calls' sizes, so its stream stands where that count says, and a
/// restore draws as many before it goes on (`resume_random`).
fn draw_random(buf: &mut [u8]) {
    let bytes = wasip3::random::random::get_random_bytes(buf.len() as u64);
    let n = bytes.len().min(buf.len());
    buf[..n].copy_from_slice(&bytes[..n]);
    RANDOM_BYTES.with(|b| b.set(b.get() + n as u64));
}

/// Draws and drops the host's randomness, 1 MiB a call, until `bytes` were drawn in all: where a
/// saved run's stream stood ([`draw_random`]).
fn resume_random(bytes: u64) {
    const CALL: u64 = 1 << 20;
    let mut left = bytes.saturating_sub(RANDOM_BYTES.with(std::cell::Cell::get));
    while left > 0 {
        let got = wasip3::random::random::get_random_bytes(left.min(CALL)).len() as u64;
        if got == 0 {
            break;
        }
        left = left.saturating_sub(got);
    }
    RANDOM_BYTES.with(|b| b.set(b.get().max(bytes)));
}

/// What a restore needs from [`run`]: the machine to replace, the loop to wake, and how to make
/// a fresh image mount, engine and configuration.
pub struct Restorer {
    pub kernel: Rc<RefCell<Kernel>>,
    pub shared: Rc<Loop>,
    #[allow(clippy::type_complexity)]
    pub make: Box<dyn Fn() -> Result<(Vfs, Box<dyn Frontend>, Config), String>>,
}

/// The run loop's extension points. Every method's default is the plain node's behaviour.
///
/// **Embedder surface, unstable**: the plain node overrides nothing here, and the methods follow
/// what embedders need (a paused start, a restore, devices), so they may change between
/// versions.
pub trait NodeExt {
    /// The personality's configuration, from the command line, before the kernel is built (and
    /// again for a restored one): what the embedder sets beyond the options.
    fn config(&self, cfg: &mut Config) {
        let _ = cfg;
    }

    /// The kernel exists; nothing has run yet.
    fn attach(&self, kernel: &Rc<RefCell<Kernel>>, opts: &Options) {
        let _ = (kernel, opts);
    }

    /// The socket provider's extensions (TCP abort and no-delay, ICMP echo sockets, socket
    /// checkpoints).
    #[cfg(feature = "net")]
    fn socket_ext(&self) -> Option<Rc<dyn crate::net::SocketExt>> {
        None
    }

    /// After the console, before the first program: attaches devices. Returns whether device
    /// input stays open (something may still wake a guest that waits without a deadline).
    fn start_devices(
        &self,
        kernel: &Rc<RefCell<Kernel>>,
        shared: &Rc<Loop>,
    ) -> Result<bool, String> {
        let _ = (kernel, shared);
        Ok(false)
    }

    /// Before each kernel run (device input).
    fn before_run(&self, kernel: &mut Kernel) {
        let _ = kernel;
    }

    /// After each kernel run (device output).
    fn after_run(&self, kernel: &mut Kernel) {
        let _ = kernel;
    }

    /// The node starts paused: it does not boot, it waits for a restore ([`NodeExt::park`]).
    fn paused(&self) -> bool {
        false
    }

    /// A paused node hands over what a restore needs.
    fn park(&self, restorer: Restorer) {
        let _ = restorer;
    }

    /// The paused node was restored: [`run`] goes on with the restored machine.
    fn restored(&self) -> bool {
        true
    }

    /// The personality drew `words` words of host randomness (8 bytes each, rounded up per
    /// call), just before the draw.
    fn drew_random(&self, words: u64) {
        let _ = words;
    }

    /// `run` is one app of a composed component: a failure is returned, never an `exit`
    /// (which would end the whole component).
    fn composed(&self) -> bool {
        false
    }

    /// An observer stop ([`Host::stop`], [`wasmshim_kernel::debug`]); the default resumes at once.
    fn stop(
        &self,
        stop: &wasmshim_kernel::debug::Stop,
        at: &mut dyn wasmshim_kernel::debug::StopTarget,
    ) -> wasmshim_kernel::debug::Resume {
        let _ = (stop, at);
        wasmshim_kernel::debug::Resume::default()
    }

    /// The program's standard streams, served by the embedder in place of `wasi:cli`'s: for an
    /// embedder that runs programs of its own ([`run_program`]) and reads what they write. The
    /// default (`None`) is `wasi:cli`'s stdin, stdout and stderr.
    fn stdio(&self) -> Option<Rc<dyn Stdio>> {
        None
    }
}

/// A program's standard streams as its embedder serves them ([`NodeExt::stdio`]).
///
/// **Embedder surface, unstable**, as [`NodeExt`] is.
pub trait Stdio {
    /// The program wrote `data` to its standard output, or with `err` to its standard error
    /// (with `--console`, both are the console's output).
    fn write(&self, err: bool, data: &[u8]);

    /// The program reads its standard input (without `--console`): fill `buf` at once and say
    /// how much; 0 is the end of the input. The default: no input at all.
    fn read(&self, buf: &mut [u8]) -> usize {
        let _ = buf;
        0
    }

    /// With `--console`: what was typed since the last call, and whether the input has ended.
    /// The run loop asks on each pass; an embedder with new input wakes it ([`Loop`]'s `wake`,
    /// handed to [`NodeExt::start_devices`]). The default: nothing typed, the input ended.
    fn typed(&self) -> (Vec<u8>, bool) {
        (Vec::new(), true)
    }
}

/// The plain node: no extensions.
pub struct Plain;

impl NodeExt for Plain {}

/// The personality's view of the outside world: WASI 0.3 clocks and random, std stdio (or the
/// embedder's, [`NodeExt::stdio`]).
struct WasiHost {
    ext: Rc<dyn NodeExt>,
    stdio: Option<Rc<dyn Stdio>>,
    /// `--trace-fds`.
    fdtrace: Option<crate::fdtrace::FdTrace>,
}

impl Host for WasiHost {
    fn monotonic_ns(&mut self) -> u64 {
        device_now()
    }
    fn realtime_ns(&mut self) -> u64 {
        wall_now()
    }
    fn random(&mut self, buf: &mut [u8]) {
        self.ext.drew_random((buf.len() as u64).div_ceil(8));
        draw_random(buf);
    }
    fn stdout(&mut self, data: &[u8]) {
        OUTPUT_WATCH.with(|w| {
            if let Some(w) = w.borrow_mut().as_mut() {
                w.wrote(data);
            }
        });
        if let Some(io) = &self.stdio {
            return io.write(false, data);
        }
        // std's stdout is line-buffered: flush, or a prompt without a newline ("# ") would wait
        // for the next newline (a console host sees nothing until a key is typed).
        let mut out = std::io::stdout();
        let _ = out.write_all(data);
        let _ = out.flush();
    }
    fn stderr(&mut self, data: &[u8]) {
        if let Some(io) = &self.stdio {
            return io.write(true, data);
        }
        let _ = std::io::stderr().write_all(data);
    }
    fn stdin(&mut self, buf: &mut [u8]) -> usize {
        if let Some(io) = &self.stdio {
            return io.read(buf);
        }
        std::io::stdin().read(buf).unwrap_or(0)
    }
    fn diag(&mut self, line: &str) {
        let _ = writeln!(std::io::stderr(), "[linux] {line}");
    }

    fn stop(
        &mut self,
        stop: &wasmshim_kernel::debug::Stop,
        at: &mut dyn wasmshim_kernel::debug::StopTarget,
    ) -> wasmshim_kernel::debug::Resume {
        if let Some(r) = self.fdtrace.as_mut().and_then(|t| t.stop(stop, at)) {
            return r;
        }
        self.ext.stop(stop, at)
    }
}

fn fail(msg: &str) -> ! {
    let _ = writeln!(std::io::stderr(), "linux-node: {msg}");
    let _ = std::io::stderr().flush();
    wasip3::cli::exit::exit_with_code(NODE_FAILURE);
    unreachable!("exit_with_code returned")
}

const DEADLOCK: &str = "guest deadlock: every thread is blocked with no deadline";

/// The interfaces netlink, `/proc/net` and the interface ioctls report: `--iface`, or else the
/// socket provider's own ([`crate::net::SocketExt::interfaces`]).
fn provider_interfaces(ext: &dyn NodeExt, cfg: &mut Config) {
    #[cfg(feature = "net")]
    if cfg.interfaces.is_empty()
        && let Some(found) = ext.socket_ext().and_then(|e| e.interfaces())
    {
        cfg.interfaces = found;
    }
    #[cfg(not(feature = "net"))]
    let _ = (ext, cfg);
}

/// What wakes the run loop besides its own deadlines: the network pumps (`net` builds) and the
/// console pump.
#[cfg(feature = "net")]
pub type Loop = crate::net::Shared;

/// What wakes the run loop besides its own deadlines: the console pump.
#[cfg(not(feature = "net"))]
#[derive(Default)]
pub struct Loop {
    pub wake: crate::Notify,
    pub timers: crate::Timers,
}

#[cfg(not(feature = "net"))]
impl Loop {
    fn busy(&self) -> bool {
        false
    }
}

/// Console input read from `wasi:cli/stdin` by the console pump, for the run loop to hand to
/// the kernel.
#[derive(Default)]
struct ConsoleIn {
    data: std::cell::RefCell<Vec<u8>>,
    /// The stream ended.
    eof: std::cell::Cell<bool>,
    /// The kernel was told.
    eof_delivered: std::cell::Cell<bool>,
}

/// Reads the console's input (`wasi:cli/stdin@0.3.0`, raw keystrokes) until it ends.
async fn console_pump(console: std::rc::Rc<ConsoleIn>, shared: std::rc::Rc<Loop>) {
    use wasip3::wit_bindgen::StreamResult;
    let (mut rx, _done) = wasip3::cli::stdin::read_via_stream();
    loop {
        let (result, data) = rx.read(Vec::with_capacity(4096)).await;
        if !data.is_empty() {
            console.data.borrow_mut().extend_from_slice(&data);
            shared.wake.notify();
        }
        if !matches!(result, StreamResult::Complete(_)) {
            break;
        }
    }
    console.eof.set(true);
    shared.wake.notify();
}

/// Waits until the kernel has something to do: its deadline passed, a socket changed (`net`
/// builds), or console input arrived. Timers are spawned and never cancelled: an event that
/// ends the wait early leaves its timer running, and it later causes one spurious wake.
async fn wait(
    shared: &std::rc::Rc<Loop>,
    until: Option<u64>,
    inputs_open: bool,
    clock: &mut crate::ClockKind,
) -> Result<(), String> {
    let now = device_now();
    let seen = shared.wake.generation();
    match crate::pause(until, now, clock.real()) {
        // A pure yield (the deadline is due, or under a real clock nearly due: the quantum's
        // charge, see `pause`): let the pumps and the host run.
        Pause::Yield => yield_checked(until, now, clock).await,
        Pause::Until(t) => {
            if shared.timers.arm(now, t) {
                let s = shared.clone();
                wit_bindgen::spawn_local(async move {
                    monotonic_clock::wait_until(host_time(t)).await;
                    s.timers.fired(t);
                    s.wake.notify();
                });
            }
            shared.wake.changed(seen).await;
        }
        // Blocked on sockets, the console or devices only: wait for them.
        Pause::Events if shared.busy() || inputs_open => shared.wake.changed(seen).await,
        Pause::Events => return Err(DEADLOCK.into()),
    }
    Ok(())
}

/// Yields to the host for a deadline `until` at node instant `now`. If the deadline is still ahead
/// and the clock did not move across the yield, the clock is not real after all
/// ([`crate::ClockKind::yielded`]): the next wait for it is a timer, never another yield.
async fn yield_checked(until: Option<u64>, now: u64, clock: &mut crate::ClockKind) {
    wit_bindgen::yield_async().await;
    if until.is_some_and(|t| t > now) {
        clock.yielded(now, device_now());
    }
}

/// Writes the profile file of this run (`--engine profile`, or the pages the two-tier engine
/// interpreted) to `path` (feature `profile-out`), a
/// file in a directory the host preopened.
///
/// Through `wasi:filesystem@0.2` directly, with positional writes only: each is one `write`
/// call, which a host can complete before it returns. `std::fs` writes through an output
/// stream, which a host may finish on another thread; a deterministic host that runs on one
/// thread and moves virtual time whenever the node waits cannot tell that wait from a deadlock.
#[cfg(all(feature = "profile-out", target_family = "wasm"))]
fn write_profile(path: &str) -> Result<(), String> {
    let bytes = crate::profile()
        .or_else(wasmshim_aarch64_engine::dispatch::interpreted_profile)
        .unwrap_or_default()
        .encode();
    write_file(path, &bytes)
}

/// Writes `bytes` as the whole of file `path`, in a directory the host preopened: through
/// `wasi:filesystem@0.2` positional writes, for the reason [`write_profile`] gives.
#[cfg(all(any(feature = "profile-out", feature = "drm"), target_family = "wasm"))]
fn write_file(path: &str, bytes: &[u8]) -> Result<(), String> {
    use wasip2::filesystem::types::{DescriptorFlags, OpenFlags, PathFlags};
    let (dir, file) = preopened(path)?;
    let file = dir
        .open_at(
            PathFlags::empty(),
            &file,
            OpenFlags::CREATE | OpenFlags::TRUNCATE,
            DescriptorFlags::WRITE,
        )
        .map_err(|e| e.to_string())?;
    let mut at = 0;
    while at < bytes.len() {
        match file.write(&bytes[at..], at as u64) {
            Ok(0) => return Err("the host wrote nothing".into()),
            Ok(n) => at += usize::try_from(n).map_err(|e| e.to_string())?,
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

/// The preopened directory that holds `path`, and the rest of `path` in it.
#[cfg(all(
    any(feature = "profile-out", feature = "drm", feature = "checkpoint"),
    target_family = "wasm"
))]
fn preopened(path: &str) -> Result<(wasip2::filesystem::types::Descriptor, String), String> {
    wasip2::filesystem::preopens::get_directories()
        .into_iter()
        .find_map(|(dir, name)| {
            let name = name.trim_end_matches('/');
            let rest = path.strip_prefix(name)?.strip_prefix('/')?;
            Some((dir, rest.to_owned()))
        })
        .ok_or_else(|| "no preopened directory holds it".to_owned())
}

/// What hands a file's bytes to a sink, in pieces, in order.
#[cfg(feature = "checkpoint")]
type Pieces<'a> = dyn FnMut(&mut dyn FnMut(&[u8])) + 'a;

/// The pieces `produce` hands its sink, written as file `path` whole or not at all: to
/// `path.partial` as they come (16 MiB at a time, positional writes), then renamed over `path`,
/// so an embedder that waits for `path` never reads half of it. The bytes written.
#[cfg(all(feature = "checkpoint", target_family = "wasm"))]
fn write_file_whole(path: &str, produce: &mut Pieces<'_>) -> Result<u64, String> {
    use wasip2::filesystem::types::{DescriptorFlags, OpenFlags, PathFlags};
    const BUFFER: usize = 1 << 24;
    let partial = format!("{path}.partial");
    let (dir, from) = preopened(&partial)?;
    let (_, to) = preopened(path)?;
    let file = dir
        .open_at(
            PathFlags::empty(),
            &from,
            OpenFlags::CREATE | OpenFlags::TRUNCATE,
            DescriptorFlags::WRITE,
        )
        .map_err(|e| e.to_string())?;
    let mut at = 0u64;
    let mut failed = None;
    let mut buf = Vec::with_capacity(BUFFER);
    let flush = |buf: &mut Vec<u8>, at: &mut u64| -> Result<(), String> {
        let mut done = 0;
        while done < buf.len() {
            match file.write(&buf[done..], *at) {
                Ok(0) => return Err("the host wrote nothing".into()),
                Ok(n) => {
                    let n = usize::try_from(n).map_err(|e| e.to_string())?;
                    done += n;
                    *at += n as u64;
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        buf.clear();
        Ok(())
    };
    produce(&mut |piece| {
        if failed.is_some() {
            return;
        }
        buf.extend_from_slice(piece);
        if buf.len() >= BUFFER {
            failed = flush(&mut buf, &mut at).err();
        }
    });
    if let Some(e) = failed {
        return Err(e);
    }
    flush(&mut buf, &mut at)?;
    drop(file);
    dir.rename_at(&from, &dir, &to).map_err(|e| e.to_string())?;
    Ok(at)
}

/// The whole of file `path`, in a directory the host preopened: positional reads, for the reason
/// `write_profile` gives.
#[cfg(all(feature = "checkpoint", target_family = "wasm"))]
fn read_file(path: &str) -> Result<Vec<u8>, String> {
    use wasip2::filesystem::types::{DescriptorFlags, OpenFlags, PathFlags};
    let (dir, file) = preopened(path)?;
    let file = dir
        .open_at(
            PathFlags::empty(),
            &file,
            OpenFlags::empty(),
            DescriptorFlags::READ,
        )
        .map_err(|e| e.to_string())?;
    let size = file.stat().map_err(|e| e.to_string())?.size;
    let mut out = Vec::with_capacity(usize::try_from(size).map_err(|e| e.to_string())?);
    while (out.len() as u64) < size {
        let want = (size - out.len() as u64).min(1 << 24);
        let (bytes, end) = file
            .read(want, out.len() as u64)
            .map_err(|e| e.to_string())?;
        out.extend_from_slice(&bytes);
        if end || bytes.is_empty() {
            break;
        }
    }
    Ok(out)
}

/// Whether file `path` exists, in a directory the host preopened.
#[cfg(all(feature = "checkpoint", target_family = "wasm"))]
fn file_exists(path: &str) -> bool {
    use wasip2::filesystem::types::PathFlags;
    preopened(path).is_ok_and(|(dir, file)| dir.stat_at(PathFlags::empty(), &file).is_ok())
}

/// [`write_file_whole`], [`read_file`] and [`file_exists`] off wasm (the node's native tests):
/// the host's file system.
#[cfg(all(feature = "checkpoint", not(target_family = "wasm")))]
fn write_file_whole(path: &str, produce: &mut Pieces<'_>) -> Result<u64, String> {
    use std::io::Write as _;
    let partial = format!("{path}.partial");
    let mut file =
        std::io::BufWriter::new(std::fs::File::create(&partial).map_err(|e| e.to_string())?);
    let (mut at, mut failed) = (0u64, None);
    produce(&mut |piece| {
        if failed.is_none() {
            failed = file.write_all(piece).err();
            at += piece.len() as u64;
        }
    });
    if let Some(e) = failed {
        return Err(e.to_string());
    }
    file.flush().map_err(|e| e.to_string())?;
    drop(file);
    std::fs::rename(&partial, path).map_err(|e| e.to_string())?;
    Ok(at)
}

#[cfg(all(feature = "checkpoint", not(target_family = "wasm")))]
fn read_file(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| e.to_string())
}

#[cfg(all(feature = "checkpoint", not(target_family = "wasm")))]
fn file_exists(path: &str) -> bool {
    std::path::Path::new(path).exists()
}

/// `--drm`: the display the node attached, its frames taken after each run and its latest picture
/// kept (and written out with `--display-out`). Frames of other displays are dropped: a node
/// with `--drm` has no embedder taking them.
#[cfg(feature = "drm")]
struct Screen {
    index: u32,
    width: usize,
    pixels: Vec<u8>,
    height: usize,
    frames: u64,
    /// Whether the display has shown something: frames carry only rows that changed, so a
    /// display lit black makes none, and its picture is taken whole once, when it lights.
    lit: bool,
    out: Option<String>,
}

#[cfg(feature = "drm")]
impl Screen {
    /// Attaches the display of `--drm` to `kernel`.
    fn attach(
        kernel: &mut Kernel,
        (width, height, hz): (u32, u32, u32),
        out: Option<String>,
        now: u64,
    ) -> Result<Self, String> {
        let mode = wasmshim_linux::devices::FbMode {
            width,
            height,
            refresh_num: hz,
            refresh_den: 1,
        };
        let index = kernel
            .attach_drm(mode, now)
            .map_err(|e| format!("--drm: {e:?}"))?;
        let (width, height) = (width as usize, height as usize);
        Ok(Self {
            index,
            width,
            height,
            pixels: vec![0; width * height * 4],
            frames: 0,
            lit: false,
            out,
        })
    }

    /// The display of `--drm` that restored `kernel` holds: its picture starts empty and is
    /// taken whole at the first pass, as when a display lights.
    fn restored(
        kernel: &Kernel,
        (width, height, _): (u32, u32, u32),
        out: Option<String>,
    ) -> Result<Self, String> {
        let index = kernel
            .drm_display()
            .ok_or("--drm: the restored machine has no display")?;
        let (width, height) = (width as usize, height as usize);
        Ok(Self {
            index,
            width,
            height,
            pixels: vec![0; width * height * 4],
            frames: 0,
            lit: false,
            out,
        })
    }

    /// Takes the frames the last run made; with `stats`, a line for each.
    fn take(&mut self, kernel: &mut Kernel, host: &mut dyn Host, stats: bool) {
        let frames = kernel.take_frames();
        let mut changed = false;
        for f in frames.iter().filter(|f| f.index == self.index) {
            let row = self.width * 4;
            let at = f.y as usize * row;
            let Some(dst) = self.pixels.get_mut(at..at + f.pixels.len()) else {
                continue;
            };
            dst.copy_from_slice(&f.pixels);
            self.frames += 1;
            changed = true;
            if stats {
                host.diag(&format!(
                    "display {}: vblank {} at {} ns, rows {}..{}",
                    f.index,
                    f.vblank,
                    f.at,
                    f.y,
                    f.y + f.height
                ));
            }
        }
        if !self.lit
            && let Some(s) = kernel
                .fb_screens(device_now())
                .into_iter()
                .find(|s| s.index == self.index)
            && s.pixels.len() == self.pixels.len()
        {
            self.pixels = s.pixels;
            self.lit = true;
            changed = true;
            if stats {
                host.diag(&format!("display {}: lit at {} ns", s.index, s.at));
            }
        }
        if changed
            && let Some(path) = &self.out
            && let Err(e) = write_file(path, &self.ppm())
        {
            host.diag(&format!("--display-out {path}: {e}"));
        }
    }

    /// The picture as a binary PPM (`P6`): XRGB8888 (B, G, R, X in memory) to R, G, B.
    fn ppm(&self) -> Vec<u8> {
        let mut out = format!("P6\n{} {}\n255\n", self.width, self.height).into_bytes();
        out.reserve(self.width * self.height * 3);
        for px in self.pixels.as_chunks::<4>().0 {
            out.extend([px[2], px[1], px[0]]);
        }
        out
    }
}

/// [`write_file`] off wasm (the node's native tests): the host's file system.
#[cfg(all(feature = "drm", not(target_family = "wasm")))]
fn write_file(path: &str, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| e.to_string())
}

/// `--checkpoint-at`, `--checkpoint-when`: what keeps the machine from a checkpoint now, then the
/// checkpoint, on standard error; with `--checkpoint-out` (`out`: where, and the machine it is
/// made for, [`crate::checkpoint::machine`]) it is saved there, deflated. `Ok(true)` once saved;
/// a checkpoint `--checkpoint-out` cannot save is an `Err`. The node's clock stands still under a
/// deterministic host, so each step also has a line of its own: the host's times are between
/// them.
fn check_checkpoint(
    k: &mut Kernel,
    host: &mut WasiHost,
    out: Option<(
        &str,
        &std::collections::BTreeMap<String, wasmshim_cbor::Value>,
    )>,
) -> Result<bool, String> {
    let at = device_now();
    host.diag(&format!(
        "checkpoint: t={at} node memory {} MiB before",
        node_memory() >> 20
    ));
    host.diag(&format!("checkpoint: t={at} {}", k.memory_report()));
    let blockers = k.checkpoint_blockers();
    if blockers.is_empty() {
        host.diag(&format!("checkpoint: t={at} nothing named blocks it"));
    }
    for (what, n) in &blockers {
        host.diag(&format!("checkpoint: t={at} blocked by {what} (x{n})"));
    }
    let t = monotonic_clock::now();
    let took = |t: u64| monotonic_clock::now().saturating_sub(t) / 1_000_000;
    let mut snap = match k.checkpoint() {
        Ok(snap) => snap,
        Err(e) => {
            let line = format!("checkpoint: t={at} refused after {} ms: {e}", took(t));
            host.diag(&line);
            return match out {
                Some((path, _)) => Err(format!("--checkpoint-out {path}: {e}")),
                None => Ok(false),
            };
        }
    };
    let ms = took(t);
    let (chunks, chunk_bytes) = snap.chunk_stats();
    host.diag(&format!(
        "checkpoint: t={at} taken in {ms} ms: {} pages, body {} bytes, {chunks} chunks of {chunk_bytes} bytes",
        snap.page_count(),
        snap.body.len(),
    ));
    let Some((path, machine)) = out else {
        let t = monotonic_clock::now();
        let mut bytes = 0;
        snap.write_deflated(&mut |piece| bytes += piece.len());
        host.diag(&format!(
            "checkpoint: t={at} deflated to {bytes} bytes in {} ms",
            took(t)
        ));
        return Ok(false);
    };
    #[cfg(feature = "checkpoint")]
    {
        use crate::checkpoint::{AT, RANDOM_BYTES as DRAWN, WALL};
        use wasmshim_cbor::Value;
        snap.meta = machine.clone();
        snap.meta.insert(AT.into(), Value::Uint(at));
        snap.meta.insert(WALL.into(), Value::Uint(wall_now()));
        let drawn = RANDOM_BYTES.with(std::cell::Cell::get);
        snap.meta.insert(DRAWN.into(), Value::Uint(drawn));
        let t = monotonic_clock::now();
        let bytes = write_file_whole(path, &mut |sink| snap.write_deflated(sink))
            .map_err(|e| format!("--checkpoint-out {path}: {e}"))?;
        drop(snap);
        host.diag(&format!(
            "checkpoint: t={at} saved to {path} in {} ms: {bytes} bytes, deflated; node memory {} MiB",
            took(t),
            node_memory() >> 20
        ));
        Ok(true)
    }
    #[cfg(not(feature = "checkpoint"))]
    {
        let _ = (&mut snap, machine);
        Err(format!(
            "--checkpoint-out {path}: this node is built without the `checkpoint` feature"
        ))
    }
}

/// `--restore PATH`: the checkpoint saved there, checked against the machine this run makes
/// (`ours`), and the saved run's clock and drawn randomness ([`crate::checkpoint::state`]).
#[cfg(feature = "checkpoint")]
fn read_checkpoint(
    path: &str,
    ours: &std::collections::BTreeMap<String, wasmshim_cbor::Value>,
    host: &mut WasiHost,
) -> Result<(wasmshim_linux::Snapshot, crate::checkpoint::Saved), String> {
    let bad = |e: String| format!("--restore {path}: {e}");
    let t = monotonic_clock::now();
    let took = |t: u64| monotonic_clock::now().saturating_sub(t) / 1_000_000;
    let bytes = read_file(path).map_err(bad)?;
    host.diag(&format!(
        "restore: read {} bytes from {path} in {} ms",
        bytes.len(),
        took(t)
    ));
    let t = monotonic_clock::now();
    // Its kind, version and machine are checked as soon as they are read, before its body and
    // pages are inflated and hashed.
    let snap =
        wasmshim_linux::Snapshot::decode_compact_checked(&bytes, &mut |kind, version, meta| {
            if kind != wasmshim_linux::SNAPSHOT_KIND || version != wasmshim_linux::SNAPSHOT_VERSION
            {
                return Err(format!(
                    "the snapshot's format is {kind} version {version}, this node's {} version {}",
                    wasmshim_linux::SNAPSHOT_KIND,
                    wasmshim_linux::SNAPSHOT_VERSION
                ));
            }
            crate::checkpoint::check(meta, ours)
        })
        .map_err(|e| bad(e.to_string()))?;
    drop(bytes);
    let saved = crate::checkpoint::state(&snap.meta).map_err(bad)?;
    host.diag(&format!(
        "restore: decoded {} pages in {} ms",
        snap.page_count(),
        took(t)
    ));
    Ok((snap, saved))
}

/// The plain node's `wasi:cli/run`.
#[cfg(all(feature = "export", target_family = "wasm"))]
struct Node;

#[cfg(all(feature = "export", target_family = "wasm"))]
impl wasip3::exports::cli::run::Guest for Node {
    async fn run() -> Result<(), ()> {
        run(Rc::new(Plain)).await
    }
}

/// The node: parses the command line, mounts the image, boots the program (or waits for a
/// restore, [`NodeExt::paused`]) and runs the machine until it exits. The result is what
/// `wasi:cli/run` returns: a program's failure exits the component with its status (or, for one
/// app of a composed component, [`NodeExt::composed`], is returned), and the node's own failure
/// exits it with 125.
#[allow(clippy::result_unit_err)]
pub async fn run(ext: Rc<dyn NodeExt>) -> Result<(), ()> {
    let args: Vec<String> = wasip3::cli::environment::get_arguments()
        .into_iter()
        .skip(1)
        .collect();
    let code = match run_program(ext.clone(), &args).await {
        Ok(code) => code,
        Err(e) => fail(&e),
    };
    if code != 0 {
        if ext.composed() {
            // One app of a composed component returns its failure instead of calling `exit`,
            // which would trap the whole component.
            let _ = writeln!(std::io::stderr(), "[linux] exit status {code}");
            return Err(());
        }
        wasip3::cli::exit::exit_with_code(code);
    }
    Ok(())
}

/// Runs one program to its end and answers its exit status as a shell reports it (`128 + n`
/// for a signal `n`): from `args`, the node's options and then the program, as its command line
/// takes them. The node's own failures (bad options, no image, a guest deadlock) are an `Err`
/// with their words; nothing here exits the component.
///
/// For an embedder that runs programs of its own, one after another or side by side, in the
/// same instance: each call boots a fresh machine (its own kernel, image mount and sockets).
/// What should outlive a program the embedder seeds in [`NodeExt::attach`] and reads back in
/// [`NodeExt::after_run`] (the kernel's `vfs`); its standard streams are the embedder's with
/// [`NodeExt::stdio`].
///
/// **Embedder surface, unstable**, as [`NodeExt`] is.
pub async fn run_program(ext: Rc<dyn NodeExt>, args: &[String]) -> Result<u8, String> {
    let opts = parse_args(args)?;
    // The run-time tier before the engine is chosen: `auto` takes the two-tier engine when it
    // is on.
    #[cfg(feature = "jit")]
    crate::jit::enable(
        opts.jit_threshold,
        opts.jit_max_records,
        opts.jit_max_funcs,
        opts.jit_policy,
    );
    // The engine in the host: opened, and its run-time tier set as the in-node one would be.
    #[cfg(feature = "engine-link")]
    if crate::is_link(opts.engine) {
        crate::link::configure(
            &crate::link::remote()?,
            opts.jit_threshold,
            opts.jit_max_records,
            opts.jit_max_funcs,
            opts.jit_policy,
        );
    }

    let image = opts.image.clone();
    let size = blob_size(&image).map_err(|e| format!("image {image:?}: {e}"))?;
    let name = image.clone();
    // Host reads of the image (count, bytes), for `--stats`.
    let traffic = std::rc::Rc::new(std::cell::Cell::new((0u64, 0u64)));
    let counted = traffic.clone();
    let cached = CachedBlob::new(size, move |offset, len| {
        let (n, bytes) = counted.get();
        counted.set((n + 1, bytes + u64::from(len)));
        blob_read(&name, offset, len)
    });
    let mut vfs = Vfs::new();
    vfs.mount_image(Box::new(cached))
        .map_err(|e| format!("image {image:?}: {e}"))?;

    let stdio = ext.stdio();
    let mut host = WasiHost {
        ext: ext.clone(),
        stdio: stdio.clone(),
        fdtrace: opts.trace_fds.as_deref().map(crate::fdtrace::FdTrace::new),
    };
    let (frontend, tier) = crate::try_frontend(opts.engine)?;
    // `--profile-out` on the two-tier engine: record the code pages it interprets.
    #[cfg(feature = "profile-out")]
    if opts.profile_out.is_some() && opts.engine != crate::EngineChoice::Profile {
        if tier.is_none() {
            return Err(
                "--profile-out: this node runs no translated code (no translations linked); use --engine profile".into(),
            );
        }
        wasmshim_aarch64_engine::dispatch::record_interpreted(
            wasmshim_aarch64_engine::dispatch::INTERPRETED_FLOOR,
        );
    }
    // Shared so control calls can read it while `run` waits; never borrowed across an await.
    let mut cfg = opts.config.to_config();
    provider_interfaces(ext.as_ref(), &mut cfg);
    ext.config(&mut cfg);
    // What a checkpoint of this run is bound to, and what a restore must find.
    #[cfg(feature = "checkpoint")]
    let machine = crate::checkpoint::machine(&opts, size);
    // `--restore`: the saved machine in place of a boot; the node's clock and the host's
    // randomness go on from where the saved run's stood.
    #[cfg(feature = "checkpoint")]
    let saved = match &opts.restore {
        Some(path) => Some((path.as_str(), read_checkpoint(path, &machine, &mut host)?)),
        None => None,
    };
    #[cfg(not(feature = "checkpoint"))]
    let saved: Option<(&str, (wasmshim_linux::Snapshot, crate::checkpoint::Saved))> = None;
    let is_restored = saved.is_some();
    let kernel = match saved {
        Some((path, (snap, state))) => {
            let at = state.at;
            let t = monotonic_clock::now();
            let k = Kernel::restore(cfg, Arch::Aarch64, frontend, vfs, &snap)
                .map_err(|e| format!("--restore {path}: {}", e.0))?;
            drop(snap);
            let shift = |saved: u64, host: u64| {
                (i128::from(saved) - i128::from(host))
                    .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
            };
            SHIFT.with(|s| s.set(shift(at, monotonic_clock::now())));
            WALL_SHIFT.with(|s| s.set(shift(state.wall, host_wall())));
            resume_random(state.random_bytes);
            host.diag(&format!(
                "restore: t={at} the machine is back in {} ms; node memory {} MiB",
                monotonic_clock::now().saturating_sub(t) / 1_000_000,
                node_memory() >> 20
            ));
            host.diag(&format!("restore: t={at} {}", k.memory_report()));
            k
        }
        None => Kernel::new(cfg, Arch::Aarch64, frontend, vfs),
    };
    let kernel = std::rc::Rc::new(std::cell::RefCell::new(kernel));
    if let Some(split) = opts.report_refusals {
        kernel.borrow_mut().report_refusals(split);
    }
    ext.attach(&kernel, &opts);
    if opts.trace_fds.is_some() {
        crate::fdtrace::FdTrace::arm(&mut kernel.borrow_mut());
    }
    let shared = std::rc::Rc::new(Loop::default());
    #[cfg(feature = "net")]
    {
        shared.set_socket_ext(ext.socket_ext());
        shared.set_dns_stub(opts.dns_stub);
        kernel
            .borrow_mut()
            .set_network(Box::new(crate::net::WasiNet::new(shared.clone())));
    }
    // After every restore: a node built without `net` refuses a machine whose sockets were
    // a network provider's.
    if is_restored {
        kernel
            .borrow_mut()
            .reattach_network()
            .map_err(|e| format!("--restore: {}", e.0))?;
    }
    // `--console-loglevel`: the kernel log's console, on standard error (0 on a boot without it;
    // a restored machine keeps its own unless it is given).
    if let Some(level) = opts.console_loglevel.or((!is_restored).then_some(0)) {
        kernel.borrow_mut().set_console_loglevel(level);
    }
    // With `--console`, stdio is a terminal; its input is a raw byte stream read from
    // wasi:cli/stdin by a pump task, or typed by the embedder ([`Stdio::typed`]).
    let console = opts.console.map(|(cols, rows)| {
        kernel.borrow_mut().attach_console(rows, cols);
        kernel.borrow_mut().set_console_hints(opts.console_hints);
        if opts.console_rate.is_some() {
            kernel
                .borrow_mut()
                .set_console_output_capacity(Some(crate::CONSOLE_QUEUE));
        }
        let c = std::rc::Rc::new(ConsoleIn::default());
        if stdio.is_none() {
            wit_bindgen::spawn_local(console_pump(c.clone(), shared.clone()));
        }
        c
    });
    // Devices, before the first program starts.
    let hid_open = ext.start_devices(&kernel, &shared)?;
    #[cfg(feature = "drm")]
    let mut screen = match opts.drm {
        // A restored machine has its display: the node shows it whole at the first pass.
        Some(mode) if is_restored => Some(Screen::restored(
            &kernel.borrow(),
            mode,
            opts.display_out.clone(),
        )?),
        Some(mode) => Some(Screen::attach(
            &mut kernel.borrow_mut(),
            mode,
            opts.display_out.clone(),
            host.monotonic_ns(),
        )?),
        None => None,
    };
    // A restored machine has its input devices and what their script had left; `--input` adds
    // its steps, timed from the restore.
    #[cfg(feature = "evdev")]
    attach_input(
        &mut kernel.borrow_mut(),
        &opts,
        host.monotonic_ns(),
        !is_restored,
    )?;
    // `--type`: bytes typed at standard input at virtual times, from boot or from the restore
    // (a restored machine keeps what the saved run had left to type).
    {
        let base = host.monotonic_ns();
        let enter = if opts.console.is_some() { b'\r' } else { b'\n' };
        for t in &opts.typed {
            let mut bytes = t.bytes.clone();
            if t.enter {
                bytes.push(enter);
            }
            let at = base.saturating_add(t.ms.saturating_mul(1_000_000));
            kernel.borrow_mut().type_at(at, bytes);
        }
    }
    // Files handed to the machine on its disk's partitions, booted or restored.
    #[cfg(feature = "checkpoint")]
    for (name, path) in &opts.disk_load {
        let bytes = read_file(path).map_err(|e| format!("--disk-load {name}={path}: {e}"))?;
        kernel
            .borrow_mut()
            .load_partition(name, &bytes)
            .map_err(|e| format!("--disk-load {name}={path}: {e}"))?;
        host.diag(&format!(
            "disk-load: partition {name} holds the {} bytes of {path}",
            bytes.len()
        ));
    }
    // A node built paused does not boot; a restore replaces its machine, and the loop below
    // runs the restored machine.
    if ext.paused() {
        let (image, engine, cfg) = (opts.image.clone(), opts.engine, opts.config.clone());
        let ext2 = ext.clone();
        ext.park(Restorer {
            kernel: kernel.clone(),
            shared: shared.clone(),
            make: Box::new(move || {
                let size = blob_size(&image).map_err(|e| format!("image {image:?}: {e}"))?;
                let name = image.clone();
                let cached =
                    CachedBlob::new(size, move |offset, len| blob_read(&name, offset, len));
                let mut vfs = Vfs::new();
                vfs.mount_image(Box::new(cached))
                    .map_err(|e| format!("image {image:?}: {e}"))?;
                let mut cfg = cfg.to_config();
                provider_interfaces(ext2.as_ref(), &mut cfg);
                ext2.config(&mut cfg);
                Ok((vfs, crate::try_frontend(engine)?.0, cfg))
            }),
        });
        while !ext.restored() {
            let seen = shared.wake.generation();
            shared.wake.changed(seen).await;
        }
    } else if !is_restored {
        let spawn = Spawn {
            path: opts.argv[0].clone().into_bytes(),
            argv: opts.argv.iter().map(|a| a.clone().into_bytes()).collect(),
            envp: opts.env.iter().map(|e| e.clone().into_bytes()).collect(),
        };
        let spawned = kernel.borrow_mut().spawn(&spawn, &mut host);
        if let Err(e) = spawned {
            return Err(format!("{}: {e}", opts.argv[0]));
        }
    }
    let started = monotonic_clock::now();
    // `--console-rate`: the console's output goes down a line of that speed, on the node's clock.
    let mut line = opts
        .console_rate
        .map(|rate| crate::ConsoleLine::new(rate, device_now()));
    // `--stats` and `--stats-every` time the node's waits; a run without them reads no clock
    // for it.
    let measuring = opts.stats || opts.stats_every.is_some();
    let (mut next_tick, mut next_threads) = (0u64, 0u64);
    #[cfg(feature = "engine-link")]
    let mut link_calls_seen = 0u64;
    // What the engine had interpreted by code page at the last second.
    let mut interp_seen = std::collections::BTreeMap::new();
    if opts.stats_every.is_some() && tier.is_some() {
        wasmshim_aarch64_engine::dispatch::count_interpreted_pages();
    }
    #[cfg(feature = "engine-link")]
    if opts.stats_every.is_some() && crate::is_link(opts.engine) {
        crate::link::remote()?.count_interpreted_pages();
    }
    // Waits by why: a yield between quanta, until a deadline (a guest timer or the quantum's
    // charge), for input only. Each: how many, and nanoseconds of the host's clock.
    let mut waited = [(0u64, 0u64); 3];
    // Deadline waits by the time asked (up to 1, 4, 16 ms, more): how many, asked, taken (ns).
    let mut asked = [(0u64, 0u64, 0u64); 4];
    // Whether the clock is real (it moved while the node ran): then short deadlines are
    // yields, not host timers (`pause`).
    let mut clock = crate::ClockKind::default();
    // `--checkpoint-at`: the instant, on the node's clock, of the one checkpoint.
    let mut checkpoint_due = opts.checkpoint_at.map(|ms| ms.saturating_mul(1_000_000));
    // `--checkpoint-when`: when the node next looks for the embedder's file.
    #[cfg(feature = "checkpoint")]
    let mut checkpoint_look = opts.checkpoint_when.as_ref().map(|_| device_now());
    // `--checkpoint-on`: the text the guest's output is watched for.
    if let Some(text) = &opts.checkpoint_on {
        OUTPUT_WATCH.with(|w| {
            *w.borrow_mut() = Some(crate::OutputWatch::new(text.as_bytes()));
        });
    }
    // What a saved checkpoint is bound to (`--checkpoint-out`).
    #[cfg(feature = "checkpoint")]
    let checkpoint_out = opts.checkpoint_out.as_deref().map(|p| (p, &machine));
    #[cfg(not(feature = "checkpoint"))]
    let checkpoint_out: Option<(
        &str,
        &std::collections::BTreeMap<String, wasmshim_cbor::Value>,
    )> = None;
    // Whether `--checkpoint-out` (or a look without it) saved the machine.
    #[cfg_attr(not(feature = "checkpoint"), allow(unused_mut, unused_variables))]
    let mut checkpoint_saved = false;
    let status = loop {
        if let Some(c) = &console {
            // The embedder's console: what it typed since the last pass.
            if let Some(io) = &stdio {
                let (typed, ended) = io.typed();
                c.data.borrow_mut().extend_from_slice(&typed);
                if ended {
                    c.eof.set(true);
                }
            }
            let typed = std::mem::take(&mut *c.data.borrow_mut());
            if !typed.is_empty() {
                kernel.borrow_mut().console_input(&typed, &mut host);
            }
            if c.eof.get() && !c.eof_delivered.get() {
                c.eof_delivered.set(true);
                kernel.borrow_mut().console_eof();
            }
        }
        ext.before_run(&mut kernel.borrow_mut());
        let console_open = console.as_ref().is_some_and(|c| !c.eof_delivered.get());
        let before = device_now();
        let ran = kernel.borrow_mut().run(&mut host);
        clock.observe(before, device_now());
        ext.after_run(&mut kernel.borrow_mut());
        let now = device_now();
        // A machine that exited or rebooted is not saved: the run ends below.
        let ended = matches!(ran, RunStatus::Exited(_) | RunStatus::Rebooted(_));
        #[cfg_attr(not(feature = "checkpoint"), allow(unused_mut))]
        let mut due = checkpoint_due.is_some_and(|due| now >= due);
        if output_seen() {
            due = true;
        }
        #[cfg(feature = "checkpoint")]
        if let (Some(look), Some(path)) = (checkpoint_look, &opts.checkpoint_when)
            && now >= look
        {
            checkpoint_look = Some(now.saturating_add(100_000_000));
            if file_exists(path) {
                due = true;
            }
        }
        if due && !ended {
            checkpoint_due = None;
            #[cfg(feature = "checkpoint")]
            {
                checkpoint_look = None;
            }
            let saved = check_checkpoint(&mut kernel.borrow_mut(), &mut host, checkpoint_out)?;
            checkpoint_saved |= saved;
            if saved && opts.checkpoint_stop {
                host.diag("checkpoint: saved; the run stops (--checkpoint-stop)");
                break wasmshim_linux::ExitStatus::Code(0);
            }
        }
        #[cfg(feature = "drm")]
        if let Some(s) = screen.as_mut() {
            s.take(&mut kernel.borrow_mut(), &mut host, opts.stats);
        }
        // `--stats-every MS`: a timeline of the guest's work on the host's clock.
        if let Some(every) = opts.stats_every {
            let now = monotonic_clock::now();
            if now >= next_tick {
                next_tick = now.saturating_add(every.saturating_mul(1_000_000));
                let retired = kernel.borrow().retired();
                let (jit, interp, steps) = tier.as_ref().map_or((0, 0, 0), |t| {
                    let s = t.borrow().stats;
                    (s.insns_jit, s.insns_interp, s.steps)
                });
                let w = waited.map(|(_, ns)| ns / 1_000_000);
                host.diag(&format!(
                    "tick: t={now} retired={retired} translated={jit} interpreted={interp} steps={steps} waited-ms=yield:{}/deadline:{}/input:{}",
                    w[0],
                    w[1],
                    w[2]
                ));
                // The engine in the host: its counters, and the link's calls since the last line.
                #[cfg(feature = "engine-link")]
                if crate::is_link(opts.engine) {
                    // Every counter so far, as the line at exit has them (differences between two
                    // lines are the interval's).
                    let c = kernel.borrow().engine_counters();
                    let get = |n: &str| c.iter().find(|(k, _)| *k == n).map_or(0, |(_, v)| *v);
                    let calls = crate::link::calls();
                    let all: String = c.iter().map(|(k, v)| format!(" {k}={v}")).collect();
                    host.diag(&format!(
                        "link: t={now} translated={} interpreted={} calls={calls} calls-since={}{all}",
                        get("insns-translated"),
                        get("insns-interpreted"),
                        calls - link_calls_seen,
                    ));
                    link_calls_seen = calls;
                }
                // Each second: the live threads (retired, last syscall, state) and the
                // syscalls entered so far, so a timeline shows which thread ran and how.
                if now >= next_threads {
                    next_threads = now.saturating_add(1_000_000_000);
                    let k = kernel.borrow();
                    for line in k.thread_report() {
                        host.diag(&format!("threads: t={now} {line}"));
                    }
                    host.diag(&format!("{} t={now}", k.memory_report()));
                    let calls: Vec<String> = k
                        .syscall_report()
                        .into_iter()
                        .map(|(name, n, blocked)| format!("{name}={n}/{blocked}"))
                        .collect();
                    host.diag(&format!("syscalls: t={now} {}", calls.join(" ")));
                    if tier.is_some() {
                        use wasmshim_aarch64_engine::dispatch::{interpreted_pages, space_of};
                        let pages = interpreted_pages();
                        interpreted_by_mapping(
                            &k,
                            pages,
                            space_of,
                            &mut interp_seen,
                            now,
                            &mut host,
                        );
                    }
                    #[cfg(feature = "engine-link")]
                    if crate::is_link(opts.engine)
                        && let Ok(r) = crate::link::remote()
                    {
                        let pages = r.interpreted_pages();
                        interpreted_by_mapping(
                            &k,
                            pages,
                            crate::link::space_of,
                            &mut interp_seen,
                            now,
                            &mut host,
                        );
                    }
                }
            }
        }
        // What the line carries now; a writer it frees runs before time moves on.
        let mut line_due = None;
        if let Some(line) = &mut line {
            let mut k = kernel.borrow_mut();
            let n = line.take(device_now(), k.console_output_pending());
            if n > 0 && k.drain_console(n, &mut host) > 0 && !matches!(ran, RunStatus::Exited(_)) {
                continue;
            }
            line_due = line.due(k.console_output_pending());
        }
        // The checkpoint's own instants wake an idle guest too: `--checkpoint-at`'s, and the
        // next look for `--checkpoint-when`'s file.
        #[cfg(feature = "checkpoint")]
        let checkpoint_next = match (checkpoint_due, checkpoint_look) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        #[cfg(not(feature = "checkpoint"))]
        let checkpoint_next = checkpoint_due;
        let wake = match (line_due, checkpoint_next) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let ran = match (ran, wake) {
            (RunStatus::Wait { until }, Some(due)) => RunStatus::Wait {
                until: Some(until.map_or(due, |t| t.min(due))),
            },
            (ran, _) => ran,
        };
        match ran {
            RunStatus::Exited(status) => {
                // Whatever still waits for the line goes out at once: nothing is lost at exit.
                let mut k = kernel.borrow_mut();
                let pending = k.console_output_pending();
                k.drain_console(pending, &mut host);
                break status;
            }
            // The guest restarted, halted or powered the machine off: the run ends, as a virtual
            // machine told not to reboot ends, with status 0 and a line saying how.
            RunStatus::Rebooted(how) => {
                let mut k = kernel.borrow_mut();
                let pending = k.console_output_pending();
                k.drain_console(pending, &mut host);
                host.diag(&reboot_line(how, k.reboot_command()));
                break wasmshim_linux::ExitStatus::Code(0);
            }
            // Without a network or a console nothing but time can wake the guest.
            #[cfg(not(feature = "net"))]
            // `t` is on the node's clock: after a restore it differs from the host's.
            RunStatus::Wait { until: Some(t) } if console.is_none() && !hid_open => {
                let now = device_now();
                match (clock.real(), crate::pause(Some(t), now, true)) {
                    (true, Pause::Yield) => yield_checked(Some(t), now, &mut clock).await,
                    _ => monotonic_clock::wait_until(host_time(t)).await,
                }
            }
            // Not measuring: the wait as it is, with no clock read around it.
            RunStatus::Wait { until } if !measuring => {
                wait(&shared, until, console_open || hid_open, &mut clock).await?
            }
            RunStatus::Wait { until } => {
                // `--stats`: how long the node waited, by why (`waited`).
                let (before, now) = (monotonic_clock::now(), device_now());
                let kind = match crate::pause(until, now, clock.real()) {
                    Pause::Yield => 0,
                    Pause::Until(_) => 1,
                    Pause::Events => 2,
                };
                wait(&shared, until, console_open || hid_open, &mut clock).await?;
                let took = monotonic_clock::now().saturating_sub(before);
                waited[kind].0 += 1;
                waited[kind].1 += took;
                // A deadline wait: what it asked for against what it took, by what it asked.
                if let (1, Some(t)) = (kind, until) {
                    let asked_ns = t.saturating_sub(now);
                    let b = match asked_ns {
                        0..=1_000_000 => 0,
                        1_000_001..=4_000_000 => 1,
                        4_000_001..=16_000_000 => 2,
                        _ => 3,
                    };
                    asked[b].0 += 1;
                    asked[b].1 += asked_ns;
                    asked[b].2 += took;
                }
            }
        }
    };
    for line in kernel.borrow().refusal_report() {
        host.diag(&line);
    }
    // A run told to save that ended without saving says so; told to stop at the save, it fails.
    if let Some((path, _)) = checkpoint_out
        && !checkpoint_saved
    {
        host.diag(&format!(
            "checkpoint: the run ended with nothing saved to {path} (the time, text or file never came)"
        ));
        if opts.checkpoint_stop {
            return Err(format!(
                "--checkpoint-out {path}: the run ended with nothing saved"
            ));
        }
    }
    if opts.stats {
        // The monotonic clock is real under stock wasmtime (MIPS is meaningful there) and
        // virtual under a deterministic host (where it equals retired x ns-per-insn plus idle
        // time).
        let elapsed = monotonic_clock::now().saturating_sub(started);
        host.diag(&kernel.borrow().memory_report());
        let retired = kernel.borrow().retired();
        host.diag(&format!(
            "stats: retired={retired} elapsed={elapsed}ns mips={:.1} blob-reads={} blob-bytes={}",
            retired as f64 * 1e3 / elapsed.max(1) as f64,
            traffic.get().0,
            traffic.get().1
        ));
        #[cfg(feature = "drm")]
        if let Some(s) = &screen {
            host.diag(&format!("display {}: frames={}", s.index, s.frames));
        }
        // The node's waits, by why (host clock: real under stock wasmtime).
        host.diag(&format!(
            "waits: yield={}/{}ms deadline={}/{}ms input={}/{}ms",
            waited[0].0,
            waited[0].1 / 1_000_000,
            waited[1].0,
            waited[1].1 / 1_000_000,
            waited[2].0,
            waited[2].1 / 1_000_000
        ));
        let ms = |ns: u64| ns as f64 / 1e6;
        host.diag(&format!(
            "waits by time asked: <=1ms {}: {:.0}/{:.0}ms, <=4ms {}: {:.0}/{:.0}ms, <=16ms {}: {:.0}/{:.0}ms, more {}: {:.0}/{:.0}ms (asked/taken)",
            asked[0].0,
            ms(asked[0].1),
            ms(asked[0].2),
            asked[1].0,
            ms(asked[1].1),
            ms(asked[1].2),
            asked[2].0,
            ms(asked[2].1),
            ms(asked[2].2),
            asked[3].0,
            ms(asked[3].1),
            ms(asked[3].2)
        ));
        if let Some(tier) = tier {
            // Engine counters (wall-clock only; never guest-visible).
            let s = tier.borrow().stats;
            host.diag(&format!(
                "engine: translated={} interpreted={} calls={} steps={} blocks={}",
                s.insns_jit, s.insns_interp, s.jit_calls, s.steps, s.interp_blocks
            ));
            // The rest of the dispatcher's counters, and the TLB fills translated code asked for.
            host.diag(&format!(
                "dispatch: budget-exits={} exit-jumps={} absent={} absent-translated={} stale={} current={} epoch-moves={} fills={}",
                s.budget_exits,
                s.exit_jumps,
                s.jumps_absent,
                s.jumps_absent_translated,
                s.jumps_stale,
                s.jumps_current,
                s.epoch_moves,
                wasmshim_aarch64_engine::dispatch::fills()
            ));
            // Feature `step-stats`: steps by class, the most interpreted blocks and pages, the
            // most stepped shapes.
            #[cfg(feature = "step-stats")]
            for (name, n) in crate::step_stats() {
                host.diag(&format!("step-stats: {name} {n}"));
            }
        }
        // The engine in the host: its counters and the link's calls.
        #[cfg(feature = "engine-link")]
        if crate::is_link(opts.engine) {
            let c: Vec<String> = kernel
                .borrow()
                .engine_counters()
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            host.diag(&format!("link: {}", c.join(" ")));
        }
        if let Some(p) =
            crate::profile().or_else(wasmshim_aarch64_engine::dispatch::interpreted_profile)
        {
            // `--engine profile`: what the profile holds (heat: the block entries counted in
            // its pages). `--profile-out` on the two-tier engine: the pages it interpreted
            // (heat: their interpreted instructions).
            host.diag(&format!(
                "profile: pages={} entries={} heat={}",
                p.pages.len(),
                p.entries(),
                p.heat.values().sum::<u64>()
            ));
        }
        if let (Some(j), Some(r)) = (
            wasmshim_aarch64_engine::jit::stats(),
            wasmshim_aarch64_engine::jit::records(),
        ) {
            host.diag(&format!(
                "jit: hot={} compiled={} cached={} declined={} refused={} funcs={} insns={} wasm={}B evicted={} live-funcs={} records={} retranslated={} deferred={} renting={} probed={}/{}",
                j.hot, j.compiled, j.cache_hits, j.declined, j.refused, j.funcs, j.insns,
                j.wasm_bytes, j.evicted, r.funcs, r.pages + r.translations, j.retranslated,
                j.deferred, j.renting, j.probed, j.probes
            ));
        }
    }
    // `--jit-log`: what the tier compiled, to time the translator with natively.
    #[cfg(feature = "jit-model")]
    if opts.jit_log {
        for (bytes, entries) in wasmshim_aarch64_engine::model::take_compiles() {
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            let entries: Vec<String> = entries.iter().map(u16::to_string).collect();
            host.diag(&format!("jit-page {hex} {}", entries.join(",")));
        }
    }
    // The guest is done: what it ran is the whole profile. After `--stats`, so the run's own
    // numbers never include it.
    #[cfg(all(feature = "profile-out", target_family = "wasm"))]
    if let Some(path) = &opts.profile_out
        && let Err(e) = write_profile(path)
    {
        return Err(format!("--profile-out {path}: {e}"));
    }
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    Ok(status.shell_code())
}

/// `--stats-every`, each second: the instructions interpreted since the last second by where they
/// ran, code mapped from a file or other code (anonymous memory, shared memory of memfd or ashmem:
/// code made at run time), what ran where no process maps it now, and the five mappings that
/// ran the most. `pages` are the engine's counts so far by (address space as `tag` names it,
/// page number).
fn interpreted_by_mapping(
    k: &Kernel,
    pages: Vec<((u64, u64), u64)>,
    tag: impl Fn(&dyn wasmshim_cpu::GuestMemory) -> Option<u64>,
    seen: &mut std::collections::BTreeMap<(u64, u64), u64>,
    now: u64,
    host: &mut dyn Host,
) {
    let spaces: std::collections::BTreeMap<u64, u32> = k.memory_tags(tag).into_iter().collect();
    let (mut file, mut anon, mut unmapped) = (0u64, 0u64, 0u64);
    let mut by: std::collections::BTreeMap<String, u64> = Default::default();
    for (page, n) in pages {
        // A count started afresh can read below what was seen: nothing ran since, by this count.
        let ran = n.saturating_sub(seen.insert(page, n).unwrap_or(0));
        if ran == 0 {
            continue;
        }
        match spaces
            .get(&page.0)
            .and_then(|&pid| k.mapping_at(pid, page.1 << 12))
        {
            Some((name, _, of_file)) => {
                *if of_file { &mut file } else { &mut anon } += ran;
                *by.entry(name).or_default() += ran;
            }
            None => unmapped += ran,
        }
    }
    let mut top: Vec<(String, u64)> = by.into_iter().collect();
    top.sort_by_key(|t| std::cmp::Reverse(t.1));
    let top: Vec<String> = top
        .iter()
        .take(5)
        .map(|(name, n)| format!("{name}={n}"))
        .collect();
    host.diag(&format!(
        "interpreted: t={now} file={file} anon={anon} unmapped={unmapped} top: {}",
        top.join(" ")
    ));
}

/// `--touch`, `--keys` and `--input`: the input devices attached at boot (with `attach`; a
/// restored machine has them, in the same order), and the frames the script schedules for them,
/// its times counted from `boot` (the clock now).
#[cfg(feature = "evdev")]
fn attach_input(k: &mut Kernel, opts: &Options, boot: u64, attach: bool) -> Result<(), String> {
    use wasmshim_linux::evdev::{Capabilities, script, uapi};
    let mut next = 0u32;
    let mut device = |caps| {
        let n = next;
        next += 1;
        if attach {
            k.attach_input(caps)
                .map_err(|e| format!("an input device: {e:?}"))
        } else {
            Ok(n)
        }
    };
    let touch = match opts.touch {
        Some((w, h)) => Some(device(Capabilities::touchscreen(
            "wasmshim touchscreen",
            w,
            h,
            10,
        ))?),
        None => None,
    };
    let keys = [uapi::KEY_POWER, uapi::KEY_VOLUMEDOWN, uapi::KEY_VOLUMEUP];
    let keys = match opts.keys {
        true => Some(device(Capabilities::buttons("wasmshim buttons", &keys))?),
        false => None,
    };
    let Some(text) = &opts.input else {
        return Ok(());
    };
    for step in script::parse(text, opts.touch)? {
        let dev = match step.target {
            script::Target::Touch => touch,
            _ => keys,
        }
        .ok_or("--input: a key needs --keys")?;
        match step.when {
            script::When::AfterOpen(t) => k.input_after_open(t, dev, step.events),
            script::When::At(t) => k.input_at(boot.saturating_add(t), dev, step.events),
            _ => {}
        }
    }
    Ok(())
}

/// The line the node prints when the guest ended the machine with `reboot(2)`.
fn reboot_line(how: wasmshim_linux::Reboot, command: Option<&[u8]>) -> String {
    use wasmshim_linux::Reboot;
    match (how, command) {
        (Reboot::Restart, Some(c)) => {
            format!("reboot: restart ({})", String::from_utf8_lossy(c))
        }
        (Reboot::Restart, None) => "reboot: restart".to_owned(),
        (Reboot::Halt, _) => "reboot: halt".to_owned(),
        (Reboot::PowerOff, _) => "reboot: power off".to_owned(),
        _ => "reboot".to_owned(),
    }
}

/// The node's own memory, in bytes: its linear memory, which only grows, so the most it has
/// held so far (0 off wasm).
pub(crate) fn node_memory() -> u64 {
    #[cfg(target_family = "wasm")]
    {
        core::arch::wasm32::memory_size(0) as u64 * 65536
    }
    #[cfg(not(target_family = "wasm"))]
    {
        0
    }
}
