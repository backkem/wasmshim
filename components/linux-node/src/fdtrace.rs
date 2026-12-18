//! `--trace-fds COMM`: the descriptor calls of the processes whose `comm` is `COMM` (or whose
//! pid it is), one line each on stderr, from report-only probes of the debug hooks
//! ([`wasmshim_kernel::debug`]). Each line says what the descriptor table gained and lost
//! since the process's last line, so descriptors a call installs without saying so (binder's
//! on a read, rights a `recvmsg` takes, the close-on-exec sweep of an `execve`) show at the
//! call that made them. A call completed by a wake (a blocking `accept` or binder read) has no
//! exit stop: what it installed shows at the process's next line.
//!
//! The thread that sends itself `SIGABRT` and a `close` answered `EBADF` also print the
//! thread's stack, walked by its frame records.

use std::collections::BTreeMap;
use std::io::Write;

use wasmshim_kernel::debug::{ProbeSpec, Resume, Stop, StopInfo, StopTarget};
use wasmshim_kernel::observe::Point;
use wasmshim_linux::Kernel;
use wasmshim_linux::debug::MappingKind;

/// The first probe id this module arms.
const FIRST: u32 = 0xFD_000;
const SIGABRT: u64 = 6;
const EBADF: u64 = -9i64 as u64;

/// The calls whose exit is traced.
const EXITS: &[&str] = &[
    "openat",
    "openat2",
    "close",
    "close_range",
    "dup",
    "dup3",
    "fcntl",
    "socket",
    "socketpair",
    "accept",
    "accept4",
    "pipe2",
    "eventfd2",
    "epoll_create1",
    "timerfd_create",
    "signalfd4",
    "inotify_init1",
    "memfd_create",
    "recvmsg",
    "recvmmsg",
    "ioctl",
    "execve",
    "execveat",
    "pidfd_open",
    "pidfd_getfd",
    "perf_event_open",
    "bpf",
    "userfaultfd",
    "io_uring_setup",
    "fsopen",
    "fsmount",
    "open_tree",
];

/// Calls that send a signal, and the argument that is the signal.
const SENDS: &[(&str, usize)] = &[
    ("tgkill", 2),
    ("tkill", 1),
    ("kill", 1),
    ("rt_tgsigqueueinfo", 2),
    ("rt_sigqueueinfo", 1),
];

/// The trace: its filter and each traced process's table as last seen.
pub(crate) struct FdTrace {
    comm: Vec<u8>,
    seen: BTreeMap<u32, Vec<i32>>,
}

impl FdTrace {
    pub(crate) fn new(comm: &str) -> Self {
        Self {
            comm: comm.as_bytes().to_vec(),
            seen: BTreeMap::new(),
        }
    }

    /// Arms the probes on `k`'s observer.
    pub(crate) fn arm(k: &mut Kernel) {
        let mut specs = Vec::new();
        let mut id = FIRST;
        let mut probe = |number: u64, exit: bool, args: [Option<u64>; 6]| {
            specs.push(ProbeSpec {
                id,
                point: Point::Syscall {
                    number: Some(number),
                    exit,
                    tid: None,
                    args,
                    ret_ge: None,
                },
                hits: None,
                hold: false,
                info: true,
            });
            id += 1;
        };
        for name in EXITS {
            if let Some(n) = k.syscall_number(name) {
                probe(n, true, [None; 6]);
            }
        }
        for &(name, at) in SENDS {
            if let Some(n) = k.syscall_number(name) {
                let mut args = [None; 6];
                args[at] = Some(SIGABRT);
                probe(n, false, args);
            }
        }
        k.observer_mut().arm(&specs);
    }

    /// Answers a stop of this module's probes (`None` for another's).
    pub(crate) fn stop(&mut self, stop: &Stop, at: &mut dyn StopTarget) -> Option<Resume> {
        if stop.probe < FIRST || stop.probe >= FIRST + 0x100 {
            return None;
        }
        let Some(StopInfo::Syscall {
            sys,
            number: _,
            tid,
            args,
            name,
            ret,
        }) = stop.info.clone()
        else {
            return Some(Resume::default());
        };
        let k = at.personality()?.downcast_mut::<Kernel>()?;
        let pid = k.process_of_thread(tid)?;
        let p = k.process(pid)?;
        if p.comm != self.comm && self.comm != pid.to_string().as_bytes() {
            return Some(Resume::default());
        }
        let name = name.unwrap_or("?");
        let now = k.core().slice_now;
        let comm = String::from_utf8_lossy(&p.comm).into_owned();
        let mut line = format!("[fds] sys={sys} t={now} pid={pid} tid={tid} {comm} {name}(");
        for (i, a) in args.iter().take(4).enumerate() {
            if i > 0 {
                line.push(',');
            }
            line.push_str(&format!("{:#x}", a));
        }
        line.push(')');
        if (name == "openat" || name == "openat2")
            && let Some(path) = cstr(k, pid, args[1])
        {
            line.push_str(&format!(" {path:?}"));
        }
        match ret {
            Some(r) => line.push_str(&format!(" = {}", r as i64)),
            None => line.push_str(" (entry)"),
        }
        // What the table gained and lost since this process's last line.
        let now_fds = p.fds;
        if let Some(before) = self.seen.get(&pid) {
            let gained: Vec<i32> = now_fds
                .iter()
                .filter(|f| before.binary_search(f).is_err())
                .copied()
                .collect();
            let lost: Vec<i32> = before
                .iter()
                .filter(|f| now_fds.binary_search(f).is_err())
                .copied()
                .collect();
            if !gained.is_empty() {
                line.push_str(&format!(" +{gained:?}"));
            }
            if !lost.is_empty() {
                line.push_str(&format!(" -{lost:?}"));
            }
        }
        self.seen.insert(pid, now_fds);
        let mut err = std::io::stderr().lock();
        let _ = writeln!(err, "{line}");
        let abort = ret.is_none();
        let bad_close = name == "close" && ret == Some(EBADF);
        if abort || bad_close {
            for l in stack(k, pid, tid) {
                let _ = writeln!(err, "[fds]   {l}");
            }
        }
        Some(Resume::default())
    }
}

/// The NUL-terminated string at `addr` of `pid`'s memory, at most 256 bytes.
fn cstr(k: &Kernel, pid: u32, addr: u64) -> Option<String> {
    k.with_memory(pid, |m| {
        let mut out = Vec::new();
        let mut b = [0u8; 1];
        for i in 0..256 {
            if m.read(addr.wrapping_add(i), &mut b).is_err() || b[0] == 0 {
                break;
            }
            out.push(b[0]);
        }
        String::from_utf8_lossy(&out).into_owned()
    })
}

/// Thread `tid`'s stack: each frame's pc, its program and offset in the file, its symbol.
fn stack(k: &mut Kernel, pid: u32, tid: u32) -> Vec<String> {
    let Some(ctx) = k.thread_cpu_mut(tid).map(|c| c.context()) else {
        return vec!["(no registers)".into()];
    };
    let maps = k.mappings(pid);
    k.stack(pid, &ctx)
        .into_iter()
        .enumerate()
        .map(|(i, f)| {
            let place = maps
                .iter()
                .find(|m| m.start <= f.pc && f.pc < m.end)
                .map(|m| match &m.kind {
                    MappingKind::File { path, offset } => format!(
                        "{}+{:#x}",
                        String::from_utf8_lossy(path),
                        f.pc - m.start + offset
                    ),
                    other => format!("{other:?}+{:#x}", f.pc - m.start),
                })
                .unwrap_or_else(|| "?".into());
            format!(
                "#{i:02} pc {:#x} {place} {}",
                f.pc,
                f.symbol.as_deref().unwrap_or("")
            )
        })
        .collect()
}
