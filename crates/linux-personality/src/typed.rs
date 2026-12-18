//! Input typed at virtual times: bytes an embedder schedules for the machine's standard input
//! (its `/dev/console`, and descriptor 0 of the first program) at a virtual instant, so a typed
//! run replays to the instruction whatever the host's speed.
//!
//! Once anything is scheduled ([`Kernel::type_at`]), standard input without an attached console
//! reads what was typed and never the host's stdin: a read takes what is typed and not read
//! yet, waits (the thread alone, not the machine) while more is to come, and reads end of file
//! once the last of it is read. With an attached console the bytes are its keystrokes, as the
//! embedder's would be ([`Kernel::console_input`]), at their instant. The schedule and what is
//! typed and not yet read are saved with a checkpoint.

use std::collections::{BTreeMap, VecDeque};

use wasmshim_linux_abi::Errno;

use crate::kernel::{Kernel, WaitKey};
use crate::objects::{EPOLLHUP, EPOLLIN, EPOLLRDNORM};

/// What is to be typed, and what was typed and is not read yet.
#[derive(Default, Debug, PartialEq, Eq)]
pub(crate) struct Typed {
    /// Bytes to type, by (virtual time, order given).
    pub(crate) due: BTreeMap<(u64, u64), Vec<u8>>,
    /// The order of the next bytes scheduled.
    pub(crate) next: u64,
    /// Typed and not read yet (standard input without a console).
    pub(crate) unread: VecDeque<u8>,
    /// The readers' wait object, once anything was scheduled: standard input reads what is typed
    /// from then on.
    pub(crate) id: Option<u64>,
    /// Moves whenever what can be read changes (epoll's edge).
    pub(crate) generation: u64,
}

impl Kernel {
    /// Types `bytes` at virtual time `at` (ns since boot; a time past is the next moment the
    /// machine runs). Bytes of one instant are typed in the order given. From the first call
    /// on, standard input reads only what is typed (see the module's documentation).
    pub fn type_at(&mut self, at: u64, bytes: Vec<u8>) {
        if self.typed.id.is_none() {
            self.typed.id = Some(self.new_object_id());
        }
        let order = self.typed.next;
        self.typed.next += 1;
        self.typed.due.insert((at, order), bytes);
    }

    /// Whether standard input reads what is typed ([`Kernel::type_at`]): with an attached
    /// console, what is typed is its keystrokes instead.
    pub(crate) fn typing(&self) -> bool {
        self.typed.id.is_some() && !self.has_console()
    }

    /// Types what is due by `now`: an attached console's keystrokes, else standard input's.
    pub(crate) fn expire_typed(&mut self, now: u64) {
        let Some(id) = self.typed.id else {
            return;
        };
        let mut typed = false;
        while let Some(entry) = self.typed.due.first_entry() {
            if entry.key().0 > now {
                break;
            }
            let bytes = entry.remove();
            if self.has_console() {
                self.console_feed(&bytes, now);
            } else {
                self.typed.unread.extend(bytes);
            }
            typed = true;
        }
        // After the last bytes, a reader waiting with nothing left reads end of file.
        if typed {
            self.typed.generation += 1;
            self.object_changed(id);
        }
    }

    /// When the next bytes are typed.
    pub(crate) fn next_typed(&self) -> Option<u64> {
        self.typed.due.keys().next().map(|&(at, _)| at)
    }

    /// A read of standard input while typing: what is typed and not read, up to `buf`'s length;
    /// a wait while more is to come (`EAGAIN` with `nonblock`); end of file after the last.
    pub(crate) fn typed_read(&mut self, buf: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        let Some(id) = self.typed.id else {
            return Ok(0);
        };
        if self.typed.unread.is_empty() {
            if self.typed.due.is_empty() || buf.is_empty() {
                return Ok(0);
            }
            if nonblock {
                return Err(Errno::EAGAIN);
            }
            return Err(self.wait_for(WaitKey::Object(id), None, None));
        }
        let n = buf.len().min(self.typed.unread.len());
        for (dst, src) in buf.iter_mut().zip(self.typed.unread.drain(..n)) {
            *dst = src;
        }
        self.typed.generation += 1;
        Ok(n)
    }

    /// Standard input's readiness while typing, as `EPOLL*` bits, with `also` (what else the
    /// description is ready for: writing, for `/dev/console`), and its generation.
    pub(crate) fn typed_events(&self, also: u32) -> (u32, u64) {
        let t = &self.typed;
        let ev = if !t.unread.is_empty() {
            EPOLLIN | EPOLLRDNORM
        } else if t.due.is_empty() {
            EPOLLIN | EPOLLRDNORM | EPOLLHUP
        } else {
            0
        };
        (ev | also, t.generation)
    }
}
