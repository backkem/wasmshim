//! The kernel's log, `/dev/kmsg`, `/proc/kmsg` and `syslog(2)` (kernel/printk/printk.c, Linux 6.6;
//! Documentation/ABI/testing/dev-kmsg; proc(5), syslog(2)).
//!
//! A write is one record: an optional `<N>` prefix (the low three bits the level, the rest the
//! facility, `LOG_USER` if none), then the text up to the first NUL, without one trailing
//! newline, at most 1023 bytes. Records live in a ring of [`LOG_BUF_LEN`] bytes of text and
//! [`LOG_RECORDS`] records; the oldest go first. Each open reads from its own sequence number,
//! kept as the description's offset, starting at the oldest record: a read gives one record as
//! `prio,seq,usec,-;text\n` (bytes below space, from 127 and `\` as `\xNN`), `EPIPE` once when
//! the records it was at were overwritten (and goes on from the oldest), `EINVAL` (the record
//! skipped) when the buffer is too small, and waits or says `EAGAIN` when it has read them all.
//! `lseek(fd, 0, SEEK_SET | SEEK_DATA)` goes to the oldest record, `SEEK_END` past the newest.
//! Writes are not rate limited: the kernel runs as with `printk.devkmsg=on`.
//!
//! The console shows a record whose level is below the console log level (`console_loglevel`,
//! Linux's `loglevel=`), as `[seconds.micros] text` and a newline (`printk.time=1`), on the
//! node's standard error. The level is 0 unless the embedder sets one
//! ([`Kernel::set_console_loglevel`]), so by default the console shows nothing. `syslog(2)`'s
//! console actions change it from inside, as on Linux; `/proc/sys/kernel/printk` is not offered.
//!
//! `/proc/kmsg` and `syslog(2)`'s reads share one reading position, the kernel's: what one
//! reader is given, no other reader is, and a new open goes on from there. A read gives whole
//! records while they fit, each line of a record as `<prio>[seconds.micros] line\n`; when not
//! even the first fits, as much of it as does, and the next read, whoever makes it, the rest.
//! Records overwritten before they were read are skipped without a word (from knowledge).
//! `/proc/kmsg` waits, or says `EAGAIN`, while nothing is unread, is readable to `poll` while
//! something is, and takes no writes (`EIO`).
//!
//! Who reads: `/proc/kmsg` is root's (mode 0400) and its open needs `CAP_SYSLOG`, as does every
//! action of `syslog(2)` but reading the whole log (the newest records that fit, taking nothing)
//! and its size; those two, and an open of `/dev/kmsg` to read, need it too while
//! `kernel.dmesg_restrict` is 1, and an open to write only does not. The permission is asked
//! before the arguments are looked at, and at the open only: a descriptor keeps what its open was
//! allowed. Each was seen on Linux 6.18 but the SELinux check (`system:syslog_*`, from
//! knowledge), which `poll` does not ask here.
//!
//! The console level `syslog(2)` sets, like the embedder's, is not kept by a checkpoint; the
//! reading position is.
//!
//! Programs write the log; the kernel itself writes in it with the feature `selinux`, whose
//! denials it records there as Linux's `avc` lines, and when process 1 ends (Linux's panic
//! line).

use std::collections::VecDeque;

use wasmshim_linux_abi::Errno;

use crate::kernel::{Kernel, Tid, WaitKey};

/// Bytes of text the log holds (`CONFIG_LOG_BUF_SHIFT=17`).
pub(crate) const LOG_BUF_LEN: usize = 1 << 17;
/// Records the log holds, however short (printk's descriptor ring: one for each 32 bytes of
/// the buffer, `PRB_AVGBITS`).
pub(crate) const LOG_RECORDS: usize = LOG_BUF_LEN >> 5;
/// The most a write may carry (`PRINTKRB_RECORD_MAX`).
const RECORD_MAX: usize = 1024;
/// `default_message_loglevel`: the level of a write without a prefix (`KERN_WARNING`).
const DEFAULT_LEVEL: u32 = 4;
/// `LOG_USER`: the facility of a write without one.
const LOG_USER: u32 = 1;

/// One record of the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    pub(crate) seq: u64,
    /// Monotonic time of the write, in nanoseconds.
    pub(crate) ts_ns: u64,
    /// `facility << 3 | level`.
    pub(crate) prio: u32,
    pub(crate) text: Vec<u8>,
}

/// The kernel's log.
#[derive(Default, Debug)]
pub(crate) struct Kmsg {
    /// The object its readers wait on, made at its first use (so a machine that never touches
    /// the log numbers its objects as before).
    pub(crate) id: Option<u64>,
    pub(crate) records: VecDeque<Record>,
    /// The sequence number the next record gets.
    pub(crate) next: u64,
    /// Bytes of text held.
    pub(crate) bytes: usize,
    /// The console log level: records of a lower level go to the console.
    pub(crate) console_level: u32,
    /// Console lines not yet handed to the host.
    pub(crate) console: Vec<u8>,
    /// The reading position of `/proc/kmsg` and `syslog(2)`'s reads, which every reader
    /// shares: the next record and how many bytes of its text were already given.
    pub(crate) syslog: (u64, u64),
    /// The oldest record `syslog(2)`'s whole-log reads give (`SYSLOG_ACTION_CLEAR` moves it).
    pub(crate) clear: u64,
    /// The console level `SYSLOG_ACTION_CONSOLE_OFF` put aside, until `CONSOLE_ON`.
    pub(crate) console_saved: Option<u32>,
}

impl Kmsg {
    /// The oldest record's sequence number (`next` when there is none).
    pub(crate) fn first(&self) -> u64 {
        self.records.front().map_or(self.next, |r| r.seq)
    }

    /// Appends what one write carried, as `devkmsg_write` does.
    fn push(&mut self, data: &[u8], ts_ns: u64) {
        let (mut level, mut facility, mut line) = (DEFAULT_LEVEL, LOG_USER, data);
        if let Some(rest) = data.strip_prefix(b"<") {
            let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
            if rest.get(digits) == Some(&b'>') {
                // simple_strtoul: decimal, wrapping as an unsigned long would, then 32 bits.
                let u = rest[..digits].iter().fold(0u64, |n, d| {
                    n.wrapping_mul(10).wrapping_add(u64::from(d - b'0'))
                }) as u32;
                level = u & 7;
                if u >> 3 != 0 {
                    facility = u >> 3;
                }
                line = &rest[digits + 1..];
            }
        }
        let mut text = &line[..line.iter().position(|&b| b == 0).unwrap_or(line.len())];
        text = &text[..text.len().min(RECORD_MAX - 1)];
        if let Some(t) = text.strip_suffix(b"\n") {
            text = t;
        }
        self.record(facility.wrapping_shl(3) | level, text, ts_ns);
    }

    /// Appends one record of priority `prio` (`facility << 3 | level`).
    fn record(&mut self, prio: u32, text: &[u8], ts_ns: u64) {
        if prio & 7 < self.console_level {
            // Each line of a record gets the time stamp, as Linux's console prints it.
            let stamp = format!(
                "[{:5}.{:06}] ",
                ts_ns / 1_000_000_000,
                (ts_ns / 1000) % 1_000_000
            );
            let text = text.strip_suffix(b"\n").unwrap_or(text);
            for line in text.split(|&b| b == b'\n') {
                self.console.extend_from_slice(stamp.as_bytes());
                self.console.extend_from_slice(line);
                self.console.push(b'\n');
            }
        }
        let seq = self.next;
        self.next += 1;
        self.bytes += text.len();
        self.records.push_back(Record {
            seq,
            ts_ns,
            prio,
            text: text.to_vec(),
        });
        while self.bytes > LOG_BUF_LEN || self.records.len() > LOG_RECORDS {
            let Some(old) = self.records.pop_front() else {
                break;
            };
            self.bytes -= old.text.len();
        }
    }

    /// The record at `seq`, or the oldest after it.
    fn at(&self, seq: u64) -> Option<&Record> {
        let first = self.first();
        let i = seq.saturating_sub(first);
        self.records.get(usize::try_from(i).ok()?)
    }

    /// `/dev/kmsg`'s readiness for a reader at `seq`: readable, and whether what it was at is
    /// gone.
    pub(crate) fn ready(&self, seq: u64) -> (bool, bool) {
        (seq < self.next, seq < self.first())
    }

    /// The shared reading position, moved past records that were overwritten: to the oldest
    /// there is, from its start (Linux skips them without a word).
    fn syslog_at(&mut self) -> (u64, u64) {
        let first = self.first();
        if self.syslog.0 < first {
            self.syslog = (first, 0);
        }
        self.syslog
    }

    /// Records the shared position has not passed (`SYSLOG_ACTION_SIZE_UNREAD` from
    /// `/proc/kmsg`).
    pub(crate) fn unread(&self) -> u64 {
        self.next - self.syslog.0.max(self.first())
    }

    /// The bytes a read would give of them all (`SYSLOG_ACTION_SIZE_UNREAD` from `syslog(2)`).
    fn unread_bytes(&mut self) -> u64 {
        let (seq, given) = self.syslog_at();
        let all: u64 = self
            .records
            .iter()
            .filter(|r| r.seq >= seq)
            .map(|r| syslog_form(r).len() as u64)
            .sum();
        all.saturating_sub(given)
    }

    /// One read of at most `size` bytes at the shared position, as Linux's `syslog_print`
    /// reads: whole records while they fit; when not even the first fits, as much of it as
    /// does, its rest left for the next read. Moves the position past what it gave.
    fn take(&mut self, size: usize) -> Vec<u8> {
        let mut out = Vec::new();
        while out.len() < size {
            let (seq, given) = self.syslog_at();
            let Some(text) = self.at(seq).map(syslog_form) else {
                break;
            };
            let rest = text
                .get(usize::try_from(given).unwrap_or(usize::MAX)..)
                .unwrap_or_default();
            let room = size - out.len();
            if rest.len() <= room {
                out.extend_from_slice(rest);
                self.syslog = (seq + 1, 0);
            } else {
                if out.is_empty() {
                    out.extend_from_slice(&rest[..room]);
                    self.syslog.1 += room as u64;
                }
                break;
            }
        }
        out
    }

    /// The newest records whose text fits in `size` bytes, from the oldest that whole-log reads
    /// give, as Linux's `syslog_print_all` gives them; with `clear`, whole-log reads give
    /// nothing older from then on.
    fn read_all(&mut self, size: usize, clear: bool) -> Vec<u8> {
        let from = self.clear.max(self.first());
        let texts: Vec<Vec<u8>> = self
            .records
            .iter()
            .filter(|r| r.seq >= from)
            .map(syslog_form)
            .collect();
        let mut total: usize = texts.iter().map(Vec::len).sum();
        let mut skip = 0;
        while total > size && skip < texts.len() {
            total -= texts[skip].len();
            skip += 1;
        }
        if clear {
            self.clear = self.next;
        }
        texts[skip..].concat()
    }
}

/// A record as `/proc/kmsg` and `syslog(2)` show it: each of its lines as
/// `<prio>[seconds.micros] line` and a newline (Linux's `record_print_text` for syslog, with
/// `printk.time=1`).
fn syslog_form(r: &Record) -> Vec<u8> {
    let head = format!(
        "<{}>[{:5}.{:06}] ",
        r.prio,
        r.ts_ns / 1_000_000_000,
        (r.ts_ns / 1000) % 1_000_000
    );
    let mut out = Vec::new();
    for line in r.text.split(|&b| b == b'\n') {
        out.extend_from_slice(head.as_bytes());
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out
}

/// A record as a read of `/dev/kmsg` shows it.
fn format(r: &Record) -> Vec<u8> {
    let mut out = format!("{},{},{},-;", r.prio, r.seq, r.ts_ns / 1000).into_bytes();
    for &c in &r.text {
        if !(b' '..127).contains(&c) || c == b'\\' {
            out.extend_from_slice(format!("\\x{c:02x}").as_bytes());
        } else {
            out.push(c);
        }
    }
    out.push(b'\n');
    out
}

impl Kernel {
    /// Sets the console log level (Linux's `loglevel=`): records of a level below it are shown on
    /// the node's standard error from now on. 0, the default, shows none; 8 shows every level.
    pub fn set_console_loglevel(&mut self, level: u32) {
        self.kmsg.console_level = level.min(8);
    }

    /// Hands the console lines written since the last call to the host's standard error.
    pub(crate) fn flush_kmsg_console(&mut self, host: &mut dyn crate::Host) {
        if !self.kmsg.console.is_empty() {
            let lines = std::mem::take(&mut self.kmsg.console);
            host.stderr(&lines);
        }
    }

    fn kmsg_id(&mut self) -> u64 {
        match self.kmsg.id {
            Some(id) => id,
            None => {
                let id = self.new_object_id();
                self.kmsg.id = Some(id);
                id
            }
        }
    }

    /// A record of the kernel's own (`printk`): facility 0, `LOG_KERN`, which a program's
    /// write cannot give; at most [`RECORD_MAX`] bytes less one.
    pub(crate) fn printk(&mut self, level: u32, text: &[u8], now_ns: u64) {
        let text = &text[..text.len().min(RECORD_MAX - 1)];
        self.kmsg.record(level & 7, text, now_ns);
        let id = self.kmsg_id();
        self.object_changed(id);
    }

    /// A write to `/dev/kmsg`.
    pub(crate) fn kmsg_write(&mut self, data: &[u8], now_ns: u64) -> Result<usize, Errno> {
        if data.len() > RECORD_MAX {
            return Err(Errno::EINVAL);
        }
        self.kmsg.push(data, now_ns);
        let id = self.kmsg_id();
        self.object_changed(id);
        Ok(data.len())
    }

    /// A read of `/dev/kmsg` by a description at `seq`: the record's bytes and the sequence
    /// number the description goes on from, or the error with that number.
    pub(crate) fn kmsg_read(
        &mut self,
        seq: u64,
        len: usize,
        nonblock: bool,
    ) -> (Result<Vec<u8>, Errno>, u64) {
        let Some(r) = self.kmsg.at(seq) else {
            if nonblock {
                return (Err(Errno::EAGAIN), seq);
            }
            let id = self.kmsg_id();
            return (Err(self.wait_for(WaitKey::Object(id), None, None)), seq);
        };
        if r.seq != seq {
            return (Err(Errno::EPIPE), r.seq);
        }
        let bytes = format(r);
        if bytes.len() > len {
            return (Err(Errno::EINVAL), seq + 1);
        }
        (Ok(bytes), seq + 1)
    }

    /// `lseek` on `/dev/kmsg`: the sequence number it goes to.
    pub(crate) fn kmsg_seek(&self, offset: u64, whence: u64) -> Result<u64, Errno> {
        use wasmshim_linux_abi::consts::seek;
        const SEEK_DATA: u64 = 3;
        if offset != 0 {
            return Err(Errno::ESPIPE);
        }
        match whence {
            seek::SEEK_SET | SEEK_DATA => Ok(self.kmsg.first()),
            seek::SEEK_END => Ok(self.kmsg.next),
            _ => Err(Errno::EINVAL),
        }
    }
}

/// `syslog(2)`'s actions (`SYSLOG_ACTION_*`).
pub(crate) mod action {
    pub const CLOSE: u64 = 0;
    pub const OPEN: u64 = 1;
    pub const READ: u64 = 2;
    pub const READ_ALL: u64 = 3;
    pub const READ_CLEAR: u64 = 4;
    pub const CLEAR: u64 = 5;
    pub const CONSOLE_OFF: u64 = 6;
    pub const CONSOLE_ON: u64 = 7;
    pub const CONSOLE_LEVEL: u64 = 8;
    pub const SIZE_UNREAD: u64 = 9;
    pub const SIZE_BUFFER: u64 = 10;
}

/// The least console level `CONSOLE_OFF` and `CONSOLE_LEVEL` leave (`CONSOLE_LOGLEVEL_MIN`).
const CONSOLE_MIN: u32 = 1;

impl Kernel {
    /// Whether `tid` may take `act` of the log, as Linux's `check_syslog_permissions` and the
    /// SELinux hook decide: an action that needs `CAP_SYSLOG` without it is `EPERM`. Every action
    /// needs it but reading the whole log and its size, and those too while
    /// `kernel.dmesg_restrict` is 1 (Linux 6.18 was seen to: root without `CAP_SYSLOG`, with
    /// `CAP_SYS_ADMIN` or not, refused `/proc/kmsg` and the unread size; anyone given the whole
    /// log and its size). `opened`: a read of `/proc/kmsg`, whose open was checked; only the
    /// SELinux hook is asked again.
    pub(crate) fn syslog_check(
        &mut self,
        tid: Tid,
        act: u64,
        opened: bool,
        host: &mut dyn crate::Host,
    ) -> Result<(), Errno> {
        let restricted = self.sysctl.dmesg_restrict != 0
            || !matches!(act, action::READ_ALL | action::SIZE_BUFFER);
        if !opened
            && restricted
            && !self.capable(tid, wasmshim_linux_abi::consts::capability::CAP_SYSLOG)
        {
            return Err(Errno::EPERM);
        }
        #[cfg(feature = "selinux")]
        self.sel_syslog(tid, act, host)?;
        #[cfg(not(feature = "selinux"))]
        let _ = host;
        Ok(())
    }

    /// A read of `/proc/kmsg` by `tid` into a buffer of `len` bytes: what the shared position
    /// gives (and moves past), `EAGAIN` with `nonblock` when nothing is unread, a wait without.
    pub(crate) fn proc_kmsg_read(
        &mut self,
        tid: Tid,
        len: usize,
        nonblock: bool,
        host: &mut dyn crate::Host,
    ) -> Result<Vec<u8>, Errno> {
        if nonblock {
            self.syslog_check(tid, action::SIZE_UNREAD, true, host)?;
            if self.kmsg.unread() == 0 {
                return Err(Errno::EAGAIN);
            }
        }
        self.syslog_check(tid, action::READ, true, host)?;
        self.syslog_take(len)
    }

    /// `SYSLOG_ACTION_READ`: nothing for an empty buffer, else a wait until a record is unread,
    /// then what the shared position gives.
    fn syslog_take(&mut self, len: usize) -> Result<Vec<u8>, Errno> {
        if len == 0 {
            return Ok(Vec::new());
        }
        if self.kmsg.unread() == 0 {
            let id = self.kmsg_id();
            return Err(self.wait_for(WaitKey::Object(id), None, None));
        }
        Ok(self.kmsg.take(len))
    }

    /// `/proc/kmsg`'s readiness for `poll`: readable while a record is unread.
    pub(crate) fn proc_kmsg_events(&self) -> u32 {
        use crate::objects::{EPOLLIN, EPOLLRDNORM};
        if self.kmsg.unread() > 0 {
            EPOLLIN | EPOLLRDNORM
        } else {
            0
        }
    }

    /// `syslog(2)`: action `act` of the log by `tid`, with the buffer at `buf` of `len` bytes for
    /// the reads and the level in `len` for `CONSOLE_LEVEL`. `EINVAL` for an unknown action, a
    /// read into no buffer or of a negative size, a level outside 1 to 8.
    pub(crate) fn sys_syslog(
        &mut self,
        tid: Tid,
        act: u64,
        buf: u64,
        len: u64,
        host: &mut dyn crate::Host,
    ) -> Result<u64, Errno> {
        // The type and the length are C `int`s. The permission is asked first: an action no
        // one may take, a read into no buffer and a level out of bounds are `EPERM` to a caller
        // the action would be refused to (Linux 6.18 seen).
        let (act, len) = (u64::from(act as u32), i64::from(len as u32 as i32));
        self.syslog_check(tid, act, false, host)?;
        if act > action::SIZE_BUFFER {
            return Err(Errno::EINVAL);
        }
        let reading = matches!(act, action::READ | action::READ_ALL | action::READ_CLEAR);
        if reading {
            if buf == 0 || len < 0 {
                return Err(Errno::EINVAL);
            }
            if len == 0 {
                return Ok(0);
            }
        }
        let len_usize = usize::try_from(len).unwrap_or(0);
        let text = match act {
            action::READ => self.syslog_take(len_usize)?,
            action::READ_ALL | action::READ_CLEAR => {
                self.kmsg.read_all(len_usize, act == action::READ_CLEAR)
            }
            action::CLEAR => {
                self.kmsg.clear = self.kmsg.next;
                return Ok(0);
            }
            action::CONSOLE_OFF => {
                let k = &mut self.kmsg;
                k.console_saved.get_or_insert(k.console_level);
                k.console_level = CONSOLE_MIN;
                return Ok(0);
            }
            action::CONSOLE_ON => {
                if let Some(level) = self.kmsg.console_saved.take() {
                    self.kmsg.console_level = level;
                }
                return Ok(0);
            }
            action::CONSOLE_LEVEL => {
                if !(1..=8).contains(&len) {
                    return Err(Errno::EINVAL);
                }
                self.kmsg.console_level = (len as u32).max(CONSOLE_MIN);
                self.kmsg.console_saved = None;
                return Ok(0);
            }
            action::SIZE_UNREAD => return Ok(self.kmsg.unread_bytes()),
            action::SIZE_BUFFER => return Ok(LOG_BUF_LEN as u64),
            // OPEN and CLOSE do nothing; no other action is left.
            action::OPEN | action::CLOSE => return Ok(0),
            _ => return Err(Errno::EINVAL),
        };
        crate::uaccess::write_bytes(self.mm(tid).borrow_mut().mem.as_mut(), buf, &text)?;
        Ok(text.len() as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log(writes: &[&[u8]]) -> Kmsg {
        let mut k = Kmsg::default();
        for (i, w) in writes.iter().enumerate() {
            k.push(w, i as u64 * 1_500_000);
        }
        k
    }

    #[test]
    fn a_write_is_one_record_as_linux_keeps_it() {
        let k = log(&[
            b"plain\n",
            b"<3>an error",
            b"<14>user info\n\n",
            b"<x>no prefix",
            b"<8>facility only",
            b"cut\0here",
            b"a\\b\tc\x7f",
        ]);
        let shown: Vec<String> = k
            .records
            .iter()
            .map(|r| String::from_utf8(format(r)).unwrap())
            .collect();
        assert_eq!(
            shown,
            [
                "12,0,0,-;plain\n",
                "11,1,1500,-;an error\n",
                "14,2,3000,-;user info\\x0a\n",
                "12,3,4500,-;<x>no prefix\n",
                "8,4,6000,-;facility only\n",
                "12,5,7500,-;cut\n",
                "12,6,9000,-;a\\x5cb\\x09c\\x7f\n",
            ]
        );
    }

    #[test]
    fn the_oldest_records_go_first() {
        let line = [b'x'; 1000];
        let mut k = Kmsg::default();
        for i in 0..200 {
            k.push(&line, i);
        }
        assert_eq!(k.next, 200);
        assert!(k.bytes <= LOG_BUF_LEN);
        assert_eq!(k.first(), 200 - (LOG_BUF_LEN / 1000) as u64);
        assert_eq!(k.ready(0), (true, true));
        assert_eq!(k.ready(k.first()), (true, false));
        assert_eq!(k.ready(200), (false, false));
        let long = vec![b'y'; 2000];
        k.push(&long[..RECORD_MAX], 0);
        assert_eq!(k.records.back().unwrap().text.len(), RECORD_MAX - 1);
    }

    /// Records without text take room too: a writer of empty lines cannot grow the log.
    #[test]
    fn empty_records_are_bounded() {
        let mut k = Kmsg::default();
        for i in 0..LOG_RECORDS as u64 + 10 {
            k.push(b"\n", i);
        }
        assert_eq!((k.records.len(), k.bytes), (LOG_RECORDS, 0));
        assert_eq!(k.first(), 10);
    }
}
