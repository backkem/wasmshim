//! The kernel's log and `/dev/kmsg` (kernel/printk/printk.c, Linux 6.6;
//! Documentation/ABI/testing/dev-kmsg).
//!
//! A write is one record: an optional `<N>` prefix (the low three bits the level, the rest the
//! facility, `LOG_USER` if none), then the text up to the first NUL, without one trailing
//! newline, at most 1023 bytes. Records live in a ring of [`LOG_BUF_LEN`] bytes of text and
//! [`LOG_RECORDS`] records; the oldest go first. Each open reads from its own sequence number, kept as the description's
//! offset, starting at the oldest record: a read gives one record as
//! `prio,seq,usec,-;text\n` (bytes below space, from 127 and `\` as `\xNN`), `EPIPE` once when
//! the records it was at were overwritten (and goes on from the oldest), `EINVAL` (the record
//! skipped) when the buffer is too small, and waits or says `EAGAIN` when it has read them all.
//! `lseek(fd, 0, SEEK_SET | SEEK_DATA)` goes to the oldest record, `SEEK_END` past the newest.
//! Writes are not rate limited: the kernel runs as with `printk.devkmsg=on`.
//!
//! The console shows a record whose level is below the console log level (`console_loglevel`,
//! Linux's `loglevel=`), as `[seconds.micros] text` and a newline (`printk.time=1`), on the
//! node's standard error. The level is 0 unless the embedder sets one
//! ([`Kernel::set_console_loglevel`]), so by default the console shows nothing. `syslog(2)`
//! and `/proc/sys/kernel/printk`, which change the level from inside, are not offered.
//!
//! Programs write the log; the kernel itself writes in it with the feature `selinux`, whose
//! denials it records there as Linux's `avc` lines, and when process 1 ends (Linux's panic
//! line).

use std::collections::VecDeque;

use wasmshim_linux_abi::Errno;

use crate::kernel::{Kernel, WaitKey};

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
