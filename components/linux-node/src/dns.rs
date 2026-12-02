//! The DNS stub: answers a guest's DNS queries over UDP from the embedder's name lookup
//! (`--dns-stub ADDR`, feature `net`; see `docs/design/node.md`).
//!
//! On Linux the thing a stub address such as `127.0.0.53:53` names is a userspace daemon
//! (systemd-resolved's stub listener); a guest image here has no daemon of its own, so the node
//! plays it. Guest resolvers (musl's, glibc's, busybox's and toybox's) send a standard query to the
//! nameserver `/etc/resolv.conf` names; the stub answers `A` and `AAAA` from
//! `SocketExt::resolve` (in `net.rs`, built with the `net` feature), nothing else, and never
//! sends anything on.
//!
//! This module is pure: bytes in, bytes out. The queries come from the guest and are untrusted:
//! any bytes give an answer or nothing, never a panic.
//!
//! What it answers (RFC 1035, RFC 3596, RFC 6891):
//!
//! | query | answer |
//! |---|---|
//! | shorter than a header, or a response (`QR` set) | nothing |
//! | an opcode other than `QUERY` | `NOTIMP` |
//! | not exactly one question, a malformed name, compression in the question, trailing junk | `FORMERR` |
//! | an OPT record of a version other than 0 | `BADVERS` (RFC 6891) |
//! | a class other than `IN` (or `ANY`) | `REFUSED` |
//! | a name a lookup cannot carry (bytes other than letters, digits, `-` and `_`) | `NXDOMAIN` |
//! | `A`, `AAAA` or `ANY` | the lookup's addresses of that family, TTL 0; `NODATA` if there are none |
//! | any other type | `NODATA` if the name resolves, else as below |
//! | the lookup: no such name | `NXDOMAIN` |
//! | the lookup failed | `SERVFAIL` |
//!
//! A reply never exceeds 512 bytes, or the client's EDNS payload size (at most 4096): past it
//! the stub sends what fits and sets `TC`. An OPT record in the query is answered with one
//! (payload size 1232, no options). Not modelled: TCP (a truncated answer cannot be fetched
//! again over TCP; the stub's answers fit in 512 bytes unless a name has more than 30 IPv4 or 14
//! IPv6 addresses), DNSSEC, search domains (the guest's resolver appends them itself), reverse
//! lookups (`PTR` is `NXDOMAIN` unless the embedder resolves the `arpa` name), caching (TTL 0).

use std::net::IpAddr;

/// The header's length.
const HEADER: usize = 12;
/// The longest name in wire form (RFC 1035 §2.3.4).
const MAX_NAME: usize = 255;
/// The longest label.
const MAX_LABEL: usize = 63;
/// A reply's size without EDNS (RFC 1035 §4.2.1).
const PLAIN_UDP: usize = 512;
/// The largest payload the stub sends, whatever the client offers.
const MAX_UDP: usize = 4096;
/// The payload size the stub advertises in its own OPT record.
const OWN_UDP: u16 = 1232;

/// Record types and classes.
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const TYPE_OPT: u16 = 41;
const TYPE_ANY: u16 = 255;
const CLASS_IN: u16 = 1;
const CLASS_ANY: u16 = 255;

/// Response codes.
const NOERROR: u8 = 0;
const FORMERR: u8 = 1;
const SERVFAIL: u8 = 2;
const NXDOMAIN: u8 = 3;
const NOTIMP: u8 = 4;
const REFUSED: u8 = 5;
/// `BADVERS` is 16: 0 in the header and 1 in the OPT record's extended code.
const BADVERS_EXT: u8 = 1;

/// A query the stub needs the embedder's lookup to answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ask {
    id: u16,
    /// `RD`, echoed.
    rd: bool,
    /// The question as it came (name, type, class), echoed in the answer.
    question: Vec<u8>,
    qtype: u16,
    /// The client's EDNS payload size, if it sent an OPT record.
    edns: Option<u16>,
    /// The name to look up, without the root's dot (`noticeboard.local`).
    pub name: String,
}

/// What to do with a datagram the guest sent to the stub.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Query {
    /// Ask the embedder's lookup for [`Ask::name`], then [`answer`].
    Lookup(Ask),
    /// Send this reply now.
    Reply(Vec<u8>),
    /// Send nothing (not a query, or too short to answer).
    Drop,
}

/// The embedder's answer for a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    /// Its addresses (none: the name exists but has no address).
    Addresses(Vec<IpAddr>),
    /// No such name.
    NoSuchName,
    /// The lookup failed (no resolver, a timeout, an error).
    Failed,
}

/// A cursor over untrusted bytes.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let s = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(s)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
}

/// Reads a name in wire form without compression; answers its labels.
fn read_name(r: &mut Reader<'_>) -> Option<Vec<Vec<u8>>> {
    let start = r.at;
    let mut labels = Vec::new();
    loop {
        let len = usize::from(r.u8()?);
        if len == 0 {
            break;
        }
        // A pointer (0xC0) or a reserved label type: not in a question here.
        if len > MAX_LABEL {
            return None;
        }
        labels.push(r.take(len)?.to_vec());
        if r.at - start > MAX_NAME {
            return None;
        }
    }
    (r.at - start <= MAX_NAME).then_some(labels)
}

/// The name as a lookup takes it, if every label is letters, digits, `-` and `_`.
fn lookup_name(labels: &[Vec<u8>]) -> Option<String> {
    let ok = |b: &u8| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_';
    if labels.iter().any(|l| !l.iter().all(ok)) {
        return None;
    }
    let parts: Vec<&str> = labels
        .iter()
        .map(|l| std::str::from_utf8(l).unwrap_or_default())
        .collect();
    Some(parts.join("."))
}

/// A reply's header.
fn header(id: u16, rd: bool, tc: bool, rcode: u8, counts: [u16; 4]) -> Vec<u8> {
    let mut h = Vec::with_capacity(PLAIN_UDP);
    h.extend_from_slice(&id.to_be_bytes());
    // QR, opcode QUERY, not authoritative, TC, RD as asked; RA, rcode.
    h.push(0x80 | if tc { 0x02 } else { 0 } | u8::from(rd));
    h.push(0x80 | (rcode & 0x0f));
    for c in counts {
        h.extend_from_slice(&c.to_be_bytes());
    }
    h
}

/// The stub's OPT record, with an extended response code.
fn opt(ext_rcode: u8) -> [u8; 11] {
    let mut o = [0u8; 11];
    // Root name, type OPT, class = payload size, TTL = ext-rcode, version 0, flags 0; no data.
    o[1..3].copy_from_slice(&TYPE_OPT.to_be_bytes());
    o[3..5].copy_from_slice(&OWN_UDP.to_be_bytes());
    o[5] = ext_rcode;
    o
}

/// A reply with no answers.
fn plain(id: u16, rd: bool, question: &[u8], rcode: u8, edns: Option<u8>) -> Vec<u8> {
    let qd = u16::from(!question.is_empty());
    let ar = u16::from(edns.is_some());
    let mut m = header(id, rd, false, rcode, [qd, 0, 0, ar]);
    m.extend_from_slice(question);
    if let Some(ext) = edns {
        m.extend_from_slice(&opt(ext));
    }
    m
}

/// Reads a datagram a guest sent to the stub.
pub fn query(msg: &[u8]) -> Query {
    let Some(head) = msg.get(..HEADER) else {
        return Query::Drop;
    };
    let id = u16::from_be_bytes([head[0], head[1]]);
    let flags = head[2];
    if flags & 0x80 != 0 {
        return Query::Drop;
    }
    let rd = flags & 0x01 != 0;
    let opcode = (flags >> 3) & 0x0f;
    let count = |i: usize| u16::from_be_bytes([head[i], head[i + 1]]);
    let (qd, an, ns, ar) = (count(4), count(6), count(8), count(10));
    let mut r = Reader {
        bytes: msg,
        at: HEADER,
    };
    // The question, as it came, when it can be read.
    let question = (qd == 1)
        .then(|| {
            let start = r.at;
            let labels = read_name(&mut r)?;
            let qtype = r.u16()?;
            let qclass = r.u16()?;
            Some((msg[start..r.at].to_vec(), labels, qtype, qclass))
        })
        .flatten();
    if opcode != 0 {
        let q = question.as_ref().map_or(&[][..], |q| &q.0[..]);
        return Query::Reply(plain(id, rd, q, NOTIMP, None));
    }
    let Some((question, labels, qtype, qclass)) = question else {
        return Query::Reply(plain(id, rd, &[], FORMERR, None));
    };
    // A query carries no answers or authority; its additional section at most one OPT record.
    let mut edns = None;
    let mut version = 0;
    let well_formed = an == 0
        && ns == 0
        && ar <= 1
        && (ar == 0
            || (|| {
                if r.u8()? != 0 || r.u16()? != TYPE_OPT {
                    return None;
                }
                edns = Some(r.u16()?);
                let _ext_rcode = r.u8()?;
                version = r.u8()?;
                let _flags = r.u16()?;
                let len = usize::from(r.u16()?);
                r.take(len)?;
                Some(())
            })()
            .is_some())
        && r.at == msg.len();
    if !well_formed {
        return Query::Reply(plain(id, rd, &question, FORMERR, None));
    }
    let ext = edns.map(|_| 0);
    if version != 0 {
        return Query::Reply(plain(id, rd, &question, NOERROR, Some(BADVERS_EXT)));
    }
    if qclass != CLASS_IN && qclass != CLASS_ANY {
        return Query::Reply(plain(id, rd, &question, REFUSED, ext));
    }
    if labels.is_empty() {
        // The root: it exists and has no address.
        return Query::Reply(plain(id, rd, &question, NOERROR, ext));
    }
    let Some(name) = lookup_name(&labels) else {
        return Query::Reply(plain(id, rd, &question, NXDOMAIN, ext));
    };
    Query::Lookup(Ask {
        id,
        rd,
        question,
        qtype,
        edns,
        name,
    })
}

/// The reply to `ask` once the lookup said `lookup`.
pub fn answer(ask: &Ask, lookup: &Lookup) -> Vec<u8> {
    let ext = ask.edns.map(|_| 0);
    let addrs = match lookup {
        Lookup::NoSuchName => return plain(ask.id, ask.rd, &ask.question, NXDOMAIN, ext),
        Lookup::Failed => return plain(ask.id, ask.rd, &ask.question, SERVFAIL, ext),
        Lookup::Addresses(a) => a,
    };
    let wanted = |a: &&IpAddr| match ask.qtype {
        TYPE_A => a.is_ipv4(),
        TYPE_AAAA => a.is_ipv6(),
        TYPE_ANY => true,
        _ => false,
    };
    let limit = ask
        .edns
        .map_or(PLAIN_UDP, |n| usize::from(n).clamp(PLAIN_UDP, MAX_UDP));
    let opt_len = if ask.edns.is_some() { 11 } else { 0 };
    let mut records = Vec::new();
    let mut size = HEADER + ask.question.len() + opt_len;
    let mut tc = false;
    for a in addrs.iter().filter(wanted) {
        let rdata: Vec<u8> = match a {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        // A pointer to the question's name, type, class, TTL 0, length, address.
        let rr_len = 2 + 2 + 2 + 4 + 2 + rdata.len();
        if size + rr_len > limit {
            tc = true;
            break;
        }
        size += rr_len;
        let mut rr = vec![0xc0, HEADER as u8];
        let ty = if a.is_ipv4() { TYPE_A } else { TYPE_AAAA };
        rr.extend_from_slice(&ty.to_be_bytes());
        rr.extend_from_slice(&CLASS_IN.to_be_bytes());
        rr.extend_from_slice(&0u32.to_be_bytes());
        rr.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        rr.extend_from_slice(&rdata);
        records.push(rr);
    }
    let an = u16::try_from(records.len()).unwrap_or(u16::MAX);
    let ar = u16::from(ask.edns.is_some());
    let mut m = header(ask.id, ask.rd, tc, NOERROR, [1, an, 0, ar]);
    m.extend_from_slice(&ask.question);
    for rr in records {
        m.extend_from_slice(&rr);
    }
    if ask.edns.is_some() {
        m.extend_from_slice(&opt(0));
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// A query for `name` of `qtype`, id 0x1234, RD set, optionally with an OPT record.
    fn q(name: &str, qtype: u16, edns: Option<u16>) -> Vec<u8> {
        let mut m = vec![
            0x12,
            0x34,
            0x01,
            0x00,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            u8::from(edns.is_some()),
        ];
        for l in name.split('.').filter(|l| !l.is_empty()) {
            m.push(l.len() as u8);
            m.extend_from_slice(l.as_bytes());
        }
        m.push(0);
        m.extend_from_slice(&qtype.to_be_bytes());
        m.extend_from_slice(&CLASS_IN.to_be_bytes());
        if let Some(n) = edns {
            m.extend_from_slice(&[0, 0, 41]);
            m.extend_from_slice(&n.to_be_bytes());
            m.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        }
        m
    }

    fn ask(m: &[u8]) -> Ask {
        match query(m) {
            Query::Lookup(a) => a,
            other => panic!("expected a lookup, got {other:?}"),
        }
    }

    fn rcode(m: &[u8]) -> u8 {
        m[3] & 0x0f
    }

    fn counts(m: &[u8]) -> [u16; 4] {
        let c = |i: usize| u16::from_be_bytes([m[i], m[i + 1]]);
        [c(4), c(6), c(8), c(10)]
    }

    const BOARD: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 250);

    /// A golden vector: musl's `A` query for `noticeboard.local` and the stub's answer.
    #[test]
    fn an_a_query_answered() {
        let m = q("noticeboard.local", TYPE_A, None);
        let a = ask(&m);
        assert_eq!(a.name, "noticeboard.local");
        let r = answer(
            &a,
            &Lookup::Addresses(vec![IpAddr::V4(BOARD), IpAddr::V6(Ipv6Addr::LOCALHOST)]),
        );
        let mut want = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        want.extend_from_slice(&m[HEADER..]);
        want.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 10, 0, 0, 250]);
        assert_eq!(r, want);
    }

    #[test]
    fn each_family_its_own_type() {
        let addrs = Lookup::Addresses(vec![
            IpAddr::V4(BOARD),
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0x1a, 0, 0, 0, 0, 0, 1)),
        ]);
        let aaaa = answer(&ask(&q("x.local", TYPE_AAAA, None)), &addrs);
        assert_eq!(counts(&aaaa), [1, 1, 0, 0]);
        assert_eq!(&aaaa[aaaa.len() - 16..aaaa.len() - 14], &[0xfd, 0x00]);
        let any = answer(&ask(&q("x.local", TYPE_ANY, None)), &addrs);
        assert_eq!(counts(&any), [1, 2, 0, 0]);
        // Another type: the name exists, nothing of that type.
        let mx = answer(&ask(&q("x.local", 15, None)), &addrs);
        assert_eq!((rcode(&mx), counts(&mx)), (NOERROR, [1, 0, 0, 0]));
    }

    #[test]
    fn no_such_name_and_failures() {
        let a = ask(&q("nobody.local", TYPE_A, None));
        assert_eq!(rcode(&answer(&a, &Lookup::NoSuchName)), NXDOMAIN);
        assert_eq!(rcode(&answer(&a, &Lookup::Failed)), SERVFAIL);
        let none = answer(&a, &Lookup::Addresses(Vec::new()));
        assert_eq!((rcode(&none), counts(&none)), (NOERROR, [1, 0, 0, 0]));
    }

    #[test]
    fn what_is_not_a_question_here() {
        // A response, and a short datagram: nothing.
        let mut resp = q("a.b", TYPE_A, None);
        resp[2] |= 0x80;
        assert_eq!(query(&resp), Query::Drop);
        assert_eq!(query(&[1, 2, 3]), Query::Drop);
        // Another opcode: NOTIMP, the question echoed.
        let mut status = q("a.b", TYPE_A, None);
        status[2] |= 2 << 3;
        let Query::Reply(r) = query(&status) else {
            panic!()
        };
        assert_eq!((rcode(&r), counts(&r)), (NOTIMP, [1, 0, 0, 0]));
        // Two questions, a pointer in the name, trailing junk: FORMERR.
        let mut two = q("a.b", TYPE_A, None);
        two[5] = 2;
        let mut pointer = q("a.b", TYPE_A, None);
        pointer[12] = 0xc0;
        let mut junk = q("a.b", TYPE_A, None);
        junk.push(0);
        for m in [two, pointer, junk] {
            let Query::Reply(r) = query(&m) else { panic!() };
            assert_eq!(rcode(&r), FORMERR);
        }
        // Another class: REFUSED; a name no lookup can carry: NXDOMAIN without a lookup.
        let mut chaos = q("a.b", TYPE_A, None);
        let n = chaos.len();
        chaos[n - 1] = 3;
        let Query::Reply(r) = query(&chaos) else {
            panic!()
        };
        assert_eq!(rcode(&r), REFUSED);
        let Query::Reply(r) = query(&q("a b.local", TYPE_A, None)) else {
            panic!()
        };
        assert_eq!(rcode(&r), NXDOMAIN);
    }

    #[test]
    fn edns_echoed_and_its_version_checked() {
        let a = ask(&q("x.local", TYPE_A, Some(4096)));
        let r = answer(&a, &Lookup::Addresses(vec![IpAddr::V4(BOARD)]));
        assert_eq!(counts(&r), [1, 1, 0, 1]);
        assert_eq!(&r[r.len() - 11..], &opt(0));
        let mut v1 = q("x.local", TYPE_A, Some(4096));
        let n = v1.len();
        v1[n - 5] = 1;
        let Query::Reply(r) = query(&v1) else {
            panic!()
        };
        assert_eq!((rcode(&r), r[r.len() - 6]), (NOERROR, BADVERS_EXT));
    }

    #[test]
    fn a_long_answer_is_cut_and_says_so() {
        let many: Vec<IpAddr> = (0..100u8)
            .map(|i| IpAddr::V4(Ipv4Addr::new(10, 0, 1, i)))
            .collect();
        let r = answer(
            &ask(&q("x.local", TYPE_A, None)),
            &Lookup::Addresses(many.clone()),
        );
        assert!(r.len() <= PLAIN_UDP);
        assert_ne!(r[2] & 0x02, 0, "TC");
        let r = answer(
            &ask(&q("x.local", TYPE_A, Some(4096))),
            &Lookup::Addresses(many),
        );
        assert_eq!(counts(&r)[1], 100);
        assert_eq!(r[2] & 0x02, 0);
    }

    /// Any bytes: an answer or nothing, never a panic; an answer carries the query's id, is a
    /// response, and fits in 512 bytes; and a lookup's answer, whatever it found, does too.
    #[test]
    fn any_bytes_are_safe() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let seeds = [
            q("noticeboard.local", TYPE_A, None),
            q("a.b.c", TYPE_AAAA, Some(1232)),
        ];
        for i in 0..20_000 {
            let mut m = if i % 3 == 0 {
                (0..next() % 64).map(|_| next() as u8).collect::<Vec<u8>>()
            } else {
                seeds[i % 2].clone()
            };
            for _ in 0..next() % 4 {
                if !m.is_empty() {
                    let at = (next() as usize) % m.len();
                    m[at] = next() as u8;
                }
            }
            let reply = match query(&m) {
                Query::Drop => continue,
                Query::Reply(r) => r,
                Query::Lookup(a) => {
                    let addrs = (0..next() % 40)
                        .map(|j| IpAddr::V4(Ipv4Addr::from(j as u32)))
                        .collect();
                    answer(&a, &Lookup::Addresses(addrs))
                }
            };
            assert!(reply.len() >= HEADER && reply.len() <= MAX_UDP);
            assert_eq!(reply[..2], m[..2]);
            assert_ne!(reply[2] & 0x80, 0);
        }
    }
}
