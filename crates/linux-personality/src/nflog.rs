//! nfnetlink_log's configuration (`NETLINK_NETFILTER`, subsystem `NFNL_SUBSYS_ULOG`; the
//! `netfilter` feature): the instances bound to log groups, each held by the socket that bound
//! it, with the settings it was given. The numbers and layouts are
//! `include/uapi/linux/netfilter/nfnetlink.h` and `nfnetlink_log.h`'s; the answers were seen on
//! Linux 6.12 where marked, the rest is from knowledge (gk).
//!
//! No packet is ever logged to an instance: the only source is a rule's `NFLOG` target, and no
//! rule is applied here. What is kept is true: the group is bound and its settings are as given.

use std::collections::BTreeMap;

use wasmshim_linux_abi::Errno;

/// `NETLINK_NETFILTER`.
pub(crate) const NETLINK_NETFILTER: u64 = 12;
/// `NFNL_SUBSYS_ULOG`.
const SUBSYS_ULOG: u16 = 4;
/// `NFULNL_MSG_CONFIG`.
const MSG_CONFIG: u16 = 1;
/// `struct nfgenmsg`'s size: family, version, the group (`res_id`, big-endian).
const NFGENMSG: usize = 4;
// `enum nfulnl_attr_config`.
const CFG_CMD: u16 = 1;
const CFG_MODE: u16 = 2;
const CFG_NLBUFSIZ: u16 = 3;
const CFG_TIMEOUT: u16 = 4;
const CFG_QTHRESH: u16 = 5;
const CFG_FLAGS: u16 = 6;
// `enum nfulnl_msg_config_cmds`.
const CMD_BIND: u8 = 1;
const CMD_UNBIND: u8 = 2;
const CMD_PF_BIND: u8 = 3;
const CMD_PF_UNBIND: u8 = 4;
/// `NFULNL_COPY_PACKET`, the last copy mode.
const COPY_PACKET: u8 = 2;
/// The bits of an attribute's type that are not its number (`NLA_F_NESTED`,
/// `NLA_F_NET_BYTEORDER`).
const NLA_FLAGS: u16 = 0xc000;
/// `ENOTSUPP`: the kernel's own errno for an operation it does not have (seen for an unknown
/// command).
const ENOTSUPP: Errno = Errno(524);

/// A group's instance: the socket that bound it and what it was told. A setting never given
/// is `None` (the kernel's default, which nothing here reads).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Instance {
    /// The object id of the socket that bound it.
    pub(crate) owner: u64,
    /// `NFULA_CFG_MODE`: the copy mode and range.
    pub(crate) mode: Option<(u8, u32)>,
    /// `NFULA_CFG_NLBUFSIZ`.
    pub(crate) nlbufsiz: Option<u32>,
    /// `NFULA_CFG_TIMEOUT`, in hundredths of a second.
    pub(crate) timeout: Option<u32>,
    /// `NFULA_CFG_QTHRESH`.
    pub(crate) qthresh: Option<u32>,
    /// `NFULA_CFG_FLAGS`.
    pub(crate) flags: Option<u16>,
}

impl Instance {
    /// Whether its settings are ones a message could have given.
    pub(crate) fn valid(&self) -> bool {
        self.mode.is_none_or(|(m, _)| m <= COPY_PACKET)
    }
}

/// The log groups bound, by group.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Nflog {
    pub(crate) groups: BTreeMap<u16, Instance>,
}

/// What a config message carries.
#[derive(Default)]
struct Config {
    cmd: Option<u8>,
    settings: Instance,
    any: bool,
}

/// A big-endian `u32` at the start of `b`.
fn be32(b: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(..4)?.try_into().ok()?))
}

/// The attributes of a config message, after its `nfgenmsg`. A length that runs past the
/// message or is shorter than an attribute's header is `EINVAL`, as is a known attribute
/// shorter than its value; an unknown one is passed over (gk).
fn parse(mut b: &[u8]) -> Result<Config, Errno> {
    let mut c = Config::default();
    while b.len() >= 4 {
        let len = usize::from(u16::from_le_bytes([b[0], b[1]]));
        let ty = u16::from_le_bytes([b[2], b[3]]) & !NLA_FLAGS;
        let v = b.get(4..len).ok_or(Errno::EINVAL)?;
        let short = Errno::EINVAL;
        match ty {
            CFG_CMD => c.cmd = Some(*v.first().ok_or(short)?),
            CFG_MODE => {
                // `struct nfulnl_msg_config_mode`: the range (big-endian), the mode, a pad.
                let range = be32(v).ok_or(short)?;
                c.settings.mode = Some((*v.get(4).ok_or(short)?, range));
            }
            CFG_NLBUFSIZ => c.settings.nlbufsiz = Some(be32(v).ok_or(short)?),
            CFG_TIMEOUT => c.settings.timeout = Some(be32(v).ok_or(short)?),
            CFG_QTHRESH => c.settings.qthresh = Some(be32(v).ok_or(short)?),
            CFG_FLAGS => {
                let f = v.get(..2).ok_or(short)?;
                c.settings.flags = Some(u16::from_be_bytes([f[0], f[1]]));
            }
            _ => {}
        }
        c.any = true;
        // `NLA_ALIGN(len)`, at most what is left.
        let next = (len + 3) & !3;
        b = b.get(next..).unwrap_or(&[]);
    }
    Ok(c)
}

impl Nflog {
    /// One message of a `NETLINK_NETFILTER` socket, `owner`, of type `ty` with `body` (after
    /// its header): taken, or the errno its acknowledgement carries. Only `NFULNL_MSG_CONFIG` of
    /// `NFNL_SUBSYS_ULOG` is here: another subsystem, as one this kernel does not have, and
    /// another message of this one are `EINVAL` (seen).
    pub(crate) fn message(&mut self, owner: u64, ty: u16, body: &[u8]) -> Result<(), Errno> {
        if ty >> 8 != SUBSYS_ULOG || ty & 0xff != MSG_CONFIG {
            return Err(Errno::EINVAL);
        }
        let head = body.get(..NFGENMSG).ok_or(Errno::EINVAL)?;
        let group = u16::from_be_bytes([head[2], head[3]]);
        let c = parse(&body[NFGENMSG..])?;
        self.config(owner, group, c)
    }

    /// A config message for `group` from `owner`. The protocol family's commands are taken and
    /// do nothing (seen, even twice). Settings out of range are refused before anything changes
    /// (gk). Then, as seen: a group another socket holds is `EPERM` for anything; `BIND` of a
    /// group this socket holds is `EBUSY`; `UNBIND`, or settings alone, of a group nobody holds
    /// `ENODEV`; another command `ENOTSUPP`; a message with no attribute is taken.
    fn config(&mut self, owner: u64, group: u16, c: Config) -> Result<(), Errno> {
        if matches!(c.cmd, Some(CMD_PF_BIND | CMD_PF_UNBIND)) {
            return Ok(());
        }
        if !c.settings.valid() {
            return Err(Errno::EINVAL);
        }
        if !c.any {
            return Ok(());
        }
        let held = self.groups.get(&group).map(|i| i.owner);
        if held.is_some_and(|o| o != owner) {
            return Err(Errno::EPERM);
        }
        match c.cmd {
            Some(CMD_BIND) if held.is_some() => return Err(Errno::EBUSY),
            Some(CMD_BIND) => {
                self.groups.insert(
                    group,
                    Instance {
                        owner,
                        ..Instance::default()
                    },
                );
            }
            Some(CMD_UNBIND) => {
                return match self.groups.remove(&group) {
                    Some(_) => Ok(()),
                    None => Err(Errno::ENODEV),
                };
            }
            Some(_) => return Err(ENOTSUPP),
            None if held.is_none() => return Err(Errno::ENODEV),
            None => {}
        }
        if let Some(i) = self.groups.get_mut(&group) {
            let s = c.settings;
            i.mode = s.mode.or(i.mode);
            i.nlbufsiz = s.nlbufsiz.or(i.nlbufsiz);
            i.timeout = s.timeout.or(i.timeout);
            i.qthresh = s.qthresh.or(i.qthresh);
            i.flags = s.flags.or(i.flags);
        }
        Ok(())
    }

    /// The socket `owner` is closed: the groups it held are free.
    pub(crate) fn closed(&mut self, owner: u64) {
        self.groups.retain(|_, i| i.owner != owner);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ULOG_CONFIG: u16 = SUBSYS_ULOG << 8 | MSG_CONFIG;

    fn attr(ty: u16, v: &[u8]) -> Vec<u8> {
        let mut a = ((4 + v.len()) as u16).to_le_bytes().to_vec();
        a.extend_from_slice(&ty.to_le_bytes());
        a.extend_from_slice(v);
        a.resize((a.len() + 3) & !3, 0);
        a
    }

    fn body(group: u16, attrs: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0, 0];
        b.extend_from_slice(&group.to_be_bytes());
        for a in attrs {
            b.extend_from_slice(a);
        }
        b
    }

    fn cmd(n: &mut Nflog, owner: u64, group: u16, c: u8) -> Result<(), Errno> {
        n.message(owner, ULOG_CONFIG, &body(group, &[attr(CFG_CMD, &[c])]))
    }

    #[test]
    fn a_group_is_bound_held_and_freed_as_linux_answers() {
        let mut n = Nflog::default();
        assert_eq!(cmd(&mut n, 1, 5, CMD_PF_UNBIND), Ok(()));
        assert_eq!(cmd(&mut n, 1, 5, CMD_PF_BIND), Ok(()));
        assert_eq!(cmd(&mut n, 1, 5, CMD_PF_BIND), Ok(()));
        assert_eq!(cmd(&mut n, 1, 5, CMD_UNBIND), Err(Errno::ENODEV));
        assert_eq!(cmd(&mut n, 1, 5, CMD_BIND), Ok(()));
        assert_eq!(cmd(&mut n, 1, 5, CMD_BIND), Err(Errno::EBUSY));
        assert_eq!(cmd(&mut n, 2, 5, CMD_BIND), Err(Errno::EPERM));
        assert_eq!(cmd(&mut n, 2, 5, CMD_UNBIND), Err(Errno::EPERM));
        assert_eq!(cmd(&mut n, 1, 5, 9), Err(ENOTSUPP));
        assert_eq!(n.message(1, ULOG_CONFIG, &body(5, &[])), Ok(()));
        assert_eq!(n.message(1, ULOG_CONFIG, &body(6, &[])), Ok(()));
        // Settings: to its holder's group, kept; to another's, EPERM; to none, ENODEV.
        let s = attr(CFG_QTHRESH, &7u32.to_be_bytes());
        assert_eq!(
            n.message(1, ULOG_CONFIG, &body(5, std::slice::from_ref(&s))),
            Ok(())
        );
        assert_eq!(n.groups[&5].qthresh, Some(7));
        assert_eq!(
            n.message(2, ULOG_CONFIG, &body(5, std::slice::from_ref(&s))),
            Err(Errno::EPERM)
        );
        assert_eq!(
            n.message(1, ULOG_CONFIG, &body(6, &[s])),
            Err(Errno::ENODEV)
        );
        assert_eq!(cmd(&mut n, 1, 5, CMD_UNBIND), Ok(()));
        assert!(n.groups.is_empty());
        // A close frees what the socket held, and only that.
        for (o, g) in [(1, 0), (1, 1), (2, 2)] {
            cmd(&mut n, o, g, CMD_BIND).unwrap();
        }
        n.closed(1);
        assert_eq!(n.groups.keys().copied().collect::<Vec<_>>(), [2]);
    }

    #[test]
    fn a_bind_takes_its_settings_and_bad_ones_change_nothing() {
        let mut n = Nflog::default();
        let mode = |m: u8| {
            let mut v = 0xffffu32.to_be_bytes().to_vec();
            v.extend_from_slice(&[m, 0]);
            attr(CFG_MODE, &v)
        };
        let bind = attr(CFG_CMD, &[CMD_BIND]);
        let flags = attr(CFG_FLAGS | 0x4000, &1u16.to_be_bytes());
        assert_eq!(
            n.message(3, ULOG_CONFIG, &body(9, &[bind.clone(), mode(3)])),
            Err(Errno::EINVAL)
        );
        assert!(n.groups.is_empty());
        let all = [
            bind,
            mode(COPY_PACKET),
            attr(CFG_NLBUFSIZ, &4096u32.to_be_bytes()),
            attr(CFG_TIMEOUT, &100u32.to_be_bytes()),
            attr(40, &[1, 2, 3]),
            flags,
        ];
        assert_eq!(n.message(3, ULOG_CONFIG, &body(9, &all)), Ok(()));
        assert_eq!(
            n.groups[&9],
            Instance {
                owner: 3,
                mode: Some((COPY_PACKET, 0xffff)),
                nlbufsiz: Some(4096),
                timeout: Some(100),
                qthresh: None,
                flags: Some(1),
            }
        );
    }

    #[test]
    fn other_messages_and_bad_bytes_are_refused() {
        let mut n = Nflog::default();
        let b = body(1, &[attr(CFG_CMD, &[CMD_BIND])]);
        // Another subsystem (conntrack, an unknown one) and another ULOG message.
        for ty in [1 << 8 | MSG_CONFIG, 9 << 8, SUBSYS_ULOG << 8] {
            assert_eq!(n.message(1, ty, &b), Err(Errno::EINVAL), "{ty:#x}");
        }
        assert_eq!(n.message(1, ULOG_CONFIG, &[0, 0, 0]), Err(Errno::EINVAL));
        // An attribute past the message, one shorter than its header, a short value.
        let mut long = body(1, &[]);
        long.extend_from_slice(&[9, 0, 1, 0, 1]);
        assert_eq!(n.message(1, ULOG_CONFIG, &long), Err(Errno::EINVAL));
        let mut tiny = body(1, &[]);
        tiny.extend_from_slice(&[2, 0, 1, 0]);
        assert_eq!(n.message(1, ULOG_CONFIG, &tiny), Err(Errno::EINVAL));
        let short = body(1, &[attr(CFG_TIMEOUT, &[0, 1])]);
        assert_eq!(n.message(1, ULOG_CONFIG, &short), Err(Errno::EINVAL));
        assert!(n.groups.is_empty());
    }

    #[test]
    fn any_bytes_answer_without_a_panic() {
        // Every body of up to 12 bytes from a small alphabet, and lengths at their limits.
        let alphabet = [0u8, 1, 2, 3, 4, 5, 6, 8, 0x40, 0xff];
        let mut n = Nflog::default();
        let mut b = [0u8; 12];
        let mut x: u64 = 1;
        for _ in 0..20_000 {
            for byte in b.iter_mut() {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *byte = alphabet[(x % alphabet.len() as u64) as usize];
            }
            let len = (x >> 40) as usize % 13;
            let _ = n.message(x & 3, ULOG_CONFIG, &b[..len]);
        }
        assert!(n.groups.values().all(Instance::valid));
    }
}
