//! The network interfaces in `/sys`: `/sys/class/net/<name>`, a link to
//! `/sys/devices/virtual/net/<name>`, for each link of the machine (`lo`, the configuration's
//! interfaces and the dummy links made), from the same state rtnetlink answers from
//! ([`crate::netstate`]): a link brought down, renamed, made or deleted shows here at once.
//!
//! Each interface is a virtual device, as a tunnel or a bridge is on Linux: it has no bus. Its
//! directory holds the attributes Linux 6.12 gives `lo` whose value this kernel knows (the names
//! and meanings are `ABI/testing/sysfs-class-net`'s; `lo`'s and a dummy link's values were
//! compared with Linux 6.12), each made afresh when it is read, its `uevent` and its `subsystem`
//! link. Left out: `statistics/` (the bytes go through the network provider, which does not count
//! them, and a directory of zeros would say nothing passed), `queues/`, `power/`,
//! `carrier_up_count` and `carrier_down_count`, and the attributes Linux answers with an error
//! for `lo` (`speed`, `duplex`, `phys_port_id`, `phys_port_name`, `phys_switch_id`).
//! `name_assign_type` is there when the name's origin is known (`lo`'s, a dummy link's, a link
//! renamed), where Linux lists it always and answers `EINVAL` for an unknown one; `carrier` and
//! `dormant` of a link that is down are `EINVAL` when opened, where Linux opens them and fails the
//! read.
//!
//! Every attribute is read-only (mode 0444, a write `EACCES`), where Linux lets root write
//! `mtu`, `flags`, `tx_queue_len`, `ifalias` and the other settings (mode 0644), as it was seen to
//! for `mtu`: links are changed through rtnetlink or the interface ioctls.

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::dtype;

use crate::kernel::Kernel;
use crate::netstate::{IFF_KERNEL_STATE, Link};
use crate::procfs::ProcNode;

/// The attributes of an interface's directory but `subsystem`, in the order `ls` gives them:
/// those of Linux 6.12's `lo` that this kernel knows a value of.
const ATTRIBUTES: [&str; 25] = [
    "addr_assign_type",
    "addr_len",
    "address",
    "broadcast",
    "carrier",
    "carrier_changes",
    "dev_id",
    "dev_port",
    "dormant",
    "flags",
    "gro_flush_timeout",
    "ifalias",
    "ifindex",
    "iflink",
    "link_mode",
    "mtu",
    "name_assign_type",
    "napi_defer_hard_irqs",
    "netdev_group",
    "operstate",
    "proto_down",
    "testing",
    "threaded",
    "tx_queue_len",
    "type",
];

fn dir(entries: impl IntoIterator<Item = (String, u8)>) -> ProcNode {
    ProcNode::Dir(
        entries
            .into_iter()
            .map(|(n, t)| (n.into_bytes(), t))
            .collect(),
    )
}

fn mac(b: &[u8; 6]) -> String {
    let parts: Vec<String> = b.iter().map(|x| format!("{x:02x}")).collect();
    parts.join(":") + "\n"
}

/// The value of attribute `name` of link `index` (`l`), as Linux 6.12 was seen to print it for
/// `lo` and a dummy link; `Ok(None)` for no such attribute.
fn attribute(index: u32, l: &Link, name: &str) -> Result<Option<String>, Errno> {
    Ok(Some(match name {
        "carrier" | "dormant" if !l.up => return Err(Errno::EINVAL),
        "carrier_changes"
        | "dev_port"
        | "dormant"
        | "gro_flush_timeout"
        | "link_mode"
        | "napi_defer_hard_irqs"
        | "netdev_group"
        | "proto_down"
        | "testing"
        | "threaded" => "0\n".into(),
        "ifalias" => String::new(),
        "addr_assign_type" => format!("{}\n", l.addr_assign),
        "addr_len" => "6\n".into(),
        "address" => mac(&l.mac),
        "broadcast" => mac(&l.broadcast()),
        "carrier" => "1\n".into(),
        "dev_id" => "0x0\n".into(),
        "flags" => format!("{:#x}\n", l.flags() & !IFF_KERNEL_STATE),
        "ifindex" | "iflink" => format!("{index}\n"),
        "mtu" => format!("{}\n", l.mtu),
        "name_assign_type" if l.name_assign != 0 => format!("{}\n", l.name_assign),
        "operstate" => format!("{}\n", l.operstate().1),
        "tx_queue_len" => format!("{}\n", l.txqlen),
        "type" => format!("{}\n", l.ty()),
        "uevent" => format!("INTERFACE={}\nIFINDEX={index}\n", l.name),
        _ => return Ok(None),
    }))
}

impl Kernel {
    /// The node at `/sys/<parts...>` that the interfaces make, if they make it: under
    /// `class/net` and `devices/virtual/net`.
    pub(crate) fn sysnet_lookup(&self, parts: &[&str]) -> Option<Result<ProcNode, Errno>> {
        let links = &self.netstate.links;
        let names = |t: u8| dir(links.values().map(|l| (l.name.clone(), t)));
        let found = |name: &str| self.netstate.by_name(name).ok_or(Errno::ENOENT);
        Some(match parts {
            ["class", "net"] => Ok(names(dtype::DT_LNK)),
            ["class", "net", name] => found(name).map(|(_, l)| {
                ProcNode::Link(format!("../../devices/virtual/net/{}", l.name).into())
            }),
            ["class", "net", ..] => Err(Errno::ENOENT),
            ["devices", "virtual", "net"] => Ok(names(dtype::DT_DIR)),
            ["devices", "virtual", "net", name, rest @ ..] => {
                found(name).and_then(|(index, l)| match rest {
                    [] => {
                        let mut e: Vec<(String, u8)> = ATTRIBUTES
                            .iter()
                            .chain(&["uevent"])
                            .filter(|a| l.name_assign != 0 || **a != "name_assign_type")
                            .map(|a| (a.to_string(), dtype::DT_REG))
                            .collect();
                        e.push(("subsystem".into(), dtype::DT_LNK));
                        e.sort();
                        Ok(dir(e))
                    }
                    ["subsystem"] => Ok(ProcNode::Link(b"../../../../class/net".to_vec())),
                    [a] => attribute(index, l, a)?
                        .map(|s| ProcNode::File(s.into_bytes()))
                        .ok_or(Errno::ENOENT),
                    _ => Err(Errno::ENOENT),
                })
            }
            _ => return None,
        })
    }
}
