//! The network interfaces in `/sys`: `/sys/class/net/<name>`, a link to
//! `/sys/devices/virtual/net/<name>`, for `lo` and each interface of the node's configuration,
//! from the same table rtnetlink's `RTM_GETLINK` answers from ([`netlink::all`]).
//!
//! Each interface is a virtual device, as a tunnel or a bridge is on Linux: it has no bus. Its
//! directory holds the attributes Linux 6.12 gives `lo` whose value this kernel knows (the names
//! and meanings are `ABI/testing/sysfs-class-net`'s; `lo`'s values were compared with Linux
//! 6.12), each made afresh when it is read, its `uevent` and its `subsystem` link. Left out:
//! `statistics/` (the bytes go through the network provider, which does not count them, and a
//! directory of zeros would say nothing passed), `queues/`, `power/`, `carrier_up_count` and
//! `carrier_down_count`, and the attributes Linux answers with an error for `lo` (`speed`,
//! `duplex`, `phys_port_id`, `phys_port_name`, `phys_switch_id`).
//!
//! Nothing here changes an interface: they are the provider's. Every attribute is read-only
//! (mode 0444, a write `EACCES`), where Linux lets root write `mtu`, `flags`, `tx_queue_len`,
//! `ifalias` and the other settings (mode 0644), as it was seen to for `mtu`.

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::dtype;

use crate::kernel::Kernel;
use crate::objects::netlink::{self, NetInterface};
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

/// The value of attribute `name` of interface `index` (`f`; `lo` if `lo`), as Linux 6.12 was seen
/// to print it for `lo`. `name_assign_type` is `lo`'s alone (2, a predictable name): how a
/// configured interface was named is the provider's, and Linux answers `EINVAL` for a name of
/// unknown origin.
fn attribute(index: u32, f: &NetInterface, lo: bool, name: &str) -> Option<String> {
    let link = netlink::link_facts(lo);
    Some(match name {
        "addr_assign_type"
        | "carrier_changes"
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
        "addr_len" => "6\n".into(),
        "address" => mac(&f.mac),
        "broadcast" => mac(&link.broadcast),
        "carrier" => "1\n".into(),
        "dev_id" => "0x0\n".into(),
        "flags" => format!("{:#x}\n", link.flags & !netlink::IFF_KERNEL_STATE),
        "ifindex" | "iflink" => format!("{index}\n"),
        "mtu" => format!("{}\n", f.mtu),
        "name_assign_type" if lo => "2\n".into(),
        "operstate" => format!("{}\n", link.operstate_name),
        "tx_queue_len" => format!("{}\n", link.txqlen),
        "type" => format!("{}\n", link.ty),
        "uevent" => format!("INTERFACE={}\nIFINDEX={index}\n", f.name),
        _ => return None,
    })
}

impl Kernel {
    /// The node at `/sys/<parts...>` that the interfaces make, if they make it: under
    /// `class/net` and `devices/virtual/net`.
    pub(crate) fn sysnet_lookup(&self, parts: &[&str]) -> Option<Result<ProcNode, Errno>> {
        let all = netlink::all(&self.cfg.interfaces);
        let names = |t: u8| dir(all.iter().map(|(_, f, _)| (f.name.clone(), t)));
        let found = |name: &str| {
            all.iter()
                .find(|(_, f, _)| f.name == name)
                .ok_or(Errno::ENOENT)
        };
        Some(match parts {
            ["class", "net"] => Ok(names(dtype::DT_LNK)),
            ["class", "net", name] => found(name).map(|(_, f, _)| {
                ProcNode::Link(format!("../../devices/virtual/net/{}", f.name).into())
            }),
            ["class", "net", ..] => Err(Errno::ENOENT),
            ["devices", "virtual", "net"] => Ok(names(dtype::DT_DIR)),
            ["devices", "virtual", "net", name, rest @ ..] => {
                found(name).and_then(|(index, f, lo)| match rest {
                    [] => {
                        let mut e: Vec<(String, u8)> = ATTRIBUTES
                            .iter()
                            .chain(&["uevent"])
                            .filter(|a| *lo || **a != "name_assign_type")
                            .map(|a| (a.to_string(), dtype::DT_REG))
                            .collect();
                        e.push(("subsystem".into(), dtype::DT_LNK));
                        e.sort();
                        Ok(dir(e))
                    }
                    ["subsystem"] => Ok(ProcNode::Link(b"../../../../class/net".to_vec())),
                    [a] => attribute(*index, f, *lo, a)
                        .map(|s| ProcNode::File(s.into_bytes()))
                        .ok_or(Errno::ENOENT),
                    _ => Err(Errno::ENOENT),
                })
            }
            _ => return None,
        })
    }
}
