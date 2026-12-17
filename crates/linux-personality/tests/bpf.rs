//! bpf(2) and the bpf file system as a guest sees them, with the `bpf` feature (bpf(2), the
//! kernel's `Documentation/bpf/`): a map made, written and read; a program loaded and
//! described, its translation's length given and its code not; objects pinned in a mount of
//! `bpf`, got again by path, and let go when their last descriptor and pin are gone; each mount
//! an instance of its own; the file system refusing other files and keeping no attributes;
//! a socket's filter and a tracepoint refused; the settings under `/proc/sys`. The objects' own rules are the tests
//! of `wasmshim-linux-bpf`, and a cgroup's hooks those of the personality's `bpf_hooks`.

mod support;

use support::*;
#[cfg(feature = "bpf")]
use wasmshim_linux_abi::consts::open::{O_CREAT, O_PATH, O_RDONLY, O_RDWR, O_WRONLY};

#[cfg(feature = "bpf")]
mod with {
    use super::*;

    pub const EIO: i64 = Errno::EIO.0 as i64;

    pub const MAP_CREATE: u64 = 0;
    pub const MAP_LOOKUP_ELEM: u64 = 1;
    pub const MAP_UPDATE_ELEM: u64 = 2;
    pub const PROG_LOAD: u64 = 5;
    pub const OBJ_PIN: u64 = 6;
    pub const OBJ_GET: u64 = 7;
    pub const MAP_GET_NEXT_ID: u64 = 12;
    pub const MAP_GET_FD_BY_ID: u64 = 14;
    pub const OBJ_GET_INFO_BY_FD: u64 = 15;
    pub const RAW_TRACEPOINT_OPEN: u64 = 17;
    pub const BPF: &str = "/sys/fs/bpf";

    /// One call with `attr` as its attribute.
    pub fn bpf(g: &mut Guest, cmd: u64, attr: &[u8]) -> i64 {
        let at = g.put(attr);
        g.syscall(Sysno::bpf, &[cmd, at, attr.len() as u64])
    }

    pub fn field(attr: &mut [u8], off: usize, v: u64, len: usize) {
        attr[off..off + len].copy_from_slice(&v.to_le_bytes()[..len]);
    }

    /// An array map of `max` elements of 8 bytes.
    pub fn array(g: &mut Guest, max: u32) -> i64 {
        let mut a = [0u8; 72];
        field(&mut a, 0, 2, 4);
        field(&mut a, 4, 4, 4);
        field(&mut a, 8, 8, 4);
        field(&mut a, 12, u64::from(max), 4);
        bpf(g, MAP_CREATE, &a)
    }

    pub fn update(g: &mut Guest, fd: i64, key: u32, value: u64) -> i64 {
        let (k, v) = (g.put(&key.to_le_bytes()), g.put(&value.to_le_bytes()));
        let mut a = [0u8; 32];
        field(&mut a, 0, fd as u64, 4);
        field(&mut a, 8, k, 8);
        field(&mut a, 16, v, 8);
        bpf(g, MAP_UPDATE_ELEM, &a)
    }

    pub fn lookup(g: &mut Guest, fd: i64, key: u32) -> Result<u64, i64> {
        let k = g.put(&key.to_le_bytes());
        let v = g.alloc(8);
        let mut a = [0u8; 32];
        field(&mut a, 0, fd as u64, 4);
        field(&mut a, 8, k, 8);
        field(&mut a, 16, v, 8);
        match bpf(g, MAP_LOOKUP_ELEM, &a) {
            0 => Ok(g.u64_at(v)),
            e => Err(e),
        }
    }

    pub fn pin(g: &mut Guest, fd: i64, path: &str) -> i64 {
        let p = g.cstr(path);
        let mut a = [0u8; 20];
        field(&mut a, 0, p, 8);
        field(&mut a, 8, fd as u64, 4);
        bpf(g, OBJ_PIN, &a)
    }

    pub fn get(g: &mut Guest, path: &str, flags: u32) -> i64 {
        let p = g.cstr(path);
        let mut a = [0u8; 20];
        field(&mut a, 0, p, 8);
        field(&mut a, 12, u64::from(flags), 4);
        bpf(g, OBJ_GET, &a)
    }

    /// `mov r0, 0; exit` as a program of `ty`.
    pub fn load(g: &mut Guest, ty: u32) -> i64 {
        let insns: [u64; 2] = [0xb7, 0x95];
        let raw: Vec<u8> = insns.iter().flat_map(|i| i.to_le_bytes()).collect();
        let (p, lic) = (g.put(&raw), g.cstr("GPL"));
        let mut a = [0u8; 144];
        field(&mut a, 0, u64::from(ty), 4);
        field(&mut a, 4, 2, 4);
        field(&mut a, 8, p, 8);
        field(&mut a, 16, lic, 8);
        bpf(g, PROG_LOAD, &a)
    }

    pub fn ids(g: &mut Guest) -> Vec<u32> {
        let mut out = Vec::new();
        let mut start = 0u32;
        loop {
            let mut a = [0u8; 8];
            field(&mut a, 0, u64::from(start), 4);
            let at = g.put(&a);
            if g.syscall(Sysno::bpf, &[MAP_GET_NEXT_ID, at, 8]) != 0 {
                return out;
            }
            start = g.u32_at(at + 4);
            out.push(start);
        }
    }

    pub fn mount_bpf(g: &mut Guest, at: &str) -> i64 {
        let (s, t, ty) = (g.cstr("bpf"), g.cstr(at), g.cstr("bpf"));
        g.syscall(Sysno::mount, &[s, t, ty, 0, 0])
    }

    pub fn read_text(g: &mut Guest, path: &str) -> String {
        let fd = g.open(path, O_RDONLY);
        assert!(fd >= 0, "{path}: {fd}");
        let s = String::from_utf8(g.read_vec(fd, 1 << 16)).unwrap();
        g.close(fd);
        s
    }

    pub fn write_text(g: &mut Guest, path: &str, text: &str) -> i64 {
        let fd = g.open(path, O_WRONLY);
        assert!(fd >= 0, "{path}: {fd}");
        let buf = g.put(text.as_bytes());
        let r = g.write(fd, buf, text.len() as u64);
        g.close(fd);
        r
    }
}

#[cfg(feature = "bpf")]
use with::*;

#[cfg(not(feature = "bpf"))]
#[test]
fn without_the_feature_there_is_no_bpf() {
    run(|g| {
        assert_eq!(g.syscall(Sysno::bpf, &[0, 0, 0]), -38);
        g.exit(0);
    });
}

#[cfg(feature = "bpf")]
#[test]
fn a_map_is_pinned_got_again_and_let_go() {
    run(|g| {
        assert_eq!(mount_bpf(g, BPF), 0);
        assert!(read_text(g, "/proc/mounts").contains("bpf /sys/fs/bpf bpf rw"));
        let st = g.alloc(120);
        let p = g.cstr(BPF);
        assert_eq!(g.syscall(Sysno::statfs, &[p, st]), 0);
        assert_eq!(g.u64_at(st), 0xcafe_4a11);
        assert_eq!(g.stat(BPF).1.mode, 0o041777);

        let m = array(g, 4);
        assert!(m >= 0, "{m}");
        assert_eq!(update(g, m, 1, 42), 0);
        // What the descriptor is.
        let (r, link) = g.readlink(&format!("/proc/self/fd/{m}"));
        assert!(r > 0);
        assert_eq!(link, b"anon_inode:bpf-map");
        let buf = g.alloc(8);
        assert_eq!(g.read(m, buf, 8), -EINVAL);
        assert_eq!(g.lseek(m, 0, 0), -ESPIPE);

        assert_eq!(g.mkdir("/sys/fs/bpf/net", 0o755), 0);
        assert_eq!(pin(g, m, "/sys/fs/bpf/net/m"), 0);
        assert_eq!(pin(g, m, "/sys/fs/bpf/net/m"), -EEXIST);
        let (r, st) = g.stat("/sys/fs/bpf/net/m");
        assert_eq!((r, st.mode & 0o170000), (0, 0o100000));
        assert_eq!(g.open("/sys/fs/bpf/net/m", O_RDONLY), -EIO);
        let o = g.open("/sys/fs/bpf/net/m", O_PATH);
        assert!(o >= 0);
        g.close(o);
        // Outside a bpf file system.
        assert_eq!(pin(g, m, "/tmp/m"), -EPERM);
        // Other files are not made there.
        assert_eq!(
            g.openat(AT_FDCWD, "/sys/fs/bpf/f", O_CREAT | O_RDWR, 0o644),
            -EACCES
        );
        let p = g.cstr("/sys/fs/bpf/n");
        assert_eq!(
            g.syscall(Sysno::mknodat, &[AT_FDCWD as u64, p, 0o100644, 0]),
            -EACCES
        );
        assert_eq!(g.symlink("net/m", "/sys/fs/bpf/l"), 0);

        g.close(m);
        assert_eq!(ids(g), [1], "the pin holds it");
        let r = get(g, "/sys/fs/bpf/l", 0);
        assert!(r >= 0, "{r}");
        assert_eq!(lookup(g, r, 1), Ok(42));
        let ro = get(g, "/sys/fs/bpf/net/m", 1 << 3);
        assert_eq!(update(g, ro, 0, 1), -EPERM);
        assert_eq!(get(g, "/sys/fs/bpf/net", 0), -EACCES);
        assert_eq!(get(g, "/sys/fs/bpf/none", 0), -ENOENT);
        // A rename keeps the pin.
        assert_eq!(g.rename("/sys/fs/bpf/net/m", "/sys/fs/bpf/m2"), 0);
        // No extended attributes: none to set, get, remove or list.
        let (pinned, buf) = (g.cstr("/sys/fs/bpf/m2"), g.alloc(64));
        for name in ["user.x", "trusted.x", "security.selinux"] {
            let (n, v) = (g.cstr(name), g.put(b"v"));
            let eop = -(Errno::EOPNOTSUPP.0 as i64);
            assert_eq!(g.syscall(Sysno::setxattr, &[pinned, n, v, 1, 0]), eop);
            assert_eq!(g.syscall(Sysno::getxattr, &[pinned, n, buf, 64]), eop);
            assert_eq!(g.syscall(Sysno::removexattr, &[pinned, n]), eop);
        }
        assert_eq!(g.syscall(Sysno::listxattr, &[pinned, buf, 64]), 0);
        assert_eq!(g.unlinkat(AT_FDCWD, "/sys/fs/bpf/m2", 0), 0);
        assert_eq!(ids(g), [1], "descriptors hold it");
        g.close(r);
        g.close(ro);
        assert_eq!(ids(g), Vec::<u32>::new(), "nothing holds it");
        g.exit(0);
    });
}

#[cfg(feature = "bpf")]
#[test]
fn each_mount_is_an_instance_and_an_unmount_lets_go() {
    run(|g| {
        assert_eq!(g.mkdir("/tmp/a", 0o755), 0);
        assert_eq!(g.mkdir("/tmp/b", 0o755), 0);
        assert_eq!(mount_bpf(g, "/tmp/a"), 0);
        assert_eq!(mount_bpf(g, "/tmp/b"), 0);
        let m = array(g, 1);
        assert_eq!(pin(g, m, "/tmp/a/m"), 0);
        assert_eq!(get(g, "/tmp/b/m", 0), -ENOENT, "another instance");
        assert_eq!(pin(g, m, "/tmp/b/m"), 0);
        g.close(m);
        let umount = |g: &mut Guest, at: &str| {
            let t = g.cstr(at);
            g.syscall(Sysno::umount2, &[t, 0])
        };
        assert_eq!(umount(g, "/tmp/b"), 0);
        assert_eq!(ids(g), [1], "a's pin holds it");
        assert_eq!(umount(g, "/tmp/a"), 0);
        assert_eq!(
            ids(g),
            Vec::<u32>::new(),
            "the instances went with their pins"
        );

        // A pin made in a namespace of its own is in the instance both namespaces show; an
        // unmount there leaves the first namespace's mount, and the pin.
        assert_eq!(mount_bpf(g, "/tmp/a"), 0);
        let m = array(g, 1);
        assert_eq!(g.syscall(Sysno::unshare, &[0x0002_0000]), 0);
        assert_eq!(pin(g, m, "/tmp/a/n"), 0);
        let r = get(g, "/tmp/a/n", 0);
        assert!(r >= 0);
        g.close(r);
        g.close(m);
        assert_eq!(umount(g, "/tmp/a"), 0);
        assert_eq!(get(g, "/tmp/a/n", 0), -ENOENT);
        assert_eq!(ids(g), [2], "the first namespace's mount holds the pin");

        // A pin holds its object until its inode goes: an `O_PATH` descriptor keeps it past
        // its last name, and past a lazy unmount of its instance.
        assert_eq!(g.mkdir("/tmp/c", 0o755), 0);
        assert_eq!(mount_bpf(g, "/tmp/c"), 0);
        let m = array(g, 1);
        assert_eq!(pin(g, m, "/tmp/c/p"), 0);
        assert_eq!(pin(g, m, "/tmp/c/q"), 0);
        g.close(m);
        let p = g.open("/tmp/c/p", O_PATH);
        let q = g.open("/tmp/c/q", O_PATH);
        assert!(p >= 0 && q >= 0);
        let path = g.cstr("/tmp/c/p");
        assert_eq!(g.syscall(Sysno::unlinkat, &[AT_FDCWD as u64, path, 0]), 0);
        let t = g.cstr("/tmp/c");
        assert_eq!(g.syscall(Sysno::umount2, &[t, 2]), 0, "MNT_DETACH");
        assert_eq!(
            ids(g),
            [2, 3],
            "the O_PATH descriptors keep the pins' inodes"
        );
        g.close(p);
        assert_eq!(ids(g), [2, 3], "q's inode still holds it");
        g.close(q);
        assert_eq!(ids(g), [2], "the last inode gone, the object with it");
        g.exit(0);
    });
}

#[cfg(feature = "bpf")]
#[test]
fn a_program_is_described_and_never_attached() {
    run(|g| {
        let p = load(g, 1);
        assert!(p >= 0, "{p}");
        let info = g.alloc(232);
        let code = g.alloc(64);
        // Ask for the code: the lengths come back, the pointers are cleared.
        g.write_mem(info + 16, &64u32.to_le_bytes());
        g.write_mem(info + 20, &64u32.to_le_bytes());
        g.write_mem(info + 24, &code.to_le_bytes());
        g.write_mem(info + 32, &code.to_le_bytes());
        let mut a = [0u8; 16];
        field(&mut a, 0, p as u64, 4);
        field(&mut a, 4, 232, 4);
        field(&mut a, 8, info, 8);
        assert_eq!(bpf(g, OBJ_GET_INFO_BY_FD, &a), 0);
        assert!(g.u32_at(info + 16) > 0, "the translation's length");
        assert_eq!(g.u32_at(info + 20), 16);
        assert_eq!((g.u64_at(info + 24), g.u64_at(info + 32)), (0, 0));
        assert_eq!(g.bytes(code, 8), [0; 8]);

        // A socket filter on a socket, and a raw tracepoint.
        let s = g.syscall(Sysno::socket, &[1, 1, 0]);
        let v = g.put(&(p as u32).to_le_bytes());
        assert_eq!(
            g.syscall(Sysno::setsockopt, &[s as u64, 1, 50, v, 4]),
            -EOPNOTSUPP
        );
        let raw = load(g, 17);
        let name = g.cstr("sched_switch");
        let mut a = [0u8; 16];
        field(&mut a, 0, name, 8);
        field(&mut a, 8, raw as u64, 4);
        assert_eq!(bpf(g, RAW_TRACEPOINT_OPEN, &a), -ENOENT);
        g.exit(0);
    });
}

#[cfg(feature = "bpf")]
#[test]
fn the_settings_under_proc_sys() {
    run(|g| {
        let k = "/proc/sys/kernel/unprivileged_bpf_disabled";
        let jit = "/proc/sys/net/core/bpf_jit_enable";
        assert_eq!(read_text(g, k), "2\n");
        assert_eq!(read_text(g, jit), "1\n");
        // A description opened before a write reads the new value from its start.
        let old = g.open(k, O_RDONLY);
        assert!(old >= 0);
        assert_eq!(g.read_vec(old, 64), b"2\n");
        assert_eq!(write_text(g, jit, "1\n"), 2);
        assert_eq!(write_text(g, jit, "0\n"), -EINVAL);
        assert_eq!(write_text(g, k, "0\n"), 2);
        assert_eq!(read_text(g, k), "0\n");
        assert_eq!(g.lseek(old, 0, 0), 0);
        assert_eq!(g.read_vec(old, 64), b"0\n");
        g.close(old);
        assert_eq!(write_text(g, k, "1\n"), 2);
        assert_eq!(write_text(g, k, "0\n"), -EPERM);
        assert_eq!(read_text(g, "/proc/sys/net/core/bpf_jit_kallsyms"), "1\n");
        assert!(read_text(g, "/proc/filesystems").contains("nodev\tbpf\n"));
        assert!(g.stat("/sys/fs/bpf").1.mode & 0o040000 != 0);
        g.exit(0);
    });
}

#[cfg(feature = "bpf")]
#[test]
fn the_kernels_limit_bounds_the_objects() {
    let base = Machine::default();
    let machine = Machine {
        config: wasmshim_linux::Config {
            limits: wasmshim_linux::Limits {
                bpf_bytes: 64 << 10,
                ..wasmshim_linux::Limits::default()
            },
            ..base.config
        },
        ..base
    };
    machine.run(|g| {
        let small = array(g, 16);
        assert!(small >= 0, "{small}");
        assert_eq!(array(g, 1 << 12), -ENOMEM);
        g.close(small);
        assert!(array(g, 256) >= 0, "room given back");
        g.exit(0);
    });
}

/// A map's descriptor takes record locks on the one anonymous inode: a loader that locks the
/// range of a map's id through one descriptor meets another's lock on that range.
#[cfg(feature = "bpf")]
#[test]
fn map_descriptors_take_locks_on_one_anonymous_inode() {
    const F_OFD_SETLK: u64 = 37;
    run(|g| {
        let (m, n) = (array(g, 1), array(g, 1));
        let mut l = [0u8; 32];
        l[..2].copy_from_slice(&1u16.to_le_bytes());
        l[8..16].copy_from_slice(&7u64.to_le_bytes());
        l[16..24].copy_from_slice(&1u64.to_le_bytes());
        let l = g.put(&l);
        assert_eq!(g.syscall(Sysno::fcntl, &[m as u64, F_OFD_SETLK, l]), 0);
        assert_eq!(
            g.syscall(Sysno::fcntl, &[n as u64, F_OFD_SETLK, l]),
            -EAGAIN
        );
        g.close(m);
        assert_eq!(g.syscall(Sysno::fcntl, &[n as u64, F_OFD_SETLK, l]), 0);
        g.exit(0);
    });
}

/// A ring buffer of `size` bytes.
#[cfg(feature = "bpf")]
fn ring(g: &mut Guest, size: u32) -> i64 {
    let mut a = [0u8; 72];
    field(&mut a, 0, 27, 4);
    field(&mut a, 12, u64::from(size), 4);
    bpf(g, MAP_CREATE, &a)
}

/// `ppoll` of `fd` for reading and writing, not waiting: the result and `revents`.
#[cfg(feature = "bpf")]
fn poll_now(g: &mut Guest, fd: i64) -> (i64, u16) {
    let mut e = [0u8; 8];
    e[..4].copy_from_slice(&(fd as i32).to_le_bytes());
    e[4..6].copy_from_slice(&5u16.to_le_bytes());
    let p = g.put(&e);
    let tmo = g.put(&timespec(0));
    let r = g.syscall(Sysno::ppoll, &[p, 1, tmo, 0, 8]);
    let back = g.bytes(p, 8);
    (r, u16::from_le_bytes([back[6], back[7]]))
}

/// A ring buffer's pages as a reader maps them, laid out as Linux lays them out: the consumer's
/// page writable, the producer's page and the data read-only, the data twice in a row; a writable
/// mapping of anything but the consumer's page refused, and `mprotect` adding `PROT_WRITE` to a
/// read-only one refused; what the consumer writes seen by every mapping.
#[cfg(feature = "bpf")]
#[test]
fn a_ring_buffer_is_mapped_as_linux_lays_it_out() {
    use wasmshim_linux_abi::consts::{map, prot};
    const P: u64 = 4096;
    const S: u64 = 2 * P;
    let (r, rw) = (prot::PROT_READ, prot::PROT_READ | prot::PROT_WRITE);
    let shared = map::MAP_SHARED;
    run(move |g| {
        let fd = ring(g, S as u32);
        assert!(fd >= 0, "{fd}");
        let c = g.mmap(0, P, rw, shared, fd, 0);
        let p = g.mmap(0, P + 2 * S, r, shared, fd, P);
        let all = g.mmap(0, 2 * P + 2 * S, r, shared, fd, 0);
        assert!(c > 0 && p > 0 && all > 0, "{c} {p} {all}");
        let (c, p, all) = (c as u64, p as u64, all as u64);
        assert_eq!(g.u64_at(c), 0, "an empty ring");
        assert_eq!(g.u64_at(p), 0);
        g.write_mem(c, &0x1234u64.to_le_bytes());
        assert_eq!(g.u64_at(all), 0x1234, "one memory");
        assert!(
            !g.try_write_mem(p, &[1]),
            "the producer's page is read-only"
        );
        assert!(!g.try_write_mem(p + P, &[1]), "so is the data");
        assert_eq!(g.bytes(p + P, S as usize), g.bytes(p + P + S, S as usize));
        assert!(
            g.try_bytes(p + P + 2 * S - 8, 8).is_some(),
            "the second copy whole"
        );
        assert_eq!(g.syscall(Sysno::mprotect, &[p, P, rw]), -EACCES);
        assert_eq!(g.syscall(Sysno::mprotect, &[p, P, prot::PROT_NONE]), 0);
        assert_eq!(g.syscall(Sysno::mprotect, &[p, P, r]), 0);

        // What may not be mapped.
        let refused = [
            (
                0,
                2 * P,
                rw,
                shared,
                -EPERM,
                "the consumer's page and more, writable",
            ),
            (P, P, rw, shared, -EPERM, "the producer's page writable"),
            (2 * P, P, rw, shared, -EPERM, "the data writable"),
            (0, P, r, map::MAP_PRIVATE, -EINVAL, "a private mapping"),
            (
                0,
                2 * P + 2 * S + P,
                r,
                shared,
                -EINVAL,
                "past the data's second copy",
            ),
            (2 * P + 2 * S, P, r, shared, -EINVAL, "after it"),
        ];
        for (off, len, pr, fl, e, what) in refused {
            assert_eq!(g.mmap(0, len, pr, fl, fd, off), e, "{what}");
        }
        let ro = g.mmap(0, P, r, shared, fd, 0);
        assert!(ro > 0);
        assert_eq!(
            g.syscall(Sysno::mprotect, &[ro as u64, P, rw]),
            -EACCES,
            "a read-only consumer's page stays read-only"
        );

        // The data's second copy is a mapping of its own here; Linux shows one line.
        let maps = read_text(g, "/proc/self/maps");
        let lines: Vec<&str> = maps
            .lines()
            .filter(|l| l.contains("anon_inode:bpf-map"))
            .collect();
        assert!(lines.len() >= 4, "{maps}");
        g.exit(0);
    });
}

/// A descriptor's access bounds its mappings, as Linux 6.12 answers: one not opened for writing
/// maps nothing (`EACCES` for a writable mapping, `EINVAL` for a read-only one), and neither does
/// one not opened for reading (`EACCES`).
#[cfg(feature = "bpf")]
#[test]
fn a_ring_buffers_mappings_follow_the_descriptors_access() {
    use wasmshim_linux_abi::consts::{map, prot};
    const P: u64 = 4096;
    let (r, rw) = (prot::PROT_READ, prot::PROT_READ | prot::PROT_WRITE);
    run(move |g| {
        let fd = ring(g, P as u32);
        assert_eq!(mount_bpf(g, BPF), 0);
        assert_eq!(pin(g, fd, &format!("{BPF}/ring")), 0);
        let ro = get(g, &format!("{BPF}/ring"), 1 << 3);
        let wo = get(g, &format!("{BPF}/ring"), 1 << 4);
        assert!(ro >= 0 && wo >= 0, "{ro} {wo}");
        assert_eq!(g.mmap(0, P, rw, map::MAP_SHARED, ro, 0), -EACCES);
        assert_eq!(g.mmap(0, P, r, map::MAP_SHARED, ro, 0), -EINVAL);
        assert_eq!(g.mmap(0, 3 * P, r, map::MAP_SHARED, ro, P), -EINVAL);
        assert_eq!(g.mmap(0, P, rw, map::MAP_SHARED, wo, 0), -EACCES);
        assert_eq!(g.mmap(0, P, r, map::MAP_SHARED, wo, 0), -EACCES);
        assert_eq!(g.mmap(0, 3 * P, r, map::MAP_SHARED, wo, P), -EACCES);
        g.exit(0);
    });
}

/// `poll` sees a ring buffer readable while its positions differ, whatever its reader wrote as its
/// consumer position: ahead, far ahead, unaligned, the largest word; empty again once it is put
/// back. `epoll` sees an empty ring empty. (Linux's `epoll` hears of a ring only from a producer's
/// wakeup, so it reports nothing for the reader's own writes; this one asks the ring each time, so
/// it reports what `poll` does. That is in the design notes.)
#[cfg(feature = "bpf")]
#[test]
fn a_ring_buffer_polls_by_the_positions_in_its_pages() {
    use wasmshim_linux_abi::consts::{map, prot};
    const P: u64 = 4096;
    const POLLIN: u16 = 1;
    run(move |g| {
        let fd = ring(g, P as u32);
        assert_eq!(poll_now(g, fd), (0, 0), "never mapped: empty");
        let c = g.mmap(
            0,
            P,
            prot::PROT_READ | prot::PROT_WRITE,
            map::MAP_SHARED,
            fd,
            0,
        );
        assert!(c > 0);
        let c = c as u64;
        let ep = g.syscall(Sysno::epoll_create1, &[0]);
        let mut e = [0u8; 16];
        e[..4].copy_from_slice(&5u32.to_le_bytes());
        let ev = g.put(&e);
        assert_eq!(
            g.syscall(Sysno::epoll_ctl, &[ep as u64, 1, fd as u64, ev]),
            0
        );
        let out = g.alloc(16);
        for (v, readable) in [
            (0, false),
            (8, true),
            (4097, true),
            (1 << 40, true),
            (u64::MAX, true),
            (u64::MAX - 7, true),
            (0, false),
        ] {
            g.write_mem(c, &v.to_le_bytes());
            let want = if readable { (1, POLLIN) } else { (0, 0) };
            assert_eq!(poll_now(g, fd), want, "consumer {v:#x}");
            if !readable {
                let n = g.syscall(Sysno::epoll_pwait, &[ep as u64, out, 1, 0, 0, 8]);
                assert_eq!(n, 0, "consumer {v:#x}");
            }
        }
        g.exit(0);
    });
}

/// A mapping holds its ring buffer, as Linux's does: with its last descriptor closed, the map is
/// still listed and found by its id, and its mappings share its pages; once the last mapping
/// goes, the map is freed.
#[cfg(feature = "bpf")]
#[test]
fn a_ring_buffer_is_held_by_its_mappings() {
    use wasmshim_linux_abi::consts::{map, prot};
    const P: u64 = 4096;
    run(move |g| {
        let fd = ring(g, P as u32);
        let c = g.mmap(
            0,
            P,
            prot::PROT_READ | prot::PROT_WRITE,
            map::MAP_SHARED,
            fd,
            0,
        );
        let all = g.mmap(0, 4 * P, prot::PROT_READ, map::MAP_SHARED, fd, 0);
        assert!(c > 0 && all > 0);
        let before = ids(g);
        assert_eq!(before.len(), 1);
        g.close(fd);
        assert_eq!(ids(g), before, "held by its mappings");
        let mut a = [0u8; 12];
        field(&mut a, 0, u64::from(before[0]), 4);
        let again = bpf(g, MAP_GET_FD_BY_ID, &a);
        assert!(again >= 0, "{again}");
        g.close(again);
        g.write_mem(c as u64, &7u64.to_le_bytes());
        assert_eq!(g.u64_at(all as u64), 7);
        assert_eq!(g.syscall(Sysno::munmap, &[c as u64, P]), 0);
        assert_eq!(ids(g), before, "one mapping left");
        assert_eq!(g.syscall(Sysno::munmap, &[all as u64, 4 * P]), 0);
        assert_eq!(ids(g), Vec::<u32>::new(), "no mapping left");
        g.exit(0);
    });
}

/// A ring buffer's memory is its map's: what the consumer wrote is there after every mapping is
/// gone, through bpf(2) commands, `poll` and a new mapping; through a pin when its descriptor is
/// closed too. Once the map goes, so does its memory.
#[cfg(feature = "bpf")]
#[test]
fn a_ring_buffers_memory_lives_as_long_as_its_map() {
    use wasmshim_linux_abi::consts::{map, prot};
    const P: u64 = 4096;
    const POLLIN: u16 = 1;
    let rw = prot::PROT_READ | prot::PROT_WRITE;
    run(move |g| {
        let fd = ring(g, P as u32);
        assert_eq!(poll_now(g, fd), (0, 0), "an empty ring");
        let c = g.mmap(0, P, rw, map::MAP_SHARED, fd, 0) as u64;
        g.write_mem(c, &8u64.to_le_bytes());
        assert_eq!(g.syscall(Sysno::munmap, &[c, P]), 0);
        let before = ids(g);
        assert_eq!(before.len(), 1, "a bpf(2) command, the map listed");
        assert_eq!(poll_now(g, fd), (1, POLLIN), "the positions differ still");
        let c = g.mmap(0, P, rw, map::MAP_SHARED, fd, 0) as u64;
        assert_eq!(g.u64_at(c), 8, "the consumer's position kept");
        assert_eq!(g.syscall(Sysno::munmap, &[c, P]), 0);

        // Through a pin, its descriptor closed.
        assert_eq!(mount_bpf(g, BPF), 0);
        assert_eq!(pin(g, fd, "/sys/fs/bpf/rb"), 0);
        let c = g.mmap(0, P, rw, map::MAP_SHARED, fd, 0) as u64;
        g.write_mem(c, &16u64.to_le_bytes());
        assert_eq!(g.syscall(Sysno::munmap, &[c, P]), 0);
        g.close(fd);
        assert_eq!(ids(g), before, "held by its pin");
        let fd = get(g, "/sys/fs/bpf/rb", 0);
        assert!(fd >= 0, "{fd}");
        assert_eq!(poll_now(g, fd), (1, POLLIN));
        let c = g.mmap(0, P, rw, map::MAP_SHARED, fd, 0) as u64;
        assert_eq!(g.u64_at(c), 16, "the consumer's position kept");
        assert_eq!(g.syscall(Sysno::munmap, &[c, P]), 0);
        g.close(fd);
        assert_eq!(g.unlinkat(AT_FDCWD, "/sys/fs/bpf/rb", 0), 0);
        assert_eq!(ids(g), Vec::<u32>::new(), "the map gone");
        // A new ring buffer starts empty.
        let fd = ring(g, P as u32);
        let c = g.mmap(0, P, rw, map::MAP_SHARED, fd, 0) as u64;
        assert_eq!(g.u64_at(c), 0);
        g.exit(0);
    });
}
