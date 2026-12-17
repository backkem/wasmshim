//! `BPF_OBJ_GET_INFO_BY_FD`: what an object says of itself (`struct bpf_prog_info`,
//! `bpf_map_info`, `bpf_btf_info`; their layouts are the uapi header's of 6.6, gk).
//!
//! A program's code is never handed out: as Linux answers a caller that may not see raw kernel
//! addresses, the lengths of its translation (`jited_prog_len`) and of its instructions
//! (`xlated_prog_len`) are given and the pointers asked to fill are set to 0, with nothing
//! written there. The translation is not machine code (`prog.rs`).

use alloc::vec;

use wasmshim_linux_abi::Errno;

use crate::{Body, Bpf, Caller, Env, ObjId};

/// `struct bpf_prog_info`'s size.
const PROG: usize = 232;
/// `struct bpf_map_info`'s size.
const MAP: usize = 88;
/// `struct bpf_btf_info`'s size.
const BTF: usize = 32;

struct Info {
    b: [u8; PROG],
}

impl Info {
    fn u32(&self, off: usize) -> u32 {
        let s = &self.b[off..off + 4];
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    }
    fn u64(&self, off: usize) -> u64 {
        let mut a = [0u8; 8];
        a.copy_from_slice(&self.b[off..off + 8]);
        u64::from_le_bytes(a)
    }
    fn set32(&mut self, off: usize, v: u32) {
        self.b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn set64(&mut self, off: usize, v: u64) {
        self.b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn name(&mut self, off: usize, name: &[u8]) {
        let n = name.len().min(15);
        self.b[off..off + 16].fill(0);
        self.b[off..off + n].copy_from_slice(&name[..n]);
    }
}

/// Fills the caller's `info` of `ulen` bytes at `uptr` for `obj`; returns the length used.
pub(crate) fn describe(
    bpf: &Bpf,
    obj: ObjId,
    uptr: u64,
    ulen: u32,
    who: &Caller,
    env: &mut dyn Env,
) -> Result<u32, Errno> {
    let o = bpf.objs.get(&obj).ok_or(Errno::EBADF)?;
    let size = match o.body {
        Body::Prog(_) => PROG,
        Body::Map(_) => MAP,
        Body::Btf(_) => BTF,
    };
    let ulen = ulen as usize;
    // Bytes the caller asks past what this machine knows must be zero (`E2BIG`).
    if ulen > size {
        if u64::try_from(ulen).map_or(true, |l| l > crate::PAGE) {
            return Err(Errno::E2BIG);
        }
        let mut tail = vec![0u8; ulen - size];
        env.read(
            uptr.checked_add(size as u64).ok_or(Errno::EFAULT)?,
            &mut tail,
        )?;
        if tail.iter().any(|&b| b != 0) {
            return Err(Errno::E2BIG);
        }
    }
    let len = ulen.min(size);
    let mut info = Info { b: [0; PROG] };
    env.read(uptr, &mut info.b[..len])?;
    match &o.body {
        Body::Prog(p) => {
            let (ulen_jit, ulen_xlat) = (info.u32(16), info.u32(20));
            let (nr_maps, maps_ptr) = (info.u32(52), info.u64(56));
            let (fi_ptr, nr_fi) = (info.u64(136), info.u32(144));
            let (li_ptr, nr_li) = (info.u64(152), info.u32(148));
            let (fi_rec, li_rec) = (info.u32(132), info.u32(172));
            let mut out = Info { b: [0; PROG] };
            out.b[..len].copy_from_slice(&info.b[..len]);
            let mut i = out;
            i.set32(0, p.ty.code());
            i.set32(4, o.id);
            i.b[8..16].copy_from_slice(&p.tag());
            i.set64(40, p.load_time);
            i.set32(48, p.uid);
            i.name(64, &p.name);
            i.set32(80, 0);
            i.set32(84, u32::from(p.gpl()));
            i.set64(88, 0);
            i.set64(96, 0);
            // The maps it uses, by id: as many as the caller has room for.
            let ids: alloc::vec::Vec<u32> = p.maps.iter().filter_map(|&m| bpf.id_of(m)).collect();
            i.set32(52, ids.len() as u32);
            if nr_maps > 0 && maps_ptr != 0 {
                let n = ids.len().min(nr_maps as usize);
                let bytes: alloc::vec::Vec<u8> =
                    ids[..n].iter().flat_map(|id| id.to_le_bytes()).collect();
                env.write(maps_ptr, &bytes)?;
            }
            i.set32(128, p.btf.and_then(|b| bpf.id_of(b)).unwrap_or(0));
            i.set32(216, p.insns.len() as u32 / 8);
            if who.bpf {
                i.set32(16, p.jited_len());
                i.set32(20, p.insns.len() as u32);
                // The code itself: never (see the module's docs).
                if ulen_jit != 0 && i.u64(24) != 0 {
                    i.set64(24, 0);
                }
                if ulen_xlat != 0 && i.u64(32) != 0 {
                    i.set64(32, 0);
                }
                i.set32(104, 0);
                i.set32(108, 0);
                // Function and line records, as given at load.
                for (rec, ptr, nr, have, nr_off, rec_off) in [
                    (fi_rec, fi_ptr, nr_fi, &p.func_info, 144, 132),
                    (li_rec, li_ptr, nr_li, &p.line_info, 148, 172),
                ] {
                    i.set32(nr_off, have.count());
                    i.set32(rec_off, have.rec_size);
                    if nr > 0 && ptr != 0 && have.count() > 0 {
                        if rec != have.rec_size {
                            return Err(Errno::EINVAL);
                        }
                        let n = (nr.min(have.count()) as usize) * have.rec_size as usize;
                        env.write(ptr, &have.bytes[..n])?;
                    }
                }
                i.set32(168, 0);
            } else {
                for off in [16, 20, 104, 108, 144, 148, 168] {
                    i.set32(off, 0);
                }
            }
            env.write(uptr, &i.b[..len])?;
        }
        Body::Map(m) => {
            let mut i = info;
            i.set32(0, m.ty.code());
            i.set32(4, o.id);
            i.set32(8, m.key_size);
            i.set32(12, m.value_size);
            i.set32(16, m.max_entries);
            i.set32(20, m.flags);
            i.name(24, &m.name);
            i.set32(40, 0);
            i.set32(44, 0);
            i.set64(48, 0);
            i.set64(56, 0);
            i.set32(64, m.btf.and_then(|b| bpf.id_of(b)).unwrap_or(0));
            i.set32(68, m.btf_key);
            i.set32(72, m.btf_value);
            i.set32(76, 0);
            i.set64(80, 0);
            env.write(uptr, &i.b[..len])?;
        }
        Body::Btf(b) => {
            let mut i = info;
            let (ptr, room) = (i.u64(0), i.u32(8));
            let size = b.raw.len() as u32;
            if ptr != 0 {
                if room < size {
                    return Err(Errno::ENOSPC);
                }
                env.write(ptr, &b.raw)?;
            }
            i.set32(8, size);
            i.set32(12, o.id);
            // A loaded BTF has no name: the name's length is 0, nothing written.
            i.set32(24, 0);
            i.set32(28, 0);
            env.write(uptr, &i.b[..len])?;
        }
    }
    Ok(len as u32)
}
