//! Linux's binder ABI as data: `include/uapi/linux/android/binder.h` and
//! `include/uapi/linux/android/binderfs.h`, for 64-bit processes (`binder_size_t` and
//! `binder_uintptr_t` are 64 bits), with the reading and writing of its structures.
//!
//! Every structure is little-endian and read from bytes a process gave: the readers take a
//! slice of exactly the structure's size and cannot fail.

/// `_IOC(dir, type, nr, size)` as Linux's `asm-generic/ioctl.h` builds it.
const fn ioc(dir: u32, ty: u8, nr: u32, size: u32) -> u32 {
    (dir << 30) | (size << 16) | ((ty as u32) << 8) | nr
}
const fn io(ty: u8, nr: u32) -> u32 {
    ioc(0, ty, nr, 0)
}
const fn iow(ty: u8, nr: u32, size: u32) -> u32 {
    ioc(1, ty, nr, size)
}
const fn ior(ty: u8, nr: u32, size: u32) -> u32 {
    ioc(2, ty, nr, size)
}
const fn iowr(ty: u8, nr: u32, size: u32) -> u32 {
    ioc(3, ty, nr, size)
}

/// The protocol version `BINDER_VERSION` reports (64-bit: 8).
pub const BINDER_CURRENT_PROTOCOL_VERSION: i32 = 8;

/// Size of `struct binder_write_read`.
pub const WRITE_READ_SIZE: usize = 48;
/// Size of `struct binder_transaction_data`.
pub const TRANSACTION_DATA_SIZE: usize = 64;
/// Size of `struct binder_transaction_data_secctx`.
pub const TRANSACTION_DATA_SECCTX_SIZE: usize = 72;
/// Size of `struct binder_transaction_data_sg`.
pub const TRANSACTION_DATA_SG_SIZE: usize = 72;
/// Size of `struct flat_binder_object`.
pub const FLAT_BINDER_OBJECT_SIZE: usize = 24;
/// Size of `struct binder_fd_object`.
pub const FD_OBJECT_SIZE: usize = 24;
/// Size of `struct binder_buffer_object`.
pub const BUFFER_OBJECT_SIZE: usize = 40;
/// Size of `struct binder_fd_array_object`.
pub const FD_ARRAY_OBJECT_SIZE: usize = 32;
/// Size of `struct binder_node_info_for_ref`.
pub const NODE_INFO_FOR_REF_SIZE: usize = 24;
/// Size of `struct binder_node_debug_info`.
pub const NODE_DEBUG_INFO_SIZE: usize = 24;
/// Size of `struct binder_extended_error`.
pub const EXTENDED_ERROR_SIZE: usize = 12;
/// Size of `struct binder_freeze_info`.
pub const FREEZE_INFO_SIZE: usize = 12;
/// Size of `struct binder_frozen_status_info`.
pub const FROZEN_STATUS_INFO_SIZE: usize = 12;
/// Size of `struct binderfs_device`.
pub const BINDERFS_DEVICE_SIZE: usize = 264;
/// `BINDERFS_MAX_NAME`: the longest device name.
pub const BINDERFS_MAX_NAME: usize = 255;

/// The ioctls of a binder device.
pub mod ioctl {
    use super::*;

    /// `BINDER_WRITE_READ`.
    pub const BINDER_WRITE_READ: u32 = iowr(b'b', 1, WRITE_READ_SIZE as u32);
    /// `BINDER_SET_IDLE_TIMEOUT` (no handler in Linux: `EINVAL`).
    pub const BINDER_SET_IDLE_TIMEOUT: u32 = iow(b'b', 3, 8);
    /// `BINDER_SET_MAX_THREADS`.
    pub const BINDER_SET_MAX_THREADS: u32 = iow(b'b', 5, 4);
    /// `BINDER_SET_IDLE_PRIORITY` (no handler in Linux: `EINVAL`).
    pub const BINDER_SET_IDLE_PRIORITY: u32 = iow(b'b', 6, 4);
    /// `BINDER_SET_CONTEXT_MGR`.
    pub const BINDER_SET_CONTEXT_MGR: u32 = iow(b'b', 7, 4);
    /// `BINDER_THREAD_EXIT`.
    pub const BINDER_THREAD_EXIT: u32 = iow(b'b', 8, 4);
    /// `BINDER_VERSION`.
    pub const BINDER_VERSION: u32 = iowr(b'b', 9, 4);
    /// `BINDER_GET_NODE_DEBUG_INFO`.
    pub const BINDER_GET_NODE_DEBUG_INFO: u32 = iowr(b'b', 11, NODE_DEBUG_INFO_SIZE as u32);
    /// `BINDER_GET_NODE_INFO_FOR_REF`.
    pub const BINDER_GET_NODE_INFO_FOR_REF: u32 = iowr(b'b', 12, NODE_INFO_FOR_REF_SIZE as u32);
    /// `BINDER_SET_CONTEXT_MGR_EXT`.
    pub const BINDER_SET_CONTEXT_MGR_EXT: u32 = iow(b'b', 13, FLAT_BINDER_OBJECT_SIZE as u32);
    /// `BINDER_FREEZE`.
    pub const BINDER_FREEZE: u32 = iow(b'b', 14, FREEZE_INFO_SIZE as u32);
    /// `BINDER_GET_FROZEN_INFO`.
    pub const BINDER_GET_FROZEN_INFO: u32 = iowr(b'b', 15, FROZEN_STATUS_INFO_SIZE as u32);
    /// `BINDER_ENABLE_ONEWAY_SPAM_DETECTION`.
    pub const BINDER_ENABLE_ONEWAY_SPAM_DETECTION: u32 = iow(b'b', 16, 4);
    /// `BINDER_GET_EXTENDED_ERROR`.
    pub const BINDER_GET_EXTENDED_ERROR: u32 = iowr(b'b', 17, EXTENDED_ERROR_SIZE as u32);
    /// `BINDER_CTL_ADD`, binderfs's `binder-control` request.
    pub const BINDER_CTL_ADD: u32 = iowr(b'b', 1, BINDERFS_DEVICE_SIZE as u32);
}

/// Commands a process writes (`enum binder_driver_command_protocol`).
pub mod bc {
    use super::*;

    /// `BC_TRANSACTION`.
    pub const TRANSACTION: u32 = iow(b'c', 0, TRANSACTION_DATA_SIZE as u32);
    /// `BC_REPLY`.
    pub const REPLY: u32 = iow(b'c', 1, TRANSACTION_DATA_SIZE as u32);
    /// `BC_ACQUIRE_RESULT` (not supported by Linux: `EINVAL`).
    pub const ACQUIRE_RESULT: u32 = iow(b'c', 2, 4);
    /// `BC_FREE_BUFFER`.
    pub const FREE_BUFFER: u32 = iow(b'c', 3, 8);
    /// `BC_INCREFS`.
    pub const INCREFS: u32 = iow(b'c', 4, 4);
    /// `BC_ACQUIRE`.
    pub const ACQUIRE: u32 = iow(b'c', 5, 4);
    /// `BC_RELEASE`.
    pub const RELEASE: u32 = iow(b'c', 6, 4);
    /// `BC_DECREFS`.
    pub const DECREFS: u32 = iow(b'c', 7, 4);
    /// `BC_INCREFS_DONE`.
    pub const INCREFS_DONE: u32 = iow(b'c', 8, 16);
    /// `BC_ACQUIRE_DONE`.
    pub const ACQUIRE_DONE: u32 = iow(b'c', 9, 16);
    /// `BC_ATTEMPT_ACQUIRE` (not supported by Linux: `EINVAL`).
    pub const ATTEMPT_ACQUIRE: u32 = iow(b'c', 10, 8);
    /// `BC_REGISTER_LOOPER`.
    pub const REGISTER_LOOPER: u32 = io(b'c', 11);
    /// `BC_ENTER_LOOPER`.
    pub const ENTER_LOOPER: u32 = io(b'c', 12);
    /// `BC_EXIT_LOOPER`.
    pub const EXIT_LOOPER: u32 = io(b'c', 13);
    /// `BC_REQUEST_DEATH_NOTIFICATION` (a packed handle and cookie, 12 bytes).
    pub const REQUEST_DEATH_NOTIFICATION: u32 = iow(b'c', 14, 12);
    /// `BC_CLEAR_DEATH_NOTIFICATION`.
    pub const CLEAR_DEATH_NOTIFICATION: u32 = iow(b'c', 15, 12);
    /// `BC_DEAD_BINDER_DONE`.
    pub const DEAD_BINDER_DONE: u32 = iow(b'c', 16, 8);
    /// `BC_TRANSACTION_SG`.
    pub const TRANSACTION_SG: u32 = iow(b'c', 17, TRANSACTION_DATA_SG_SIZE as u32);
    /// `BC_REPLY_SG`.
    pub const REPLY_SG: u32 = iow(b'c', 18, TRANSACTION_DATA_SG_SIZE as u32);
}

/// Returns the driver writes (`enum binder_driver_return_protocol`).
pub mod br {
    use super::*;

    /// `BR_ERROR`.
    pub const ERROR: u32 = ior(b'r', 0, 4);
    /// `BR_OK`.
    pub const OK: u32 = io(b'r', 1);
    /// `BR_TRANSACTION_SEC_CTX`.
    pub const TRANSACTION_SEC_CTX: u32 = ior(b'r', 2, TRANSACTION_DATA_SECCTX_SIZE as u32);
    /// `BR_TRANSACTION`.
    pub const TRANSACTION: u32 = ior(b'r', 2, TRANSACTION_DATA_SIZE as u32);
    /// `BR_REPLY`.
    pub const REPLY: u32 = ior(b'r', 3, TRANSACTION_DATA_SIZE as u32);
    /// `BR_DEAD_REPLY`.
    pub const DEAD_REPLY: u32 = io(b'r', 5);
    /// `BR_TRANSACTION_COMPLETE`.
    pub const TRANSACTION_COMPLETE: u32 = io(b'r', 6);
    /// `BR_INCREFS`.
    pub const INCREFS: u32 = ior(b'r', 7, 16);
    /// `BR_ACQUIRE`.
    pub const ACQUIRE: u32 = ior(b'r', 8, 16);
    /// `BR_RELEASE`.
    pub const RELEASE: u32 = ior(b'r', 9, 16);
    /// `BR_DECREFS`.
    pub const DECREFS: u32 = ior(b'r', 10, 16);
    /// `BR_NOOP`.
    pub const NOOP: u32 = io(b'r', 12);
    /// `BR_SPAWN_LOOPER`.
    pub const SPAWN_LOOPER: u32 = io(b'r', 13);
    /// `BR_DEAD_BINDER`.
    pub const DEAD_BINDER: u32 = ior(b'r', 15, 8);
    /// `BR_CLEAR_DEATH_NOTIFICATION_DONE`.
    pub const CLEAR_DEATH_NOTIFICATION_DONE: u32 = ior(b'r', 16, 8);
    /// `BR_FAILED_REPLY`.
    pub const FAILED_REPLY: u32 = io(b'r', 17);
    /// `BR_FROZEN_REPLY`.
    pub const FROZEN_REPLY: u32 = io(b'r', 18);
    /// `BR_ONEWAY_SPAM_SUSPECT`.
    pub const ONEWAY_SPAM_SUSPECT: u32 = io(b'r', 19);
}

/// `BINDER_TYPE_*`: the types of the objects in a transaction's data.
pub mod object {
    const fn pack(c1: u8, c2: u8, c3: u8) -> u32 {
        ((c1 as u32) << 24) | ((c2 as u32) << 16) | ((c3 as u32) << 8) | 0x85
    }
    /// `BINDER_TYPE_BINDER`: a strong reference to a local object.
    pub const BINDER: u32 = pack(b's', b'b', b'*');
    /// `BINDER_TYPE_WEAK_BINDER`.
    pub const WEAK_BINDER: u32 = pack(b'w', b'b', b'*');
    /// `BINDER_TYPE_HANDLE`: a strong reference to a remote object.
    pub const HANDLE: u32 = pack(b's', b'h', b'*');
    /// `BINDER_TYPE_WEAK_HANDLE`.
    pub const WEAK_HANDLE: u32 = pack(b'w', b'h', b'*');
    /// `BINDER_TYPE_FD`: a file descriptor.
    pub const FD: u32 = pack(b'f', b'd', b'*');
    /// `BINDER_TYPE_FDA`: an array of file descriptors in a buffer object.
    pub const FDA: u32 = pack(b'f', b'd', b'a');
    /// `BINDER_TYPE_PTR`: a buffer copied along (scatter-gather).
    pub const PTR: u32 = pack(b'p', b't', b'*');
}

/// `FLAT_BINDER_FLAG_*`.
pub mod flat_flags {
    /// The lowest nice value the object's handlers run at.
    pub const PRIORITY_MASK: u32 = 0xff;
    /// The object accepts transactions that carry file descriptors.
    pub const ACCEPTS_FDS: u32 = 0x100;
    /// Transactions to the object carry the sender's security context.
    pub const TXN_SECURITY_CTX: u32 = 0x1000;
}

/// `TF_*`: transaction flags.
pub mod tf {
    /// A one-way call: no reply.
    pub const ONE_WAY: u32 = 0x01;
    /// The reply may carry file descriptors.
    pub const ACCEPT_FDS: u32 = 0x10;
    /// Clear the buffer when it is freed.
    pub const CLEAR_BUF: u32 = 0x20;
    /// Replace an outdated pending one-way call (frozen targets only).
    pub const UPDATE_TXN: u32 = 0x40;
}

/// The looper states of a thread (`BINDER_LOOPER_STATE_*`).
pub(crate) mod looper {
    pub const REGISTERED: u32 = 0x01;
    pub const ENTERED: u32 = 0x02;
    pub const EXITED: u32 = 0x04;
    pub const INVALID: u32 = 0x08;
    pub const WAITING: u32 = 0x10;
    pub const POLL: u32 = 0x20;
}

/// Little-endian reads from a slice whose length the caller checked.
pub(crate) fn u32_at(b: &[u8], at: usize) -> u32 {
    let mut w = [0u8; 4];
    if let Some(s) = b.get(at..at + 4) {
        w.copy_from_slice(s);
    }
    u32::from_le_bytes(w)
}

/// A little-endian `u64` at `at` (zero past the end of `b`).
pub(crate) fn u64_at(b: &[u8], at: usize) -> u64 {
    let mut w = [0u8; 8];
    if let Some(s) = b.get(at..at + 8) {
        w.copy_from_slice(s);
    }
    u64::from_le_bytes(w)
}

/// `struct binder_write_read`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriteRead {
    /// Bytes of commands to write.
    pub write_size: u64,
    /// Bytes of them the driver consumed.
    pub write_consumed: u64,
    /// Where the commands are.
    pub write_buffer: u64,
    /// Room for returns.
    pub read_size: u64,
    /// Bytes of returns the driver wrote.
    pub read_consumed: u64,
    /// Where the returns go.
    pub read_buffer: u64,
}

impl WriteRead {
    /// Reads the structure.
    pub fn parse(b: &[u8; WRITE_READ_SIZE]) -> Self {
        Self {
            write_size: u64_at(b, 0),
            write_consumed: u64_at(b, 8),
            write_buffer: u64_at(b, 16),
            read_size: u64_at(b, 24),
            read_consumed: u64_at(b, 32),
            read_buffer: u64_at(b, 40),
        }
    }

    /// Writes the structure.
    pub fn bytes(&self) -> [u8; WRITE_READ_SIZE] {
        let mut b = [0u8; WRITE_READ_SIZE];
        for (i, v) in [
            self.write_size,
            self.write_consumed,
            self.write_buffer,
            self.read_size,
            self.read_consumed,
            self.read_buffer,
        ]
        .into_iter()
        .enumerate()
        {
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
        b
    }
}

/// `struct binder_transaction_data`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransactionData {
    /// `target.handle` (a call) or `target.ptr` (what a receiver is told).
    pub target: u64,
    /// The target object's cookie.
    pub cookie: u64,
    /// The transaction code.
    pub code: u32,
    /// `TF_*`.
    pub flags: u32,
    /// The sending process (filled in by the driver).
    pub sender_pid: i32,
    /// The sender's effective user id (filled in by the driver).
    pub sender_euid: u32,
    /// Bytes of data.
    pub data_size: u64,
    /// Bytes of offsets (each a `binder_size_t`).
    pub offsets_size: u64,
    /// Where the data is.
    pub buffer: u64,
    /// Where the offsets are.
    pub offsets: u64,
}

impl TransactionData {
    /// Reads the structure. The handle is the low 32 bits of `target`.
    pub fn parse(b: &[u8; TRANSACTION_DATA_SIZE]) -> Self {
        Self {
            target: u64_at(b, 0),
            cookie: u64_at(b, 8),
            code: u32_at(b, 16),
            flags: u32_at(b, 20),
            sender_pid: u32_at(b, 24) as i32,
            sender_euid: u32_at(b, 28),
            data_size: u64_at(b, 32),
            offsets_size: u64_at(b, 40),
            buffer: u64_at(b, 48),
            offsets: u64_at(b, 56),
        }
    }

    /// Writes the structure.
    pub fn bytes(&self) -> [u8; TRANSACTION_DATA_SIZE] {
        let mut b = [0u8; TRANSACTION_DATA_SIZE];
        b[0..8].copy_from_slice(&self.target.to_le_bytes());
        b[8..16].copy_from_slice(&self.cookie.to_le_bytes());
        b[16..20].copy_from_slice(&self.code.to_le_bytes());
        b[20..24].copy_from_slice(&self.flags.to_le_bytes());
        b[24..28].copy_from_slice(&self.sender_pid.to_le_bytes());
        b[28..32].copy_from_slice(&self.sender_euid.to_le_bytes());
        b[32..40].copy_from_slice(&self.data_size.to_le_bytes());
        b[40..48].copy_from_slice(&self.offsets_size.to_le_bytes());
        b[48..56].copy_from_slice(&self.buffer.to_le_bytes());
        b[56..64].copy_from_slice(&self.offsets.to_le_bytes());
        b
    }

    /// The target handle of a call.
    pub fn handle(&self) -> u32 {
        self.target as u32
    }
}

/// `struct flat_binder_object` (also the 24 bytes of `struct binder_fd_object`, whose `fd`
/// is the low half of `binder`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlatObject {
    /// `hdr.type`, a `BINDER_TYPE_*`.
    pub kind: u32,
    /// `flags` (`pad_flags` for a descriptor).
    pub flags: u32,
    /// `binder` (a local object), or the handle or descriptor in its low half.
    pub binder: u64,
    /// `cookie`.
    pub cookie: u64,
}

impl FlatObject {
    /// Reads the structure.
    pub fn parse(b: &[u8; FLAT_BINDER_OBJECT_SIZE]) -> Self {
        Self {
            kind: u32_at(b, 0),
            flags: u32_at(b, 4),
            binder: u64_at(b, 8),
            cookie: u64_at(b, 16),
        }
    }

    /// Writes the structure.
    pub fn bytes(&self) -> [u8; FLAT_BINDER_OBJECT_SIZE] {
        let mut b = [0u8; FLAT_BINDER_OBJECT_SIZE];
        b[0..4].copy_from_slice(&self.kind.to_le_bytes());
        b[4..8].copy_from_slice(&self.flags.to_le_bytes());
        b[8..16].copy_from_slice(&self.binder.to_le_bytes());
        b[16..24].copy_from_slice(&self.cookie.to_le_bytes());
        b
    }

    /// The handle (or descriptor) in the low half of `binder`.
    pub fn handle(&self) -> u32 {
        self.binder as u32
    }
}

/// The size of the object of type `kind` (`binder_get_object`), or `None` for no type.
pub fn object_size(kind: u32) -> Option<u64> {
    match kind {
        object::BINDER | object::WEAK_BINDER | object::HANDLE | object::WEAK_HANDLE => {
            Some(FLAT_BINDER_OBJECT_SIZE as u64)
        }
        object::FD => Some(FD_OBJECT_SIZE as u64),
        object::PTR => Some(BUFFER_OBJECT_SIZE as u64),
        object::FDA => Some(FD_ARRAY_OBJECT_SIZE as u64),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The numbers as Linux's header gives them (checked against a build of it).
    #[test]
    fn numbers_are_linuxs() {
        assert_eq!(ioctl::BINDER_WRITE_READ, 0xc030_6201);
        assert_eq!(ioctl::BINDER_SET_MAX_THREADS, 0x4004_6205);
        assert_eq!(ioctl::BINDER_SET_CONTEXT_MGR, 0x4004_6207);
        assert_eq!(ioctl::BINDER_THREAD_EXIT, 0x4004_6208);
        assert_eq!(ioctl::BINDER_VERSION, 0xc004_6209);
        assert_eq!(ioctl::BINDER_SET_CONTEXT_MGR_EXT, 0x4018_620d);
        assert_eq!(ioctl::BINDER_ENABLE_ONEWAY_SPAM_DETECTION, 0x4004_6210);
        assert_eq!(ioctl::BINDER_GET_EXTENDED_ERROR, 0xc00c_6211);
        assert_eq!(ioctl::BINDER_CTL_ADD, 0xc108_6201);
        assert_eq!(bc::TRANSACTION, 0x4040_6300);
        assert_eq!(bc::REPLY, 0x4040_6301);
        assert_eq!(bc::FREE_BUFFER, 0x4008_6303);
        assert_eq!(bc::ENTER_LOOPER, 0x630c);
        assert_eq!(bc::REQUEST_DEATH_NOTIFICATION, 0x400c_630e);
        assert_eq!(bc::TRANSACTION_SG, 0x4048_6311);
        assert_eq!(br::TRANSACTION, 0x8040_7202);
        assert_eq!(br::TRANSACTION_SEC_CTX, 0x8048_7202);
        assert_eq!(br::REPLY, 0x8040_7203);
        assert_eq!(br::NOOP, 0x720c);
        assert_eq!(br::SPAWN_LOOPER, 0x720d);
        assert_eq!(br::INCREFS, 0x8010_7207);
        assert_eq!(br::DEAD_BINDER, 0x8008_720f);
        assert_eq!(object::BINDER, 0x7362_2a85);
        assert_eq!(object::HANDLE, 0x7368_2a85);
        assert_eq!(object::FD, 0x6664_2a85);
    }

    #[test]
    fn structures_round_trip() {
        let wr = WriteRead {
            write_size: 1,
            write_consumed: 2,
            write_buffer: 3,
            read_size: 4,
            read_consumed: 5,
            read_buffer: u64::MAX,
        };
        assert_eq!(WriteRead::parse(&wr.bytes()), wr);
        let td = TransactionData {
            target: 7,
            cookie: 8,
            code: 9,
            flags: 10,
            sender_pid: -1,
            sender_euid: 12,
            data_size: 13,
            offsets_size: 14,
            buffer: 15,
            offsets: 16,
        };
        assert_eq!(TransactionData::parse(&td.bytes()), td);
        let fo = FlatObject {
            kind: object::BINDER,
            flags: 0x17f,
            binder: 0xdead_beef,
            cookie: 1,
        };
        assert_eq!(FlatObject::parse(&fo.bytes()), fo);
    }
}
