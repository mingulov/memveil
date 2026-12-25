//! SPDX-License-Identifier: GPL-2.0-or-later
//! MemVeil eBPF/host shared wire record types and decoders.
//!
//! Record sizes: attempt 102 B,
//! lifecycle 44 B, copy 56 B, offsets table 24 B.

#![cfg_attr(not(feature = "user"), no_std)]

#[cfg(test)]
extern crate std;

/* Attempt wire format: 102 bytes, little-endian, packed. */
/// Attempt payload length in bytes.
pub const MV_PAYLOAD_LEN: usize = 102;
/// Attempt magic (`"MVA7"`).
pub const MV_MAGIC: u32 = 0x3741_564D;
/// Attempt version.
pub const MV_VERSION: u16 = 1;
/// Attempt flags: forced bounce.
pub const MV_FLAG_FORCE: u16 = 0x1;
/// Maximum device-name length excluding the NUL terminator.
pub const MV_NAME_MAX: usize = 63;
/// Attempt field offsets.
pub const MV_OFF_MAGIC: usize = 0;
pub const MV_OFF_VERSION: usize = 4;
pub const MV_OFF_FLAGS: usize = 6;
pub const MV_OFF_SEQ: usize = 8;
pub const MV_OFF_KTIME: usize = 16;
pub const MV_OFF_SIZE: usize = 24;
pub const MV_OFF_NAME_LEN: usize = 32;
pub const MV_OFF_NAME: usize = 34;
/// The thread, see `mv_thread` of the probes.
pub const MV_OFF_THREAD: usize = 98;

/// Tracepoint context bounds (`swiotlb_bounced`).
pub const MV_CTX_READ_CAP: usize = 512;

/* Load-time trace-offset table: 24 bytes, little-endian, packed. */
/// Offsets-table magic (`"MFO5"`).
pub const MV_OFF_TABLE_MAGIC: u32 = 0x3546_4D4D;
/// Offsets-table version.
pub const MV_OFF_TABLE_VERSION: u16 = 1;
/// Fixed-region cap for tabled extents and the floor.
pub const MV_FIXED_MAX: u32 = 128;
/// Offsets-table length in bytes.
pub const MV_OFFSETS_TABLE_LEN: usize = 24;

/* Counter map indices (`mv_counts`, array of 6 u64). */
/// Counter map indices.
pub const MV_CNT_OBSERVED: usize = 0;
pub const MV_CNT_OBSERVED_BYTES: usize = 1;
pub const MV_CNT_EMITTED: usize = 2;
pub const MV_CNT_EMITTED_BYTES: usize = 3;
pub const MV_CNT_SUBMIT_FAIL: usize = 4;
pub const MV_CNT_FLAGS: usize = 5;
/// Counter map length.
pub const MV_CNT_LEN: usize = 6;

/* Flag word bits (sticky; any set bit invalidates the epoch). */
/// Flag word bits.
pub const MV_FLAG_OBSERVED_WRAP: u64 = 1 << 0;
pub const MV_FLAG_OBSERVED_BYTES_WRAP: u64 = 1 << 1;
pub const MV_FLAG_EMITTED_WRAP: u64 = 1 << 2;
pub const MV_FLAG_EMITTED_BYTES_WRAP: u64 = 1 << 3;
pub const MV_FLAG_SUBMIT_WRAP: u64 = 1 << 4;
pub const MV_FLAG_BYTE_COVERAGE: u64 = 1 << 5;
pub const MV_FLAG_ARGCNT: u64 = 1 << 6;

/* Lifecycle v2 wire format: 44 bytes, little-endian, packed. */
/// Lifecycle record length in bytes.
pub const MV_LC_LEN: usize = 44;
/// Lifecycle magic (`"MVLC"`).
pub const MV_LC_MAGIC: u32 = 0x434C_564D;
/// Lifecycle version.
pub const MV_LC_VERSION: u16 = 2;
/// Lifecycle kinds.
pub const MV_LC_KIND_MAP: u16 = 1;
pub const MV_LC_KIND_UNMAP: u16 = 2;
/// Lifecycle flags.
pub const MV_LC_FLAG_OK: u16 = 0x1;
pub const MV_LC_FLAG_SKIP_SYNC: u16 = 0x2;
pub const MV_LC_FLAG_GEN_MISS: u16 = 0x4;
pub const MV_LC_FLAG_GEN_UNASSIGNED: u16 = 0x8;
/// Largest assignable mapping generation (0 means unknown).
pub const MV_LC_GEN_MAX: u64 = 0xFFFF_FFFF_FFFF_FFFE;
/// Lifecycle field offsets.
pub const MV_LC_OFF_MAGIC: usize = 0;
pub const MV_LC_OFF_VERSION: usize = 4;
pub const MV_LC_OFF_KIND: usize = 6;
pub const MV_LC_OFF_FLAGS: usize = 8;
pub const MV_LC_OFF_DIR: usize = 10;
pub const MV_LC_OFF_SEQ: usize = 12;
pub const MV_LC_OFF_KTIME: usize = 20;
pub const MV_LC_OFF_SIZE: usize = 28;
pub const MV_LC_OFF_GEN: usize = 36;

/* Copy v2 wire format: 56 bytes, little-endian, packed. */
/// Copy record length in bytes.
pub const MV_CP_LEN: usize = 56;
/// Copy magic (`"MVCP"`).
pub const MV_CP_MAGIC: u32 = 0x5043_564D;
/// Copy version.
pub const MV_CP_VERSION: u16 = 2;
/// Mapping identity classes: attribution off, then how the generation was found.
pub const MV_CP_IDENT_NONE: u16 = 0;
/// The generation was live in the mapping table.
pub const MV_CP_IDENT_KNOWN: u16 = 1;
/// Copy inside the map call: the generation is reserved for that map.
pub const MV_CP_IDENT_IN_MAP: u16 = 2;
/// Copy inside the unmap call: the generation being unmapped.
pub const MV_CP_IDENT_IN_UNMAP: u16 = 3;
/// Attribution on, no generation found.
pub const MV_CP_IDENT_MISS: u16 = 4;
/// Copy kinds.
pub const MV_CP_KIND_SYNC: u16 = 1;
pub const MV_CP_KIND_COPY: u16 = 2;
/// Copy flags.
pub const MV_CP_FLAG_TO_DEVICE: u16 = 0x1;
pub const MV_CP_FLAG_KNOWN: u16 = 0x2;
pub const MV_CP_FLAG_CLAMPED: u16 = 0x4;
pub const MV_CP_FLAG_EARLY_ZERO: u16 = 0x8;
pub const MV_CP_FLAG_OFFSET_PAST_ALLOC: u16 = 0x10;
pub const MV_CP_FLAG_PRIVATE_POOL: u16 = 0x20;
/// Copy unknown-effective reasons.
pub const MV_CP_REASON_NONE: u16 = 0;
pub const MV_CP_REASON_SLOT_READ: u16 = 1;
pub const MV_CP_REASON_MASK_READ: u16 = 2;
pub const MV_CP_REASON_BOUNDS: u16 = 3;
pub const MV_CP_REASON_NOT_COPY: u16 = 4;
pub const MV_CP_REASON_LAYOUT: u16 = 5;
pub const MV_CP_REASON_SHIFT: u16 = 6;
/// Copy field offsets.
pub const MV_CP_OFF_MAGIC: usize = 0;
pub const MV_CP_OFF_VERSION: usize = 4;
pub const MV_CP_OFF_KIND: usize = 6;
pub const MV_CP_OFF_FLAGS: usize = 8;
pub const MV_CP_OFF_DIR: usize = 10;
pub const MV_CP_OFF_SEQ: usize = 12;
pub const MV_CP_OFF_KTIME: usize = 20;
pub const MV_CP_OFF_REQUESTED: usize = 28;
pub const MV_CP_OFF_EFFECTIVE: usize = 36;
pub const MV_CP_OFF_REASON: usize = 44;
pub const MV_CP_OFF_IDENT: usize = 46;
pub const MV_CP_OFF_GEN: usize = 48;

/// Failure sentinel shared by the map hooks: `(phys_addr_t)
/// DMA_MAPPING_ERROR`, i.e. all bits set.
pub const MV_INVALID_PHYS: u64 = 0xFFFF_FFFF_FFFF_FFFF;

// The packed layouts below stay accessor-free by design:
// emitters build raw payload bytes and every decode path
// reads through the `read_le*` helpers, so these structs
// exist only as layout pins (plus `OffsetsTable` as the map
// value type) and accessors would be dead surface. Direct
// field borrows are rejected by the compiler (E0793).
/// Wire attempt record: exactly 102 bytes, packed. Fields are
/// unaligned; read them with `addr_of!` plus `read_unaligned`.
#[repr(C, packed)]
pub struct AttemptRecord {
    /// Magic, must equal [`MV_MAGIC`].
    pub magic: u32,
    /// Version, must equal [`MV_VERSION`].
    pub version: u16,
    /// Flags, only [`MV_FLAG_FORCE`] is defined.
    pub flags: u16,
    /// Record sequence number.
    pub seq: u64,
    /// Kernel timestamp.
    pub ktime: u64,
    /// Requested bounce size.
    pub size: u64,
    /// Device-name length excluding the NUL.
    pub name_len: u16,
    /// NUL-terminated device name with zero padding.
    pub name: [u8; 64],
    /// The thread, see `mv_thread` of the probes.
    pub thread: u32,
}

impl AttemptRecord {
    /// Wire length in bytes.
    pub const LEN: usize = MV_PAYLOAD_LEN;
}

/// Wire lifecycle record: exactly 44 bytes, packed. Fields are
/// unaligned; read them with `addr_of!` plus `read_unaligned`.
#[repr(C, packed)]
pub struct LifecycleRecord {
    /// Magic, must equal [`MV_LC_MAGIC`].
    pub magic: u32,
    /// Version, must equal [`MV_LC_VERSION`].
    pub version: u16,
    /// Kind, [`MV_LC_KIND_MAP`] or [`MV_LC_KIND_UNMAP`].
    pub kind: u16,
    /// Flags, only the `MV_LC_FLAG_*` bits are defined.
    pub flags: u16,
    /// Raw `enum dma_data_direction` value (0..2).
    pub dir: u16,
    /// Record sequence number.
    pub seq: u64,
    /// Kernel timestamp.
    pub ktime: u64,
    /// Mapping size.
    pub size: u64,
    /// Opaque mapping generation (0 means unknown).
    pub generation: u64,
}

impl LifecycleRecord {
    /// Wire length in bytes.
    pub const LEN: usize = MV_LC_LEN;
}

/// Wire copy record: exactly 56 bytes, packed. Fields are
/// unaligned; read them with `addr_of!` plus `read_unaligned`.
#[repr(C, packed)]
pub struct CopyRecord {
    /// Magic, must equal [`MV_CP_MAGIC`].
    pub magic: u32,
    /// Version, must equal [`MV_CP_VERSION`].
    pub version: u16,
    /// Kind, [`MV_CP_KIND_SYNC`] or [`MV_CP_KIND_COPY`].
    pub kind: u16,
    /// Flags, only the `MV_CP_FLAG_*` bits are defined.
    pub flags: u16,
    /// Raw `enum dma_data_direction` value (0..2; copies use 1..2).
    pub dir: u16,
    /// Record sequence number.
    pub seq: u64,
    /// Kernel timestamp.
    pub ktime: u64,
    /// Requested copy length.
    pub requested: u64,
    /// Executed copy length (valid only when known).
    pub effective: u64,
    /// Unknown-effective reason, one of `MV_CP_REASON_*`.
    pub reason: u16,
    /// Mapping identity class, one of `MV_CP_IDENT_*`.
    pub identity: u16,
    /// Opaque mapping generation (0 unless the class carries one).
    pub generation: u64,
}

impl CopyRecord {
    /// Wire length in bytes.
    pub const LEN: usize = MV_CP_LEN;
}

/// Wire load-time offsets table: exactly 24 bytes, packed. Fields
/// are unaligned; read them with `addr_of!` plus `read_unaligned`.
#[repr(C, packed)]
pub struct OffsetsTable {
    /// Magic, must equal [`MV_OFF_TABLE_MAGIC`].
    pub magic: u32,
    /// Version, must equal [`MV_OFF_TABLE_VERSION`].
    pub version: u16,
    /// Reserved, ignored by validation.
    pub reserved: u16,
    /// `dev_name __data_loc` slot offset.
    pub loc_off: u32,
    /// `size` u64 slot offset.
    pub size_off: u32,
    /// `force` byte slot offset.
    pub force_off: u32,
    /// Dynamic-data floor over the live fixed fields.
    pub fixed_end: u32,
}

impl OffsetsTable {
    /// Wire length in bytes.
    pub const LEN: usize = MV_OFFSETS_TABLE_LEN;
}

/// Decoded attempt fields (host struct, not wire layout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attempt {
    /// Record sequence number.
    pub seq: u64,
    /// Kernel timestamp.
    pub ktime: u64,
    /// Requested bounce size.
    pub size: u64,
    /// Device-name length excluding the NUL.
    pub name_len: u16,
    /// Forced bounce.
    pub force: bool,
    /// Device name with zero padding.
    pub name: [u8; 64],
    /// The thread, see `mv_thread` of the probes.
    pub thread: u32,
}

/// Decoded lifecycle fields (host struct, not wire layout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lifecycle {
    /// Kind, [`MV_LC_KIND_MAP`] or [`MV_LC_KIND_UNMAP`].
    pub kind: u16,
    /// Slots found (map) or entry live (unmap).
    pub ok: bool,
    /// Unmap skipped the sync (`attrs` bit 5).
    pub skip_sync: bool,
    /// Raw `enum dma_data_direction` value.
    pub dir: u16,
    /// Record sequence number.
    pub seq: u64,
    /// Kernel timestamp.
    pub ktime: u64,
    /// Mapping size.
    pub size: u64,
    /// Opaque mapping generation (0 means unknown).
    pub generation: u64,
}

/// Decoded copy fields (host struct, not wire layout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Copy {
    /// Kind, [`MV_CP_KIND_SYNC`] or [`MV_CP_KIND_COPY`].
    pub kind: u16,
    /// Direction toward the device.
    pub to_device: bool,
    /// Effective length is known.
    pub known: bool,
    /// Effective length was clamped to the room.
    pub clamped: bool,
    /// Invalid slot, nothing copied.
    pub early_zero: bool,
    /// Offset past the allocation (known copy, never early-zero).
    pub offset_past: bool,
    /// Private-pool copy (known copy only).
    pub private_pool: bool,
    /// Raw `enum dma_data_direction` value.
    pub dir: u16,
    /// Unknown-effective reason, one of `MV_CP_REASON_*`.
    pub reason: u16,
    /// Record sequence number.
    pub seq: u64,
    /// Kernel timestamp.
    pub ktime: u64,
    /// Requested copy length.
    pub requested: u64,
    /// Executed copy length (valid only when known).
    pub effective: u64,
    /// Mapping identity class, one of `MV_CP_IDENT_*`.
    pub identity: u16,
    /// Opaque mapping generation (0 unless the class carries one).
    pub generation: u64,
}

/// Validated offsets-table fields (host struct, not wire layout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Offsets {
    /// `dev_name __data_loc` slot offset.
    pub loc_off: u32,
    /// `size` u64 slot offset.
    pub size_off: u32,
    /// `force` byte slot offset.
    pub force_off: u32,
    /// Dynamic-data floor over the live fixed fields.
    pub fixed_end: u32,
}

/* Copy-channel field table: 112 bytes, little-endian, `#[repr(C)]`. */
/// `mv_copy_offs` magic (`"MCFO"`).
pub const MV_COPY_OFFS_MAGIC: u32 = 0x4F46_434D;
/// `mv_copy_offs` version.
pub const MV_COPY_OFFS_VERSION: u16 = 1;
/// `mv_copy_offs` flags bit: the private-pool offsets are valid.
pub const MV_COPY_OFFS_HAS_PRIVATE: u16 = 1;
/// `mv_copy_offs` flags bit: the mapping tables are shared with the
/// lifecycle object, so copies and syncs look up their generation.
pub const MV_COPY_OFFS_ATTRIBUTE: u16 = 2;
/// `mv_copy_offs` table length in bytes.
pub const MV_COPY_OFFS_LEN: usize = 112;

/// Host-resolved kernel field table replacing CO-RE for the copy channel.
///
/// aya-ebpf emits no relocations, so every offset the C probe relocates is
/// resolved once by userspace from kernel BTF and installed into the
/// single-entry `mv_copy_offs` map before attach (the host loader installs it
/// with `map_write`, like `mv_offsets`). The probe fails closed on any
/// inconsistency: a missing entry or a bad magic/version leaves the direction
/// unresolvable, so `emit_cp` refuses the firing with `BYTE_COVERAGE` and
/// never emits a guessed direction; a trusted table with inconsistent
/// contents degrades the event to unknown-with-reason `LAYOUT` while the
/// request fact (size, direction) is still emitted.
///
/// Exact layout, 112 bytes, `#[repr(C)]`, little-endian:
/// ```text
/// +0   u32 magic            must equal MV_COPY_OFFS_MAGIC ("MCFO")
/// +4   u16 version          must equal 1
/// +6   u16 flags            only bit0 HAS_PRIVATE is defined
/// +8   u32 pool_start_off   offset of start in io_tlb_pool
/// +12  u32 pool_start_size  must equal 8 (u64 read)
/// +16  u32 pool_end_off     offset of end in io_tlb_pool
/// +20  u32 pool_end_size    must equal 8
/// +24  u32 pool_nslabs_off  offset of nslabs in io_tlb_pool
/// +28  u32 pool_nslabs_size must equal 8 (unsigned long read as u64)
/// +32  u32 pool_slots_off   offset of slots in io_tlb_pool
/// +36  u32 pool_slots_size  must equal 8 (pointer read as u64)
/// +40  u32 slot_orig_off    offset of orig_addr in io_tlb_slot
/// +44  u32 slot_orig_size   must equal 8
/// +48  u32 slot_alloc_off   offset of alloc_size in io_tlb_slot
/// +52  u32 slot_alloc_size  must equal 8
/// +56  u32 dev_parms_off    offset of dma_parms in struct device
/// +60  u32 dev_parms_size   must equal 8 (pointer read as u64)
/// +64  u32 mask_off         offset of min_align_mask in device_dma_parameters
/// +68  u32 mask_size        must equal 4 (u32 read)
/// +72  u32 slot_size        sizeof(io_tlb_slot): slot stride; must be
///                           nonzero and fit both slot field extents
/// +76  u32 reserved0        must equal 0
/// +80  u32 mem_off          offset of dma_io_tlb_mem in struct device
///                           (valid iff HAS_PRIVATE)
/// +84  u32 mem_size         must equal 8 iff HAS_PRIVATE
/// +88  u32 cc_off           offset of cc_shared in io_tlb_mem
///                           (valid iff HAS_PRIVATE)
/// +92  u32 cc_size          must equal 1 iff HAS_PRIVATE (bool read as u8)
/// +96  u32 dir_to           enum dma_data_direction DMA_TO_DEVICE value
/// +100 u32 dir_from         enum dma_data_direction DMA_FROM_DEVICE value
/// +104 u32 dir_bidi         enum dma_data_direction DMA_BIDIRECTIONAL value
/// +108 u32 reserved1        must equal 0
/// ```
/// The 8 (offset, size) pairs are the 8 relocated widths the C probe guards
/// with `mv_layout_ok`; the size half keeps the width guard in-probe. The
/// stride replaces `bpf_core_type_size(struct io_tlb_slot)`, the mem/cc
/// quartet replaces the private-pool `field_exists` chain (with the width
/// check the C probe applies to `cc_shared`), and the dir trio replaces the
/// three `bpf_core_enum_value` direction relocations. Offset plausibility
/// (within the owning struct) is the installer's job from BTF, mirroring the
/// attempt channel's host-side table validation; the probe checks magic,
/// version, flags, sizes, and stride sanity.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CopyOffsets {
    /// Magic, must equal [`MV_COPY_OFFS_MAGIC`].
    pub magic: u32,
    /// Version, must equal [`MV_COPY_OFFS_VERSION`].
    pub version: u16,
    /// Flags: [`MV_COPY_OFFS_HAS_PRIVATE`] and [`MV_COPY_OFFS_ATTRIBUTE`].
    pub flags: u16,
    /// Offset of `start` in `io_tlb_pool`.
    pub pool_start_off: u32,
    /// Width of `start`; the probe requires 8.
    pub pool_start_size: u32,
    /// Offset of `end` in `io_tlb_pool`.
    pub pool_end_off: u32,
    /// Width of `end`; the probe requires 8.
    pub pool_end_size: u32,
    /// Offset of `nslabs` in `io_tlb_pool`.
    pub pool_nslabs_off: u32,
    /// Width of `nslabs`; the probe requires 8.
    pub pool_nslabs_size: u32,
    /// Offset of `slots` in `io_tlb_pool`.
    pub pool_slots_off: u32,
    /// Width of `slots`; the probe requires 8.
    pub pool_slots_size: u32,
    /// Offset of `orig_addr` in `io_tlb_slot`.
    pub slot_orig_off: u32,
    /// Width of `orig_addr`; the probe requires 8.
    pub slot_orig_size: u32,
    /// Offset of `alloc_size` in `io_tlb_slot`.
    pub slot_alloc_off: u32,
    /// Width of `alloc_size`; the probe requires 8.
    pub slot_alloc_size: u32,
    /// Offset of `dma_parms` in `struct device`.
    pub dev_parms_off: u32,
    /// Width of `dma_parms`; the probe requires 8.
    pub dev_parms_size: u32,
    /// Offset of `min_align_mask` in `device_dma_parameters`.
    pub mask_off: u32,
    /// Width of `min_align_mask`; the probe requires 4.
    pub mask_size: u32,
    /// Sizeof `io_tlb_slot`: the slot stride.
    pub slot_size: u32,
    /// Reserved, must be 0.
    pub reserved0: u32,
    /// Offset of `dma_io_tlb_mem` in `struct device` (iff HAS_PRIVATE).
    pub mem_off: u32,
    /// Width of `dma_io_tlb_mem`; the probe requires 8 (iff HAS_PRIVATE).
    pub mem_size: u32,
    /// Offset of `cc_shared` in `io_tlb_mem` (iff HAS_PRIVATE).
    pub cc_off: u32,
    /// Width of `cc_shared`; the probe requires 1 (iff HAS_PRIVATE).
    pub cc_size: u32,
    /// `DMA_TO_DEVICE` enumerator value.
    pub dir_to: u32,
    /// `DMA_FROM_DEVICE` enumerator value.
    pub dir_from: u32,
    /// `DMA_BIDIRECTIONAL` enumerator value.
    pub dir_bidi: u32,
    /// Reserved, must be 0.
    pub reserved1: u32,
}

impl CopyOffsets {
    /// Wire length in bytes.
    pub const LEN: usize = MV_COPY_OFFS_LEN;
}

const _: () = assert!(core::mem::size_of::<CopyOffsets>() == MV_COPY_OFFS_LEN);
const _: () = assert!(core::mem::offset_of!(CopyOffsets, magic) == 0);
const _: () = assert!(core::mem::offset_of!(CopyOffsets, version) == 4);
const _: () = assert!(core::mem::offset_of!(CopyOffsets, flags) == 6);
const _: () = assert!(core::mem::offset_of!(CopyOffsets, pool_start_off) == 8);
const _: () = assert!(core::mem::offset_of!(CopyOffsets, mask_size) == 68);
const _: () = assert!(core::mem::offset_of!(CopyOffsets, slot_size) == 72);
const _: () = assert!(core::mem::offset_of!(CopyOffsets, mem_off) == 80);
const _: () = assert!(core::mem::offset_of!(CopyOffsets, cc_size) == 92);
const _: () = assert!(core::mem::offset_of!(CopyOffsets, dir_to) == 96);
const _: () = assert!(core::mem::offset_of!(CopyOffsets, dir_bidi) == 104);
const _: () = assert!(core::mem::offset_of!(CopyOffsets, reserved1) == 108);

/// Wire decode failure. Names mirror the shared reason vocabulary
/// (`PAY_*`, plus `TableBad` for the offsets table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// Input shorter than the record.
    Short,
    /// Input longer than the record.
    Long,
    /// Wrong magic.
    Magic,
    /// Wrong version.
    Version,
    /// Unknown or inconsistent flag bits.
    Flags,
    /// Device-name length above [`MV_NAME_MAX`].
    NameLen,
    /// Missing terminator or early NUL in the name.
    Nul,
    /// Nonzero padding after the name terminator.
    Pad,
    /// Unknown record kind.
    Kind,
    /// Direction outside the admitted range.
    Dir,
    /// Unknown or inconsistent copy reason.
    Reason,
    /// Generation outside the assignable range.
    Range,
    /// Missing, zero, or inconsistent offsets table.
    TableBad,
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let text = match self {
            DecodeError::Short => "short input",
            DecodeError::Long => "long input",
            DecodeError::Magic => "bad magic",
            DecodeError::Version => "bad version",
            DecodeError::Flags => "bad flags",
            DecodeError::NameLen => "bad name length",
            DecodeError::Nul => "bad name terminator",
            DecodeError::Pad => "nonzero name padding",
            DecodeError::Kind => "bad kind",
            DecodeError::Dir => "bad direction",
            DecodeError::Reason => "bad reason",
            DecodeError::Range => "generation out of range",
            DecodeError::TableBad => "bad offsets table",
        };
        f.write_str(text)
    }
}

impl core::error::Error for DecodeError {}

fn read_le16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_le32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_le64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

/// Decode and strictly validate one 102-byte attempt payload.
pub fn decode_attempt(buf: &[u8]) -> Result<Attempt, DecodeError> {
    if buf.len() < MV_PAYLOAD_LEN {
        return Err(DecodeError::Short);
    }
    if buf.len() > MV_PAYLOAD_LEN {
        return Err(DecodeError::Long);
    }
    if read_le32(buf, MV_OFF_MAGIC) != MV_MAGIC {
        return Err(DecodeError::Magic);
    }
    if read_le16(buf, MV_OFF_VERSION) != MV_VERSION {
        return Err(DecodeError::Version);
    }
    let flags = read_le16(buf, MV_OFF_FLAGS);
    if flags & !MV_FLAG_FORCE != 0 {
        return Err(DecodeError::Flags);
    }
    let name_len_raw = read_le16(buf, MV_OFF_NAME_LEN);
    if usize::from(name_len_raw) > MV_NAME_MAX {
        return Err(DecodeError::NameLen);
    }
    let name_len = usize::from(name_len_raw);
    if buf[MV_OFF_NAME + name_len] != 0 {
        return Err(DecodeError::Nul);
    }
    if buf[MV_OFF_NAME..MV_OFF_NAME + name_len].contains(&0) {
        return Err(DecodeError::Nul);
    }
    if buf[MV_OFF_NAME + name_len + 1..MV_OFF_NAME + MV_NAME_MAX + 1]
        .iter()
        .any(|byte| *byte != 0)
    {
        return Err(DecodeError::Pad);
    }
    let mut name = [0u8; 64];
    name[..name_len].copy_from_slice(&buf[MV_OFF_NAME..MV_OFF_NAME + name_len]);
    Ok(Attempt {
        seq: read_le64(buf, MV_OFF_SEQ),
        ktime: read_le64(buf, MV_OFF_KTIME),
        size: read_le64(buf, MV_OFF_SIZE),
        name_len: name_len_raw,
        force: flags & MV_FLAG_FORCE != 0,
        name,
        thread: read_le32(buf, MV_OFF_THREAD),
    })
}

/// Decode and strictly validate one 44-byte lifecycle record.
/// Precedence is header-first: a short buffer that cannot hold
/// magic plus version fails [`DecodeError::Short`]; then magic,
/// version, length, kind, flags, dir, flag/generation coupling,
/// and generation range.
pub fn decode_lifecycle(buf: &[u8]) -> Result<Lifecycle, DecodeError> {
    if buf.len() < MV_LC_OFF_VERSION + 2 {
        return Err(DecodeError::Short);
    }
    if read_le32(buf, MV_LC_OFF_MAGIC) != MV_LC_MAGIC {
        return Err(DecodeError::Magic);
    }
    if read_le16(buf, MV_LC_OFF_VERSION) != MV_LC_VERSION {
        return Err(DecodeError::Version);
    }
    if buf.len() < MV_LC_LEN {
        return Err(DecodeError::Short);
    }
    if buf.len() > MV_LC_LEN {
        return Err(DecodeError::Long);
    }
    let kind = read_le16(buf, MV_LC_OFF_KIND);
    if kind != MV_LC_KIND_MAP && kind != MV_LC_KIND_UNMAP {
        return Err(DecodeError::Kind);
    }
    let flags = read_le16(buf, MV_LC_OFF_FLAGS);
    if flags
        & !(MV_LC_FLAG_OK | MV_LC_FLAG_SKIP_SYNC | MV_LC_FLAG_GEN_MISS | MV_LC_FLAG_GEN_UNASSIGNED)
        != 0
    {
        return Err(DecodeError::Flags);
    }
    let dir = read_le16(buf, MV_LC_OFF_DIR);
    if dir > 2 {
        return Err(DecodeError::Dir);
    }
    let generation = read_le64(buf, MV_LC_OFF_GEN);
    if kind == MV_LC_KIND_MAP {
        if flags & !(MV_LC_FLAG_OK | MV_LC_FLAG_GEN_UNASSIGNED) != 0 {
            return Err(DecodeError::Flags);
        }
        if flags & MV_LC_FLAG_OK != 0 {
            if (flags & MV_LC_FLAG_GEN_UNASSIGNED != 0) != (generation == 0) {
                return Err(DecodeError::Flags);
            }
        } else if flags != 0 || generation != 0 {
            return Err(DecodeError::Flags);
        }
    } else {
        if flags & !(MV_LC_FLAG_OK | MV_LC_FLAG_SKIP_SYNC | MV_LC_FLAG_GEN_MISS) != 0 {
            return Err(DecodeError::Flags);
        }
        if (flags & MV_LC_FLAG_GEN_MISS != 0) != (generation == 0) {
            return Err(DecodeError::Flags);
        }
    }
    if generation != 0 && generation > MV_LC_GEN_MAX {
        return Err(DecodeError::Range);
    }
    Ok(Lifecycle {
        kind,
        ok: flags & MV_LC_FLAG_OK != 0,
        skip_sync: flags & MV_LC_FLAG_SKIP_SYNC != 0,
        dir,
        seq: read_le64(buf, MV_LC_OFF_SEQ),
        ktime: read_le64(buf, MV_LC_OFF_KTIME),
        size: read_le64(buf, MV_LC_OFF_SIZE),
        generation,
    })
}

/// Decode and strictly validate one copy record.
pub fn decode_copy(buf: &[u8]) -> Result<Copy, DecodeError> {
    if buf.len() < MV_CP_LEN {
        return Err(DecodeError::Short);
    }
    if buf.len() > MV_CP_LEN {
        return Err(DecodeError::Long);
    }
    if read_le32(buf, MV_CP_OFF_MAGIC) != MV_CP_MAGIC {
        return Err(DecodeError::Magic);
    }
    if read_le16(buf, MV_CP_OFF_VERSION) != MV_CP_VERSION {
        return Err(DecodeError::Version);
    }
    let kind = read_le16(buf, MV_CP_OFF_KIND);
    if kind != MV_CP_KIND_SYNC && kind != MV_CP_KIND_COPY {
        return Err(DecodeError::Kind);
    }
    let flags = read_le16(buf, MV_CP_OFF_FLAGS);
    if flags
        & !(MV_CP_FLAG_TO_DEVICE
            | MV_CP_FLAG_KNOWN
            | MV_CP_FLAG_CLAMPED
            | MV_CP_FLAG_EARLY_ZERO
            | MV_CP_FLAG_OFFSET_PAST_ALLOC
            | MV_CP_FLAG_PRIVATE_POOL)
        != 0
    {
        return Err(DecodeError::Flags);
    }
    if flags & MV_CP_FLAG_OFFSET_PAST_ALLOC != 0
        && (kind != MV_CP_KIND_COPY
            || flags & MV_CP_FLAG_KNOWN == 0
            || flags & MV_CP_FLAG_EARLY_ZERO != 0)
    {
        return Err(DecodeError::Flags);
    }
    if flags & MV_CP_FLAG_PRIVATE_POOL != 0
        && (kind != MV_CP_KIND_COPY || flags & MV_CP_FLAG_KNOWN == 0)
    {
        return Err(DecodeError::Flags);
    }
    let dir = read_le16(buf, MV_CP_OFF_DIR);
    if dir > 2 || (kind == MV_CP_KIND_COPY && dir == 0) {
        return Err(DecodeError::Dir);
    }
    let reason = read_le16(buf, MV_CP_OFF_REASON);
    if reason > MV_CP_REASON_SHIFT {
        return Err(DecodeError::Reason);
    }
    if flags & MV_CP_FLAG_KNOWN != 0 {
        if reason != MV_CP_REASON_NONE {
            return Err(DecodeError::Reason);
        }
    } else if kind == MV_CP_KIND_SYNC {
        if reason != MV_CP_REASON_NOT_COPY {
            return Err(DecodeError::Reason);
        }
    } else if reason == MV_CP_REASON_NONE || reason == MV_CP_REASON_NOT_COPY {
        return Err(DecodeError::Reason);
    }
    let identity = read_le16(buf, MV_CP_OFF_IDENT);
    let generation = read_le64(buf, MV_CP_OFF_GEN);
    check_copy_identity(kind, dir, identity, generation)?;
    Ok(Copy {
        kind,
        to_device: flags & MV_CP_FLAG_TO_DEVICE != 0,
        known: flags & MV_CP_FLAG_KNOWN != 0,
        clamped: flags & MV_CP_FLAG_CLAMPED != 0,
        early_zero: flags & MV_CP_FLAG_EARLY_ZERO != 0,
        offset_past: flags & MV_CP_FLAG_OFFSET_PAST_ALLOC != 0,
        private_pool: flags & MV_CP_FLAG_PRIVATE_POOL != 0,
        dir,
        reason,
        seq: read_le64(buf, MV_CP_OFF_SEQ),
        ktime: read_le64(buf, MV_CP_OFF_KTIME),
        requested: read_le64(buf, MV_CP_OFF_REQUESTED),
        effective: read_le64(buf, MV_CP_OFF_EFFECTIVE),
        identity,
        generation,
    })
}

/// Identity rules: classes that carry a generation carry an assignable
/// one, the others carry 0; only copies are in a map (to the device) or
/// in an unmap (from the device).
fn check_copy_identity(
    kind: u16,
    dir: u16,
    identity: u16,
    generation: u64,
) -> Result<(), DecodeError> {
    let carries = match identity {
        MV_CP_IDENT_NONE | MV_CP_IDENT_MISS => false,
        MV_CP_IDENT_KNOWN => true,
        MV_CP_IDENT_IN_MAP => {
            if kind != MV_CP_KIND_COPY || dir != 1 {
                return Err(DecodeError::Flags);
            }
            true
        }
        MV_CP_IDENT_IN_UNMAP => {
            if kind != MV_CP_KIND_COPY || dir != 2 {
                return Err(DecodeError::Flags);
            }
            true
        }
        _ => return Err(DecodeError::Flags),
    };
    if carries != (generation != 0) || generation > MV_LC_GEN_MAX {
        return Err(DecodeError::Range);
    }
    Ok(())
}

/// Decode and validate one 24-byte offsets table the way the
/// program does: magic, version, per-extent caps, dynamic-floor
/// cap, pairwise overlap among the tabled extents and the
/// common-type anchor, and floor coverage over every extent.
pub fn decode_offsets_table(buf: &[u8]) -> Result<Offsets, DecodeError> {
    if buf.len() < MV_OFFSETS_TABLE_LEN {
        return Err(DecodeError::Short);
    }
    if buf.len() > MV_OFFSETS_TABLE_LEN {
        return Err(DecodeError::Long);
    }
    if read_le32(buf, 0) != MV_OFF_TABLE_MAGIC {
        return Err(DecodeError::TableBad);
    }
    if read_le16(buf, 4) != MV_OFF_TABLE_VERSION {
        return Err(DecodeError::TableBad);
    }
    let loc_off = read_le32(buf, 8);
    let size_off = read_le32(buf, 12);
    let force_off = read_le32(buf, 16);
    let fixed_end = read_le32(buf, 20);
    if loc_off > MV_FIXED_MAX - 4
        || size_off > MV_FIXED_MAX - 8
        || force_off > MV_FIXED_MAX - 1
        || fixed_end > MV_FIXED_MAX
    {
        return Err(DecodeError::TableBad);
    }
    // The common-type anchor pins the trace-entry header at
    // context+0: no tabled extent may read header bytes as a
    // consumed field.
    if loc_off < 2 || size_off < 2 || force_off < 2 {
        return Err(DecodeError::TableBad);
    }
    let loc_end = loc_off + 4;
    let size_end = size_off + 8;
    let force_end = force_off + 1;
    if (loc_off < size_end && size_off < loc_end)
        || (loc_off < force_end && force_off < loc_end)
        || (size_off < force_end && force_off < size_end)
    {
        return Err(DecodeError::TableBad);
    }
    // The dynamic floor must cover every tabled extent.
    if fixed_end < loc_end || fixed_end < size_end || fixed_end < force_end {
        return Err(DecodeError::TableBad);
    }
    Ok(Offsets {
        loc_off,
        size_off,
        force_off,
        fixed_end,
    })
}

/// 64-bit context-offset bound for pre-6.7 verifiers: the u32
/// validators already enforce `cap`, but 6.0/6.6 cannot link 32-bit
/// compares to the 64-bit `ctx + off` check, so re-check the widened
/// value behind an optimizer barrier. Redundant by construction. The
/// barrier sits after the widening: an opaque u32 would let LLVM
/// narrow the compare back to 32 bits, defeating the guard.
#[inline(always)]
pub fn bound_ctx_off(off: u32, cap: u32) -> Option<usize> {
    let off64 = core::hint::black_box(off as u64);
    if off64 > cap as u64 {
        return None;
    }
    Some(off64 as usize)
}

/* Direct-map traversal wire: config block, counters, gaps. */
/// Traversal config magic (`"MDM1"`).
pub const MV_DM_MAGIC: u32 = 0x314D_444D;
/// Traversal config version.
pub const MV_DM_VERSION: u16 = 3;
/// Traversal page-table levels of 4-level paging.
pub const MV_DM_LEVELS: u16 = 4;
/// Traversal page-table levels of 5-level paging.
pub const MV_DM_LEVELS_5: u16 = 5;
/// Traversal config length in bytes.
pub const MV_DM_CONFIG_LEN: usize = 168;
/// Present bit number (`_PAGE_BIT_PRESENT`).
pub const MV_DM_PRESENT_BIT: u32 = 0;
/// Page-size bit number (`_PAGE_BIT_PSE`).
pub const MV_DM_PS_BIT: u32 = 7;
/// Frame-number field mask (bits 12..=51).
pub const MV_DM_FRAME_MASK: u64 = 0x000F_FFFF_FFFF_F000;
/// Top level shift with 5-level paging.
pub const MV_DM_PGD5_SHIFT: u32 = 48;
/// PGD/P4D level shift (P4D folded with 4-level paging).
pub const MV_DM_PGD_SHIFT: u32 = 39;
/// PUD level shift.
pub const MV_DM_PUD_SHIFT: u32 = 30;
/// PMD level shift.
pub const MV_DM_PMD_SHIFT: u32 = 21;
/// PTE level shift.
pub const MV_DM_PTE_SHIFT: u32 = 12;
/// Slots per page table.
pub const MV_DM_SLOTS_PER_TABLE: u64 = 512;
/// Slots per PUD span.
pub const MV_DM_PUD_SPAN_SLOTS: u64 = 262_144;
/// Slots per P4D span: the most one step may skip.
pub const MV_DM_P4D_SPAN_SLOTS: u64 = 134_217_728;
/// Steps per traversal call; one step reads one entry.
pub const MV_DM_CHUNK_SLOTS: u64 = 4096;
/// Reads of one entry before it counts as unreadable.
pub const MV_DM_ENTRY_TRIES: u32 = 16;
/// Counter map indices (`mv_dm_counts`, array of 7 u64). All but the call
/// count are base pages; a leaf cut by an end of the span counts as 4K pages.
pub const MV_DM_CNT_4K: usize = 0;
/// Counter index: 2M leaves.
pub const MV_DM_CNT_2M: usize = 1;
/// Counter index: 1G leaves.
pub const MV_DM_CNT_1G: usize = 2;
/// Counter index: unmapped slots.
pub const MV_DM_CNT_UNMAPPED: usize = 3;
/// Counter index: encryption-marked slots.
pub const MV_DM_CNT_ENC: usize = 4;
/// Counter index: completed calls.
pub const MV_DM_CNT_CALLS: usize = 5;
/// Counter index: mapped pages of the I/O bounce pool without the mark.
pub const MV_DM_CNT_POOL: usize = 6;
/// Counter map length.
pub const MV_DM_CNT_LEN: usize = 7;
/// Pool state: nothing looked yet.
pub const MV_DM_POOL_UNSEEN: u32 = 0;
/// Pool state: one pool, the same at every look.
pub const MV_DM_POOL_ONE: u32 = 1;
/// Pool state: the kernel lists more than one pool.
pub const MV_DM_POOL_MANY: u32 = 2;
/// Pool state: no range that can be trusted.
pub const MV_DM_POOL_UNKNOWN: u32 = 3;
/// Count state: nothing looked yet.
pub const MV_DM_COUNT_UNSEEN: u32 = 0;
/// Count state: the kernel's count, the same at every look.
pub const MV_DM_COUNT_SAME: u32 = 1;
/// Count state: it changed between two looks.
pub const MV_DM_COUNT_CHANGED: u32 = 2;
/// Count state: a look could not read it.
pub const MV_DM_COUNT_UNKNOWN: u32 = 3;
/// Flag: the mark says shared (Intel TDX). Without it the mark says private.
pub const MV_DM_MARK_SHARED: u32 = 1;
/// [`DmConfig::flags`]: list the shared pages outside the bounce pool.
pub const MV_DM_LIST: u32 = 2;
/// [`DmConfig::flags`]: do not sweep, but step to the next bounce pool of the
/// kernel's list, see [`dm_pool_step`].
pub const MV_DM_NEXT_POOL: u32 = 4;
/// [`DmConfig::flags`]: do not sweep, but read the one word at `start` into
/// `count`.
pub const MV_DM_PEEK: u32 = 8;
/// Pieces of shared memory that the probe can list.
pub const MV_DM_RUNS_LEN: usize = 4096;
/// Where the kernel maps its own image (`__START_KERNEL_map`).
pub const MV_DM_IMAGE_BASE: u64 = 0xffff_ffff_8000_0000;
/// Pool slot size as a shift (`IO_TLB_SHIFT`).
pub const MV_DM_POOL_SLAB_SHIFT: u32 = 11;

/// Traversal config block: exactly 168 bytes, little-endian.
/// Userspace installs symbol addresses plus start/end before the
/// first call; the probe dereferences the base/mask variables
/// at sweep start (userspace cannot read kernel memory),
/// advances `cursor`, reports `status`, and names `fail_slot`
/// on faults. All fields are naturally aligned.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DmConfig {
    /// Magic, must equal [`MV_DM_MAGIC`].
    pub magic: u32,
    /// Version, must equal [`MV_DM_VERSION`].
    pub version: u16,
    /// Page-table levels, [`MV_DM_LEVELS`] or [`MV_DM_LEVELS_5`].
    pub levels: u16,
    /// Page-table root: `init_top_pgt` table address, used
    /// directly (a table symbol, not a pointer).
    pub root: u64,
    /// `page_offset_base` variable address; the probe reads
    /// the direct-map base value through it.
    pub base_addr: u64,
    /// Address of the variable with the mark: `sme_me_mask`, or `cc_mask`
    /// with [`MV_DM_MARK_SHARED`].
    pub mask_addr: u64,
    /// First slot to sweep, inclusive.
    pub start: u64,
    /// Sweep end slot, exclusive.
    pub end: u64,
    /// Next slot to sweep (probe-advanced).
    pub cursor: u64,
    /// Slot last in doubt, the failing one on faults, `u64::MAX` when none.
    pub fail_slot: u64,
    /// Probe status: 0 idle, 1 faulted, 2 refused.
    pub status: u32,
    /// Reads of `fail_slot` that settled nothing, zero at install.
    pub tries: u32,
    /// Address of the default pool's start, 0 when there is none to read.
    pub pool_start_addr: u64,
    /// Address of the default pool's end.
    pub pool_end_addr: u64,
    /// Address of the default pool's slot count, which must fit the range.
    pub pool_slabs_addr: u64,
    /// Address of the head of the pool list, 0 when the kernel has no list.
    pub pool_list_addr: u64,
    /// Address of the default pool's place in that list.
    pub pool_node_addr: u64,
    /// Pages of the pool (probe-written). Its place never comes back.
    pub pool_slots: u64,
    /// `MV_DM_POOL_*` over all looks (probe-written).
    pub pool_state: u32,
    /// [`MV_DM_MARK_SHARED`], [`MV_DM_LIST`], [`MV_DM_NEXT_POOL`] and
    /// [`MV_DM_PEEK`], or 0.
    pub flags: u32,
    /// `phys_base` variable address: slots count from the start of the
    /// kernel image's mapping. 0: from the start of the direct map.
    pub image_addr: u64,
    /// Address of the kernel's own count of shared pages, or 0.
    pub count_addr: u64,
    /// The mark (probe-written).
    pub mark: u64,
    /// The kernel's own count (probe-written).
    pub count: u64,
    /// `MV_DM_COUNT_*` over all looks (probe-written).
    pub count_state: u32,
    /// Pieces of shared memory seen (probe-written). Only the first
    /// [`MV_DM_RUNS_LEN`] are kept.
    pub listed: u32,
}

impl DmConfig {
    /// Wire length in bytes.
    pub const LEN: usize = MV_DM_CONFIG_LEN;
}

/// True when a page-table entry is present.
#[inline(always)]
pub fn dm_present(entry: u64) -> bool {
    entry & (1 << MV_DM_PRESENT_BIT) != 0
}

/// True when a page-table entry carries the page-size bit.
#[inline(always)]
pub fn dm_ps(entry: u64) -> bool {
    entry & (1 << MV_DM_PS_BIT) != 0
}

/// True when an entry carries the encryption marking.
#[inline(always)]
pub fn dm_enc_marked(entry: u64, mask: u64) -> bool {
    entry & mask != 0
}

/// Next-table address through the live direct-map base: the
/// frame field re-enters through `base`, with the encryption
/// bit cleared (a raw frame is never a valid address).
#[inline(always)]
pub fn dm_table_addr(base: u64, entry: u64, mask: u64) -> u64 {
    base.wrapping_add(entry & MV_DM_FRAME_MASK & !mask)
}

/// Direct-map virtual address of one slot: the live base plus
/// the slot scaled by page size. Indices derive from this
/// address, never from the slot alone: the KASLR-slid base
/// moves the PUD/PGD indices, and no base alignment is
/// assumed.
#[inline(always)]
pub fn dm_vaddr(base: u64, slot: u64) -> u64 {
    base.wrapping_add(slot.wrapping_mul(4096))
}

/// Table index of one virtual address at one level shift.
#[inline(always)]
pub fn dm_index(vaddr: u64, shift: u32) -> u64 {
    (vaddr >> shift) & (MV_DM_SLOTS_PER_TABLE - 1)
}

/// True when the walk knows this number of page-table levels.
#[inline(always)]
pub fn dm_levels_known(levels: u16) -> bool {
    levels == MV_DM_LEVELS || levels == MV_DM_LEVELS_5
}

/// Page-table level of the entry that decides about a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmLevel {
    Pte,
    Pmd,
    Pud,
    P4d,
    Pgd,
}

/// Base pages under one whole entry. A top-level entry of 5-level paging
/// covers more, and is stepped over in parts.
#[inline(always)]
fn dm_span(level: DmLevel) -> u64 {
    match level {
        DmLevel::Pte => 1,
        DmLevel::Pmd => MV_DM_SLOTS_PER_TABLE,
        DmLevel::Pud => MV_DM_PUD_SPAN_SLOTS,
        DmLevel::P4d | DmLevel::Pgd => MV_DM_P4D_SPAN_SLOTS,
    }
}

/// Base pages from `slot` to the end of the entry that covers it at `level`.
/// Entries are aligned by virtual address: count `slot` from address 0, not
/// from a direct-map base, which is not 512 GiB aligned.
#[inline(always)]
pub fn dm_step(slot: u64, level: DmLevel) -> u64 {
    let span = dm_span(level);
    span - (slot & (span - 1))
}

/// Where one walk starts: the table values, read once per call.
#[derive(Clone, Copy)]
pub struct DmWalk {
    /// Address of the top table.
    pub root: u64,
    /// Direct-map base value; tables are read through it.
    pub base: u64,
    /// Virtual address of slot 0: `base`, or the start of the image mapping.
    pub place: u64,
    /// Physical address of slot 0.
    pub offset: u64,
    /// Encryption mask value.
    pub mask: u64,
    /// Page-table levels.
    pub levels: u16,
}

impl DmWalk {
    /// A walk of the direct map.
    #[inline(always)]
    pub fn direct(root: u64, base: u64, mask: u64, levels: u16) -> Self {
        Self {
            root,
            base,
            place: base,
            offset: 0,
            mask,
            levels,
        }
    }
}

/// Pages decided by one entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmStep {
    /// Counter index of the class.
    pub class: usize,
    /// Base pages, cut at the end of the span.
    pub pages: u64,
    /// The pages carry the encryption mark.
    pub marked: bool,
}

/// Entry bits compared on a second read; the CPU may set accessed and dirty.
const DM_STABLE: u64 = !0x60;
/// Address bits compared with the page (32 TiB); a guest's shared bit is above.
const DM_PLACE_BITS: u64 = (1 << 45) - 1;

/// Address of the entry for `vaddr` in the table that `entry` points to.
#[inline(always)]
fn dm_next(walk: &DmWalk, entry: u64, vaddr: u64, shift: u32) -> u64 {
    dm_table_addr(walk.base, entry, walk.mask).wrapping_add(dm_index(vaddr, shift) * 8)
}

/// Read the entry that decides about `slot` and take its pages up to `end`.
/// `None` when that cannot be told: a table is unreadable, went away while it
/// was read, or does not describe the direct map. Try again or give up, but
/// never count it. An entry is followed only while the one above it still
/// holds: a reused table could name a page the guest must not touch.
/// Needs `slot < end`.
#[inline(always)]
pub fn dm_advance<R: Fn(u64) -> Option<u64>>(
    walk: &DmWalk,
    slot: u64,
    end: u64,
    read: R,
) -> Option<DmStep> {
    let vaddr = dm_vaddr(walk.place, slot);
    // Lowest first: a parent that still holds proves its table was in use.
    let same = |at: u64, entry: u64| match read(at) {
        Some(now) => (now ^ entry) & DM_STABLE == 0,
        None => false,
    };
    let five = walk.levels == MV_DM_LEVELS_5;
    let top = if five {
        MV_DM_PGD5_SHIFT
    } else {
        MV_DM_PGD_SHIFT
    };
    let pgd_at = walk.root.wrapping_add(dm_index(vaddr, top) * 8);
    let pgd = read(pgd_at)?;
    if !dm_present(pgd) {
        return Some(dm_take(walk, slot, end, DmLevel::Pgd, None));
    }
    if dm_ps(pgd) {
        return None;
    }
    let (p4d_at, p4d) = if five {
        let at = dm_next(walk, pgd, vaddr, MV_DM_PGD_SHIFT);
        let p4d = read(at)?;
        if !same(pgd_at, pgd) {
            return None;
        }
        (at, p4d)
    } else {
        (pgd_at, pgd)
    };
    if !dm_present(p4d) {
        return Some(dm_take(walk, slot, end, DmLevel::P4d, None));
    }
    if dm_ps(p4d) {
        return None;
    }
    let pud_at = dm_next(walk, p4d, vaddr, MV_DM_PUD_SHIFT);
    let pud = read(pud_at)?;
    let mut level = DmLevel::Pud;
    let mut leaf = pud;
    if dm_present(pud) && !dm_ps(pud) {
        if !same(p4d_at, p4d) {
            return None;
        }
        let pmd_at = dm_next(walk, pud, vaddr, MV_DM_PMD_SHIFT);
        let pmd = read(pmd_at)?;
        level = DmLevel::Pmd;
        leaf = pmd;
        if dm_present(pmd) && !dm_ps(pmd) {
            if !same(pud_at, pud) {
                return None;
            }
            level = DmLevel::Pte;
            leaf = read(dm_next(walk, pmd, vaddr, MV_DM_PTE_SHIFT))?;
            if !same(pmd_at, pmd) {
                return None;
            }
        }
        if !same(pud_at, pud) {
            return None;
        }
    }
    if !same(p4d_at, p4d) || (five && !same(pgd_at, pgd)) {
        return None;
    }
    if !dm_present(leaf) {
        return Some(dm_take(walk, slot, end, level, None));
    }
    // Both mappings are linear; anything else is not their entry.
    let into = dm_span(level) - dm_step(vaddr >> 12, level);
    let first = (slot.wrapping_sub(into) << 12).wrapping_add(walk.offset);
    let address = MV_DM_FRAME_MASK & !walk.mask & !((dm_span(level) << 12) - 1);
    if ((leaf & address) ^ first) & DM_PLACE_BITS != 0 {
        return None;
    }
    Some(dm_take(walk, slot, end, level, Some(leaf)))
}

/// The pages of one settled entry from `slot` to its end or to `end`.
#[inline(always)]
fn dm_take(walk: &DmWalk, slot: u64, end: u64, level: DmLevel, leaf: Option<u64>) -> DmStep {
    let step = dm_step(dm_vaddr(walk.place, slot) >> 12, level);
    let left = end - slot;
    let pages = if step < left { step } else { left };
    let class = match leaf {
        None => MV_DM_CNT_UNMAPPED,
        Some(_) if pages != dm_span(level) => MV_DM_CNT_4K,
        Some(_) => match level {
            DmLevel::Pmd => MV_DM_CNT_2M,
            DmLevel::Pud => MV_DM_CNT_1G,
            _ => MV_DM_CNT_4K,
        },
    };
    DmStep {
        class,
        pages,
        marked: leaf.is_some_and(|entry| dm_enc_marked(entry, walk.mask)),
    }
}

/// What a walk needs from where it runs: the probe, or a test.
pub trait DmEnv {
    /// Read one table word; `None` on a fault.
    fn read(&self, addr: u64) -> Option<u64>;
    /// Add to one counter.
    fn add(&mut self, idx: usize, n: u64);
    /// The config block. It holds the place of the walk and the count of
    /// doubtful reads: on the stack the verifier would follow each value.
    fn config(&mut self) -> Option<&mut DmConfig>;
    /// The place for one piece of shared memory; `None` after the last one.
    fn piece(&mut self, at: u32) -> Option<&mut DmRun>;
}

/// Shared pages without a gap: the first one and the end. No `Debug`: it holds
/// page numbers.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct DmRun {
    /// First page.
    pub from: u64,
    /// End page, exclusive.
    pub to: u64,
}

/// State of one probe call; each step moves the cursor of the config.
pub struct DmCall {
    /// Sweep end slot, exclusive.
    pub end: u64,
    /// Table values of this call.
    pub walk: DmWalk,
    /// The entry at the cursor was given up.
    pub failed: bool,
    /// The I/O bounce pool as seen at the start of the call.
    pub pool: DmPool,
    /// Pages with the mark are the shared ones.
    pub mark_shared: bool,
    /// List the shared pages outside the pool.
    pub list: bool,
}

/// One look at the I/O bounce pool. No `Debug`: it holds page numbers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DmPool {
    /// `MV_DM_POOL_*`.
    pub state: u32,
    /// First page; 0 unless the state is [`MV_DM_POOL_ONE`].
    pub from: u64,
    /// End page, exclusive; 0 unless the state is [`MV_DM_POOL_ONE`].
    pub to: u64,
}

impl DmPool {
    /// No range.
    #[inline(always)]
    const fn none(state: u32) -> Self {
        Self {
            state,
            from: 0,
            to: 0,
        }
    }
}

/// Read the default pool: its range when it is the only one and holds
/// together, else the state that says why not.
#[inline(always)]
fn dm_pool_look<E: DmEnv>(env: &mut E) -> DmPool {
    const UNKNOWN: DmPool = DmPool::none(MV_DM_POOL_UNKNOWN);
    let Some(cfg) = env.config() else {
        return UNKNOWN;
    };
    let (start_at, end_at, slabs_at) =
        (cfg.pool_start_addr, cfg.pool_end_addr, cfg.pool_slabs_addr);
    let (list_at, node_at) = (cfg.pool_list_addr, cfg.pool_node_addr);
    let (first, last) = (cfg.start, cfg.end);
    if start_at == 0 || end_at == 0 || slabs_at == 0 {
        return UNKNOWN;
    }
    if list_at != 0 {
        let (Some(next), Some(prev)) = (env.read(list_at), env.read(list_at + 8)) else {
            return UNKNOWN;
        };
        if next == list_at {
            return UNKNOWN;
        }
        if next != node_at || prev != node_at {
            return DmPool::none(MV_DM_POOL_MANY);
        }
    }
    let (Some(start), Some(end), Some(slabs)) =
        (env.read(start_at), env.read(end_at), env.read(slabs_at))
    else {
        return UNKNOWN;
    };
    let (from, to) = (start >> 12, end >> 12);
    if (start | end) & 0xfff != 0
        || start >= end
        || (end - start) >> MV_DM_POOL_SLAB_SHIFT != slabs
        || from < first
        || to > last
    {
        return UNKNOWN;
    }
    DmPool {
        state: MV_DM_POOL_ONE,
        from,
        to,
    }
}

/// Step from the pool, or the list head, at `pool_node_addr` to the next one of
/// the list. Its addresses then stand in the config, its range in `start` and
/// `end`, and the state says whether the range holds. At the end of the list
/// the state stays [`MV_DM_POOL_UNSEEN`]. 1 when the list was read, else -1.
#[inline(always)]
fn dm_pool_step<E: DmEnv>(env: &mut E) -> i64 {
    let Some((node, list)) = env.config().map(|cfg| {
        cfg.status = 0;
        cfg.pool_state = MV_DM_POOL_UNSEEN;
        (cfg.pool_node_addr, cfg.pool_list_addr)
    }) else {
        return -1;
    };
    if node == 0 || list == 0 {
        return -1;
    }
    let Some(next) = env.read(node) else {
        return -1;
    };
    if next == list {
        return 1;
    }
    let Some(cfg) = env.config() else {
        return -1;
    };
    // All pools are the same struct.
    let by = next.wrapping_sub(node);
    cfg.pool_node_addr = next;
    cfg.pool_start_addr = cfg.pool_start_addr.wrapping_add(by);
    cfg.pool_end_addr = cfg.pool_end_addr.wrapping_add(by);
    cfg.pool_slabs_addr = cfg.pool_slabs_addr.wrapping_add(by);
    // One pool by itself, not the list.
    cfg.pool_list_addr = 0;
    let pool = dm_pool_look(env);
    let Some(cfg) = env.config() else {
        return -1;
    };
    cfg.pool_list_addr = list;
    cfg.pool_state = pool.state;
    cfg.start = pool.from;
    cfg.end = pool.to;
    1
}

/// Read the word at `start` into `count`: 1, or -1 when it cannot be read.
#[inline(always)]
fn dm_peek<E: DmEnv>(env: &mut E) -> i64 {
    let Some(at) = env.config().map(|cfg| cfg.start) else {
        return -1;
    };
    let Some(word) = env.read(at) else {
        return -1;
    };
    let Some(cfg) = env.config() else {
        return -1;
    };
    cfg.status = 0;
    cfg.count = word;
    1
}

/// Look at the default pool, keep its size and state, and return its range.
/// Once a look is not the one pool of the looks before, there is none.
#[inline(always)]
pub fn dm_pool_see<E: DmEnv>(env: &mut E) -> DmPool {
    let pool = dm_pool_look(env);
    if let Some(cfg) = env.config() {
        let slots = pool.to - pool.from;
        if cfg.pool_state == MV_DM_POOL_UNSEEN {
            cfg.pool_state = pool.state;
            cfg.pool_slots = slots;
        } else if cfg.pool_state == MV_DM_POOL_ONE {
            if pool.state != MV_DM_POOL_ONE {
                cfg.pool_state = pool.state;
            } else if slots != cfg.pool_slots {
                cfg.pool_state = MV_DM_POOL_UNKNOWN;
            }
        }
    }
    pool
}

/// Pages of `[slot, slot + pages)` inside the pool.
#[inline(always)]
fn dm_pool_part(pool: &DmPool, slot: u64, pages: u64) -> u64 {
    let from = slot.max(pool.from);
    let to = (slot + pages).min(pool.to);
    to.saturating_sub(from)
}

/// Look at the kernel's own count of shared pages, when it has one.
#[inline(always)]
fn dm_count_see<E: DmEnv>(env: &mut E) {
    let Some(at) = env.config().map(|cfg| cfg.count_addr) else {
        return;
    };
    if at == 0 {
        return;
    }
    let now = env.read(at);
    let Some(cfg) = env.config() else {
        return;
    };
    match now {
        None => cfg.count_state = MV_DM_COUNT_UNKNOWN,
        Some(now) if cfg.count_state == MV_DM_COUNT_UNSEEN => {
            cfg.count = now;
            cfg.count_state = MV_DM_COUNT_SAME;
        }
        Some(now) if cfg.count_state == MV_DM_COUNT_SAME && now != cfg.count => {
            cfg.count_state = MV_DM_COUNT_CHANGED;
        }
        Some(_) => {}
    }
}

/// Begin one call at the cursor: check the config, read the table values and
/// look at the pool. `Err` is what the call returns at once: 1 at the end of
/// the sweep, -2 for a config or a table value that is refused.
#[inline(always)]
pub fn dm_call_open<E: DmEnv>(env: &mut E) -> Result<DmCall, i64> {
    let Some(cfg) = env.config() else {
        return Err(-2);
    };
    cfg.status = 2;
    if cfg.magic != MV_DM_MAGIC || cfg.version != MV_DM_VERSION || !dm_levels_known(cfg.levels) {
        return Err(-2);
    }
    if cfg.flags & MV_DM_NEXT_POOL != 0 {
        return Err(dm_pool_step(env));
    }
    if cfg.flags & MV_DM_PEEK != 0 {
        return Err(dm_peek(env));
    }
    let (root, levels) = (cfg.root, cfg.levels);
    let (base_at, mask_at, image_at) = (cfg.base_addr, cfg.mask_addr, cfg.image_addr);
    let (slot, end, flags) = (cfg.cursor, cfg.end, cfg.flags);
    if root == 0 || base_at == 0 || mask_at == 0 || cfg.start >= end || slot < cfg.start {
        return Err(-2);
    }
    if slot >= end {
        cfg.status = 0;
        return Err(1);
    }
    let (Some(base), Some(mask)) = (env.read(base_at), env.read(mask_at)) else {
        return Err(-2);
    };
    if base == 0 || base & 0xfff != 0 {
        return Err(-2);
    }
    let mut walk = DmWalk::direct(root, base, mask, levels);
    if image_at != 0 {
        let Some(offset) = env.read(image_at) else {
            return Err(-2);
        };
        walk.place = MV_DM_IMAGE_BASE;
        walk.offset = offset;
    }
    let Some(cfg) = env.config() else {
        return Err(-2);
    };
    cfg.status = 0;
    cfg.fail_slot = u64::MAX;
    cfg.tries = 0;
    cfg.mark = mask;
    dm_count_see(env);
    Ok(DmCall {
        end,
        walk,
        failed: false,
        pool: dm_pool_see(env),
        mark_shared: flags & MV_DM_MARK_SHARED != 0,
        list: flags & MV_DM_LIST != 0,
    })
}

/// Take one entry; true stops the call: at the end, or at an entry that
/// settled nothing [`MV_DM_ENTRY_TRIES`] times.
#[inline(always)]
pub fn dm_call_step<E: DmEnv>(call: &mut DmCall, env: &mut E) -> bool {
    let Some(slot) = env.config().map(|cfg| cfg.cursor) else {
        call.failed = true;
        return true;
    };
    if slot >= call.end {
        return true;
    }
    let Some(step) = dm_advance(&call.walk, slot, call.end, |addr| env.read(addr)) else {
        call.failed = match env.config() {
            Some(cfg) => {
                if cfg.fail_slot != slot {
                    cfg.fail_slot = slot;
                    cfg.tries = 0;
                }
                cfg.tries += 1;
                cfg.tries >= MV_DM_ENTRY_TRIES
            }
            None => true,
        };
        return call.failed;
    };
    env.add(step.class, step.pages);
    if step.marked {
        env.add(MV_DM_CNT_ENC, step.pages);
    }
    if step.class != MV_DM_CNT_UNMAPPED && step.marked == call.mark_shared {
        // One entry can cover pages on both sides of an end of the pool.
        env.add(MV_DM_CNT_POOL, dm_pool_part(&call.pool, slot, step.pages));
        if call.list {
            let to = slot + step.pages;
            // Without a pool both of its ends are 0. `clamp` could panic, and a
            // probe with such a call does not load.
            dm_list(slot, call.pool.from.min(to), env);
            dm_list(call.pool.to.max(slot), to, env);
        }
    }
    if let Some(cfg) = env.config() {
        cfg.cursor = slot + step.pages;
    }
    false
}

/// Add these pages to the last piece, or begin another one. The pieces stay in
/// the list: on the stack the verifier would follow each value.
#[inline(always)]
fn dm_list<E: DmEnv>(from: u64, to: u64, env: &mut E) {
    if from >= to {
        return;
    }
    let Some(count) = env.config().map(|cfg| cfg.listed) else {
        return;
    };
    if let Some(last) = env.piece(count.wrapping_sub(1))
        && last.to == from
    {
        last.to = to;
        return;
    }
    if let Some(next) = env.piece(count) {
        *next = DmRun { from, to };
    }
    // Counted when the list is full, too.
    if let Some(cfg) = env.config() {
        cfg.listed = count.saturating_add(1);
    }
}

/// End one call; `ran` is false when its loop did not run. Returns 0 when more
/// remains, 1 at the end of the sweep, -1 on a fault. An entry still in doubt
/// when the steps ran out is not a fault: the next call tries it again.
#[inline(always)]
pub fn dm_call_end<E: DmEnv>(call: &DmCall, ran: bool, env: &mut E) -> i64 {
    let pool = dm_pool_see(env);
    dm_count_see(env);
    let Some(cfg) = env.config() else {
        return -1;
    };
    if !ran || call.failed {
        cfg.status = 1;
        cfg.fail_slot = cfg.cursor;
        return -1;
    }
    let done = cfg.cursor >= call.end;
    // Counted in another range than the kernel has now.
    if pool.state == MV_DM_POOL_ONE && (pool.from != call.pool.from || pool.to != call.pool.to) {
        cfg.pool_state = MV_DM_POOL_UNKNOWN;
    }
    env.add(MV_DM_CNT_CALLS, 1);
    done as i64
}

/// Encode one config block to wire bytes.
pub fn encode_dm_config(cfg: &DmConfig) -> [u8; MV_DM_CONFIG_LEN] {
    let mut out = [0u8; MV_DM_CONFIG_LEN];
    out[0..4].copy_from_slice(&cfg.magic.to_le_bytes());
    out[4..6].copy_from_slice(&cfg.version.to_le_bytes());
    out[6..8].copy_from_slice(&cfg.levels.to_le_bytes());
    out[8..16].copy_from_slice(&cfg.root.to_le_bytes());
    out[16..24].copy_from_slice(&cfg.base_addr.to_le_bytes());
    out[24..32].copy_from_slice(&cfg.mask_addr.to_le_bytes());
    out[32..40].copy_from_slice(&cfg.start.to_le_bytes());
    out[40..48].copy_from_slice(&cfg.end.to_le_bytes());
    out[48..56].copy_from_slice(&cfg.cursor.to_le_bytes());
    out[56..64].copy_from_slice(&cfg.fail_slot.to_le_bytes());
    out[64..68].copy_from_slice(&cfg.status.to_le_bytes());
    out[68..72].copy_from_slice(&cfg.tries.to_le_bytes());
    out[72..80].copy_from_slice(&cfg.pool_start_addr.to_le_bytes());
    out[80..88].copy_from_slice(&cfg.pool_end_addr.to_le_bytes());
    out[88..96].copy_from_slice(&cfg.pool_slabs_addr.to_le_bytes());
    out[96..104].copy_from_slice(&cfg.pool_list_addr.to_le_bytes());
    out[104..112].copy_from_slice(&cfg.pool_node_addr.to_le_bytes());
    out[112..120].copy_from_slice(&cfg.pool_slots.to_le_bytes());
    out[120..124].copy_from_slice(&cfg.pool_state.to_le_bytes());
    out[124..128].copy_from_slice(&cfg.flags.to_le_bytes());
    out[128..136].copy_from_slice(&cfg.image_addr.to_le_bytes());
    out[136..144].copy_from_slice(&cfg.count_addr.to_le_bytes());
    out[144..152].copy_from_slice(&cfg.mark.to_le_bytes());
    out[152..160].copy_from_slice(&cfg.count.to_le_bytes());
    out[160..164].copy_from_slice(&cfg.count_state.to_le_bytes());
    out[164..168].copy_from_slice(&cfg.listed.to_le_bytes());
    out
}

/// Decode one config block; `None` on short input or a
/// magic/version/levels mismatch.
pub fn decode_dm_config(raw: &[u8]) -> Option<DmConfig> {
    if raw.len() < MV_DM_CONFIG_LEN {
        return None;
    }
    let word = |at: usize| {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&raw[at..at + 8]);
        u64::from_le_bytes(buf)
    };
    let half = |at: usize| {
        let mut buf = [0u8; 2];
        buf.copy_from_slice(&raw[at..at + 2]);
        u16::from_le_bytes(buf)
    };
    let quad = |at: usize| {
        let mut buf = [0u8; 4];
        buf.copy_from_slice(&raw[at..at + 4]);
        u32::from_le_bytes(buf)
    };
    let cfg = DmConfig {
        magic: quad(0),
        version: half(4),
        levels: half(6),
        root: word(8),
        base_addr: word(16),
        mask_addr: word(24),
        start: word(32),
        end: word(40),
        cursor: word(48),
        fail_slot: word(56),
        status: quad(64),
        tries: quad(68),
        pool_start_addr: word(72),
        pool_end_addr: word(80),
        pool_slabs_addr: word(88),
        pool_list_addr: word(96),
        pool_node_addr: word(104),
        pool_slots: word(112),
        pool_state: quad(120),
        flags: quad(124),
        image_addr: word(128),
        count_addr: word(136),
        mark: word(144),
        count: word(152),
        count_state: quad(160),
        listed: quad(164),
    };
    if cfg.magic != MV_DM_MAGIC || cfg.version != MV_DM_VERSION || !dm_levels_known(cfg.levels) {
        return None;
    }
    Some(cfg)
}

/// Decode the seven traversal counters; `None` on short input.
pub fn decode_dm_counts(raw: &[u8]) -> Option<[u64; MV_DM_CNT_LEN]> {
    if raw.len() < MV_DM_CNT_LEN * 8 {
        return None;
    }
    let mut out = [0u64; MV_DM_CNT_LEN];
    for (i, slot) in out.iter_mut().enumerate() {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&raw[i * 8..i * 8 + 8]);
        *slot = u64::from_le_bytes(buf);
    }
    Some(out)
}

/* Lifetimes v3 wire format: 88 bytes, little-endian, packed. */
/// Lifetime record length in bytes.
pub const MV_LT_LEN: usize = 88;
/// Lifetime magic (`"MVLT"`).
pub const MV_LT_MAGIC: u32 = 0x544C_564D;
/// Lifetime version.
pub const MV_LT_VERSION: u16 = 3;
/// Lifetime transitions.
pub const MV_LT_CREATED: u16 = 1;
pub const MV_LT_LIVE: u16 = 2;
pub const MV_LT_RELEASED: u16 = 3;
pub const MV_LT_QUARANTINED: u16 = 4;
/// Lifetime directions: share (decrypt) and restore (encrypt).
pub const MV_LT_DIR_SHARE: u16 = 1;
pub const MV_LT_DIR_RESTORE: u16 = 2;
/// Largest assignable token and generation (0 marks unattributable).
pub const MV_LT_ID_MAX: u64 = 0xFFFF_FFFF_FFFF_FFFE;
/// Lifetime field offsets.
pub const MV_LT_OFF_MAGIC: usize = 0;
pub const MV_LT_OFF_VERSION: usize = 4;
pub const MV_LT_OFF_TRANSITION: usize = 6;
pub const MV_LT_OFF_FLAGS: usize = 8;
pub const MV_LT_OFF_DIR: usize = 10;
pub const MV_LT_OFF_SEQ: usize = 12;
pub const MV_LT_OFF_ENTRY_NS: usize = 20;
pub const MV_LT_OFF_EXIT_NS: usize = 28;
pub const MV_LT_OFF_TOKEN: usize = 36;
pub const MV_LT_OFF_GENERATION: usize = 44;
pub const MV_LT_OFF_EPOCH: usize = 52;
pub const MV_LT_OFF_PAGES: usize = 60;
pub const MV_LT_OFF_RESULT: usize = 64;
pub const MV_LT_OFF_RESERVED0: usize = 68;
pub const MV_LT_OFF_RESERVED1: usize = 70;
pub const MV_LT_OFF_START_PAGE: usize = 72;
pub const MV_LT_OFF_STACK: usize = 80;
/// `stack` when none was taken.
pub const MV_LT_STACK_NONE: u64 = 0;
/// `stack` when the kernel gave no frames.
pub const MV_LT_STACK_FAILED: u64 = 1;
/// `stack` when the table of stacks did not take it.
pub const MV_LT_STACK_UNKEPT: u64 = 2;
/// Set in every key of the table of stacks.
pub const MV_LT_STACK_KEY: u64 = 1 << 63;
/// Frames read, and one more to tell whether the stack goes on.
pub const MV_LT_STACK_FRAMES: usize = 16;
/// Bytes of text per frame, with the terminating NUL.
pub const MV_LT_FRAME_BYTES: usize = 128;
/// One kept stack: the number of frames, their text, the direct caller's.
pub const MV_LT_STACK_BYTES: usize = 8 + (MV_LT_STACK_FRAMES + 1) * MV_LT_FRAME_BYTES;
/// Frames read of the stack behind a bounce attempt; the driver is among them.
pub const MV_BC_FRAMES: usize = 16;
/// Different stacks that are counted.
pub const MV_BC_CALLERS: u32 = 1024;
/// Bytes of the name of a device, with the terminating NUL.
pub const MV_BC_DEVICE_BYTES: usize = 64;
/// One of them: attempts, bytes, the device, the number of frames, their text.
pub const MV_BC_ROW_BYTES: usize = 24 + MV_BC_DEVICE_BYTES + MV_BC_FRAMES * MV_LT_FRAME_BYTES;

/// Bytes of the name of a backing device in `writeback_single_inode`.
pub const MV_WB_NAME_BYTES: usize = 32;
/// Backing devices that have a row of their own.
pub const MV_WB_DISKS: u32 = 256;
/// Classes of the time that written data waited, in ticks of the kernel.
pub const MV_WB_CLASSES: usize = 240;
/// One row: the longest wait, the writes of each class.
pub const MV_WB_ROW_BYTES: usize = 8 * (1 + MV_WB_CLASSES);
/// Offsets of the name, of the mark of the first change and of the written part.
pub const MV_WB_OFFSETS: usize = 3;

/// The class of a wait: exact below 16 ticks, then 8 steps for each doubling.
/// The last one has every longer wait.
#[inline(always)]
pub fn mv_wb_class(ticks: u64) -> usize {
    let ticks = if ticks > u32::MAX as u64 {
        u32::MAX as u64
    } else {
        ticks
    };
    if ticks < 8 {
        return ticks as usize;
    }
    let (mut rest, mut log) = (ticks, 0u64);
    // Written out: the kernel has no instruction for it.
    if rest >= 1 << 16 {
        rest >>= 16;
        log += 16;
    }
    if rest >= 1 << 8 {
        rest >>= 8;
        log += 8;
    }
    if rest >= 1 << 4 {
        rest >>= 4;
        log += 4;
    }
    if rest >= 1 << 2 {
        rest >>= 2;
        log += 2;
    }
    if rest >= 1 << 1 {
        log += 1;
    }
    ((log - 2) * 8 + ((ticks >> (log - 3)) & 7)) as usize
}

/// The longest wait of a class, in ticks.
pub fn mv_wb_class_end(class: usize) -> u64 {
    if class < 8 {
        return class as u64;
    }
    if class + 1 >= MV_WB_CLASSES {
        return u64::MAX;
    }
    let (log, step) = (class as u64 / 8 + 2, class as u64 % 8);
    ((8 + step + 1) << (log - 3)) - 1
}

/// Ticks from the first write until now; the clock of the kernel can wrap.
/// `None` for a file without that time, and for one from the future.
#[inline(always)]
pub fn mv_wb_waited(now: u64, since: u64) -> Option<u64> {
    let waited = now.wrapping_sub(since);
    if since == 0 || waited > i64::MAX as u64 {
        return None;
    }
    Some(waited)
}

/// Slots of `mv_sample`: [`mv_keep_limit`], then what was left out on purpose.
/// The mapping probes and the copy probes each have a map of their own.
pub const MV_SAMPLE_LIMIT: u32 = 0;
/// Successful maps that were left out.
pub const MV_SAMPLE_MAPS: u32 = 1;
/// Their bytes.
pub const MV_SAMPLE_MAP_BYTES: u32 = 2;
/// Releases.
pub const MV_SAMPLE_UNMAPS: u32 = 3;
/// Copies towards the device, of known length.
pub const MV_SAMPLE_COPIES_TO: u32 = 4;
/// Their effective bytes.
pub const MV_SAMPLE_COPIES_TO_BYTES: u32 = 5;
/// Copies back, of known length.
pub const MV_SAMPLE_COPIES_FROM: u32 = 6;
/// Their effective bytes.
pub const MV_SAMPLE_COPIES_FROM_BYTES: u32 = 7;
/// Sync requests.
pub const MV_SAMPLE_SYNCS: u32 = 8;
/// Bytes of these copies in private pools.
pub const MV_SAMPLE_PRIVATE_BYTES: u32 = 9;
/// These copies with an offset past the allocation.
pub const MV_SAMPLE_PAST: u32 = 10;
/// Copies of unknown length, which no other slot has.
pub const MV_SAMPLE_UNKNOWN: u32 = 11;
/// Slots in all.
pub const MV_SAMPLE_LEN: u32 = 12;

/// The limit that keeps 1 of `n` mappings.
pub const fn mv_keep_limit(n: u64) -> u64 {
    u64::MAX / n
}

/// Whether the records of this mapping are kept: all say the same. Limit 0
/// keeps everything, and so does a record that names no mapping. The number is
/// spread first: a driver that maps in a fixed pattern would else always lose
/// the same kind of buffer.
#[inline(always)]
pub fn mv_keep(number: u64, limit: u64) -> bool {
    limit == 0 || number == 0 || number.wrapping_mul(0x9E37_79B9_7F4A_7C15) <= limit
}

/// Ceiling for a usable birth-timestamp byte offset: the
/// probe reads the task birth through an 8-byte load, so
/// the offset must sit below this bound.
pub const MV_LT_BIRTH_OFF_MAX: u64 = 65536;

/// True when a birth-timestamp byte offset is usable: the
/// one shared definition admission preflight and the
/// probe both enforce, so no accepted offset is one the
/// probe rejects.
#[inline(always)]
pub const fn mv_lt_birth_offset_usable(off: u64) -> bool {
    off != 0 && off & 7 == 0 && off < MV_LT_BIRTH_OFF_MAX
}

/// Wire lifetime record: exactly 88 bytes, packed. Fields are
/// unaligned; read them with `addr_of!` plus `read_unaligned`.
#[repr(C, packed)]
pub struct LifetimeRecord {
    /// Magic, must equal [`MV_LT_MAGIC`].
    pub magic: u32,
    /// Version, must equal [`MV_LT_VERSION`].
    pub version: u16,
    /// Transition, one of `MV_LT_*`.
    pub transition: u16,
    /// Flags, reserved, must be zero.
    pub flags: u16,
    /// Direction, [`MV_LT_DIR_SHARE`] or [`MV_LT_DIR_RESTORE`].
    pub dir: u16,
    /// Per-CPU sequence number.
    pub seq: u64,
    /// Entry kernel timestamp.
    pub entry_ns: u64,
    /// Exit kernel timestamp.
    pub exit_ns: u64,
    /// Opaque object token (0 marks unattributable).
    pub token: u64,
    /// Reuse generation (0 exactly when the token is 0).
    pub generation: u64,
    /// Capture admission epoch.
    pub epoch: u64,
    /// Signed native requested pages.
    pub pages: i32,
    /// Signed native wrapper result.
    pub result: i32,
    /// Reserved, must be zero.
    pub reserved0: u16,
    /// Reserved, must be zero.
    pub reserved1: u16,
    /// First page of the range, `addr >> 12`; memory only.
    pub start_page: u64,
    /// Key of the caller's stack, or a `MV_LT_STACK_*` reason; memory only.
    pub stack: u64,
}

impl LifetimeRecord {
    /// Wire length in bytes.
    pub const LEN: usize = MV_LT_LEN;
}

/// Decoded lifetime fields (host struct, not wire layout).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Lifetime {
    /// Transition, one of `MV_LT_*`.
    pub transition: u16,
    /// Direction, [`MV_LT_DIR_SHARE`] or [`MV_LT_DIR_RESTORE`].
    pub dir: u16,
    /// Per-CPU sequence number.
    pub seq: u64,
    /// Entry kernel timestamp.
    pub entry_ns: u64,
    /// Exit kernel timestamp.
    pub exit_ns: u64,
    /// Opaque object token (0 marks unattributable).
    pub token: u64,
    /// Reuse generation (0 exactly when the token is 0).
    pub generation: u64,
    /// Capture admission epoch.
    pub epoch: u64,
    /// Signed native requested pages.
    pub pages: i32,
    /// Signed native wrapper result.
    pub result: i32,
    /// First page of the range, `addr >> 12`. For memory only:
    /// never stored, logged or shown.
    pub start_page: u64,
    /// Key of the caller's stack, or a `MV_LT_STACK_*` reason. For memory
    /// only.
    pub stack: u64,
}

impl core::fmt::Debug for Lifetime {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Lifetime")
            .field("transition", &self.transition)
            .field("dir", &self.dir)
            .field("seq", &self.seq)
            .field("entry_ns", &self.entry_ns)
            .field("exit_ns", &self.exit_ns)
            .field("token", &self.token)
            .field("generation", &self.generation)
            .field("epoch", &self.epoch)
            .field("pages", &self.pages)
            .field("result", &self.result)
            .field("start_page", &format_args!("<hidden>"))
            .field("stack", &format_args!("<hidden>"))
            .finish()
    }
}

/// Encode one lifetime record to wire bytes.
pub fn encode_lifetime(lt: &Lifetime) -> [u8; MV_LT_LEN] {
    let mut out = [0u8; MV_LT_LEN];
    out[MV_LT_OFF_MAGIC..MV_LT_OFF_MAGIC + 4].copy_from_slice(&MV_LT_MAGIC.to_le_bytes());
    out[MV_LT_OFF_VERSION..MV_LT_OFF_VERSION + 2].copy_from_slice(&MV_LT_VERSION.to_le_bytes());
    out[MV_LT_OFF_TRANSITION..MV_LT_OFF_TRANSITION + 2]
        .copy_from_slice(&lt.transition.to_le_bytes());
    out[MV_LT_OFF_FLAGS..MV_LT_OFF_FLAGS + 2].copy_from_slice(&0u16.to_le_bytes());
    out[MV_LT_OFF_DIR..MV_LT_OFF_DIR + 2].copy_from_slice(&lt.dir.to_le_bytes());
    out[MV_LT_OFF_SEQ..MV_LT_OFF_SEQ + 8].copy_from_slice(&lt.seq.to_le_bytes());
    out[MV_LT_OFF_ENTRY_NS..MV_LT_OFF_ENTRY_NS + 8].copy_from_slice(&lt.entry_ns.to_le_bytes());
    out[MV_LT_OFF_EXIT_NS..MV_LT_OFF_EXIT_NS + 8].copy_from_slice(&lt.exit_ns.to_le_bytes());
    out[MV_LT_OFF_TOKEN..MV_LT_OFF_TOKEN + 8].copy_from_slice(&lt.token.to_le_bytes());
    out[MV_LT_OFF_GENERATION..MV_LT_OFF_GENERATION + 8]
        .copy_from_slice(&lt.generation.to_le_bytes());
    out[MV_LT_OFF_EPOCH..MV_LT_OFF_EPOCH + 8].copy_from_slice(&lt.epoch.to_le_bytes());
    out[MV_LT_OFF_PAGES..MV_LT_OFF_PAGES + 4].copy_from_slice(&lt.pages.to_le_bytes());
    out[MV_LT_OFF_RESULT..MV_LT_OFF_RESULT + 4].copy_from_slice(&lt.result.to_le_bytes());
    out[MV_LT_OFF_START_PAGE..MV_LT_OFF_START_PAGE + 8]
        .copy_from_slice(&lt.start_page.to_le_bytes());
    out[MV_LT_OFF_STACK..MV_LT_OFF_STACK + 8].copy_from_slice(&lt.stack.to_le_bytes());
    out
}

fn read_le_i32(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// Decode and strictly validate one 88-byte lifetime record.
pub fn decode_lifetime(buf: &[u8]) -> Result<Lifetime, DecodeError> {
    if buf.len() < MV_LT_OFF_VERSION + 2 {
        return Err(DecodeError::Short);
    }
    if read_le32(buf, MV_LT_OFF_MAGIC) != MV_LT_MAGIC {
        return Err(DecodeError::Magic);
    }
    if read_le16(buf, MV_LT_OFF_VERSION) != MV_LT_VERSION {
        return Err(DecodeError::Version);
    }
    if buf.len() < MV_LT_LEN {
        return Err(DecodeError::Short);
    }
    if buf.len() > MV_LT_LEN {
        return Err(DecodeError::Long);
    }
    let transition = read_le16(buf, MV_LT_OFF_TRANSITION);
    if transition != MV_LT_CREATED
        && transition != MV_LT_LIVE
        && transition != MV_LT_RELEASED
        && transition != MV_LT_QUARANTINED
    {
        return Err(DecodeError::Kind);
    }
    if read_le16(buf, MV_LT_OFF_FLAGS) != 0 {
        return Err(DecodeError::Flags);
    }
    let dir = read_le16(buf, MV_LT_OFF_DIR);
    if dir != MV_LT_DIR_SHARE && dir != MV_LT_DIR_RESTORE {
        return Err(DecodeError::Dir);
    }
    if read_le16(buf, MV_LT_OFF_RESERVED0) != 0 || read_le16(buf, MV_LT_OFF_RESERVED1) != 0 {
        return Err(DecodeError::Pad);
    }
    let token = read_le64(buf, MV_LT_OFF_TOKEN);
    let generation = read_le64(buf, MV_LT_OFF_GENERATION);
    if token == 0 {
        // The unattributable marker: zero token, zero
        // generation, quarantined transition, nothing else.
        if generation != 0 || transition != MV_LT_QUARANTINED {
            return Err(DecodeError::Flags);
        }
    } else {
        if token > MV_LT_ID_MAX || generation == 0 || generation > MV_LT_ID_MAX {
            return Err(DecodeError::Range);
        }
    }
    Ok(Lifetime {
        transition,
        dir,
        seq: read_le64(buf, MV_LT_OFF_SEQ),
        entry_ns: read_le64(buf, MV_LT_OFF_ENTRY_NS),
        exit_ns: read_le64(buf, MV_LT_OFF_EXIT_NS),
        token,
        generation,
        epoch: read_le64(buf, MV_LT_OFF_EPOCH),
        pages: read_le_i32(buf, MV_LT_OFF_PAGES),
        result: read_le_i32(buf, MV_LT_OFF_RESULT),
        start_page: read_le64(buf, MV_LT_OFF_START_PAGE),
        stack: read_le64(buf, MV_LT_OFF_STACK),
    })
}

/* DMA v1 wire format: 72 bytes, little-endian, packed. */
/// DMA record length in bytes.
pub const MV_DMA_LEN: usize = 72;
/// DMA magic (`"MVDM"`).
pub const MV_DMA_MAGIC: u32 = 0x4D44_564D;
/// DMA version.
pub const MV_DMA_VERSION: u16 = 1;
/// DMA kinds: queue-create, queue-use, queue-retire,
/// op-map, op-unmap, op-alloc, op-free.
pub const MV_DMA_QUEUE_CREATE: u16 = 1;
pub const MV_DMA_QUEUE_USE: u16 = 2;
pub const MV_DMA_QUEUE_RETIRE: u16 = 3;
pub const MV_DMA_OP_MAP: u16 = 4;
pub const MV_DMA_OP_UNMAP: u16 = 5;
pub const MV_DMA_OP_ALLOC: u16 = 6;
pub const MV_DMA_OP_FREE: u16 = 7;
/// Queue-use site codes carried in `num_or_nents` on
/// kind-2 records: add, get_buf completion, kick,
/// notify. Create/retire records carry the queue num
/// in the same field; the per-site aggregation the
/// ledger owes is otherwise unobservable on the wire.
pub const MV_DMA_USE_ADD: u16 = 1;
pub const MV_DMA_USE_COMPLETE: u16 = 2;
pub const MV_DMA_USE_KICK: u16 = 3;
pub const MV_DMA_USE_NOTIFY: u16 = 4;
/// The last raw `dma_data_direction` (`DMA_NONE`); queue kinds carry 0.
pub const MV_DMA_DIR_NONE: u16 = 3;
/// DMA flags bit: queue num saturated at 0xFFFF. Queue
/// kinds only.
pub const MV_DMA_FLAG_NUM_SATURATED: u16 = 1 << 1;
/// DMA flags bit: the driver mapped or unmapped a physical
/// range directly, without the page wrappers. Map and unmap
/// kinds only.
pub const MV_DMA_FLAG_DIRECT: u16 = 1 << 2;
/// Two DMA flags bits: why the size of a scatter list is unknown, one of
/// `MV_SG_*`. Zero means that the size is the whole size. Map and unmap
/// kinds only; a record of unknown size carries size 0.
pub const MV_DMA_SIZE_SHIFT: u16 = 3;
/// Mask of the two bits above. Every other flags bit rejects.
pub const MV_DMA_FLAG_SIZE: u16 = 3 << MV_DMA_SIZE_SHIFT;
/// DMA flags bit: a scatter list. Map and unmap kinds only.
pub const MV_DMA_FLAG_LIST: u16 = 1 << 5;
/// Every entry of the scatter list was read: the size is exact.
pub const MV_SG_WHOLE: u16 = 0;
/// The scatter list takes more steps than [`MV_SG_STEPS`].
pub const MV_SG_LONG: u16 = 1;
/// The scatter list ended before the stated number of entries.
pub const MV_SG_ENDED: u16 = 2;
/// An entry of the scatter list could not be read.
pub const MV_SG_UNREAD: u16 = 3;
/// Most entries and links read from one scatter list. A step leaves three
/// branches open and the kernel's verifier keeps at most 8192, so about 2700
/// is the limit; the rest is room for the program around the walk.
pub const MV_SG_STEPS: u32 = 2560;
/// Largest assignable token and generation.
pub const MV_DMA_ID_MAX: u64 = 0xFFFF_FFFF_FFFF_FFFE;
/// DMA field offsets.
pub const MV_DMA_OFF_MAGIC: usize = 0;
pub const MV_DMA_OFF_VERSION: usize = 4;
pub const MV_DMA_OFF_KIND: usize = 6;
pub const MV_DMA_OFF_FLAGS: usize = 8;
pub const MV_DMA_OFF_DIR: usize = 10;
pub const MV_DMA_OFF_SEQ: usize = 12;
pub const MV_DMA_OFF_ENTRY_NS: usize = 20;
pub const MV_DMA_OFF_EXIT_NS: usize = 28;
pub const MV_DMA_OFF_TOKEN: usize = 36;
pub const MV_DMA_OFF_IDEM: usize = 44;
pub const MV_DMA_OFF_VDEV: usize = 52;
pub const MV_DMA_OFF_QUEUE: usize = 56;
pub const MV_DMA_OFF_NUM: usize = 58;
pub const MV_DMA_OFF_RESULT: usize = 60;
/// The thread, see `mv_thread` of the probes; 0 on queue kinds.
pub const MV_DMA_OFF_THREAD: usize = 64;
pub const MV_DMA_OFF_RESERVED1: usize = 68;
pub const MV_DMA_OFF_RESERVED2: usize = 70;
/// Ceiling for a usable member byte offset: the probe
/// reads queue identity through 4-byte loads, so the
/// offset must sit below this bound.
pub const MV_DMA_OFF_MAX: u64 = 4096;

/// True when a member byte offset is usable: the one
/// shared definition admission preflight and the probe
/// both enforce, so no accepted offset is one the probe
/// rejects. Byte 0 is usable here (`virtio_device.index`
/// sits at byte 0 by BTF citation), so the rule is
/// below-ceiling plus 4-aligned, with no nonzero leg.
#[inline(always)]
pub const fn mv_dm_offset_usable(off: u64) -> bool {
    off < MV_DMA_OFF_MAX && off & 3 == 0
}

/// No call runs for so many seconds between two programs of one hook.
pub const MV_CLAIM_AGE: u64 = 10;

/// Is a claim from the second `at` old? Both have 16 bits of the clock. A claim
/// that another CPU makes in between can be newer than `now`.
#[inline(always)]
pub const fn mv_claim_is_old(now: u64, at: u64) -> bool {
    const AHEAD: u64 = 8;
    now.wrapping_sub(at).wrapping_add(AHEAD) & 0xffff > MV_CLAIM_AGE + AHEAD
}

/// True when a kernel function returned no object: 0 or an error pointer,
/// which is one of the last 4095 addresses.
#[inline(always)]
pub const fn mv_ptr_failed(ret: u64) -> bool {
    ret == 0 || ret >= -4095i64 as u64
}

/// Where one kernel keeps the parts of `struct scatterlist`, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SgLayout {
    /// Offset of `page_link`.
    pub link: u64,
    /// Offset of `length`.
    pub length: u64,
    /// Size of one entry.
    pub entry: u64,
}

/// Size in bytes of the scatter list at `sg` with `nents` data entries, and
/// one of `MV_SG_*`: only with [`MV_SG_WHOLE`] is it a size, else it is 0.
///
/// `read(address, bytes)` gives the value and 0, or any value and an error.
#[inline(always)]
pub fn mv_sg_size(
    sg: u64,
    nents: i32,
    at: &SgLayout,
    mut read: impl FnMut(u64, usize) -> (u64, i64),
) -> (u64, u16) {
    if nents == 0 {
        return (0, MV_SG_WHOLE);
    }
    if sg == 0 || nents < 0 {
        return (0, MV_SG_UNREAD);
    }
    if nents as u32 > MV_SG_STEPS {
        return (0, MV_SG_LONG);
    }
    let mut next = sg;
    let mut left = nents as u64;
    let mut total = 0u64;
    for _ in 0..MV_SG_STEPS {
        let (link, failed) = read(next.wrapping_add(at.link), 8);
        let (length, failed_too) = read(next.wrapping_add(at.length), 4);
        if failed | failed_too != 0 {
            return (0, MV_SG_UNREAD);
        }
        // Bit 0: a link to the next part, no data. No branch on it: one
        // path per step keeps the walk small for the verifier.
        let data = (link & 1) ^ 1;
        total = total.wrapping_add(length * data);
        left -= data;
        if left == 0 {
            return (total, MV_SG_WHOLE);
        }
        // Bit 1 without bit 0: the last entry.
        if link & 3 == 2 {
            return (0, MV_SG_ENDED);
        }
        next = next.wrapping_add(at.entry) * data + (link & !3) * (data ^ 1);
    }
    (0, MV_SG_LONG)
}

/// Wire DMA record: exactly 72 bytes, packed. Fields are
/// unaligned; read them with `addr_of!` plus `read_unaligned`.
#[repr(C, packed)]
pub struct DmaRecord {
    /// Magic, must equal [`MV_DMA_MAGIC`].
    pub magic: u32,
    /// Version, must equal [`MV_DMA_VERSION`].
    pub version: u16,
    /// Kind, one of `MV_DM_*`.
    pub kind: u16,
    /// Flags: `MV_DMA_FLAG_*`, else 0.
    pub flags: u16,
    /// Direction, raw 0..3 on op kinds, 0 on queue kinds.
    pub dir: u16,
    /// Per-CPU sequence number.
    pub seq: u64,
    /// Entry kernel timestamp.
    pub entry_ns: u64,
    /// Exit kernel timestamp.
    pub exit_ns: u64,
    /// Queue/op token; on op-unmap/op-free that of the mapping, 0 unknown.
    pub token: u64,
    /// Generation, 1-based, on queue kinds; size bytes on op kinds.
    pub idem: u64,
    /// Queue vdev index (0 on op kinds).
    pub vdev_index: u32,
    /// Queue index (0 on op kinds).
    pub queue_index: u16,
    /// Queue num on create/retire, use-site code on queue-use,
    /// mapped nents on op-map.
    pub num_or_nents: u16,
    /// Boolean result: 0 success, -1 failed.
    pub result: i32,
    /// Reserved, must be zero.
    pub reserved0: u32,
    /// Reserved, must be zero.
    pub reserved1: u16,
    /// Reserved, must be zero.
    pub reserved2: u16,
}

impl DmaRecord {
    /// Wire length in bytes.
    pub const LEN: usize = MV_DMA_LEN;
}

/// Decoded DMA fields (host struct, not wire layout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dma {
    /// Kind, one of `MV_DM_*`.
    pub kind: u16,
    /// Flags: `MV_DMA_FLAG_*`, else 0.
    pub flags: u16,
    /// Direction, raw 0..3 on op kinds, 0 on queue kinds.
    pub dir: u16,
    /// Per-CPU sequence number.
    pub seq: u64,
    /// Entry kernel timestamp.
    pub entry_ns: u64,
    /// Exit kernel timestamp.
    pub exit_ns: u64,
    /// Queue/op token; on op-unmap/op-free that of the mapping, 0 unknown.
    pub token: u64,
    /// Generation, 1-based, on queue kinds; size bytes on op kinds.
    pub idem: u64,
    /// Queue vdev index (0 on op kinds).
    pub vdev_index: u32,
    /// Queue index (0 on op kinds).
    pub queue_index: u16,
    /// Queue num on create/retire, use-site code on queue-use,
    /// mapped nents on op-map.
    pub num_or_nents: u16,
    /// Boolean result: 0 success, -1 failed.
    pub result: i32,
    /// The thread on op kinds, see `mv_thread` of the probes.
    pub thread: u32,
}

/// Encode one DMA record to wire bytes.
pub fn encode_dma(dm: &Dma) -> [u8; MV_DMA_LEN] {
    let mut out = [0u8; MV_DMA_LEN];
    out[MV_DMA_OFF_MAGIC..MV_DMA_OFF_MAGIC + 4].copy_from_slice(&MV_DMA_MAGIC.to_le_bytes());
    out[MV_DMA_OFF_VERSION..MV_DMA_OFF_VERSION + 2].copy_from_slice(&MV_DMA_VERSION.to_le_bytes());
    out[MV_DMA_OFF_KIND..MV_DMA_OFF_KIND + 2].copy_from_slice(&dm.kind.to_le_bytes());
    out[MV_DMA_OFF_FLAGS..MV_DMA_OFF_FLAGS + 2].copy_from_slice(&dm.flags.to_le_bytes());
    out[MV_DMA_OFF_DIR..MV_DMA_OFF_DIR + 2].copy_from_slice(&dm.dir.to_le_bytes());
    out[MV_DMA_OFF_SEQ..MV_DMA_OFF_SEQ + 8].copy_from_slice(&dm.seq.to_le_bytes());
    out[MV_DMA_OFF_ENTRY_NS..MV_DMA_OFF_ENTRY_NS + 8].copy_from_slice(&dm.entry_ns.to_le_bytes());
    out[MV_DMA_OFF_EXIT_NS..MV_DMA_OFF_EXIT_NS + 8].copy_from_slice(&dm.exit_ns.to_le_bytes());
    out[MV_DMA_OFF_TOKEN..MV_DMA_OFF_TOKEN + 8].copy_from_slice(&dm.token.to_le_bytes());
    out[MV_DMA_OFF_IDEM..MV_DMA_OFF_IDEM + 8].copy_from_slice(&dm.idem.to_le_bytes());
    out[MV_DMA_OFF_VDEV..MV_DMA_OFF_VDEV + 4].copy_from_slice(&dm.vdev_index.to_le_bytes());
    out[MV_DMA_OFF_QUEUE..MV_DMA_OFF_QUEUE + 2].copy_from_slice(&dm.queue_index.to_le_bytes());
    out[MV_DMA_OFF_NUM..MV_DMA_OFF_NUM + 2].copy_from_slice(&dm.num_or_nents.to_le_bytes());
    out[MV_DMA_OFF_RESULT..MV_DMA_OFF_RESULT + 4].copy_from_slice(&dm.result.to_le_bytes());
    out[MV_DMA_OFF_THREAD..MV_DMA_OFF_THREAD + 4].copy_from_slice(&dm.thread.to_le_bytes());
    out
}

/// True for a queue-kind record.
fn dma_is_queue(kind: u16) -> bool {
    kind == MV_DMA_QUEUE_CREATE || kind == MV_DMA_QUEUE_USE || kind == MV_DMA_QUEUE_RETIRE
}

/// Decode and strictly validate one 72-byte DMA record.
pub fn decode_dma(buf: &[u8]) -> Result<Dma, DecodeError> {
    if buf.len() < MV_DMA_OFF_VERSION + 2 {
        return Err(DecodeError::Short);
    }
    if read_le32(buf, MV_DMA_OFF_MAGIC) != MV_DMA_MAGIC {
        return Err(DecodeError::Magic);
    }
    if read_le16(buf, MV_DMA_OFF_VERSION) != MV_DMA_VERSION {
        return Err(DecodeError::Version);
    }
    if buf.len() < MV_DMA_LEN {
        return Err(DecodeError::Short);
    }
    if buf.len() > MV_DMA_LEN {
        return Err(DecodeError::Long);
    }
    let kind = read_le16(buf, MV_DMA_OFF_KIND);
    if !(MV_DMA_QUEUE_CREATE..=MV_DMA_OP_FREE).contains(&kind) {
        return Err(DecodeError::Kind);
    }
    let flags = read_le16(buf, MV_DMA_OFF_FLAGS);
    let admitted = if dma_is_queue(kind) {
        MV_DMA_FLAG_NUM_SATURATED
    } else if kind == MV_DMA_OP_MAP || kind == MV_DMA_OP_UNMAP {
        MV_DMA_FLAG_DIRECT | MV_DMA_FLAG_SIZE | MV_DMA_FLAG_LIST
    } else if kind == MV_DMA_OP_ALLOC {
        MV_DMA_FLAG_DIRECT
    } else {
        0
    };
    // Only scatter lists have an unknown size, and no direct call takes one.
    let list = flags & MV_DMA_FLAG_LIST != 0;
    let odd = if list {
        MV_DMA_FLAG_DIRECT
    } else {
        MV_DMA_FLAG_SIZE
    };
    if flags & !admitted != 0 || flags & odd != 0 {
        return Err(DecodeError::Flags);
    }
    let dir = read_le16(buf, MV_DMA_OFF_DIR);
    if dma_is_queue(kind) {
        if dir != 0 {
            return Err(DecodeError::Dir);
        }
    } else if dir > MV_DMA_DIR_NONE {
        return Err(DecodeError::Dir);
    }
    let thread = read_le32(buf, MV_DMA_OFF_THREAD);
    if (dma_is_queue(kind) && thread != 0)
        || read_le16(buf, MV_DMA_OFF_RESERVED1) != 0
        || read_le16(buf, MV_DMA_OFF_RESERVED2) != 0
    {
        return Err(DecodeError::Pad);
    }
    let token = read_le64(buf, MV_DMA_OFF_TOKEN);
    let idem = read_le64(buf, MV_DMA_OFF_IDEM);
    if flags & MV_DMA_FLAG_SIZE != 0 && idem != 0 {
        return Err(DecodeError::Range);
    }
    if dma_is_queue(kind) {
        if token == 0 || token > MV_DMA_ID_MAX {
            return Err(DecodeError::Range);
        }
        if idem == 0 || idem > MV_DMA_ID_MAX {
            return Err(DecodeError::Range);
        }
    } else {
        // A release has the token of its mapping, or 0 when it is not known.
        let release = kind == MV_DMA_OP_UNMAP || kind == MV_DMA_OP_FREE;
        if (token == 0 && !release) || token > MV_DMA_ID_MAX {
            return Err(DecodeError::Range);
        }
    }
    let result = read_le_i32(buf, MV_DMA_OFF_RESULT);
    if result != 0 && result != -1 {
        return Err(DecodeError::Range);
    }
    Ok(Dma {
        kind,
        flags,
        dir,
        seq: read_le64(buf, MV_DMA_OFF_SEQ),
        entry_ns: read_le64(buf, MV_DMA_OFF_ENTRY_NS),
        exit_ns: read_le64(buf, MV_DMA_OFF_EXIT_NS),
        token,
        idem,
        vdev_index: read_le32(buf, MV_DMA_OFF_VDEV),
        queue_index: read_le16(buf, MV_DMA_OFF_QUEUE),
        num_or_nents: read_le16(buf, MV_DMA_OFF_NUM),
        result,
        thread,
    })
}

/// 1 when `left < right`, else 0, without a branch. Each `black_box` keeps
/// the compiler from turning this back into a compare and jump.
#[inline(always)]
pub fn mv_below(left: u64, right: u64) -> u64 {
    let difference = core::hint::black_box(left.wrapping_sub(right));
    core::hint::black_box(((!left & right) | ((!left | right) & difference)) >> 63)
}

/// The call of the trampoline returns within these first bytes of a function.
const MV_ENTRY_BYTES: u64 = 16;
/// The kernel can move a call into the padding before a function.
const MV_PADDING_BYTES: u64 = 32;

/// 1 when `addr` is one of the listed frames, else 0, without a branch.
#[inline(always)]
pub fn mv_listed<const N: usize>(frames: &[u64; N], addr: u64) -> u64 {
    let mut hit = 0;
    for frame in frames {
        // Hidden after the OR, or the compiler makes a branch of it.
        let other = *frame ^ addr;
        let differs = core::hint::black_box(other | other.wrapping_neg()) >> 63;
        hit |= differs ^ 1;
    }
    hit & mv_below(0, addr)
}

/// Return address into the direct caller of `func`, and 1 when the unwinder
/// lists it too. Zero when it cannot be told.
///
/// `above` is the stack above the two arguments of `func` and the slot for its
/// return value: the frame pointer of the trampoline, and what was on the
/// stack before. The slot is there while an exit program is attached, so that
/// one has to be attached first and detached last. The kernel enters the
/// trampoline by a call at the start of `func`, which leaves an address in
/// `func` there, or by a jump, which leaves the direct caller's. Either is
/// the first frame that the unwinder lists. After a call the direct caller's
/// is one word further: an unwinder that follows frame pointers skips it,
/// because `func` has not saved its own yet.
#[inline(always)]
pub fn mv_direct_caller<const N: usize>(
    above: &[u64; 3],
    frames: &[u64; N],
    func: u64,
) -> (u64, u64) {
    let [saved, entered, next] = *above;
    // Only this place: a listed frame further up is another caller. One in the
    // place of the frame pointer means that the slot is missing.
    if mv_listed(frames, saved) != 0 || mv_listed(frames, entered) == 0 {
        return (0, 0);
    }
    if entered.wrapping_sub(func).wrapping_sub(1) >= MV_ENTRY_BYTES {
        return (entered, 1);
    }
    (next, mv_listed(frames, next))
}

/// True when the five bytes before `next` call `func`.
#[inline(always)]
pub fn mv_calls(code: [u8; 5], next: u64, func: u64) -> bool {
    let distance = i32::from_le_bytes([code[1], code[2], code[3], code[4]]);
    let target = next.wrapping_add(distance as i64 as u64);
    let from = func.wrapping_sub(MV_PADDING_BYTES);
    code[0] == 0xE8 && target.wrapping_sub(from) < MV_PADDING_BYTES + MV_ENTRY_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    // A function at 0x1000, its direct caller and the one before that.
    const FUNC: u64 = 0x1000;
    const INSIDE: u64 = FUNC + 5;
    const DIRECT: u64 = 0x2345;
    const OUTER: u64 = 0x3456;
    /// Frames of the probe itself, always listed first.
    const PROBE: [u64; 2] = [0x9001, 0x9002];
    /// Saved frame pointer, any number.
    const SAVED: u64 = 0xffff_8880_0000_1000;

    fn frames(rest: &[u64]) -> [u64; 8] {
        let mut out = [0; 8];
        let all = PROBE.iter().chain(rest);
        out.iter_mut().zip(all).for_each(|(to, from)| *to = *from);
        out
    }

    #[test]
    fn a_claim_is_old_after_its_age_and_never_when_it_is_new() {
        for now in [0, 5, 100, 0xffff, 0x1_0003, u64::MAX >> 30] {
            let old = |age: u64| mv_claim_is_old(now, now.wrapping_sub(age) & 0xffff);
            assert!(!old(0) && !old(MV_CLAIM_AGE), "{now}");
            assert!(old(MV_CLAIM_AGE + 1) && old(3600), "{now}");
            // Made on another CPU after this one read the clock.
            for ahead in 1..=8 {
                assert!(!mv_claim_is_old(now, (now + ahead) & 0xffff), "{now}");
            }
        }
    }

    #[test]
    fn direct_caller_that_is_listed() {
        // Entered by a call; the unwinder reads the function's own frame.
        let listed = frames(&[INSIDE, DIRECT, OUTER]);
        let above = [SAVED, INSIDE, DIRECT];
        assert_eq!(mv_direct_caller(&above, &listed, FUNC), (DIRECT, 1));
        // Entered by a jump: the function is not on the stack.
        let listed = frames(&[DIRECT, OUTER]);
        let above = [SAVED, DIRECT, 7];
        assert_eq!(mv_direct_caller(&above, &listed, FUNC), (DIRECT, 1));
        // An old return into the function further up changes nothing.
        let above = [SAVED, DIRECT, INSIDE];
        assert_eq!(mv_direct_caller(&above, &listed, FUNC), (DIRECT, 1));
    }

    #[test]
    fn direct_caller_that_the_unwinder_skips() {
        let listed = frames(&[INSIDE, OUTER]);
        let above = [SAVED, INSIDE, DIRECT];
        assert_eq!(mv_direct_caller(&above, &listed, FUNC), (DIRECT, 0));
        // Behind an endbr the call is four bytes further in.
        let listed = frames(&[INSIDE + 4, OUTER]);
        let above = [SAVED, INSIDE + 4, DIRECT];
        assert_eq!(mv_direct_caller(&above, &listed, FUNC), (DIRECT, 0));
    }

    #[test]
    fn direct_caller_is_not_taken_from_further_up() {
        // Neither place holds a listed frame.
        for listed in [
            frames(&[INSIDE, OUTER]),
            frames(&[OUTER]),
            frames(&[]),
            [0; 8],
        ] {
            assert_eq!(mv_direct_caller(&[SAVED, 0, OUTER], &listed, FUNC), (0, 0));
        }
        // Another return address that nobody lists.
        let listed = frames(&[INSIDE, OUTER]);
        assert_eq!(
            mv_direct_caller(&[SAVED, DIRECT, OUTER], &listed, FUNC),
            (0, 0)
        );
        // Without the slot for the return value everything is one word lower.
        let listed = frames(&[INSIDE, DIRECT, OUTER]);
        for above in [[DIRECT, 7, 7], [DIRECT, OUTER, 7], [INSIDE, DIRECT, OUTER]] {
            assert_eq!(mv_direct_caller(&above, &listed, FUNC), (0, 0));
        }
        let listed = frames(&[INSIDE, OUTER]);
        // An empty word above the function is no caller.
        assert_eq!(mv_direct_caller(&[SAVED, INSIDE, 0], &listed, FUNC), (0, 0));
    }

    #[test]
    fn call_instruction_proves_a_caller() {
        let call = |at: u64, to: u64| {
            let distance = (to.wrapping_sub(at + 5) as u32).to_le_bytes();
            [0xE8, distance[0], distance[1], distance[2], distance[3]]
        };
        let at = DIRECT - 5;
        assert!(mv_calls(call(at, FUNC), DIRECT, FUNC));
        // Upwards as well, past an endbr, and into the padding before it.
        let high = 0xffff_ffff_c000_1000;
        let low = 0xffff_ffff_8100_1000;
        assert!(mv_calls(call(high, low), high + 5, low));
        assert!(mv_calls(call(low, high), low + 5, high));
        assert!(mv_calls(call(at, FUNC + 4), DIRECT, FUNC));
        assert!(mv_calls(call(at, FUNC - 16), DIRECT, FUNC));
        // A call of something else, and no call at all.
        assert!(!mv_calls(call(at, FUNC + 0x40), DIRECT, FUNC));
        assert!(!mv_calls(call(at, FUNC - 0x40), DIRECT, FUNC));
        let mut other = call(at, FUNC);
        other[0] = 0xE9;
        assert!(!mv_calls(other, DIRECT, FUNC));
        assert!(!mv_calls([0; 5], DIRECT, FUNC));
    }

    #[test]
    fn attempt_size_and_offsets() {
        assert_eq!(core::mem::size_of::<AttemptRecord>(), 102);
        assert_eq!(core::mem::offset_of!(AttemptRecord, magic), 0);
        assert_eq!(core::mem::offset_of!(AttemptRecord, version), 4);
        assert_eq!(core::mem::offset_of!(AttemptRecord, flags), 6);
        assert_eq!(core::mem::offset_of!(AttemptRecord, seq), 8);
        assert_eq!(core::mem::offset_of!(AttemptRecord, ktime), 16);
        assert_eq!(core::mem::offset_of!(AttemptRecord, size), 24);
        assert_eq!(core::mem::offset_of!(AttemptRecord, name_len), 32);
        assert_eq!(core::mem::offset_of!(AttemptRecord, name), 34);
        assert_eq!(core::mem::offset_of!(AttemptRecord, thread), MV_OFF_THREAD);
    }

    #[test]
    fn lifecycle_size_and_offsets() {
        assert_eq!(core::mem::size_of::<LifecycleRecord>(), 44);
        assert_eq!(core::mem::offset_of!(LifecycleRecord, kind), 6);
        assert_eq!(core::mem::offset_of!(LifecycleRecord, flags), 8);
        assert_eq!(core::mem::offset_of!(LifecycleRecord, dir), 10);
        assert_eq!(core::mem::offset_of!(LifecycleRecord, seq), 12);
        assert_eq!(core::mem::offset_of!(LifecycleRecord, ktime), 20);
        assert_eq!(core::mem::offset_of!(LifecycleRecord, size), 28);
        assert_eq!(core::mem::offset_of!(LifecycleRecord, generation), 36);
    }

    #[test]
    fn copy_size_and_offsets() {
        assert_eq!(core::mem::size_of::<CopyRecord>(), 56);
        assert_eq!(core::mem::offset_of!(CopyRecord, kind), 6);
        assert_eq!(core::mem::offset_of!(CopyRecord, flags), 8);
        assert_eq!(core::mem::offset_of!(CopyRecord, dir), 10);
        assert_eq!(core::mem::offset_of!(CopyRecord, seq), 12);
        assert_eq!(core::mem::offset_of!(CopyRecord, ktime), 20);
        assert_eq!(core::mem::offset_of!(CopyRecord, requested), 28);
        assert_eq!(core::mem::offset_of!(CopyRecord, effective), 36);
        assert_eq!(core::mem::offset_of!(CopyRecord, reason), 44);
        assert_eq!(core::mem::offset_of!(CopyRecord, identity), MV_CP_OFF_IDENT);
        assert_eq!(core::mem::offset_of!(CopyRecord, generation), MV_CP_OFF_GEN);
    }

    #[test]
    fn dma_size_and_offsets() {
        assert_eq!(core::mem::size_of::<DmaRecord>(), 72);
        assert_eq!(core::mem::offset_of!(DmaRecord, magic), 0);
        assert_eq!(core::mem::offset_of!(DmaRecord, version), 4);
        assert_eq!(core::mem::offset_of!(DmaRecord, kind), 6);
        assert_eq!(core::mem::offset_of!(DmaRecord, flags), 8);
        assert_eq!(core::mem::offset_of!(DmaRecord, dir), 10);
        assert_eq!(core::mem::offset_of!(DmaRecord, seq), 12);
        assert_eq!(core::mem::offset_of!(DmaRecord, entry_ns), 20);
        assert_eq!(core::mem::offset_of!(DmaRecord, exit_ns), 28);
        assert_eq!(core::mem::offset_of!(DmaRecord, token), 36);
        assert_eq!(core::mem::offset_of!(DmaRecord, idem), 44);
        assert_eq!(core::mem::offset_of!(DmaRecord, vdev_index), 52);
        assert_eq!(core::mem::offset_of!(DmaRecord, queue_index), 56);
        assert_eq!(core::mem::offset_of!(DmaRecord, num_or_nents), 58);
        assert_eq!(core::mem::offset_of!(DmaRecord, result), 60);
        assert_eq!(core::mem::offset_of!(DmaRecord, reserved0), 64);
        assert_eq!(core::mem::offset_of!(DmaRecord, reserved1), 68);
        assert_eq!(core::mem::offset_of!(DmaRecord, reserved2), 70);
        assert_eq!(DmaRecord::LEN, MV_DMA_LEN);
        assert_eq!(MV_DMA_MAGIC, 0x4D44_564D);
        assert_eq!(&MV_DMA_MAGIC.to_le_bytes(), b"MVDM");
    }

    #[test]
    fn dma_offset_usability_pins_values() {
        // Usable iff below 4096 and 4-aligned; byte 0 is
        // usable (virtio_device.index sits at byte 0).
        assert_eq!(MV_DMA_OFF_MAX, 4096);
        for off in [1, 2, 3, 5, 7, 4096, 4100, u64::MAX] {
            assert!(!mv_dm_offset_usable(off), "{off} unusable");
        }
        for off in [0, 4, 32, 40, 4092] {
            assert!(mv_dm_offset_usable(off), "{off} usable");
        }
    }

    #[test]
    fn dma_unknown_size_is_marked_and_carries_no_size() {
        let list = MV_DMA_FLAG_LIST;
        let marked = |kind: u16, extra: u16, size: u64| {
            let mut bytes = dma_op_bytes();
            let flags = (MV_SG_LONG << MV_DMA_SIZE_SHIFT) | extra;
            bytes[MV_DMA_OFF_KIND..MV_DMA_OFF_KIND + 2].copy_from_slice(&kind.to_le_bytes());
            bytes[MV_DMA_OFF_FLAGS..MV_DMA_OFF_FLAGS + 2].copy_from_slice(&flags.to_le_bytes());
            bytes[MV_DMA_OFF_IDEM..MV_DMA_OFF_IDEM + 8].copy_from_slice(&size.to_le_bytes());
            decode_dma(&bytes).map(|record| record.flags)
        };
        assert_eq!(
            marked(MV_DMA_OP_MAP, list, 0),
            Ok(MV_SG_LONG << MV_DMA_SIZE_SHIFT | list)
        );
        assert_eq!(marked(MV_DMA_OP_MAP, list, 4096), Err(DecodeError::Range));
        // Only a list has an unknown size, and no direct call takes one.
        for extra in [0, MV_DMA_FLAG_DIRECT, MV_DMA_FLAG_DIRECT | list] {
            assert_eq!(marked(MV_DMA_OP_MAP, extra, 0), Err(DecodeError::Flags));
        }
        assert_eq!(marked(MV_DMA_OP_ALLOC, list, 0), Err(DecodeError::Flags));
    }

    /// Made-up memory: 8-byte words by address.
    struct SgMemory {
        words: std::collections::BTreeMap<u64, u64>,
        at: SgLayout,
    }

    impl SgMemory {
        fn new(entry: u64) -> Self {
            Self {
                words: Default::default(),
                at: SgLayout {
                    link: 0,
                    length: 12,
                    entry,
                },
            }
        }

        fn put(&mut self, address: u64, link: u64, length: u32) {
            self.words.insert(address, link);
            self.words.insert(address + 8, u64::from(length) << 32);
        }

        /// Data entries from `address` on; returns the address after them.
        fn data(&mut self, address: u64, lengths: &[u32]) -> u64 {
            let mut next = address;
            for length in lengths {
                self.put(next, 0xABCD_0000, *length);
                next += self.at.entry;
            }
            next
        }

        /// Set the end mark on the entry at `address`.
        fn end(&mut self, address: u64) {
            *self.words.get_mut(&address).unwrap() |= 2;
        }

        fn size(&self, sg: u64, nents: i32) -> (u64, u16) {
            mv_sg_size(sg, nents, &self.at, |address, bytes| {
                let Some(word) = self.words.get(&(address & !7)) else {
                    return (0, -14);
                };
                let value = word >> (8 * (address & 7));
                (
                    if bytes == 4 {
                        value & 0xFFFF_FFFF
                    } else {
                        value
                    },
                    0,
                )
            })
        }
    }

    #[test]
    fn a_null_or_error_pointer_is_a_failure() {
        for ret in [0, u64::MAX, -12i64 as u64, -4095i64 as u64] {
            assert!(mv_ptr_failed(ret), "{ret:#x}");
        }
        for ret in [1, 4095, 0xffff_8880_0000_0000, -4096i64 as u64] {
            assert!(!mv_ptr_failed(ret), "{ret:#x}");
        }
    }

    #[test]
    fn sg_size_of_a_flat_list_is_the_sum() {
        for entry in [24, 32] {
            let mut memory = SgMemory::new(entry);
            let after = memory.data(0x1000, &[512, 1024, u32::MAX, 2048]);
            memory.end(after - entry);
            let known = 512 + 1024 + u64::from(u32::MAX) + 2048;
            assert_eq!(memory.size(0x1000, 4), (known, MV_SG_WHOLE));
            // A call may name only the first entries of a longer list.
            assert_eq!(memory.size(0x1000, 2), (1536, MV_SG_WHOLE));
        }
        assert_eq!(SgMemory::new(32).size(0x1000, 0), (0, MV_SG_WHOLE));
    }

    #[test]
    fn sg_size_follows_links_and_adds_no_link() {
        for entry in [24, 32] {
            let mut memory = SgMemory::new(entry);
            // The second slot is a link; what follows it is no entry.
            let link = memory.data(0x1000, &[512]);
            memory.put(link, 0x2000 | 1, 77);
            memory.data(link + entry, &[1 << 20; 8]);
            let link = memory.data(0x2000, &[1024, 1536]);
            memory.put(link, 0x3000 | 1, 77);
            memory.data(link + entry, &[1 << 20; 8]);
            let after = memory.data(0x3000, &[2048, 4096]);
            memory.end(after - entry);
            assert_eq!(memory.size(0x1000, 3).0, 512 + 1024 + 1536);
            assert_eq!(memory.size(0x1000, 5), (9216, MV_SG_WHOLE));
        }
    }

    #[test]
    fn sg_size_is_unknown_when_the_list_ends_early() {
        let mut memory = SgMemory::new(32);
        let after = memory.data(0x1000, &[512; 3]);
        memory.end(after - 32);
        memory.data(after, &[1 << 20; 8]);
        assert_eq!(memory.size(0x1000, 3), (1536, MV_SG_WHOLE));
        assert_eq!(memory.size(0x1000, 4).1, MV_SG_ENDED);
    }

    #[test]
    fn sg_size_is_unknown_when_an_entry_cannot_be_read() {
        let mut memory = SgMemory::new(32);
        let link = memory.data(0x1000, &[512]);
        memory.put(link, 0x9000 | 1, 0);
        assert_eq!(memory.size(0x1000, 1), (512, MV_SG_WHOLE));
        assert_eq!(memory.size(0x1000, 2).1, MV_SG_UNREAD);
        assert_eq!(memory.size(0, 2).1, MV_SG_UNREAD);
        assert_eq!(memory.size(0x1000, -1).1, MV_SG_UNREAD);
    }

    #[test]
    fn sg_size_is_unknown_past_the_step_limit() {
        let steps = MV_SG_STEPS as usize;
        let mut memory = SgMemory::new(32);
        memory.data(0x10_0000, &std::vec![1; steps + 1]);
        assert_eq!(
            memory.size(0x10_0000, steps as i32),
            (steps as u64, MV_SG_WHOLE)
        );
        assert_eq!(memory.size(0x10_0000, steps as i32 + 1).1, MV_SG_LONG);
        // A link takes one step too.
        memory.put(0x1000, 0x10_0000 | 1, 0);
        assert_eq!(
            memory.size(0x1000, steps as i32 - 1),
            (steps as u64 - 1, MV_SG_WHOLE)
        );
        assert_eq!(memory.size(0x1000, steps as i32).1, MV_SG_LONG);
        // Links in a circle end too.
        memory.put(0x1000, 0x1000 | 1, 0);
        assert_eq!(memory.size(0x1000, 1).1, MV_SG_LONG);
    }

    fn dma_queue_bytes() -> [u8; MV_DMA_LEN] {
        let dm = Dma {
            kind: MV_DMA_QUEUE_CREATE,
            flags: 0,
            dir: 0,
            seq: 3,
            entry_ns: 100,
            exit_ns: 150,
            token: 7,
            idem: 2,
            vdev_index: 0,
            queue_index: 1,
            num_or_nents: 256,
            result: 0,
            thread: 0,
        };
        encode_dma(&dm)
    }

    fn dma_op_bytes() -> [u8; MV_DMA_LEN] {
        let dm = Dma {
            kind: MV_DMA_OP_MAP,
            flags: 0,
            dir: 1,
            seq: 4,
            entry_ns: 200,
            exit_ns: 260,
            token: 9,
            idem: 4096,
            vdev_index: 0,
            queue_index: 0,
            num_or_nents: 0,
            result: 0,
            thread: 77,
        };
        encode_dma(&dm)
    }

    #[test]
    fn dma_roundtrip_decodes() {
        let queue = decode_dma(&dma_queue_bytes()).expect("valid queue record");
        assert_eq!(queue.kind, MV_DMA_QUEUE_CREATE);
        assert_eq!((queue.token, queue.idem), (7, 2));
        assert_eq!((queue.vdev_index, queue.queue_index), (0, 1));
        assert_eq!(queue.num_or_nents, 256);
        let op = decode_dma(&dma_op_bytes()).expect("valid op record");
        assert_eq!(op.kind, MV_DMA_OP_MAP);
        assert_eq!(op.dir, 1);
        assert_eq!((op.token, op.idem, op.thread), (9, 4096, 77));
        // A release may not know its mapping; saturation
        // flags a queue record only.
        let mut release = dma_op_bytes();
        release[MV_DMA_OFF_KIND..MV_DMA_OFF_KIND + 2]
            .copy_from_slice(&MV_DMA_OP_UNMAP.to_le_bytes());
        release[MV_DMA_OFF_TOKEN..MV_DMA_OFF_TOKEN + 8].copy_from_slice(&0u64.to_le_bytes());
        decode_dma(&release).expect("token-0 release decodes");
        let mut saturated = dma_queue_bytes();
        saturated[MV_DMA_OFF_FLAGS..MV_DMA_OFF_FLAGS + 2]
            .copy_from_slice(&MV_DMA_FLAG_NUM_SATURATED.to_le_bytes());
        saturated[MV_DMA_OFF_NUM..MV_DMA_OFF_NUM + 2].copy_from_slice(&u16::MAX.to_le_bytes());
        let record = decode_dma(&saturated).expect("saturated queue decodes");
        assert_eq!(record.flags, MV_DMA_FLAG_NUM_SATURATED);
        assert_eq!(record.num_or_nents, u16::MAX);
    }

    #[test]
    fn dma_direct_flag_belongs_to_maps_unmaps_and_allocations() {
        let flagged = |mut bytes: [u8; MV_DMA_LEN], kind: u16, token: u64| {
            bytes[MV_DMA_OFF_KIND..MV_DMA_OFF_KIND + 2].copy_from_slice(&kind.to_le_bytes());
            bytes[MV_DMA_OFF_TOKEN..MV_DMA_OFF_TOKEN + 8].copy_from_slice(&token.to_le_bytes());
            bytes[MV_DMA_OFF_FLAGS..MV_DMA_OFF_FLAGS + 2]
                .copy_from_slice(&MV_DMA_FLAG_DIRECT.to_le_bytes());
            decode_dma(&bytes).map(|record| record.flags)
        };
        assert_eq!(
            flagged(dma_op_bytes(), MV_DMA_OP_MAP, 9),
            Ok(MV_DMA_FLAG_DIRECT)
        );
        assert_eq!(
            flagged(dma_op_bytes(), MV_DMA_OP_UNMAP, 0),
            Ok(MV_DMA_FLAG_DIRECT)
        );
        assert_eq!(
            flagged(dma_op_bytes(), MV_DMA_OP_ALLOC, 9),
            Ok(MV_DMA_FLAG_DIRECT)
        );
        assert_eq!(
            flagged(dma_op_bytes(), MV_DMA_OP_FREE, 9),
            Err(DecodeError::Flags)
        );
        assert_eq!(
            flagged(dma_queue_bytes(), MV_DMA_QUEUE_CREATE, 9),
            Err(DecodeError::Flags)
        );
    }

    #[test]
    fn dma_decode_rejects_misuse() {
        let mut bad = dma_queue_bytes();
        bad[MV_DMA_OFF_KIND..MV_DMA_OFF_KIND + 2].copy_from_slice(&8u16.to_le_bytes());
        assert_eq!(decode_dma(&bad), Err(DecodeError::Kind));
        let mut bad = dma_queue_bytes();
        bad[MV_DMA_OFF_FLAGS..MV_DMA_OFF_FLAGS + 2].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(decode_dma(&bad), Err(DecodeError::Flags));
        let mut bad = dma_op_bytes();
        bad[MV_DMA_OFF_FLAGS..MV_DMA_OFF_FLAGS + 2]
            .copy_from_slice(&MV_DMA_FLAG_NUM_SATURATED.to_le_bytes());
        assert_eq!(decode_dma(&bad), Err(DecodeError::Flags));
        let mut bad = dma_queue_bytes();
        bad[MV_DMA_OFF_DIR..MV_DMA_OFF_DIR + 2].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(decode_dma(&bad), Err(DecodeError::Dir));
        let mut bad = dma_op_bytes();
        bad[MV_DMA_OFF_DIR..MV_DMA_OFF_DIR + 2].copy_from_slice(&4u16.to_le_bytes());
        assert_eq!(decode_dma(&bad), Err(DecodeError::Dir));
        let mut bad = dma_queue_bytes();
        bad[MV_DMA_OFF_TOKEN..MV_DMA_OFF_TOKEN + 8].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(decode_dma(&bad), Err(DecodeError::Range));
        let mut bad = dma_op_bytes();
        bad[MV_DMA_OFF_KIND..MV_DMA_OFF_KIND + 2].copy_from_slice(&MV_DMA_OP_FREE.to_le_bytes());
        assert_eq!(decode_dma(&bad).map(|free| free.token), Ok(9));
        bad[MV_DMA_OFF_TOKEN..MV_DMA_OFF_TOKEN + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(decode_dma(&bad), Err(DecodeError::Range));
        let mut bad = dma_op_bytes();
        bad[MV_DMA_OFF_RESULT..MV_DMA_OFF_RESULT + 4].copy_from_slice(&1i32.to_le_bytes());
        assert_eq!(decode_dma(&bad), Err(DecodeError::Range));
        let mut bad = dma_queue_bytes();
        bad[MV_DMA_OFF_RESERVED1] = 1;
        assert_eq!(decode_dma(&bad), Err(DecodeError::Pad));
        let mut bad = dma_queue_bytes();
        bad[MV_DMA_OFF_THREAD] = 1;
        assert_eq!(decode_dma(&bad), Err(DecodeError::Pad));
        assert_eq!(
            decode_dma(&dma_queue_bytes()[..71]),
            Err(DecodeError::Short)
        );
        let mut long = [0u8; MV_DMA_LEN + 1];
        long[..MV_DMA_LEN].copy_from_slice(&dma_queue_bytes());
        assert_eq!(decode_dma(&long), Err(DecodeError::Long));
    }

    #[test]
    fn offsets_table_size_and_offsets() {
        assert_eq!(core::mem::size_of::<OffsetsTable>(), 24);
        assert_eq!(core::mem::offset_of!(OffsetsTable, magic), 0);
        assert_eq!(core::mem::offset_of!(OffsetsTable, version), 4);
        assert_eq!(core::mem::offset_of!(OffsetsTable, loc_off), 8);
        assert_eq!(core::mem::offset_of!(OffsetsTable, size_off), 12);
        assert_eq!(core::mem::offset_of!(OffsetsTable, force_off), 16);
        assert_eq!(core::mem::offset_of!(OffsetsTable, fixed_end), 20);
    }

    fn attempt_bytes() -> [u8; MV_PAYLOAD_LEN] {
        let mut buf = [0u8; MV_PAYLOAD_LEN];
        buf[0..4].copy_from_slice(&MV_MAGIC.to_le_bytes());
        buf[4..6].copy_from_slice(&MV_VERSION.to_le_bytes());
        buf
    }

    fn lifecycle_bytes() -> [u8; 44] {
        let mut buf = [0u8; 44];
        buf[0..4].copy_from_slice(&MV_LC_MAGIC.to_le_bytes());
        buf[4..6].copy_from_slice(&MV_LC_VERSION.to_le_bytes());
        buf[6..8].copy_from_slice(&MV_LC_KIND_MAP.to_le_bytes());
        buf[8..10].copy_from_slice(&MV_LC_FLAG_OK.to_le_bytes());
        buf[10..12].copy_from_slice(&1u16.to_le_bytes());
        buf[36..44].copy_from_slice(&1u64.to_le_bytes());
        buf
    }

    fn copy_bytes() -> [u8; 56] {
        let mut buf = [0u8; 56];
        buf[0..4].copy_from_slice(&MV_CP_MAGIC.to_le_bytes());
        buf[4..6].copy_from_slice(&MV_CP_VERSION.to_le_bytes());
        buf[6..8].copy_from_slice(&MV_CP_KIND_COPY.to_le_bytes());
        buf[8..10].copy_from_slice(&(MV_CP_FLAG_TO_DEVICE | MV_CP_FLAG_KNOWN).to_le_bytes());
        buf[10..12].copy_from_slice(&1u16.to_le_bytes());
        buf
    }

    #[test]
    fn decode_rejects_bad_magic() {
        let mut bad = attempt_bytes();
        bad[0] ^= 0xff;
        assert_eq!(decode_attempt(&bad), Err(DecodeError::Magic));
        let mut bad = lifecycle_bytes();
        bad[0] ^= 0xff;
        assert_eq!(decode_lifecycle(&bad), Err(DecodeError::Magic));
        let mut bad = copy_bytes();
        bad[0] ^= 0xff;
        assert_eq!(decode_copy(&bad), Err(DecodeError::Magic));
    }

    #[test]
    fn decode_rejects_bad_version() {
        let mut bad = attempt_bytes();
        bad[4] = bad[4].wrapping_add(1);
        assert_eq!(decode_attempt(&bad), Err(DecodeError::Version));
        let mut bad = lifecycle_bytes();
        bad[4] = bad[4].wrapping_add(1);
        assert_eq!(decode_lifecycle(&bad), Err(DecodeError::Version));
        let mut bad = copy_bytes();
        bad[4] = bad[4].wrapping_add(1);
        assert_eq!(decode_copy(&bad), Err(DecodeError::Version));
    }

    #[test]
    fn decode_rejects_short_input() {
        let buf = attempt_bytes();
        assert_eq!(decode_attempt(&buf[..97]), Err(DecodeError::Short));
        let buf = lifecycle_bytes();
        assert_eq!(decode_lifecycle(&buf[..5]), Err(DecodeError::Short));
        assert_eq!(decode_lifecycle(&buf[..43]), Err(DecodeError::Short));
        let buf = copy_bytes();
        assert_eq!(decode_copy(&buf[..47]), Err(DecodeError::Short));
        assert_eq!(decode_copy(&buf[..55]), Err(DecodeError::Short));
        assert_eq!(decode_copy(&buf[..48]), Err(DecodeError::Short));
    }

    #[test]
    fn a_48_byte_copy_record_is_refused() {
        let mut old = copy_bytes();
        old[4..6].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(decode_copy(&old[..48]), Err(DecodeError::Short));
        assert_eq!(decode_copy(&old), Err(DecodeError::Version));
    }

    #[test]
    fn copy_identity_rules() {
        let with = |kind: u16, flags: u16, dir: u16, reason: u16, ident: u16, generation: u64| {
            let mut b = copy_bytes();
            b[6..8].copy_from_slice(&kind.to_le_bytes());
            b[8..10].copy_from_slice(&flags.to_le_bytes());
            b[10..12].copy_from_slice(&dir.to_le_bytes());
            b[44..46].copy_from_slice(&reason.to_le_bytes());
            b[46..48].copy_from_slice(&ident.to_le_bytes());
            b[48..56].copy_from_slice(&generation.to_le_bytes());
            decode_copy(&b)
        };
        let to = MV_CP_FLAG_TO_DEVICE | MV_CP_FLAG_KNOWN;
        let from = MV_CP_FLAG_KNOWN;
        let c = MV_CP_KIND_COPY;
        let s = MV_CP_KIND_SYNC;
        let nc = MV_CP_REASON_NOT_COPY;
        let ok = |r: Result<Copy, DecodeError>| r.map(|c| (c.identity, c.generation));
        assert_eq!(ok(with(c, to, 1, 0, MV_CP_IDENT_KNOWN, 7)), Ok((1, 7)));
        assert_eq!(ok(with(c, to, 1, 0, MV_CP_IDENT_IN_MAP, 7)), Ok((2, 7)));
        assert_eq!(ok(with(c, from, 2, 0, MV_CP_IDENT_IN_UNMAP, 7)), Ok((3, 7)));
        assert_eq!(ok(with(c, to, 1, 0, MV_CP_IDENT_MISS, 0)), Ok((4, 0)));
        assert_eq!(ok(with(s, 0, 2, nc, MV_CP_IDENT_KNOWN, 9)), Ok((1, 9)));
        assert_eq!(ok(with(s, 0, 2, nc, MV_CP_IDENT_NONE, 0)), Ok((0, 0)));
        // Classes and generations must agree.
        assert_eq!(
            with(c, to, 1, 0, MV_CP_IDENT_KNOWN, 0).err(),
            Some(DecodeError::Range)
        );
        assert_eq!(
            with(c, to, 1, 0, MV_CP_IDENT_MISS, 3).err(),
            Some(DecodeError::Range)
        );
        assert_eq!(
            with(c, to, 1, 0, MV_CP_IDENT_NONE, 3).err(),
            Some(DecodeError::Range)
        );
        assert_eq!(
            with(c, to, 1, 0, MV_CP_IDENT_KNOWN, u64::MAX).err(),
            Some(DecodeError::Range)
        );
        // In-map copies go to the device, in-unmap copies come back; syncs are neither.
        assert_eq!(
            with(c, from, 2, 0, MV_CP_IDENT_IN_MAP, 7).err(),
            Some(DecodeError::Flags)
        );
        assert_eq!(
            with(c, to, 1, 0, MV_CP_IDENT_IN_UNMAP, 7).err(),
            Some(DecodeError::Flags)
        );
        assert_eq!(
            with(s, 0, 2, nc, MV_CP_IDENT_IN_UNMAP, 7).err(),
            Some(DecodeError::Flags)
        );
        assert_eq!(with(c, to, 1, 0, 5, 0).err(), Some(DecodeError::Flags));
    }

    #[test]
    fn valid_records_decode() {
        let attempt = decode_attempt(&attempt_bytes()).expect("valid attempt");
        assert_eq!((attempt.seq, attempt.ktime, attempt.size), (0, 0, 0));
        assert_eq!(attempt.name_len, 0);
        assert!(!attempt.force);
        let lifecycle = decode_lifecycle(&lifecycle_bytes()).expect("valid lifecycle");
        assert_eq!(lifecycle.kind, MV_LC_KIND_MAP);
        assert!(lifecycle.ok);
        assert_eq!(lifecycle.generation, 1);
        let copy = decode_copy(&copy_bytes()).expect("valid copy");
        assert_eq!(copy.kind, MV_CP_KIND_COPY);
        assert!(copy.to_device && copy.known);
        assert_eq!(copy.reason, MV_CP_REASON_NONE);
    }

    #[test]
    fn offsets_table_decodes() {
        let mut buf = [0u8; 24];
        buf[0..4].copy_from_slice(&MV_OFF_TABLE_MAGIC.to_le_bytes());
        buf[4..6].copy_from_slice(&MV_OFF_TABLE_VERSION.to_le_bytes());
        buf[8..12].copy_from_slice(&8u32.to_le_bytes());
        buf[12..16].copy_from_slice(&32u32.to_le_bytes());
        buf[16..20].copy_from_slice(&40u32.to_le_bytes());
        buf[20..24].copy_from_slice(&41u32.to_le_bytes());
        let table = decode_offsets_table(&buf).expect("valid table");
        assert_eq!(
            (
                table.loc_off,
                table.size_off,
                table.force_off,
                table.fixed_end
            ),
            (8, 32, 40, 41)
        );
        let mut bad = buf;
        bad[0] ^= 0xff;
        assert_eq!(decode_offsets_table(&bad), Err(DecodeError::TableBad));
        assert_eq!(decode_offsets_table(&buf[..23]), Err(DecodeError::Short));
    }

    #[test]
    fn a_wait_is_in_the_class_that_ends_at_most_an_eighth_later() {
        for ticks in 0..16 {
            assert_eq!(mv_wb_class_end(mv_wb_class(ticks)), ticks);
        }
        let mut last = 0;
        for shift in 0..29u32 {
            for step in 8..16u64 {
                let low = step << shift;
                let class = mv_wb_class(low);
                let end = mv_wb_class_end(class);
                assert!(class == last + 1 || shift == 0, "{low}");
                assert_eq!(mv_wb_class(low + (1 << shift) - 1), class);
                if class + 1 < MV_WB_CLASSES {
                    assert_eq!(end, low + (1 << shift) - 1);
                    assert!(end - low <= low / 8);
                }
                last = class;
            }
        }
        assert_eq!(last, MV_WB_CLASSES - 1);
        for long in [u32::MAX as u64, 1 << 32, u64::MAX] {
            assert_eq!(mv_wb_class(long), MV_WB_CLASSES - 1);
        }
        assert_eq!(mv_wb_class_end(MV_WB_CLASSES - 1), u64::MAX);
    }

    #[test]
    fn a_wait_survives_the_wrap_of_the_clock() {
        assert_eq!(mv_wb_waited(5000, 2000), Some(3000));
        assert_eq!(mv_wb_waited(2000, 2000), Some(0));
        assert_eq!(mv_wb_waited(5, u64::MAX - 4), Some(10));
        // No first write, and one after now.
        assert_eq!(mv_wb_waited(5000, 0), None);
        assert_eq!(mv_wb_waited(5000, 5001), None);
    }

    #[test]
    fn bound_ctx_off_enforces_cap() {
        assert_eq!(bound_ctx_off(0, 120), Some(0));
        assert_eq!(bound_ctx_off(120, 120), Some(120));
        assert_eq!(bound_ctx_off(121, 120), None);
        assert_eq!(bound_ctx_off(u32::MAX, 120), None);
    }

    #[test]
    fn bound_ctx_off_covers_channel_caps() {
        // Tabled extents mirror decode_offsets_table's per-extent caps;
        // the data offset mirrors mv_loc_ok's read-cap bound.
        assert_eq!(bound_ctx_off(120, MV_FIXED_MAX - 8), Some(120));
        assert_eq!(bound_ctx_off(124, MV_FIXED_MAX - 4), Some(124));
        assert_eq!(bound_ctx_off(127, MV_FIXED_MAX - 1), Some(127));
        assert_eq!(bound_ctx_off(511, MV_CTX_READ_CAP as u32 - 1), Some(511));
        assert_eq!(bound_ctx_off(512, MV_CTX_READ_CAP as u32 - 1), None);
    }

    /// Split a `corpus.bin` blob into `(kind, bytes)` records.
    fn split_corpus(blob: &[u8]) -> Vec<(u32, Vec<u8>)> {
        let count = read_le32(blob, 0) as usize;
        let mut off = 4;
        let mut out = Vec::new();
        for _ in 0..count {
            let kind = read_le32(blob, off);
            let len = read_le32(blob, off + 4) as usize;
            out.push((kind, blob[off + 8..off + 8 + len].to_vec()));
            off += 8 + len;
        }
        assert_eq!(off, blob.len(), "trailing bytes in corpus.bin");
        out
    }

    fn verdict_error(verdict: &str) -> Option<DecodeError> {
        match verdict {
            "OK" => None,
            "PAY_SHORT" => Some(DecodeError::Short),
            "PAY_LONG" => Some(DecodeError::Long),
            "PAY_MAGIC" => Some(DecodeError::Magic),
            "PAY_VERSION" => Some(DecodeError::Version),
            "PAY_FLAGS" => Some(DecodeError::Flags),
            "PAY_NAMELEN" => Some(DecodeError::NameLen),
            "PAY_NUL" => Some(DecodeError::Nul),
            "PAY_PAD" => Some(DecodeError::Pad),
            "PAY_KIND" => Some(DecodeError::Kind),
            "PAY_DIR" => Some(DecodeError::Dir),
            "PAY_REASON" => Some(DecodeError::Reason),
            "PAY_RANGE" => Some(DecodeError::Range),
            _ => panic!("unexpected verdict {verdict}"),
        }
    }

    fn field<'a>(tail: &'a [&str], key: &str) -> &'a str {
        let prefix = std::format!("{key}=");
        tail.iter()
            .find_map(|pair| pair.strip_prefix(prefix.as_str()))
            .unwrap_or_else(|| panic!("missing field {key}"))
    }

    fn parse_u64(text: &str) -> u64 {
        text.parse::<u64>().expect("u64 field")
    }

    fn parse_hex(text: &str) -> Vec<u8> {
        assert!(text.len().is_multiple_of(2), "odd hex length");
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn attempts_corpus_decodes() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/attempts");
        let blob = std::fs::read(std::format!("{dir}/corpus.bin")).expect("corpus.bin");
        let text = std::fs::read_to_string(std::format!("{dir}/corpus.txt")).expect("corpus.txt");
        let records = split_corpus(&blob);
        let lines: Vec<&str> = text.lines().filter(|line| !line.starts_with('#')).collect();
        assert_eq!(records.len(), lines.len(), "bin/txt vector count");
        let mut ctx_skipped = 0usize;
        for (idx, ((kind, bytes), line)) in records.iter().zip(lines.iter()).enumerate() {
            let mut words = line.split_whitespace();
            assert_eq!(
                words.next().expect("idx"),
                std::format!("{idx}"),
                "line {idx}"
            );
            let tag = words.next().expect("tag");
            let verdict = words.next().expect("verdict");
            let tail: Vec<&str> = words.collect();
            match (*kind, tag) {
                (1, "ctx") => {
                    // Raw tracepoint contexts carry no wire magic, so
                    // they are not decoded here.
                    ctx_skipped += 1;
                }
                (2, "payload") => match verdict_error(verdict) {
                    None => {
                        assert_eq!(read_le32(bytes, 0), MV_MAGIC, "line {idx}: payload magic");
                        assert_eq!(
                            u16::from_le_bytes(bytes[4..6].try_into().expect("ver")),
                            MV_VERSION,
                            "line {idx}: payload version"
                        );
                        let attempt = decode_attempt(bytes).expect("line decodes");
                        assert_eq!(attempt.size, parse_u64(field(&tail, "size")), "line {idx}");
                        assert_eq!(attempt.force, field(&tail, "force") == "1", "line {idx}");
                        assert_eq!(attempt.seq, parse_u64(field(&tail, "seq")), "line {idx}");
                        assert_eq!(
                            attempt.ktime,
                            parse_u64(field(&tail, "ktime")),
                            "line {idx}"
                        );
                        assert_eq!(
                            attempt.name_len,
                            field(&tail, "namelen").parse::<u16>().expect("namelen"),
                            "line {idx}"
                        );
                        let want = parse_hex(field(&tail, "name"));
                        assert_eq!(
                            &attempt.name[..attempt.name_len as usize],
                            want.as_slice(),
                            "line {idx}"
                        );
                    }
                    Some(want) => assert_eq!(decode_attempt(bytes), Err(want), "line {idx}"),
                },
                (3, "tctx") => {
                    // The leading 24 bytes are the load-time offset
                    // table; the trailing context is not decoded here.
                    let table = decode_offsets_table(&bytes[..24]);
                    if verdict == "OK" {
                        table.expect("table decodes");
                    } else {
                        assert_eq!(verdict, "CTX_TABLE_BAD", "line {idx}");
                        assert_eq!(table, Err(DecodeError::TableBad), "line {idx}");
                    }
                }
                _ => panic!("line {idx}: kind {kind} tag {tag} mismatch"),
            }
        }
        assert!(ctx_skipped > 0, "expected ctx vectors in the corpus");
    }

    #[test]
    fn lifecycle_wire_corpus_decodes() {
        let dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/lifecycle-wire"
        );
        let blob = std::fs::read(std::format!("{dir}/corpus.bin")).expect("corpus.bin");
        let text = std::fs::read_to_string(std::format!("{dir}/corpus.txt")).expect("corpus.txt");
        let records = split_corpus(&blob);
        let lines: Vec<&str> = text.lines().filter(|line| !line.starts_with('#')).collect();
        assert_eq!(records.len(), lines.len(), "bin/txt vector count");
        let mut effective_skipped = 0usize;
        for (idx, ((kind, bytes), line)) in records.iter().zip(lines.iter()).enumerate() {
            let mut words = line.split_whitespace();
            assert_eq!(
                words.next().expect("idx"),
                std::format!("{idx}"),
                "line {idx}"
            );
            let tag = words.next().expect("tag");
            let verdict = words.next().expect("verdict");
            let tail: Vec<&str> = words.collect();
            match (*kind, tag) {
                (1, "lifecycle") => match verdict_error(verdict) {
                    None => {
                        assert_eq!(
                            read_le32(bytes, 0),
                            MV_LC_MAGIC,
                            "line {idx}: lifecycle magic"
                        );
                        assert_eq!(
                            u16::from_le_bytes(bytes[4..6].try_into().expect("ver")),
                            MV_LC_VERSION,
                            "line {idx}: lifecycle version"
                        );
                        let got = decode_lifecycle(bytes).expect("line decodes");
                        assert_eq!(
                            got.kind,
                            field(&tail, "kind").parse::<u16>().expect("kind"),
                            "line {idx}"
                        );
                        assert_eq!(got.ok, field(&tail, "ok") == "1", "line {idx}");
                        assert_eq!(got.skip_sync, field(&tail, "skip") == "1", "line {idx}");
                        assert_eq!(
                            got.dir,
                            field(&tail, "dir").parse::<u16>().expect("dir"),
                            "line {idx}"
                        );
                        assert_eq!(got.seq, parse_u64(field(&tail, "seq")), "line {idx}");
                        assert_eq!(got.ktime, parse_u64(field(&tail, "ktime")), "line {idx}");
                        assert_eq!(got.size, parse_u64(field(&tail, "size")), "line {idx}");
                        assert_eq!(got.generation, parse_u64(field(&tail, "gen")), "line {idx}");
                    }
                    Some(want) => {
                        assert_eq!(decode_lifecycle(bytes), Err(want), "line {idx}");
                    }
                },
                (2, "copy") => match verdict_error(verdict) {
                    None => {
                        assert_eq!(read_le32(bytes, 0), MV_CP_MAGIC, "line {idx}: copy magic");
                        assert_eq!(
                            u16::from_le_bytes(bytes[4..6].try_into().expect("ver")),
                            MV_CP_VERSION,
                            "line {idx}: copy version"
                        );
                        let got = decode_copy(bytes).expect("line decodes");
                        assert_eq!(
                            got.kind,
                            field(&tail, "kind").parse::<u16>().expect("kind"),
                            "line {idx}"
                        );
                        assert_eq!(got.to_device, field(&tail, "todevice") == "1", "line {idx}");
                        assert_eq!(got.known, field(&tail, "known") == "1", "line {idx}");
                        assert_eq!(got.clamped, field(&tail, "clamped") == "1", "line {idx}");
                        assert_eq!(
                            got.early_zero,
                            field(&tail, "earlyzero") == "1",
                            "line {idx}"
                        );
                        assert_eq!(
                            got.offset_past,
                            field(&tail, "offsetpast") == "1",
                            "line {idx}"
                        );
                        assert_eq!(
                            got.private_pool,
                            field(&tail, "privatepool") == "1",
                            "line {idx}"
                        );
                        assert_eq!(
                            got.dir,
                            field(&tail, "dir").parse::<u16>().expect("dir"),
                            "line {idx}"
                        );
                        assert_eq!(
                            got.reason,
                            field(&tail, "reason").parse::<u16>().expect("reason"),
                            "line {idx}"
                        );
                        assert_eq!(got.seq, parse_u64(field(&tail, "seq")), "line {idx}");
                        assert_eq!(got.ktime, parse_u64(field(&tail, "ktime")), "line {idx}");
                        assert_eq!(
                            got.requested,
                            parse_u64(field(&tail, "requested")),
                            "line {idx}"
                        );
                        assert_eq!(
                            got.effective,
                            parse_u64(field(&tail, "effective")),
                            "line {idx}"
                        );
                        assert_eq!(
                            got.identity,
                            field(&tail, "ident").parse::<u16>().expect("ident"),
                            "line {idx}"
                        );
                        assert_eq!(got.generation, parse_u64(field(&tail, "gen")), "line {idx}");
                    }
                    Some(want) => {
                        assert_eq!(decode_copy(bytes), Err(want), "line {idx}");
                    }
                },
                (3, "effective") => {
                    // 25-byte effective-rule inputs, not wire records;
                    // only their length is checked here.
                    assert_eq!(verdict, "OK", "line {idx}");
                    assert_eq!(bytes.len(), 25, "line {idx}");
                    effective_skipped += 1;
                }
                _ => panic!("line {idx}: kind {kind} tag {tag} mismatch"),
            }
        }
        assert!(effective_skipped > 0, "expected effective vectors");
    }

    #[test]
    fn dm_config_size_and_offsets() {
        assert_eq!(core::mem::size_of::<DmConfig>(), 168);
        assert_eq!(core::mem::offset_of!(DmConfig, magic), 0);
        assert_eq!(core::mem::offset_of!(DmConfig, version), 4);
        assert_eq!(core::mem::offset_of!(DmConfig, levels), 6);
        assert_eq!(core::mem::offset_of!(DmConfig, root), 8);
        assert_eq!(core::mem::offset_of!(DmConfig, base_addr), 16);
        assert_eq!(core::mem::offset_of!(DmConfig, mask_addr), 24);
        assert_eq!(core::mem::offset_of!(DmConfig, start), 32);
        assert_eq!(core::mem::offset_of!(DmConfig, end), 40);
        assert_eq!(core::mem::offset_of!(DmConfig, cursor), 48);
        assert_eq!(core::mem::offset_of!(DmConfig, fail_slot), 56);
        assert_eq!(core::mem::offset_of!(DmConfig, status), 64);
        assert_eq!(core::mem::offset_of!(DmConfig, tries), 68);
        assert_eq!(core::mem::offset_of!(DmConfig, pool_start_addr), 72);
        assert_eq!(core::mem::offset_of!(DmConfig, pool_end_addr), 80);
        assert_eq!(core::mem::offset_of!(DmConfig, pool_slabs_addr), 88);
        assert_eq!(core::mem::offset_of!(DmConfig, pool_list_addr), 96);
        assert_eq!(core::mem::offset_of!(DmConfig, pool_node_addr), 104);
        assert_eq!(core::mem::offset_of!(DmConfig, pool_slots), 112);
        assert_eq!(core::mem::offset_of!(DmConfig, pool_state), 120);
        assert_eq!(core::mem::offset_of!(DmConfig, flags), 124);
        assert_eq!(core::mem::offset_of!(DmConfig, image_addr), 128);
        assert_eq!(core::mem::offset_of!(DmConfig, count_addr), 136);
        assert_eq!(core::mem::offset_of!(DmConfig, mark), 144);
        assert_eq!(core::mem::offset_of!(DmConfig, count), 152);
        assert_eq!(core::mem::offset_of!(DmConfig, count_state), 160);
        assert_eq!(core::mem::offset_of!(DmConfig, listed), 164);
    }

    #[test]
    fn dm_config_round_trip() {
        let cfg = DmConfig {
            magic: MV_DM_MAGIC,
            version: MV_DM_VERSION,
            levels: MV_DM_LEVELS,
            root: 0x1000,
            base_addr: 0xffff888000000000,
            mask_addr: 0x800000000000,
            start: 0,
            end: 4096,
            cursor: 0,
            fail_slot: u64::MAX,
            status: 0,
            tries: 0,
            pool_start_addr: 1,
            pool_end_addr: 2,
            pool_slabs_addr: 3,
            pool_list_addr: 4,
            pool_node_addr: 5,
            pool_slots: 6,
            pool_state: 7,
            flags: MV_DM_MARK_SHARED,
            image_addr: 8,
            count_addr: 10,
            mark: 11,
            count: 13,
            count_state: 14,
            listed: 7,
        };
        let raw = encode_dm_config(&cfg);
        assert_eq!(raw.len(), MV_DM_CONFIG_LEN);
        let back = decode_dm_config(&raw).expect("round trip");
        assert_eq!(back.magic, MV_DM_MAGIC);
        assert_eq!(back.root, 0x1000);
        assert_eq!(back.mask_addr, 0x800000000000);
        assert_eq!(back.fail_slot, u64::MAX);
        assert_eq!(
            (
                back.pool_start_addr,
                back.pool_end_addr,
                back.pool_slabs_addr
            ),
            (1, 2, 3)
        );
        assert_eq!((back.pool_list_addr, back.pool_node_addr), (4, 5));
        assert_eq!((back.pool_slots, back.pool_state), (6, 7));
        assert_eq!(back.flags, MV_DM_MARK_SHARED);
        assert_eq!((back.image_addr, back.count_addr, back.mark), (8, 10, 11));
        assert_eq!((back.count, back.count_state), (13, 14));
        assert!(decode_dm_config(&raw[..MV_DM_CONFIG_LEN - 1]).is_none());
        let mut bad = raw;
        bad[0] ^= 0xff;
        assert!(decode_dm_config(&bad).is_none());
        for (levels, known) in [(3, false), (4, true), (5, true), (6, false)] {
            let raw = encode_dm_config(&DmConfig { levels, ..cfg });
            assert_eq!(decode_dm_config(&raw).is_some(), known, "{levels}");
        }
    }

    #[test]
    fn dm_classifier_table() {
        // Truth table for the entry-bit predicates the probe
        // walks on: present bit 0, page-size bit 7, and the
        // runtime encryption mask (no baked bit position).
        assert!(dm_present(0x1));
        assert!(!dm_present(0x0));
        assert!(dm_present(0x800000010063));
        assert!(dm_ps(0x80));
        assert!(dm_ps(0xe3));
        assert!(!dm_ps(0x63));
        assert!(!dm_ps(0x0));
        assert!(dm_enc_marked(0x800000010063, 0x800000000000));
        assert!(!dm_enc_marked(0x63, 0x800000000000));
        assert!(!dm_enc_marked(0xffffffffffffffff, 0));
        // A zero mask (ordinary guest, encryption off) marks
        // nothing, whatever the entry holds.
        assert!(!dm_enc_marked(0x800000010063, 0));
    }

    #[test]
    fn dm_table_addr_clears_enc_bit() {
        // Next-table frames re-enter through the live base
        // with the encryption bit cleared: a raw frame is
        // never a valid address.
        let base = 0xffff888000000000u64;
        assert_eq!(dm_table_addr(base, 0x63, 0), base.wrapping_add(0x0));
        assert_eq!(
            dm_table_addr(base, 0x800000010063, 0x800000000000),
            base.wrapping_add(0x10000)
        );
        // Without the mask the enc bit would poison the frame.
        assert_eq!(
            dm_table_addr(base, 0x800000010063, 0),
            base.wrapping_add(0x800000010000)
        );
    }

    #[test]
    fn dm_index_strides() {
        // Indices derive from the slot's virtual address
        // (live base plus slot): the KASLR-slid base moves
        // the upper indices, so slot-only math is wrong.
        // Vectors below use the canonical direct-map base.
        let base = 0xffff888000000000u64;
        let at = |slot: u64, shift: u32| dm_index(dm_vaddr(base, slot), shift);
        assert_eq!(dm_vaddr(base, 0), base);
        assert_eq!(dm_vaddr(base, 1), base.wrapping_add(4096));
        assert_eq!(at(0, MV_DM_PGD_SHIFT), 273);
        assert_eq!(at(0, MV_DM_PUD_SHIFT), 0);
        assert_eq!(at(0, MV_DM_PMD_SHIFT), 0);
        assert_eq!(at(0, MV_DM_PTE_SHIFT), 0);
        assert_eq!(at(511, MV_DM_PTE_SHIFT), 511);
        assert_eq!(at(512, MV_DM_PTE_SHIFT), 0);
        assert_eq!(at(512, MV_DM_PMD_SHIFT), 1);
        assert_eq!(at(262_143, MV_DM_PUD_SHIFT), 0);
        assert_eq!(at(262_144, MV_DM_PUD_SHIFT), 1);
        assert_eq!(at(262_144, MV_DM_PMD_SHIFT), 0);
        assert_eq!(at(1_310_719, MV_DM_PGD_SHIFT), 273);
        assert_eq!(at(1_310_719, MV_DM_PUD_SHIFT), 4);
        // A slid base moves the upper indices but keeps the
        // table strides: one PUD span per 262144 slots.
        let slid = base.wrapping_add(2 * 1024 * 1024 * 1024);
        assert_eq!(dm_index(dm_vaddr(slid, 0), MV_DM_PGD_SHIFT), 273);
        assert_eq!(dm_index(dm_vaddr(slid, 0), MV_DM_PUD_SHIFT), 2);
        assert_eq!(dm_index(dm_vaddr(slid, 262_144), MV_DM_PUD_SHIFT), 3);
        assert_eq!(MV_DM_PUD_SPAN_SLOTS, 512 * 512);
        assert_eq!(MV_DM_CHUNK_SLOTS % 512, 0);
        assert_eq!(MV_DM_PUD_SPAN_SLOTS % MV_DM_CHUNK_SLOTS, 0);
    }

    #[test]
    fn dm_counts_decode() {
        let mut raw = [0u8; 56];
        for (i, chunk) in raw.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            chunk.copy_from_slice(&((i as u64 + 1) * 10).to_le_bytes());
        }
        let counts = decode_dm_counts(&raw).expect("counts decode");
        assert_eq!(counts[MV_DM_CNT_4K], 10);
        assert_eq!(counts[MV_DM_CNT_ENC], 50);
        assert_eq!(counts[MV_DM_CNT_CALLS], 60);
        assert_eq!(counts[MV_DM_CNT_POOL], 70);
        assert!(decode_dm_counts(&raw[..55]).is_none());
    }

    #[test]
    fn lifetime_size_and_offsets() {
        assert_eq!(core::mem::size_of::<LifetimeRecord>(), 88);
        assert_eq!(core::mem::offset_of!(LifetimeRecord, magic), 0);
        assert_eq!(core::mem::offset_of!(LifetimeRecord, version), 4);
        assert_eq!(core::mem::offset_of!(LifetimeRecord, transition), 6);
        assert_eq!(core::mem::offset_of!(LifetimeRecord, flags), 8);
        assert_eq!(core::mem::offset_of!(LifetimeRecord, dir), 10);
        assert_eq!(core::mem::offset_of!(LifetimeRecord, seq), 12);
        assert_eq!(core::mem::offset_of!(LifetimeRecord, entry_ns), 20);
        assert_eq!(core::mem::offset_of!(LifetimeRecord, exit_ns), 28);
        assert_eq!(core::mem::offset_of!(LifetimeRecord, token), 36);
        assert_eq!(core::mem::offset_of!(LifetimeRecord, generation), 44);
        assert_eq!(core::mem::offset_of!(LifetimeRecord, epoch), 52);
        assert_eq!(core::mem::offset_of!(LifetimeRecord, pages), 60);
        assert_eq!(core::mem::offset_of!(LifetimeRecord, result), 64);
        assert_eq!(core::mem::offset_of!(LifetimeRecord, reserved0), 68);
        assert_eq!(core::mem::offset_of!(LifetimeRecord, reserved1), 70);
        assert_eq!(core::mem::offset_of!(LifetimeRecord, start_page), 72);
        assert_eq!(core::mem::offset_of!(LifetimeRecord, stack), 80);
        assert_eq!(LifetimeRecord::LEN, MV_LT_LEN);
        assert_eq!(MV_LT_VERSION, 3);
    }

    fn lifetime_sample() -> Lifetime {
        Lifetime {
            transition: MV_LT_LIVE,
            dir: MV_LT_DIR_SHARE,
            seq: 11,
            entry_ns: 100,
            exit_ns: 150,
            token: 7,
            generation: 2,
            epoch: 9,
            pages: 4,
            result: 0,
            start_page: 0x5EC2E7,
            stack: 0xF00D_FACE_5EC2_E7AA,
        }
    }

    #[test]
    fn lifetime_roundtrip() {
        let sample = lifetime_sample();
        let bytes = encode_lifetime(&sample);
        assert_eq!(bytes.len(), MV_LT_LEN);
        assert_eq!(decode_lifetime(&bytes).expect("decodes"), sample);
        // The unattributable marker round-trips exactly.
        let marker = Lifetime {
            transition: MV_LT_QUARANTINED,
            dir: MV_LT_DIR_RESTORE,
            seq: 12,
            entry_ns: 200,
            exit_ns: 260,
            token: 0,
            generation: 0,
            epoch: 9,
            pages: 8,
            result: -5,
            start_page: u64::MAX,
            stack: 0,
        };
        let bytes = encode_lifetime(&marker);
        assert_eq!(decode_lifetime(&bytes).expect("marker decodes"), marker);
    }

    #[test]
    fn lifetime_debug_hides_the_page() {
        let text = std::format!("{:?} {:#?}", lifetime_sample(), lifetime_sample());
        assert!(text.contains("start_page: <hidden>"), "{text}");
        assert!(text.contains("stack: <hidden>"), "{text}");
        assert!(!text.contains("17297757508059981738"));
        assert!(!text.contains("6210279"));
        assert!(!text.to_lowercase().contains("5ec2e7"));
    }

    #[test]
    fn older_lifetime_records_refuse() {
        let mut old = [0u8; 72];
        old.copy_from_slice(&encode_lifetime(&lifetime_sample())[..72]);
        old[MV_LT_OFF_VERSION] = 1;
        assert_eq!(decode_lifetime(&old), Err(DecodeError::Version));
        // Nor one of 80 bytes, without a stack.
        let mut old = [0u8; 80];
        old.copy_from_slice(&encode_lifetime(&lifetime_sample())[..80]);
        old[MV_LT_OFF_VERSION] = 2;
        assert_eq!(decode_lifetime(&old), Err(DecodeError::Version));
    }

    #[test]
    fn lifetime_rejects_faults() {
        let good = encode_lifetime(&lifetime_sample());
        let mut bad = good;
        bad[MV_LT_OFF_MAGIC] ^= 0xff;
        assert_eq!(decode_lifetime(&bad), Err(DecodeError::Magic));
        let mut bad = good;
        bad[MV_LT_OFF_VERSION] ^= 0xff;
        assert_eq!(decode_lifetime(&bad), Err(DecodeError::Version));
        assert_eq!(
            decode_lifetime(&good[..MV_LT_LEN - 1]),
            Err(DecodeError::Short)
        );
        let mut long = Vec::from(good);
        long.push(0);
        assert_eq!(decode_lifetime(&long), Err(DecodeError::Long));
        let mut bad = good;
        bad[MV_LT_OFF_TRANSITION] = 9;
        assert_eq!(decode_lifetime(&bad), Err(DecodeError::Kind));
        let mut bad = good;
        bad[MV_LT_OFF_FLAGS] = 1;
        assert_eq!(decode_lifetime(&bad), Err(DecodeError::Flags));
        let mut bad = good;
        bad[MV_LT_OFF_DIR] = 3;
        assert_eq!(decode_lifetime(&bad), Err(DecodeError::Dir));
        let mut bad = good;
        bad[MV_LT_OFF_RESERVED1] = 1;
        assert_eq!(decode_lifetime(&bad), Err(DecodeError::Pad));
        // Zero token with a nonzero generation is incoherent.
        let mut bad = good;
        bad[MV_LT_OFF_TOKEN..MV_LT_OFF_TOKEN + 8].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(decode_lifetime(&bad), Err(DecodeError::Flags));
        // Zero token with a non-quarantine transition likewise.
        let bad = encode_lifetime(&Lifetime {
            transition: MV_LT_LIVE,
            token: 0,
            generation: 0,
            ..lifetime_sample()
        });
        assert_eq!(decode_lifetime(&bad), Err(DecodeError::Flags));
        // Generations past the max refuse.
        let mut bad = good;
        bad[MV_LT_OFF_GENERATION..MV_LT_OFF_GENERATION + 8]
            .copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(decode_lifetime(&bad), Err(DecodeError::Range));
        // Zero generation with a live token refuses.
        let mut bad = good;
        bad[MV_LT_OFF_GENERATION..MV_LT_OFF_GENERATION + 8].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(decode_lifetime(&bad), Err(DecodeError::Range));
    }

    #[test]
    fn dm_enc_sighting_slots_survive_huge_page_splits() {
        // Marks count in base pages at every leaf level, so a split that
        // moves no pages moves no count.
        let split = |level, parts: u64, into| -> u64 {
            let part = dm_step(0, into);
            (0..parts).map(|i| dm_step(i * part, into)).sum::<u64>() - dm_step(0, level)
        };
        assert_eq!(split(DmLevel::Pmd, 512, DmLevel::Pte), 0);
        assert_eq!(split(DmLevel::Pud, 512, DmLevel::Pmd), 0);
        assert_eq!(split(DmLevel::Pud, 262_144, DmLevel::Pte), 0);
    }

    #[test]
    fn one_of_n_mappings_is_kept_whatever_the_pattern() {
        for number in [0, 1, 2, u64::MAX] {
            assert!(mv_keep(number, 0), "no sample: everything is kept");
        }
        for n in [2, 3, 8, 10, 1000] {
            let limit = mv_keep_limit(n);
            assert!(mv_keep(0, limit), "a record without a mapping is kept");
            // A driver with a period of its own, and one that uses each number.
            for step in [1, 2, 8, 10, 64] {
                let all = 200_000;
                let kept = (0..all).filter(|i| mv_keep(1 + i * step, limit)).count();
                let want = all / n;
                let off = (kept as u64).abs_diff(want);
                assert!(
                    off * 50 <= want,
                    "1 of {n}, step {step}: {kept}, not {want}"
                );
            }
        }
    }

    #[test]
    fn below_compares_like_the_operator() {
        let edge = [0, 1, 2, 7, 1 << 63, (1 << 63) - 1, (1 << 63) + 1];
        let high = [u64::MAX - 1, u64::MAX, 0xffff_ffff_8100_0000];
        let values: Vec<u64> = edge.into_iter().chain(high).collect();
        for &a in &values {
            for &b in &values {
                assert_eq!(mv_below(a, b) == 1, a < b, "{a:#x} {b:#x}");
            }
        }
    }
}
