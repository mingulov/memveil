// SPDX-License-Identifier: GPL-3.0-or-later
//! The kernel hooks of every source, in one table.
//!
//! For each source: the programs of its object, the place where each one
//! attaches, and the kernel types it reads. The loaders and the check of the
//! running kernel take both from here.

use crate::bpf::attach::{AttachKind, AttachSpec};
use crate::model::exposure::{
    CAP_ATTEMPT_TRACE, CAP_BOUNCE_CALLERS, CAP_COPY_ACTUAL, CAP_DMA_PATHS, CAP_MAPPING_LIFECYCLE,
    CAP_OBJECT_LIFETIMES, CAP_WRITEBACK_DELAY, ORDINARY_CAPABILITIES, PLANNED_CAPABILITIES,
};

/// One kernel function, or one tracepoint as `system:event`.
#[derive(Debug, PartialEq, Eq)]
pub struct Target {
    pub name: &'static str,
    /// The signatures that the probe can read; none for a tracepoint.
    pub signatures: &'static [&'static str],
}

/// One program and the place where it attaches.
#[derive(Debug, PartialEq, Eq)]
pub struct Hook {
    pub program: &'static str,
    pub kind: AttachKind,
    /// The places that serve, the preferred one first: a function that has
    /// another name on some kernels has one entry for each name.
    pub targets: &'static [Target],
}

/// What a layout row names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Item {
    Field(&'static str),
    Enumerator(&'static str),
    /// The type itself.
    Type,
}

/// One kernel type or member that a probe reads.
#[derive(Debug, PartialEq, Eq)]
pub struct Layout {
    pub owner: &'static str,
    pub item: Item,
    pub kind: &'static str,
    pub bits: i64,
    /// True when the probe works without it.
    pub optional: bool,
}

/// Hooks that attach together or not at all; the source records without them.
/// No number that the source still gives may be wrong without them.
#[derive(Debug, PartialEq, Eq)]
pub struct Part {
    /// What is not counted without it, in the plural.
    pub name: &'static str,
    pub hooks: &'static [Hook],
    /// A kernel with none of these functions has nothing that this part
    /// would count, so the part is not missing there.
    pub counts: &'static [&'static str],
    /// Its functions can be in a loaded module where the kernel has none.
    pub in_module: bool,
    /// The part that this one adds to: without that it is left out as well.
    pub adds_to: Option<&'static str>,
}

impl Part {
    /// Whether the part that this one adds to is among the missing ones.
    pub fn is_pointless(&self, missing: &[(&'static Part, String)]) -> bool {
        missing
            .iter()
            .any(|(part, _)| self.adds_to == Some(part.name))
    }
}

/// One source: a capability with its hooks in attach order.
#[derive(Debug)]
pub struct Source {
    pub capability: &'static str,
    /// Without one of these the source does not record.
    pub hooks: &'static [Hook],
    pub parts: &'static [Part],
    pub layouts: &'static [Layout],
}

/// Every source that attaches a hook, in the order in which a request meets them.
pub const SOURCES: [&Source; 7] = [
    &ATTEMPT, &CALLERS, &LIFETIMES, &DMA, &LIFECYCLE, &COPY, &WRITEBACK,
];

/// Every source by name, in the order of the help and of a recording.
pub fn source_names() -> impl Iterator<Item = &'static str> {
    ORDINARY_CAPABILITIES
        .into_iter()
        .chain(PLANNED_CAPABILITIES)
}

impl Source {
    /// Every hook, those of the parts last.
    pub fn all_hooks(&self) -> impl Iterator<Item = &'static Hook> {
        let parts = self.parts.iter().flat_map(|part| part.hooks);
        self.hooks.iter().chain(parts)
    }
}

impl Hook {
    /// The preferred place.
    pub fn first(&self) -> &'static Target {
        &self.targets[0]
    }

    /// The attach site at the function or tracepoint of this name, for the loader.
    pub fn at(&self, name: &str) -> AttachSpec {
        let (a, b) = name.split_once(':').unwrap_or((name, ""));
        AttachSpec::new(self.program, self.kind, a, b)
    }
}

/// The preferred attach sites of a list of hooks, in order.
pub fn specs(hooks: &[Hook]) -> Vec<AttachSpec> {
    hooks
        .iter()
        .map(|hook| hook.at(hook.first().name))
        .collect()
}

/// How the names of the functions begin that start DMA for a driver. One that
/// the kernel exports and no hook records is named in the recording.
pub const DMA_NAMES: [&str; 6] = [
    "dma_map_",
    "dma_alloc_",
    "dma_iova_link",
    "virtqueue_add_",
    "virtqueue_get_buf",
    "virtqueue_kick",
];

/// Of these the first calls the second where the kernel has both, so it is
/// recorded there.
pub const DMA_CALLS: [(&str, &str); 1] = [("dma_map_resource", "dma_map_phys")];

const BOUNCED: [Target; 1] = [Target {
    name: "swiotlb:swiotlb_bounced",
    signatures: &[],
}];
const SWIOTLB_TBL_MAP_SINGLE: [Target; 1] = [Target {
    name: "swiotlb_tbl_map_single",
    signatures: &[
        "phys_addr_t swiotlb_tbl_map_single(struct device *dev, phys_addr_t orig_addr, size_t mapping_size, unsigned int alloc_align_mask, enum dma_data_direction dir, unsigned long attrs)",
        "phys_addr_t swiotlb_tbl_map_single(struct device *dev, phys_addr_t orig_addr, size_t mapping_size, unsigned int alloc_align_mask, enum dma_data_direction dir, unsigned long *attrs)",
    ],
}];
/// The same function where only its result counts: up to Linux 6.9 it had one
/// argument more.
const SWIOTLB_TBL_MAP_SINGLE_RESULT: [Target; 1] = [Target {
    name: "swiotlb_tbl_map_single",
    signatures: &[
        "phys_addr_t swiotlb_tbl_map_single(struct device *dev, phys_addr_t orig_addr, size_t mapping_size, unsigned int alloc_align_mask, enum dma_data_direction dir, unsigned long attrs)",
        "phys_addr_t swiotlb_tbl_map_single(struct device *dev, phys_addr_t orig_addr, size_t mapping_size, unsigned int alloc_align_mask, enum dma_data_direction dir, unsigned long *attrs)",
        "phys_addr_t swiotlb_tbl_map_single(struct device *dev, phys_addr_t orig_addr, size_t mapping_size, size_t alloc_size, unsigned int alloc_align_mask, enum dma_data_direction dir, unsigned long attrs)",
    ],
}];
const SWIOTLB_MAP: [Target; 1] = [Target {
    name: "swiotlb_map",
    signatures: &[
        "dma_addr_t swiotlb_map(struct device *dev, phys_addr_t paddr, size_t size, enum dma_data_direction dir, unsigned long attrs)",
    ],
}];
const SWIOTLB_TBL_UNMAP_SINGLE: [Target; 1] = [Target {
    name: "__swiotlb_tbl_unmap_single",
    signatures: &[
        "void __swiotlb_tbl_unmap_single(struct device *dev, phys_addr_t tlb_addr, size_t mapping_size, enum dma_data_direction dir, unsigned long attrs, struct io_tlb_pool *pool)",
    ],
}];
const SWIOTLB_RELEASE_SLOTS: [Target; 1] = [Target {
    name: "swiotlb_release_slots",
    signatures: &[
        "void swiotlb_release_slots(struct device *dev, phys_addr_t tlb_addr, struct io_tlb_pool *pool)",
    ],
}];
const SWIOTLB_BOUNCE: [Target; 1] = [Target {
    name: "swiotlb_bounce",
    signatures: &[
        "void swiotlb_bounce(struct device *dev, phys_addr_t tlb_addr, size_t size, enum dma_data_direction dir, struct io_tlb_pool *mem)",
    ],
}];
const SWIOTLB_SYNC_SINGLE_FOR_DEVICE: [Target; 1] = [Target {
    name: "__swiotlb_sync_single_for_device",
    signatures: &[
        "void __swiotlb_sync_single_for_device(struct device *dev, phys_addr_t tlb_addr, size_t size, enum dma_data_direction dir, struct io_tlb_pool *pool)",
    ],
}];
const SWIOTLB_SYNC_SINGLE_FOR_CPU: [Target; 1] = [Target {
    name: "__swiotlb_sync_single_for_cpu",
    signatures: &[
        "void __swiotlb_sync_single_for_cpu(struct device *dev, phys_addr_t tlb_addr, size_t size, enum dma_data_direction dir, struct io_tlb_pool *pool)",
    ],
}];
const SET_MEMORY_DECRYPTED: [Target; 1] = [Target {
    name: "set_memory_decrypted",
    signatures: &["int set_memory_decrypted(unsigned long addr, int numpages)"],
}];
const SET_MEMORY_ENCRYPTED: [Target; 1] = [Target {
    name: "set_memory_encrypted",
    signatures: &["int set_memory_encrypted(unsigned long addr, int numpages)"],
}];
const VRING_CREATE_VIRTQUEUE: [Target; 1] = [Target {
    name: "vring_create_virtqueue",
    signatures: &[
        "struct virtqueue *vring_create_virtqueue(unsigned int index, unsigned int num, unsigned int vring_align, struct virtio_device *vdev, bool weak_barriers, bool may_reduce_num, bool context, fn(...) * notify, fn(...) * callback, char *name)",
    ],
}];
const DMA_MAP_PAGE_ATTRS: [Target; 1] = [Target {
    name: "dma_map_page_attrs",
    signatures: &[
        "dma_addr_t dma_map_page_attrs(struct device *dev, struct page *page, size_t offset, size_t size, enum dma_data_direction dir, unsigned long attrs)",
    ],
}];
const DMA_MAP_SG_ATTRS: [Target; 1] = [Target {
    name: "dma_map_sg_attrs",
    signatures: &[
        "unsigned int dma_map_sg_attrs(struct device *dev, struct scatterlist *sg, int nents, enum dma_data_direction dir, unsigned long attrs)",
    ],
}];
const DMA_ALLOC_ATTRS: [Target; 1] = [Target {
    name: "dma_alloc_attrs",
    signatures: &[
        "void *dma_alloc_attrs(struct device *dev, size_t size, dma_addr_t *dma_handle, gfp_t flag, unsigned long attrs)",
    ],
}];
const DMA_ALLOC_ATTRS_NODE: [Target; 1] = [Target {
    name: "dma_alloc_attrs_node",
    signatures: &[
        "void *dma_alloc_attrs_node(struct device *dev, size_t size, dma_addr_t *dma_handle, gfp_t flag, unsigned long attrs, int node)",
    ],
}];
const VIRTQUEUE_GET_BUF: [Target; 1] = [Target {
    name: "virtqueue_get_buf",
    signatures: &["void *virtqueue_get_buf(struct virtqueue *_vq, unsigned int *len)"],
}];
const VIRTQUEUE_GET_BUF_CTX: [Target; 1] = [Target {
    name: "virtqueue_get_buf_ctx",
    signatures: &[
        "void *virtqueue_get_buf_ctx(struct virtqueue *_vq, unsigned int *len, void * *ctx)",
    ],
}];
const VRING_DEL_VIRTQUEUE: [Target; 1] = [Target {
    name: "vring_del_virtqueue",
    signatures: &["void vring_del_virtqueue(struct virtqueue *_vq)"],
}];
const VIRTQUEUE_ADD_SGS: [Target; 1] = [Target {
    name: "virtqueue_add_sgs",
    signatures: &[
        "int virtqueue_add_sgs(struct virtqueue *_vq, struct scatterlist * *sgs, unsigned int out_sgs, unsigned int in_sgs, void *data, gfp_t gfp)",
    ],
}];
const VIRTQUEUE_ADD_OUTBUF: [Target; 1] = [Target {
    name: "virtqueue_add_outbuf",
    signatures: &[
        "int virtqueue_add_outbuf(struct virtqueue *vq, struct scatterlist *sg, unsigned int num, void *data, gfp_t gfp)",
    ],
}];
const VIRTQUEUE_ADD_INBUF: [Target; 1] = [Target {
    name: "virtqueue_add_inbuf",
    signatures: &[
        "int virtqueue_add_inbuf(struct virtqueue *vq, struct scatterlist *sg, unsigned int num, void *data, gfp_t gfp)",
    ],
}];
const VIRTQUEUE_ADD_INBUF_CTX: [Target; 1] = [Target {
    name: "virtqueue_add_inbuf_ctx",
    signatures: &[
        "int virtqueue_add_inbuf_ctx(struct virtqueue *vq, struct scatterlist *sg, unsigned int num, void *data, void *ctx, gfp_t gfp)",
    ],
}];
const VIRTQUEUE_ADD_OUTBUF_PREMAPPED: [Target; 1] = [Target {
    name: "virtqueue_add_outbuf_premapped",
    signatures: &[
        "int virtqueue_add_outbuf_premapped(struct virtqueue *vq, struct scatterlist *sg, unsigned int num, void *data, gfp_t gfp)",
    ],
}];
const VIRTQUEUE_ADD_INBUF_PREMAPPED: [Target; 1] = [Target {
    name: "virtqueue_add_inbuf_premapped",
    signatures: &[
        "int virtqueue_add_inbuf_premapped(struct virtqueue *vq, struct scatterlist *sg, unsigned int num, void *data, void *ctx, gfp_t gfp)",
    ],
}];
const VIRTQUEUE_ADD_INBUF_CACHE_CLEAN: [Target; 1] = [Target {
    name: "virtqueue_add_inbuf_cache_clean",
    signatures: &[
        "int virtqueue_add_inbuf_cache_clean(struct virtqueue *vq, struct scatterlist *sg, unsigned int num, void *data, gfp_t gfp)",
    ],
}];
const VIRTQUEUE_KICK: [Target; 1] = [Target {
    name: "virtqueue_kick",
    signatures: &["bool virtqueue_kick(struct virtqueue *vq)"],
}];
const VIRTQUEUE_KICK_PREPARE: [Target; 1] = [Target {
    name: "virtqueue_kick_prepare",
    signatures: &["bool virtqueue_kick_prepare(struct virtqueue *_vq)"],
}];
const VIRTQUEUE_NOTIFY: [Target; 1] = [Target {
    name: "virtqueue_notify",
    signatures: &["bool virtqueue_notify(struct virtqueue *_vq)"],
}];
const DMA_UNMAP_PAGE_ATTRS: [Target; 1] = [Target {
    name: "dma_unmap_page_attrs",
    signatures: &[
        "void dma_unmap_page_attrs(struct device *dev, dma_addr_t addr, size_t size, enum dma_data_direction dir, unsigned long attrs)",
    ],
}];
const DMA_UNMAP_SG_ATTRS: [Target; 1] = [Target {
    name: "dma_unmap_sg_attrs",
    signatures: &[
        "void dma_unmap_sg_attrs(struct device *dev, struct scatterlist *sg, int nents, enum dma_data_direction dir, unsigned long attrs)",
    ],
}];
const DMA_FREE_ATTRS: [Target; 1] = [Target {
    name: "dma_free_attrs",
    signatures: &[
        "void dma_free_attrs(struct device *dev, size_t size, void *cpu_addr, dma_addr_t dma_handle, unsigned long attrs)",
    ],
}];
const DMA_MAP_PHYS: [Target; 1] = [Target {
    name: "dma_map_phys",
    signatures: &[
        "dma_addr_t dma_map_phys(struct device *dev, phys_addr_t phys, size_t size, enum dma_data_direction dir, unsigned long attrs)",
    ],
}];
const DMA_UNMAP_PHYS: [Target; 1] = [Target {
    name: "dma_unmap_phys",
    signatures: &[
        "void dma_unmap_phys(struct device *dev, dma_addr_t addr, size_t size, enum dma_data_direction dir, unsigned long attrs)",
    ],
}];

const fn entry(program: &'static str, targets: &'static [Target]) -> Hook {
    Hook {
        program,
        kind: AttachKind::FEntry,
        targets,
    }
}

const fn exit(program: &'static str, targets: &'static [Target]) -> Hook {
    Hook {
        program,
        kind: AttachKind::FExit,
        targets,
    }
}

const fn field(owner: &'static str, name: &'static str, kind: &'static str, bits: i64) -> Layout {
    Layout {
        owner,
        item: Item::Field(name),
        kind,
        bits,
        optional: false,
    }
}

const fn direction(name: &'static str) -> Layout {
    Layout {
        owner: "dma_data_direction",
        item: Item::Enumerator(name),
        kind: "enum",
        bits: 32,
        optional: false,
    }
}

const fn optional(row: Layout) -> Layout {
    Layout {
        optional: true,
        ..row
    }
}

/// Bounce attempts.
pub static ATTEMPT: Source = Source {
    capability: CAP_ATTEMPT_TRACE,
    hooks: &[Hook {
        program: "mv_swiotlb_attempt",
        kind: AttachKind::Tracepoint,
        targets: &BOUNCED,
    }],
    parts: &[],
    layouts: &[],
};

/// Which code asks for bounce buffers.
pub static CALLERS: Source = Source {
    capability: CAP_BOUNCE_CALLERS,
    hooks: &[Hook {
        program: "mv_bounce_caller",
        kind: AttachKind::Tracepoint,
        targets: &BOUNCED,
    }],
    parts: &[],
    layouts: &[],
};

/// How long written data waits in memory before it goes to a disk.
pub static WRITEBACK: Source = Source {
    capability: CAP_WRITEBACK_DELAY,
    hooks: &[Hook {
        program: "mv_writeback",
        kind: AttachKind::Tracepoint,
        targets: &[Target {
            name: "writeback:writeback_single_inode",
            signatures: &[],
        }],
    }],
    parts: &[],
    layouts: &[],
};

/// Bounce mappings from map to unmap.
pub static LIFECYCLE: Source = Source {
    capability: CAP_MAPPING_LIFECYCLE,
    hooks: &[
        // The kernel runs the one that was attached last first.
        exit("mv_map_again", &SWIOTLB_TBL_MAP_SINGLE),
        exit("mv_map_result", &SWIOTLB_TBL_MAP_SINGLE),
        entry("mv_map_enter", &SWIOTLB_MAP),
        exit("mv_map_outer", &SWIOTLB_MAP),
        entry("mv_unmap", &SWIOTLB_TBL_UNMAP_SINGLE),
        entry("mv_release", &SWIOTLB_RELEASE_SLOTS),
    ],
    parts: &[],
    layouts: &[
        direction("DMA_BIDIRECTIONAL"),
        direction("DMA_FROM_DEVICE"),
        direction("DMA_TO_DEVICE"),
    ],
};

/// Executed copies. Both sync directions run through `swiotlb_bounce`, so
/// its pair attaches first and the armed slot gates recovery.
pub static COPY: Source = Source {
    capability: CAP_COPY_ACTUAL,
    hooks: &[
        entry("mv_bounce", &SWIOTLB_BOUNCE),
        exit("mv_bounce_exit", &SWIOTLB_BOUNCE),
        entry("mv_sync_device", &SWIOTLB_SYNC_SINGLE_FOR_DEVICE),
        entry("mv_sync_cpu", &SWIOTLB_SYNC_SINGLE_FOR_CPU),
    ],
    parts: &[],
    layouts: &[
        direction("DMA_BIDIRECTIONAL"),
        direction("DMA_FROM_DEVICE"),
        direction("DMA_TO_DEVICE"),
        optional(field("device", "dma_io_tlb_mem", "ptr", 64)),
        field("device", "dma_parms", "ptr", 64),
        field("device_dma_parameters", "min_align_mask", "int", 32),
        optional(field("io_tlb_mem", "cc_shared", "int", 8)),
        field("io_tlb_pool", "end", "int", 64),
        field("io_tlb_pool", "nslabs", "int", 64),
        field("io_tlb_pool", "slots", "ptr", 64),
        field("io_tlb_pool", "start", "int", 64),
        field("io_tlb_slot", "alloc_size", "int", 64),
        field("io_tlb_slot", "orig_addr", "int", 64),
        Layout {
            owner: "io_tlb_slot",
            item: Item::Type,
            kind: "struct",
            bits: 128,
            optional: false,
        },
    ],
};

/// Who shares: the call stack of each share.
pub const LIFETIMES_CALLERS: Part = Part {
    name: "callers",
    hooks: &[entry("mv_lt_dec_name", &SET_MEMORY_DECRYPTED)],
    counts: &[],
    in_module: false,
    adds_to: None,
};

/// Who gives back: the call stack of each return.
pub const LIFETIMES_RETURNERS: Part = Part {
    name: "callers that give memory back",
    hooks: &[entry("mv_lt_enc_name", &SET_MEMORY_ENCRYPTED)],
    counts: &[],
    in_module: false,
    adds_to: None,
};

/// Requests for a bounce buffer that the kernel refused. Kernels before 6.6 cannot trace
/// the function while it has one argument more.
pub const LIFETIMES_REFUSED: Part = Part {
    name: "refused requests for a buffer in the I/O bounce pool",
    hooks: &[exit("mv_lt_map_refused", &SWIOTLB_TBL_MAP_SINGLE_RESULT)],
    counts: &["swiotlb_tbl_map_single"],
    in_module: false,
    adds_to: None,
};

/// Conversions of memory. Exits come before entries, so no entry can strand
/// an operation its exit never sees. Two parts name the callers.
pub static LIFETIMES: Source = Source {
    capability: CAP_OBJECT_LIFETIMES,
    hooks: &[
        exit("mv_lt_dec_exit", &SET_MEMORY_DECRYPTED),
        exit("mv_lt_enc_exit", &SET_MEMORY_ENCRYPTED),
        entry("mv_lt_dec_enter", &SET_MEMORY_DECRYPTED),
        entry("mv_lt_enc_enter", &SET_MEMORY_ENCRYPTED),
    ],
    parts: &[LIFETIMES_CALLERS, LIFETIMES_RETURNERS, LIFETIMES_REFUSED],
    layouts: &[],
};

/// The virtio queues: which there are and how often each one is used.
pub const DMA_QUEUES: Part = Part {
    name: "virtio queues",
    hooks: &[
        exit("mv_dm_get_buf", &VIRTQUEUE_GET_BUF),
        exit("mv_dm_kick_clear", &VIRTQUEUE_KICK),
        exit("mv_dm_get_buf_ctx", &VIRTQUEUE_GET_BUF_CTX),
        entry("mv_dm_get_buf_mark", &VIRTQUEUE_GET_BUF),
        entry("mv_dm_del", &VRING_DEL_VIRTQUEUE),
        entry("mv_dm_add", &VIRTQUEUE_ADD_SGS),
        entry("mv_dm_add_out", &VIRTQUEUE_ADD_OUTBUF),
        entry("mv_dm_add_in", &VIRTQUEUE_ADD_INBUF),
        entry("mv_dm_add_in_ctx", &VIRTQUEUE_ADD_INBUF_CTX),
        entry("mv_dm_kick", &VIRTQUEUE_KICK),
        entry("mv_dm_kick_prepare", &VIRTQUEUE_KICK_PREPARE),
        entry("mv_dm_notify", &VIRTQUEUE_NOTIFY),
    ],
    counts: &[],
    in_module: true,
    adds_to: None,
};

/// Buffers that a driver mapped itself before it added them (since 6.13).
pub const DMA_MAPPED_BUFFERS: Part = Part {
    name: "buffers that drivers map for a virtio queue",
    hooks: &[
        entry("mv_dm_add_out_mapped", &VIRTQUEUE_ADD_OUTBUF_PREMAPPED),
        entry("mv_dm_add_in_mapped", &VIRTQUEUE_ADD_INBUF_PREMAPPED),
    ],
    counts: &[
        "virtqueue_add_outbuf_premapped",
        "virtqueue_add_inbuf_premapped",
    ],
    in_module: true,
    adds_to: Some(DMA_QUEUES.name),
};

/// Buffers added without a flush of the cache (since 7.0).
pub const DMA_CLEAN_BUFFERS: Part = Part {
    name: "cache-clean buffers of a virtio queue",
    hooks: &[entry(
        "mv_dm_add_in_clean",
        &VIRTQUEUE_ADD_INBUF_CACHE_CLEAN,
    )],
    counts: &["virtqueue_add_inbuf_cache_clean"],
    in_module: true,
    adds_to: Some(DMA_QUEUES.name),
};

/// Queues made while recording. Kernels before 6.6 cannot trace a function
/// with so many arguments; there such a queue counts as one that was there
/// before, also one that takes the place of a deleted queue.
pub const DMA_NEW_QUEUES: Part = Part {
    name: "new virtio queues",
    hooks: &[
        exit("mv_dm_create_exit", &VRING_CREATE_VIRTQUEUE),
        entry("mv_dm_create_enter", &VRING_CREATE_VIRTQUEUE),
    ],
    counts: &[],
    in_module: true,
    adds_to: Some(DMA_QUEUES.name),
};

/// Maps of whole scatter lists.
pub const DMA_LISTS: Part = Part {
    name: "scatter-gather maps",
    hooks: &[
        exit("mv_dm_map_sg_exit", &DMA_MAP_SG_ATTRS),
        entry("mv_dm_map_sg_enter", &DMA_MAP_SG_ATTRS),
        entry("mv_dm_unmap_sg", &DMA_UNMAP_SG_ATTRS),
    ],
    counts: &[],
    in_module: false,
    adds_to: None,
};

/// Drivers that map physical ranges themselves. The page marks come before
/// the inner hooks, so a nested call is never seen unmarked.
pub const DMA_DIRECT: Part = Part {
    name: "direct maps",
    hooks: &[
        exit("mv_dm_page_clear", &DMA_MAP_PAGE_ATTRS),
        exit("mv_dm_unpage_clear", &DMA_UNMAP_PAGE_ATTRS),
        entry("mv_dm_page_mark", &DMA_MAP_PAGE_ATTRS),
        entry("mv_dm_unpage_mark", &DMA_UNMAP_PAGE_ATTRS),
        exit("mv_dm_map_phys_exit", &DMA_MAP_PHYS),
        entry("mv_dm_map_phys_enter", &DMA_MAP_PHYS),
        entry("mv_dm_unmap_phys", &DMA_UNMAP_PHYS),
    ],
    counts: &["dma_map_phys", "dma_unmap_phys"],
    in_module: false,
    adds_to: None,
};

/// Drivers that choose the memory node of an allocation (since 7.5). There
/// `dma_alloc_attrs` calls the same function: the marks make it count once.
pub const DMA_NODE: Part = Part {
    name: "allocations on a chosen memory node",
    hooks: &[
        exit("mv_dm_alloc_clear", &DMA_ALLOC_ATTRS),
        entry("mv_dm_alloc_mark", &DMA_ALLOC_ATTRS),
        exit("mv_dm_alloc_node_exit", &DMA_ALLOC_ATTRS_NODE),
        entry("mv_dm_alloc_node_enter", &DMA_ALLOC_ATTRS_NODE),
    ],
    counts: &["dma_alloc_attrs_node"],
    in_module: false,
    adds_to: None,
};

/// DMA maps and allocations, exits before entries in each group.
pub static DMA: Source = Source {
    capability: CAP_DMA_PATHS,
    hooks: &[
        exit("mv_dm_map_page_exit", &DMA_MAP_PAGE_ATTRS),
        exit("mv_dm_alloc_exit", &DMA_ALLOC_ATTRS),
        entry("mv_dm_map_page_enter", &DMA_MAP_PAGE_ATTRS),
        entry("mv_dm_unmap_page", &DMA_UNMAP_PAGE_ATTRS),
        entry("mv_dm_alloc_enter", &DMA_ALLOC_ATTRS),
        entry("mv_dm_free", &DMA_FREE_ATTRS),
    ],
    parts: &[
        DMA_QUEUES,
        DMA_LISTS,
        DMA_DIRECT,
        DMA_NODE,
        DMA_NEW_QUEUES,
        DMA_MAPPED_BUFFERS,
        DMA_CLEAN_BUFFERS,
    ],
    layouts: &[],
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::live_types::frozen_sig_types;

    /// Each function has a signature, and each one names that function.
    #[test]
    fn every_signature_can_be_read() {
        for source in [&LIFECYCLE, &COPY, &LIFETIMES, &DMA] {
            for hook in source.all_hooks() {
                for target in hook.targets {
                    assert!(!target.signatures.is_empty(), "{}", target.name);
                    for text in target.signatures {
                        assert!(frozen_sig_types(text, target.name).has, "{text}");
                    }
                }
            }
        }
    }
}
