// SPDX-License-Identifier: GPL-3.0-or-later
//! The kernel hooks of every source, in one table.
//!
//! For each source: the programs of its object, the function or tracepoint
//! where each one attaches, and the signatures it can read. The loaders take
//! their targets from here.

use crate::bpf::attach::{AttachKind, AttachSpec};

/// One kernel function, or one tracepoint as `system:event`.
#[derive(Debug)]
pub struct Target {
    pub name: &'static str,
    /// The signatures that the probe can read; none for a tracepoint.
    pub signatures: &'static [&'static str],
}

/// One program and the place where it attaches.
#[derive(Debug)]
pub struct Hook {
    pub program: &'static str,
    pub kind: AttachKind,
    pub target: &'static Target,
}

/// The hooks of one source, in attach order.
#[derive(Debug)]
pub struct Source {
    pub hooks: &'static [Hook],
    /// Attached together or not at all; the source records without them too.
    pub optional: &'static [Hook],
}

impl Hook {
    /// The attach site for the loader.
    pub fn spec(&self) -> AttachSpec {
        let (a, b) = self
            .target
            .name
            .split_once(':')
            .unwrap_or((self.target.name, ""));
        AttachSpec::new(self.program, self.kind, a, b)
    }
}

/// The attach sites of a list of hooks, in order.
pub fn specs(hooks: &[Hook]) -> Vec<AttachSpec> {
    hooks.iter().map(Hook::spec).collect()
}

/// DMA entry points that no hook of the source records. The first three are
/// recorded where the optional hooks run: `dma_map_resource` ends in
/// `dma_map_phys`.
pub const DMA_UNRECORDED: [(&str, bool); 7] = [
    ("dma_map_phys", true),
    ("dma_unmap_phys", true),
    ("dma_map_resource", true),
    ("dma_map_sgtable", false),
    ("dma_iova_link", false),
    ("dma_alloc_pages", false),
    ("dma_alloc_noncontiguous", false),
];

const BOUNCED: Target = Target {
    name: "swiotlb:swiotlb_bounced",
    signatures: &[],
};
const SWIOTLB_TBL_MAP_SINGLE: Target = Target {
    name: "swiotlb_tbl_map_single",
    signatures: &[
        "phys_addr_t swiotlb_tbl_map_single(struct device *dev, phys_addr_t orig_addr, size_t mapping_size, unsigned int alloc_align_mask, enum dma_data_direction dir, unsigned long attrs)",
        "phys_addr_t swiotlb_tbl_map_single(struct device *dev, phys_addr_t orig_addr, size_t mapping_size, unsigned int alloc_align_mask, enum dma_data_direction dir, unsigned long *attrs)",
    ],
};
const SWIOTLB_MAP: Target = Target {
    name: "swiotlb_map",
    signatures: &[
        "dma_addr_t swiotlb_map(struct device *dev, phys_addr_t paddr, size_t size, enum dma_data_direction dir, unsigned long attrs)",
    ],
};
const SWIOTLB_TBL_UNMAP_SINGLE: Target = Target {
    name: "__swiotlb_tbl_unmap_single",
    signatures: &[
        "void __swiotlb_tbl_unmap_single(struct device *dev, phys_addr_t tlb_addr, size_t mapping_size, enum dma_data_direction dir, unsigned long attrs, struct io_tlb_pool *pool)",
    ],
};
const SWIOTLB_RELEASE_SLOTS: Target = Target {
    name: "swiotlb_release_slots",
    signatures: &[
        "void swiotlb_release_slots(struct device *dev, phys_addr_t tlb_addr, struct io_tlb_pool *pool)",
    ],
};
const SWIOTLB_BOUNCE: Target = Target {
    name: "swiotlb_bounce",
    signatures: &[
        "void swiotlb_bounce(struct device *dev, phys_addr_t tlb_addr, size_t size, enum dma_data_direction dir, struct io_tlb_pool *mem)",
    ],
};
const SWIOTLB_SYNC_SINGLE_FOR_DEVICE: Target = Target {
    name: "__swiotlb_sync_single_for_device",
    signatures: &[
        "void __swiotlb_sync_single_for_device(struct device *dev, phys_addr_t tlb_addr, size_t size, enum dma_data_direction dir, struct io_tlb_pool *pool)",
    ],
};
const SWIOTLB_SYNC_SINGLE_FOR_CPU: Target = Target {
    name: "__swiotlb_sync_single_for_cpu",
    signatures: &[
        "void __swiotlb_sync_single_for_cpu(struct device *dev, phys_addr_t tlb_addr, size_t size, enum dma_data_direction dir, struct io_tlb_pool *pool)",
    ],
};
const SET_MEMORY_DECRYPTED: Target = Target {
    name: "set_memory_decrypted",
    signatures: &["int set_memory_decrypted(unsigned long addr, int numpages)"],
};
const SET_MEMORY_ENCRYPTED: Target = Target {
    name: "set_memory_encrypted",
    signatures: &["int set_memory_encrypted(unsigned long addr, int numpages)"],
};
const VRING_CREATE_VIRTQUEUE: Target = Target {
    name: "vring_create_virtqueue",
    signatures: &[
        "struct virtqueue *vring_create_virtqueue(unsigned int index, unsigned int num, unsigned int vring_align, struct virtio_device *vdev, bool weak_barriers, bool may_reduce_num, bool context, fn(...) * notify, fn(...) * callback, char *name)",
    ],
};
const DMA_MAP_PAGE_ATTRS: Target = Target {
    name: "dma_map_page_attrs",
    signatures: &[
        "dma_addr_t dma_map_page_attrs(struct device *dev, struct page *page, size_t offset, size_t size, enum dma_data_direction dir, unsigned long attrs)",
    ],
};
const DMA_MAP_SG_ATTRS: Target = Target {
    name: "dma_map_sg_attrs",
    signatures: &[
        "unsigned int dma_map_sg_attrs(struct device *dev, struct scatterlist *sg, int nents, enum dma_data_direction dir, unsigned long attrs)",
    ],
};
const DMA_ALLOC_ATTRS: Target = Target {
    name: "dma_alloc_attrs",
    signatures: &[
        "void *dma_alloc_attrs(struct device *dev, size_t size, dma_addr_t *dma_handle, gfp_t flag, unsigned long attrs)",
    ],
};
const VIRTQUEUE_GET_BUF: Target = Target {
    name: "virtqueue_get_buf",
    signatures: &["void *virtqueue_get_buf(struct virtqueue *_vq, unsigned int *len)"],
};
const VRING_DEL_VIRTQUEUE: Target = Target {
    name: "vring_del_virtqueue",
    signatures: &["void vring_del_virtqueue(struct virtqueue *_vq)"],
};
const VIRTQUEUE_ADD_SGS: Target = Target {
    name: "virtqueue_add_sgs",
    signatures: &[
        "int virtqueue_add_sgs(struct virtqueue *_vq, struct scatterlist * *sgs, unsigned int out_sgs, unsigned int in_sgs, void *data, gfp_t gfp)",
    ],
};
const VIRTQUEUE_KICK: Target = Target {
    name: "virtqueue_kick",
    signatures: &["bool virtqueue_kick(struct virtqueue *vq)"],
};
const VIRTQUEUE_NOTIFY: Target = Target {
    name: "virtqueue_notify",
    signatures: &["bool virtqueue_notify(struct virtqueue *_vq)"],
};
const DMA_UNMAP_PAGE_ATTRS: Target = Target {
    name: "dma_unmap_page_attrs",
    signatures: &[
        "void dma_unmap_page_attrs(struct device *dev, dma_addr_t addr, size_t size, enum dma_data_direction dir, unsigned long attrs)",
    ],
};
const DMA_UNMAP_SG_ATTRS: Target = Target {
    name: "dma_unmap_sg_attrs",
    signatures: &[
        "void dma_unmap_sg_attrs(struct device *dev, struct scatterlist *sg, int nents, enum dma_data_direction dir, unsigned long attrs)",
    ],
};
const DMA_FREE_ATTRS: Target = Target {
    name: "dma_free_attrs",
    signatures: &[
        "void dma_free_attrs(struct device *dev, size_t size, void *cpu_addr, dma_addr_t dma_handle, unsigned long attrs)",
    ],
};
const DMA_MAP_PHYS: Target = Target {
    name: "dma_map_phys",
    signatures: &[
        "dma_addr_t dma_map_phys(struct device *dev, phys_addr_t phys, size_t size, enum dma_data_direction dir, unsigned long attrs)",
    ],
};
const DMA_UNMAP_PHYS: Target = Target {
    name: "dma_unmap_phys",
    signatures: &[
        "void dma_unmap_phys(struct device *dev, dma_addr_t addr, size_t size, enum dma_data_direction dir, unsigned long attrs)",
    ],
};

const fn entry(program: &'static str, target: &'static Target) -> Hook {
    Hook {
        program,
        kind: AttachKind::FEntry,
        target,
    }
}

const fn exit(program: &'static str, target: &'static Target) -> Hook {
    Hook {
        program,
        kind: AttachKind::FExit,
        target,
    }
}

/// Bounce attempts.
pub static ATTEMPT: Source = Source {
    hooks: &[Hook {
        program: "mv_swiotlb_attempt",
        kind: AttachKind::Tracepoint,
        target: &BOUNCED,
    }],
    optional: &[],
};

/// Bounce mappings from map to unmap.
pub static LIFECYCLE: Source = Source {
    hooks: &[
        exit("mv_map_result", &SWIOTLB_TBL_MAP_SINGLE),
        entry("mv_map_enter", &SWIOTLB_MAP),
        exit("mv_map_outer", &SWIOTLB_MAP),
        entry("mv_unmap", &SWIOTLB_TBL_UNMAP_SINGLE),
        entry("mv_release", &SWIOTLB_RELEASE_SLOTS),
    ],
    optional: &[],
};

/// Executed copies. Both sync directions run through `swiotlb_bounce`, so
/// its pair attaches first and the armed slot gates recovery.
pub static COPY: Source = Source {
    hooks: &[
        entry("mv_bounce", &SWIOTLB_BOUNCE),
        exit("mv_bounce_exit", &SWIOTLB_BOUNCE),
        entry("mv_sync_device", &SWIOTLB_SYNC_SINGLE_FOR_DEVICE),
        entry("mv_sync_cpu", &SWIOTLB_SYNC_SINGLE_FOR_CPU),
    ],
    optional: &[],
};

/// Conversions of memory. Exits come before entries, so no entry can strand
/// an operation its exit never sees. The optional program names the caller.
pub static LIFETIMES: Source = Source {
    hooks: &[
        exit("mv_lt_dec_exit", &SET_MEMORY_DECRYPTED),
        exit("mv_lt_enc_exit", &SET_MEMORY_ENCRYPTED),
        entry("mv_lt_dec_enter", &SET_MEMORY_DECRYPTED),
        entry("mv_lt_enc_enter", &SET_MEMORY_ENCRYPTED),
    ],
    optional: &[entry("mv_lt_dec_name", &SET_MEMORY_DECRYPTED)],
};

/// DMA maps and virtio queues, exits before entries. The optional hooks are
/// for kernels whose drivers map physical ranges directly; the page marks come
/// before the inner hooks, so a nested call is never seen unmarked.
pub static DMA: Source = Source {
    hooks: &[
        exit("mv_dm_create_exit", &VRING_CREATE_VIRTQUEUE),
        exit("mv_dm_map_page_exit", &DMA_MAP_PAGE_ATTRS),
        exit("mv_dm_map_sg_exit", &DMA_MAP_SG_ATTRS),
        exit("mv_dm_alloc_exit", &DMA_ALLOC_ATTRS),
        exit("mv_dm_get_buf", &VIRTQUEUE_GET_BUF),
        entry("mv_dm_create_enter", &VRING_CREATE_VIRTQUEUE),
        entry("mv_dm_del", &VRING_DEL_VIRTQUEUE),
        entry("mv_dm_add", &VIRTQUEUE_ADD_SGS),
        entry("mv_dm_kick", &VIRTQUEUE_KICK),
        entry("mv_dm_notify", &VIRTQUEUE_NOTIFY),
        entry("mv_dm_map_page_enter", &DMA_MAP_PAGE_ATTRS),
        entry("mv_dm_unmap_page", &DMA_UNMAP_PAGE_ATTRS),
        entry("mv_dm_map_sg_enter", &DMA_MAP_SG_ATTRS),
        entry("mv_dm_unmap_sg", &DMA_UNMAP_SG_ATTRS),
        entry("mv_dm_alloc_enter", &DMA_ALLOC_ATTRS),
        entry("mv_dm_free", &DMA_FREE_ATTRS),
    ],
    optional: &[
        exit("mv_dm_page_clear", &DMA_MAP_PAGE_ATTRS),
        exit("mv_dm_unpage_clear", &DMA_UNMAP_PAGE_ATTRS),
        entry("mv_dm_page_mark", &DMA_MAP_PAGE_ATTRS),
        entry("mv_dm_unpage_mark", &DMA_UNMAP_PAGE_ATTRS),
        exit("mv_dm_map_phys_exit", &DMA_MAP_PHYS),
        entry("mv_dm_map_phys_enter", &DMA_MAP_PHYS),
        entry("mv_dm_unmap_phys", &DMA_UNMAP_PHYS),
    ],
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::exposure::{
        CAP_COPY_ACTUAL, CAP_DMA_PATHS, CAP_MAPPING_LIFECYCLE, CAP_OBJECT_LIFETIMES,
    };
    use crate::platform::profiles::{Profile, frozen_sig_types, parse_profile_bytes};

    fn shipped(name: &str) -> Profile {
        let path = crate::platform::test_support::repo_root()
            .join("profiles")
            .join(name);
        parse_profile_bytes(&std::fs::read(path).expect("read")).expect("parse")
    }

    /// Each function has a signature, and each one names that function.
    #[test]
    fn every_signature_can_be_read() {
        for source in [&LIFECYCLE, &COPY, &LIFETIMES, &DMA] {
            for hook in source.hooks.iter().chain(source.optional) {
                let target = hook.target;
                assert!(!target.signatures.is_empty(), "{}", target.name);
                for text in target.signatures {
                    assert!(frozen_sig_types(text, target.name).has, "{text}");
                }
            }
        }
    }

    /// Every document must say what the table says about each source.
    #[test]
    fn the_table_equals_the_documents() {
        for (doc, sources) in [
            (
                "linux-x86_64-6plus-reference.json",
                &[
                    (CAP_MAPPING_LIFECYCLE, &LIFECYCLE),
                    (CAP_COPY_ACTUAL, &COPY),
                ][..],
            ),
            (
                "linux-7.0.14-x86-lifetimes-snp.json",
                &[
                    (CAP_MAPPING_LIFECYCLE, &LIFECYCLE),
                    (CAP_COPY_ACTUAL, &COPY),
                    (CAP_OBJECT_LIFETIMES, &LIFETIMES),
                ][..],
            ),
            (
                "linux-7.0.14-x86-dma-ordinary.json",
                &[
                    (CAP_MAPPING_LIFECYCLE, &LIFECYCLE),
                    (CAP_COPY_ACTUAL, &COPY),
                    (CAP_DMA_PATHS, &DMA),
                ][..],
            ),
        ] {
            let doc = shipped(doc);
            for (capability, source) in sources {
                let mut told: Vec<_> = doc
                    .caps
                    .iter()
                    .find(|cap| cap.id == *capability)
                    .expect("declared")
                    .hooks
                    .iter()
                    .map(|name| {
                        let hook = doc
                            .hooks
                            .iter()
                            .find(|hook| hook.name == *name)
                            .expect("hook");
                        let mut signatures = vec![hook.signature.as_str()];
                        signatures.extend(hook.signature_alt.iter().map(String::as_str));
                        (hook.attach.clone(), hook.function.clone(), signatures)
                    })
                    .collect();
                let mut have: Vec<_> = source
                    .hooks
                    .iter()
                    // The documents left this one out.
                    .filter(|hook| hook.program != "mv_bounce_exit")
                    .map(|hook| {
                        let attach = match hook.kind {
                            AttachKind::FExit => "fexit",
                            _ => "fentry",
                        };
                        (
                            attach.to_string(),
                            hook.target.name.to_string(),
                            hook.target.signatures.to_vec(),
                        )
                    })
                    .collect();
                told.sort();
                have.sort();
                assert_eq!(have, told, "{} {capability}", doc.profile_id);
            }
        }
    }
}
