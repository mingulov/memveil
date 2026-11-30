// SPDX-License-Identifier: GPL-3.0-or-later
//! Lifecycle-channel geometry: the embedded lifecycle-channel BPF object carries
//! exactly the `mv_map_result` (fexit `swiotlb_tbl_map_single`), `mv_map_outer`
//! (fexit `swiotlb_map`), `mv_map_outer_enter` (fentry `swiotlb_map`),
//! and `mv_unmap`
//! (fentry `__swiotlb_tbl_unmap_single`) programs plus exactly the six
//! lifecycle maps with the exact C geometries. Parse-only via `aya-obj`; it
//! never loads anything into the kernel.

use aya_obj::{Object, ProgramSection};

/// `BPF_MAP_TYPE_HASH` (`linux/bpf.h`).
const BPF_MAP_TYPE_HASH: u32 = 1;
/// `BPF_MAP_TYPE_ARRAY` (`linux/bpf.h`).
const BPF_MAP_TYPE_ARRAY: u32 = 2;
/// `BPF_MAP_TYPE_RINGBUF` (`linux/bpf.h`).
const BPF_MAP_TYPE_RINGBUF: u32 = 27;

/// Lifecycle ring capacity in bytes (32 MiB, the C `MV_RING_BYTES`).
const MV_RING_BYTES: u32 = 33_554_432;

fn parse_object() -> Object {
    let path = env!("DEP_MEMVEIL_EBPF_LIFECYCLE_PATH");
    let bytes = std::fs::read(path).unwrap_or_else(|error| panic!("read ELF at {path:?}: {error}"));
    Object::parse(&bytes).unwrap_or_else(|error| panic!("aya-obj must parse {path:?}: {error}"))
}

#[test]
fn lifecycle_programs_present_with_tracing_sections() {
    let object = parse_object();
    let mut programs: Vec<&str> = object.programs.keys().map(String::as_str).collect();
    programs.sort_unstable();
    assert_eq!(
        programs,
        [
            "mv_map_outer",
            "mv_map_outer_enter",
            "mv_map_result",
            "mv_unmap"
        ],
        "lifecycle object must carry exactly the 4 ported programs"
    );
    let map_result = object
        .programs
        .get("mv_map_result")
        .expect("object must contain the mv_map_result program");
    assert!(
        matches!(
            map_result.section,
            ProgramSection::FExit { sleepable: false }
        ),
        "mv_map_result must live in an fexit section, got {:?}",
        map_result.section
    );
    let enter = object
        .programs
        .get("mv_map_outer_enter")
        .expect("object must contain the mv_map_outer_enter program");
    assert!(
        matches!(enter.section, ProgramSection::FEntry { sleepable: false }),
        "mv_map_outer_enter must live in an fentry section, got {:?}",
        enter.section
    );
    let outer = object
        .programs
        .get("mv_map_outer")
        .expect("object must contain the mv_map_outer program");
    assert!(
        matches!(outer.section, ProgramSection::FExit { sleepable: false }),
        "mv_map_outer must live in an fexit section, got {:?}",
        outer.section
    );
    let unmap = object
        .programs
        .get("mv_unmap")
        .expect("object must contain the mv_unmap program");
    assert!(
        matches!(unmap.section, ProgramSection::FEntry { sleepable: false }),
        "mv_unmap must live in an fentry section, got {:?}",
        unmap.section
    );
}

#[test]
fn lifecycle_map_geometries_match_c() {
    let object = parse_object();
    let mut names: Vec<&str> = object.maps.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "mv_counts",
            "mv_gen_next",
            "mv_gen_table",
            "mv_lc_pending",
            "mv_lc_unmap_seen",
            "mv_lifecycle"
        ],
        "lifecycle object must carry exactly the 6 C maps"
    );
    let counts = object
        .maps
        .get("mv_counts")
        .expect("object must contain the mv_counts map");
    assert_eq!(counts.map_type(), BPF_MAP_TYPE_ARRAY);
    assert_eq!((counts.key_size(), counts.value_size()), (4, 8));
    assert_eq!(counts.max_entries(), 6);
    let ring = object
        .maps
        .get("mv_lifecycle")
        .expect("object must contain the mv_lifecycle map");
    assert_eq!(ring.map_type(), BPF_MAP_TYPE_RINGBUF);
    assert_eq!(ring.max_entries(), MV_RING_BYTES);
    let table = object
        .maps
        .get("mv_gen_table")
        .expect("object must contain the mv_gen_table map");
    assert_eq!(table.map_type(), BPF_MAP_TYPE_HASH);
    assert_eq!((table.key_size(), table.value_size()), (16, 8));
    assert_eq!(table.max_entries(), 32768);
    let next = object
        .maps
        .get("mv_gen_next")
        .expect("object must contain the mv_gen_next map");
    assert_eq!(next.map_type(), BPF_MAP_TYPE_ARRAY);
    assert_eq!((next.key_size(), next.value_size()), (4, 8));
    assert_eq!(next.max_entries(), 1);
    let pending = object
        .maps
        .get("mv_lc_pending")
        .expect("object must contain the mv_lc_pending map");
    assert_eq!(pending.map_type(), BPF_MAP_TYPE_HASH);
    assert_eq!((pending.key_size(), pending.value_size()), (32, 32));
    assert_eq!(pending.max_entries(), 1024);
    let seen = object
        .maps
        .get("mv_lc_unmap_seen")
        .expect("object must contain the mv_lc_unmap_seen map");
    assert_eq!(seen.map_type(), BPF_MAP_TYPE_HASH);
    assert_eq!((seen.key_size(), seen.value_size()), (16, 8));
    assert_eq!(seen.max_entries(), 1024);
}
