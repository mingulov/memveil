// SPDX-License-Identifier: GPL-3.0-or-later
//! Lifecycle-channel geometry: the embedded lifecycle-channel BPF object carries
//! exactly the `mv_map_result` (fexit `swiotlb_tbl_map_single`), `mv_map_outer`
//! (fexit `swiotlb_map`), `mv_map_enter` (fentry `swiotlb_map`),
//! `mv_unmap` (fentry `__swiotlb_tbl_unmap_single`), and `mv_release`
//! (fentry `swiotlb_release_slots`) programs plus exactly the six
//! lifecycle maps with the exact C geometries. Parse-only via `aya-obj`; it
//! never loads anything into the kernel.

use aya_obj::{Object, ProgramSection};

/// `BPF_MAP_TYPE_HASH` (`linux/bpf.h`).
const BPF_MAP_TYPE_HASH: u32 = 1;
/// `BPF_MAP_TYPE_ARRAY` (`linux/bpf.h`).
const BPF_MAP_TYPE_ARRAY: u32 = 2;
/// `BPF_MAP_TYPE_RINGBUF` (`linux/bpf.h`).
const BPF_MAP_TYPE_RINGBUF: u32 = 27;
/// `BPF_MAP_TYPE_LRU_HASH` (`linux/bpf.h`).
const BPF_MAP_TYPE_LRU_HASH: u32 = 9;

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
            "mv_map_again",
            "mv_map_enter",
            "mv_map_outer",
            "mv_map_result",
            "mv_release",
            "mv_unmap"
        ],
        "lifecycle object must carry exactly these programs"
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
        .get("mv_map_enter")
        .expect("object must contain the mv_map_enter program");
    assert!(
        matches!(enter.section, ProgramSection::FEntry { sleepable: false }),
        "mv_map_enter must live in an fentry section, got {:?}",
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
    let release = object
        .programs
        .get("mv_release")
        .expect("object must contain the mv_release program");
    assert!(
        matches!(release.section, ProgramSection::FEntry { sleepable: false }),
        "mv_release must live in an fentry section, got {:?}",
        release.section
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
            "mv_gate",
            "mv_gen_next",
            "mv_gen_table",
            "mv_lc_pending",
            "mv_lc_retired",
            "mv_lifecycle",
            "mv_map_claims",
            "mv_map_fb",
            "mv_premap",
            "mv_sample",
            "mv_unmapping"
        ],
        "lifecycle object must carry exactly the frozen maps"
    );
    let gate = object.maps.get("mv_gate").expect("start gate map");
    assert_eq!(gate.map_type(), BPF_MAP_TYPE_ARRAY, "mv_gate type");
    assert_eq!((gate.key_size(), gate.value_size()), (4, 8), "mv_gate");
    assert_eq!(gate.max_entries(), 1, "mv_gate entries");
    let sample = object.maps.get("mv_sample").expect("sample map");
    assert_eq!(sample.map_type(), BPF_MAP_TYPE_ARRAY, "mv_sample type");
    assert_eq!((sample.key_size(), sample.value_size()), (4, 8));
    assert_eq!(sample.max_entries(), 12, "mv_sample entries");
    for (name, value_size) in [("mv_premap", 16), ("mv_unmapping", 8)] {
        let map = object.maps.get(name).expect("shared identity map");
        assert_eq!(map.map_type(), 9, "{name}: LRU hash");
        assert_eq!(
            (map.key_size(), map.value_size()),
            (16, value_size),
            "{name}"
        );
        assert_eq!(map.max_entries(), 4096, "{name}");
    }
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
    let retired = object
        .maps
        .get("mv_lc_retired")
        .expect("object must contain the mv_lc_retired map");
    assert_eq!(retired.map_type(), BPF_MAP_TYPE_LRU_HASH);
    assert_eq!((retired.key_size(), retired.value_size()), (16, 8));
    assert_eq!(retired.max_entries(), 1024);
}
