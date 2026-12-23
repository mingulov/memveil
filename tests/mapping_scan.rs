// SPDX-License-Identifier: GPL-3.0-or-later
//! Mapping-inventory producer: read outcomes to inventory.

use memveil::analysis::exposure_mappings::{DaxStatus, Inventory, MappingFact};
use memveil::capture::mapping_scan::{
    CoverageCtx, IomemList, MappingInputs, MappingScan, SourceRead, build_coverage,
    build_unavailable_coverage, project_fact, project_facts, read_inputs, scan,
};
use memveil::platform::reader::open_evidence_reader;

fn mapping_fixture(name: &str) -> String {
    format!(
        "{}/tests/fixtures/mapping/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn inputs(iomem: SourceRead<IomemList>) -> MappingInputs {
    MappingInputs {
        iomem,
        pci_devices: SourceRead::Present(vec![
            "0000:00:00.0".to_string(),
            "0000:00:02.0".to_string(),
        ]),
        dax_devices: SourceRead::Absent,
    }
}

const IOMEM: &str = "00000000-00000000 : Reserved\n\
     00001000-00002000 : PCI Bus 0000:00\n\
     00003000-00003000 : System RAM\n\
     00000000-00000000 : 0000:00:02.0\n\
     00004000-00005000 : Persistent Memory PMEM0\n\
     not-a-range-line\n";

/// Readable, and no device in it.
const RAM_ONLY: &str = "00001000-00002000 : System RAM\n";

#[test]
fn scan_classifies_counts_and_refuses() {
    let shot = scan(&inputs(SourceRead::Present(IomemList::of(IOMEM))), "cap-1")
        .expect("clean scan parses");
    assert_eq!(shot.status, "partial");
    assert_eq!(shot.residual, "quarantined");
    // Six lines scanned; the garbage line refuses (loss);
    // RAM skips silently (out of scope, never guessed).
    assert_eq!(shot.visited, 8);
    assert_eq!(shot.returned, 3);
    assert_eq!(shot.refused, 1);
    assert!(!shot.bounded);
    assert_eq!(shot.counts, (2, 1, 2, 0));
    let kinds: Vec<&str> = shot
        .inventory
        .facts
        .iter()
        .map(|fact| fact.mapping_class.as_str())
        .collect();
    assert_eq!(kinds, vec!["mmio", "mmio", "dax"]);
    // Zero-size regions withhold their extent; sized ones
    // carry present.
    let configs: Vec<&str> = shot
        .inventory
        .facts
        .iter()
        .map(|fact| fact.configuration.as_str())
        .collect();
    assert_eq!(configs, vec!["present", "denied", "present"]);
    assert_eq!(shot.inventory.dax.presence, "absent");
    assert_eq!(shot.inventory.dax.support, "unknown");
}

#[test]
fn scan_denied_iomem_stays_partial() {
    let shot = scan(&inputs(SourceRead::Denied), "cap-1").expect("parses");
    assert_eq!(shot.status, "partial");
    assert_eq!(shot.residual, "access-denied");
    assert_eq!(shot.returned, 0);
    assert_eq!(shot.counts, (0, 0, 2, 0));
}

#[test]
fn no_label_is_a_count_only_when_the_addresses_were_readable() {
    let of = |text: &str| scan(&inputs(SourceRead::Present(IomemList::of(text))), "cap-1").unwrap();
    let shot = of(RAM_ONLY);
    assert_eq!((shot.status, shot.residual), ("available", "none"));
    assert!(shot.iomem_read);
    // Masked, or nothing at all: the counts stay out of the sample.
    for (text, why) in [
        ("00000000-00000000 : System RAM\n", "access-denied"),
        ("", "no-safe-source"),
    ] {
        let shot = of(text);
        assert_eq!((shot.status, shot.residual), ("partial", why));
        assert!(!shot.iomem_read);
    }
}

#[test]
fn scan_absent_expected_source_is_no_safe_source() {
    let missing = MappingInputs {
        iomem: SourceRead::Absent,
        pci_devices: SourceRead::Present(vec![]),
        dax_devices: SourceRead::Absent,
    };
    let shot = scan(&missing, "cap-1").expect("parses");
    assert_eq!(shot.status, "partial");
    assert_eq!(shot.residual, "no-safe-source");
    let no_pci = MappingInputs {
        iomem: SourceRead::Present(IomemList::of("00001000-00002000 : PCI Bus 0000:00\n")),
        pci_devices: SourceRead::Absent,
        dax_devices: SourceRead::Absent,
    };
    let shot = scan(&no_pci, "cap-1").expect("parses");
    assert_eq!(shot.status, "partial");
    assert_eq!(shot.residual, "no-safe-source");
}

#[test]
fn scan_failed_source_quarantines() {
    let shot = scan(&inputs(SourceRead::Failed), "cap-1").expect("parses");
    assert_eq!(shot.status, "partial");
    assert_eq!(shot.residual, "quarantined");
}

#[test]
fn scan_absent_dax_is_complete_negative() {
    // No registered DAX bus devices does not establish whether the kernel supports DAX.
    let shot = scan(
        &inputs(SourceRead::Present(IomemList::of(RAM_ONLY))),
        "cap-1",
    )
    .expect("parses");
    assert_eq!(shot.status, "available");
    assert_eq!(shot.residual, "none");
    assert_eq!(shot.inventory.dax.presence, "absent");
    assert_eq!(shot.inventory.dax.support, "unknown");
}

#[test]
fn scan_empty_dax_bus_does_not_infer_unsupported() {
    let empty = MappingInputs {
        iomem: SourceRead::Present(IomemList::of(RAM_ONLY)),
        pci_devices: SourceRead::Present(vec![]),
        dax_devices: SourceRead::Present(vec![]),
    };
    let shot = scan(&empty, "cap-1").expect("parses");
    assert_eq!(shot.inventory.dax.presence, "absent");
    assert_eq!(shot.inventory.dax.support, "unknown");
}

#[test]
fn scan_denied_dax_is_unknown() {
    let denied = MappingInputs {
        iomem: SourceRead::Present(IomemList::of(RAM_ONLY)),
        pci_devices: SourceRead::Present(vec![]),
        dax_devices: SourceRead::Denied,
    };
    let shot = scan(&denied, "cap-1").expect("parses");
    assert_eq!(shot.status, "partial");
    assert_eq!(shot.residual, "access-denied");
    assert_eq!(shot.inventory.dax.presence, "unknown");
    assert_eq!(shot.inventory.dax.support, "unknown");
}

#[test]
fn scan_present_dax_devices_count() {
    let present = MappingInputs {
        iomem: SourceRead::Present(IomemList::of(RAM_ONLY)),
        pci_devices: SourceRead::Present(vec![]),
        dax_devices: SourceRead::Present(vec!["dax0.0".to_string()]),
    };
    let shot = scan(&present, "cap-1").expect("parses");
    assert_eq!(shot.status, "available");
    assert_eq!(shot.counts, (0, 0, 0, 1));
    assert_eq!(shot.inventory.dax.presence, "present");
    assert_eq!(shot.inventory.dax.support, "supported");
}

#[test]
fn a_whole_dax_listing_is_partial_evidence_even_without_other_inventory_sources() {
    let ctx = CoverageCtx {
        profile_id: "synthetic-dax-bus".to_string(),
        cell: "ordinary-linux".to_string(),
        start_ns: 100,
        end_ns: 200,
        terminal_status: "partial".to_string(),
        terminal_loss: None,
    };
    for (dax, expected) in [
        (SourceRead::Present(vec![]), Some(0)),
        (
            SourceRead::Present(vec!["synthetic-dax-a".into(), "synthetic-dax-b".into()]),
            Some(2),
        ),
        (SourceRead::Absent, None),
        (SourceRead::Denied, None),
        (SourceRead::Failed, None),
        (SourceRead::Capped, None),
    ] {
        let inputs = MappingInputs {
            iomem: SourceRead::Denied,
            pci_devices: SourceRead::Absent,
            dax_devices: dax,
        };
        let shot = scan(&inputs, "synthetic-dax-bus").expect("scan");
        let (coverage, sample) = build_coverage(&shot, &ctx);
        assert_eq!(
            coverage.status,
            if expected.is_some() {
                "partial"
            } else {
                "unavailable"
            },
            "{inputs:?}"
        );
        assert_eq!(coverage.reason, "access-denied", "{inputs:?}");
        assert_eq!(
            sample.counts,
            expected
                .map(|n| vec![("dax-devices".into(), n)])
                .unwrap_or_default(),
            "{inputs:?}"
        );
        assert_eq!(
            sample.bounded,
            inputs.dax_devices == SourceRead::Capped,
            "{inputs:?}"
        );
        assert_eq!(coverage.quality[4].status, "partial");
        assert!(project_facts(&shot, 100, 200).expect("projects").is_empty());
        coverage.validate().expect("coverage validates");
        sample.validate().expect("sample validates");
    }
}

#[test]
fn project_fact_maps_inventory_to_evidence() {
    let shot = scan(&inputs(SourceRead::Present(IomemList::of(IOMEM))), "cap-1").expect("parses");
    assert_eq!(shot.sizes.len(), shot.inventory.facts.len());
    let fact = project_fact(&shot.inventory.facts[0], shot.sizes[0], 100, 200);
    fact.validate().expect("projected fact validates");
    assert_eq!(fact.evidence_id, "iomem-0001");
    assert_eq!(fact.source_id, "mapping-inventory-scan");
    assert_eq!(fact.kind, "mmio-entry");
    assert_eq!(fact.semantics, "inventory");
    assert_eq!(fact.peer_class, "device");
    assert_eq!(fact.native_result, Some(0));
    assert_eq!(fact.length_bytes, Some(0x1001));
    assert_eq!(fact.offset, 0);
    assert_eq!((fact.observed_start, fact.observed_end), (100, 200));
    let denied = project_fact(&shot.inventory.facts[1], shot.sizes[1], 100, 200);
    denied.validate().expect("denied fact validates");
    assert_eq!(denied.native_result, Some(-13));
    assert_eq!(denied.length_bytes, Some(0));
}

#[test]
fn scan_degenerate_span_reads_present() {
    // A real one-byte span (`X-X`) is not a redacted
    // extent: it keeps size 1 and reads present, while
    // the all-zero span withholds with denied.
    let text = "00003000-00003000 : PCI Bus 0000:00\n\
         00000000-00000000 : 0000:00:02.0\n";
    let shot = scan(&inputs(SourceRead::Present(IomemList::of(text))), "cap-1").expect("scans");
    assert_eq!(shot.sizes, vec![1, 0]);
    let configs: Vec<&str> = shot
        .inventory
        .facts
        .iter()
        .map(|fact| fact.configuration.as_str())
        .collect();
    assert_eq!(configs, vec!["present", "denied"]);
    let facts = project_facts(&shot, 100, 200).expect("projects");
    assert_eq!(facts[0].length_bytes, Some(1));
    assert_eq!(facts[0].native_result, Some(0));
    assert_eq!(facts[1].length_bytes, Some(0));
    assert_eq!(facts[1].native_result, Some(-13));
}

#[test]
fn read_inputs_full_fixture() {
    let reader = open_evidence_reader(&mapping_fixture("full")).expect("open");
    let inputs = read_inputs(&reader);
    assert!(matches!(inputs.iomem, SourceRead::Present(_)));
    match &inputs.pci_devices {
        SourceRead::Present(names) => assert_eq!(names.len(), 2),
        other => panic!("pci: {other:?}"),
    }
    match &inputs.dax_devices {
        SourceRead::Present(names) => assert_eq!(names, &vec!["dax0.0".to_string()]),
        other => panic!("dax: {other:?}"),
    }
    let shot = scan(&inputs, "cap-1").expect("scans");
    assert_eq!(shot.status, "available");
    assert_eq!(shot.counts, (2, 1, 2, 1));
}

#[test]
fn read_inputs_absent_and_denied() {
    let reader = open_evidence_reader(&mapping_fixture("no-dax")).expect("open");
    let inputs = read_inputs(&reader);
    assert_eq!(inputs.dax_devices, SourceRead::Absent);
    let reader = open_evidence_reader(&mapping_fixture("denied-iomem")).expect("open");
    let inputs = read_inputs(&reader);
    assert_eq!(inputs.iomem, SourceRead::Denied);
}

#[test]
fn build_coverage_pins_row_and_sample() {
    let reader = open_evidence_reader(&mapping_fixture("full")).expect("open");
    let inputs = read_inputs(&reader);
    let shot = scan(&inputs, "cap-1").expect("scans");
    let ctx = CoverageCtx {
        profile_id: "prof-1".to_string(),
        cell: "ordinary-linux".to_string(),
        start_ns: 100,
        end_ns: 200,
        terminal_status: "partial".to_string(),
        terminal_loss: None,
    };
    let (coverage, sample) = build_coverage(&shot, &ctx);
    coverage.validate().expect("coverage validates");
    sample.validate().expect("sample validates");
    assert_eq!(coverage.source_id, "mapping-inventory-scan");
    assert_eq!(coverage.subject_id, "guest-kernel-memory-management");
    assert_eq!(coverage.phase, "observed");
    assert_eq!(coverage.status, "available");
    assert_eq!(coverage.reason, "none");
    assert_eq!(
        (coverage.window_start_ns, coverage.window_end_ns),
        (100, 200)
    );
    assert_eq!(coverage.quality[0].status, "complete_for_scope");
    assert_eq!(coverage.quality[0].loss, Some(0));
    assert_eq!(coverage.quality[4].status, "partial");
    assert_eq!(sample.sample_id, "mapping-sweep-count");
    assert_eq!(sample.units, "count");
    assert_eq!(sample.visited, 7);
    assert_eq!(sample.returned, 3);
    assert!(!sample.bounded);
}

#[test]
fn extent_counts_separate_positive_redacted_and_unqualified_inventory() {
    let input = inputs(SourceRead::Present(IomemList::of(concat!(
        "00001000-00001000 : PCI synthetic\n",
        "00000000-00000000 : PCI synthetic\n",
        "00002000-00002010 : persistent memory\n",
        "00000000-00000000 : persistent memory\n",
        "00003000-00003000 : MMIO synthetic\n",
    ))));
    let mut shot = scan(&input, "cap-1").expect("bounded synthetic fixture");
    // Generic unsupported is not the scanner's zero-bounds redaction marker.
    shot.inventory.facts[4].configuration = "unsupported".to_string();
    let ctx = CoverageCtx {
        profile_id: "prof-1".into(),
        cell: "ordinary-linux".into(),
        start_ns: 100,
        end_ns: 200,
        terminal_status: "partial".into(),
        terminal_loss: None,
    };
    let (row, sample) = build_coverage(&shot, &ctx);
    assert_eq!(row.status, "available");
    assert_eq!(sample.returned, 5);
    for (name, value) in [
        ("mmio-extents-measured", 1),
        ("mmio-extents-redacted", 1),
        ("mmio-extents-unqualified", 1),
        ("dax-extents-measured", 1),
        ("dax-extents-redacted", 1),
        ("dax-extents-unqualified", 0),
    ] {
        assert!(
            sample.counts.contains(&(name.into(), value)),
            "wrong or missing {name}: {:?}",
            sample.counts
        );
    }
    let projected = project_facts(&shot, 100, 200).expect("ordinary facts project");
    assert_eq!(
        projected[0].length_bytes,
        Some(1),
        "known one-byte extent is not the redaction sentinel"
    );
    assert_eq!(
        projected[1].length_bytes,
        Some(0),
        "original fact encoding stays unchanged"
    );

    for source in [SourceRead::Denied, SourceRead::Absent, SourceRead::Failed] {
        let shot = scan(&inputs(source), "cap-1")
            .expect("unknown source should still report bus inventory");
        let (row, sample) = build_coverage(&shot, &ctx);
        assert_eq!(row.status, "partial");
        assert!(
            sample
                .counts
                .iter()
                .all(|(name, _)| !name.contains("-extents-")),
            "unread scan must not invent zero extent counts"
        );
    }
}

#[test]
fn scan_absent_dax_without_sysfs_stays_unknown() {
    // An absent DAX bus with an unreadable PCI tree is
    // indistinguishable from an unmounted sysfs: no
    // complete negative is claimed (presence unknown,
    // zero unmeasured), and the PCI arm names the gap.
    let blind = MappingInputs {
        iomem: SourceRead::Present(IomemList::of("00001000-00002000 : PCI Bus 0000:00\n")),
        pci_devices: SourceRead::Absent,
        dax_devices: SourceRead::Absent,
    };
    let shot = scan(&blind, "cap-1").expect("scans");
    assert_eq!(shot.status, "partial");
    assert_eq!(shot.residual, "no-safe-source");
    assert!(!shot.dax_known);
    assert_eq!(shot.inventory.dax.presence, "unknown");
    assert_eq!(shot.inventory.dax.support, "unknown");
    let ctx = CoverageCtx {
        profile_id: "prof-1".to_string(),
        cell: "ordinary-linux".to_string(),
        start_ns: 100,
        end_ns: 200,
        terminal_status: "partial".to_string(),
        terminal_loss: None,
    };
    let (coverage, sample) = build_coverage(&shot, &ctx);
    assert_eq!(coverage.reason, "no-safe-source");
    let names: Vec<&str> = sample
        .counts
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(
        names,
        vec![
            "dax-entries",
            "mmio-entries",
            "dax-extents-measured",
            "dax-extents-redacted",
            "dax-extents-unqualified",
            "mmio-extents-measured",
            "mmio-extents-redacted",
            "mmio-extents-unqualified"
        ]
    );
}

#[test]
fn scan_capped_listing_marks_bounded() {
    // Entries past the listing cap are held out, never
    // silently dropped: bounded marks it and the class
    // is omitted with a quarantined residual.
    let capped = MappingInputs {
        iomem: SourceRead::Present(IomemList::of(RAM_ONLY)),
        pci_devices: SourceRead::Capped,
        dax_devices: SourceRead::Absent,
    };
    let shot = scan(&capped, "cap-1").expect("scans");
    assert!(shot.bounded);
    assert_eq!(shot.status, "partial");
    assert_eq!(shot.residual, "quarantined");
    assert!(!shot.pci_read);
    // The drain examines cap+1 names before refusing;
    // visited counts them like refused iomem lines. One iomem line more.
    assert_eq!(shot.visited, 4098);
    // Sysfs unproven (PCI unreadable), so the absent
    // DAX bus stays unknown too.
    assert!(!shot.dax_known);
    let ctx = CoverageCtx {
        profile_id: "prof-1".to_string(),
        cell: "ordinary-linux".to_string(),
        start_ns: 100,
        end_ns: 200,
        terminal_status: "partial".to_string(),
        terminal_loss: None,
    };
    let (_, sample) = build_coverage(&shot, &ctx);
    assert!(sample.bounded);
    let names: Vec<&str> = sample
        .counts
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(
        names,
        vec![
            "dax-entries",
            "mmio-entries",
            "dax-extents-measured",
            "dax-extents-redacted",
            "dax-extents-unqualified",
            "mmio-extents-measured",
            "mmio-extents-redacted",
            "mmio-extents-unqualified"
        ]
    );
}

#[test]
fn scan_capped_dax_listing_marks_bounded() {
    // The DAX arm mirrors PCI: over-cap listings hold
    // out with bounded set and presence unknown.
    let capped = MappingInputs {
        iomem: SourceRead::Present(IomemList::of(RAM_ONLY)),
        pci_devices: SourceRead::Present(vec![]),
        dax_devices: SourceRead::Capped,
    };
    let shot = scan(&capped, "cap-1").expect("scans");
    assert!(shot.bounded);
    assert_eq!(shot.status, "partial");
    assert_eq!(shot.residual, "quarantined");
    assert_eq!(shot.visited, 4098);
    assert!(!shot.dax_known);
    assert_eq!(shot.inventory.dax.presence, "unknown");
    assert_eq!(shot.inventory.dax.support, "unknown");
}

#[test]
fn build_coverage_omits_unread_classes() {
    // Denied iomem leaves mmio/dax entry counts
    // unknown: the sample omits them (never zeroed)
    // while the measured PCI count and the absent-DAX
    // complete negative stay.
    let denied = MappingInputs {
        iomem: SourceRead::Denied,
        pci_devices: SourceRead::Present(vec!["0000:00:00.0".to_string()]),
        dax_devices: SourceRead::Absent,
    };
    let shot = scan(&denied, "cap-1").expect("scans");
    assert_eq!(shot.status, "partial");
    assert_eq!(shot.residual, "access-denied");
    let ctx = CoverageCtx {
        profile_id: "prof-1".to_string(),
        cell: "ordinary-linux".to_string(),
        start_ns: 100,
        end_ns: 200,
        terminal_status: "partial".to_string(),
        terminal_loss: None,
    };
    let (coverage, sample) = build_coverage(&shot, &ctx);
    coverage.validate().expect("coverage validates");
    sample.validate().expect("sample validates");
    assert_eq!(coverage.status, "partial");
    assert_eq!(coverage.reason, "access-denied");
    let names: Vec<&str> = sample
        .counts
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(names, vec!["dax-devices", "pci-devices"]);
    assert_eq!(sample.visited, 1);
    assert_eq!(sample.returned, 0);
}

#[test]
fn scan_refuses_hostile_capture_id() {
    // The snapshot envelope carries the capture id
    // through the reader's token grammar: a hostile id
    // fails the scan closed instead of polluting facts.
    let result = scan(
        &inputs(SourceRead::Present(IomemList::of(RAM_ONLY))),
        "CAPS OR SPACES",
    );
    assert!(result.is_err());
}

#[test]
fn project_facts_keys_sizes_by_ordinal() {
    // The full fixture scans three entries; the middle
    // one is a redacted extent (size zero, native
    // denied) while its neighbors carry sizes.
    let reader = open_evidence_reader(&mapping_fixture("full")).expect("open");
    let inputs = read_inputs(&reader);
    let shot = scan(&inputs, "cap-1").expect("scans");
    let facts = project_facts(&shot, 100, 200).expect("projects");
    assert_eq!(facts.len(), 3);
    assert_eq!(facts[0].evidence_id, "iomem-0001");
    assert_eq!(facts[0].length_bytes, Some(0x1001));
    assert_eq!(facts[0].native_result, Some(0));
    assert_eq!(facts[1].evidence_id, "iomem-0002");
    assert_eq!(facts[1].length_bytes, Some(0));
    assert_eq!(facts[1].native_result, Some(-13));
    assert_eq!(facts[2].evidence_id, "iomem-0003");
    assert_eq!(facts[2].length_bytes, Some(0x1001));
    for fact in &facts {
        fact.validate().expect("fact validates");
        assert_eq!((fact.observed_start, fact.observed_end), (100, 200));
    }
}

fn ordinal_scan(ids: &[&str], sizes: Vec<u64>) -> MappingScan {
    let facts = ids
        .iter()
        .map(|id| MappingFact {
            evidence_id: format!("cap-1:{id}"),
            mapping_class: "mmio".to_string(),
            peer_class: "device".to_string(),
            trust_boundary: "guest-physical".to_string(),
            configuration: "present".to_string(),
        })
        .collect();
    MappingScan {
        visited: ids.len() as u64,
        returned: ids.len() as u64,
        refused: 0,
        bounded: false,
        status: "available",
        residual: "none",
        counts: (ids.len() as u64, 0, 0, 0),
        iomem_read: true,
        pci_read: true,
        dax_known: true,
        inventory: Inventory {
            capture_id: "cap-1".to_string(),
            source_id: "mapping-inventory-scan".to_string(),
            facts,
            dax: DaxStatus {
                presence: "absent".to_string(),
                support: "unsupported".to_string(),
                access_claim: None,
            },
            refused_entries: 0,
        },
        sizes,
    }
}

#[test]
fn project_facts_survives_interleaved_refusal() {
    // The reader dropped iomem-0002: positions no
    // longer align, but ordinals still key each fact
    // to its own extent.
    let shot = ordinal_scan(&["iomem-0001", "iomem-0003"], vec![0x1000, 0x2000, 0x3000]);
    let facts = project_facts(&shot, 100, 200).expect("projects");
    assert_eq!(facts.len(), 2);
    assert_eq!(facts[0].length_bytes, Some(0x1000));
    assert_eq!(facts[1].length_bytes, Some(0x3000));
}

#[test]
fn project_facts_rejects_broken_ids() {
    // Any break in the ordinal keying fails the whole
    // projection closed: no fact ships with a guessed
    // or neighbor extent.
    for ids in [
        vec!["iomem-0001", "bogus"],
        vec!["iomem-0001", "iomem-0000"],
        vec!["iomem-0001", "iomem-0009"],
        vec!["naked-id"],
    ] {
        let shot = ordinal_scan(&ids, vec![0x1000, 0x2000]);
        assert!(project_facts(&shot, 100, 200).is_err(), "{ids:?}");
    }
}

#[test]
fn build_unavailable_coverage_omits_unknown_counts() {
    // A failed scan claims no classes: counts stay
    // empty (never zeroed), detail grades partial with
    // unmeasured loss, and the terminal still copies
    // the session terminal.
    let ctx = CoverageCtx {
        profile_id: "prof-1".to_string(),
        cell: "ordinary-linux".to_string(),
        start_ns: 100,
        end_ns: 200,
        terminal_status: "partial".to_string(),
        terminal_loss: Some(2),
    };
    let (coverage, sample) = build_unavailable_coverage("quarantined", &ctx);
    coverage.validate().expect("coverage validates");
    sample.validate().expect("sample validates");
    assert_eq!(coverage.source_id, "mapping-inventory-scan");
    assert_eq!(coverage.status, "unavailable");
    assert_eq!(coverage.reason, "quarantined");
    assert_eq!(
        (coverage.window_start_ns, coverage.window_end_ns),
        (100, 200)
    );
    assert_eq!(coverage.quality[0].status, "partial");
    assert_eq!(coverage.quality[0].loss, None);
    assert_eq!(coverage.quality[1].status, "partial");
    assert_eq!(coverage.quality[1].loss, None);
    assert_eq!(coverage.quality[4].status, "partial");
    assert_eq!(coverage.quality[4].loss, Some(2));
    assert_eq!(sample.sample_id, "mapping-sweep-count");
    assert!(sample.counts.is_empty());
    assert_eq!(sample.visited, 4);
    assert_eq!(sample.returned, 0);
    assert!(!sample.bounded);
}
