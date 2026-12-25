// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::analysis::shared_total::SharedTotal;
use crate::model::exposure::{BaselineSample, CoverageSource};
use crate::model::fingerprint::ARMED;
use crate::model::session::EvidenceItem;
use crate::model::sharing::{COMPARED, COMPLETE, INCOMPLETE_REASONS, SharedRange, Sharer, Sharing};
use PartChange::{Changed, Same, Unknown};

type Edit = fn(&mut Session);

fn row(source: &str, from: u64, to: u64) -> CoverageSource {
    let mut row = CoverageSource {
        source_id: source.into(),
        platform_cell: "sev-snp".into(),
        status: "available".into(),
        reason: "none".into(),
        window_start_ns: from,
        window_end_ns: to,
        ..CoverageSource::example()
    };
    for channel in &mut row.quality {
        channel.status = "complete_for_scope".into();
        channel.loss = None;
    }
    row
}

/// 1000 mapped pages: 70 in the pool of 64+6, 5 of DMA pools and 5 others.
fn close() -> BaselineSample {
    BaselineSample {
        sample_id: "direct-map-close".into(),
        source_id: "census.direct-map".into(),
        start_ns: 90,
        end_ns: 98,
        counts: [
            ("direct-1g-leaves", 0),
            ("direct-2m-leaves", 0),
            ("direct-4k-slots", 1000),
            ("direct-enc-marked-slots", 920),
            ("direct-unmapped-slots", 0),
            ("dma-pool-slots", 5),
            ("image-shared-slots", 2),
            ("pool-slots", 70),
            ("shared-pool-slots", 70),
        ]
        .map(|(key, n)| (key.to_string(), n))
        .to_vec(),
        units: "count".into(),
        visited: 1000,
        returned: 1000,
        bounded: false,
        quality: row("census.direct-map", 90, 98).quality,
    }
}

fn set(s: &mut Session, key: &str, n: u64) {
    let counts = &mut s.exposure.samples[0].counts;
    counts.iter_mut().find(|(k, _)| k == key).unwrap().1 = n;
}

fn sharer(function: &str, module: Option<&str>) -> Sharer {
    Sharer {
        function: function.into(),
        module: module.map(str::to_string),
        module_loaded_at_end: module.map(|_| true),
        reason: NAMED.into(),
    }
}

/// Shared by each caller: pages, and how many came back.
fn sharing(calls: &[(u64, u64, Sharer)]) -> Sharing {
    let ranges: Vec<_> = calls
        .iter()
        .enumerate()
        .map(|(i, (pages, returned, sharer))| SharedRange {
            range_id: format!("r-{}", i + 1),
            pages: *pages,
            returned_pages: *returned,
            failed_pages: 0,
            opened: (20, 21),
            last_return: (*returned > 0).then_some((30, 31)),
            sharer: sharer.clone(),
        })
        .collect();
    let out = Sharing {
        complete: true,
        reason: COMPLETE.into(),
        shared_pages: calls.iter().map(|c| c.0).sum(),
        returned_pages: calls.iter().map(|c| c.1).sum(),
        returned_unseen_pages: 0,
        failed_unseen_pages: 0,
        returned_before: Vec::new(),
        ranges,
        crosscheck: "agrees".into(),
        crosscheck_reason: COMPARED.into(),
        crosscheck_pages: Some(0),
    };
    out.validate().expect("coherent");
    out
}

/// A live SEV-SNP recording: its terminal state is never complete.
pub(crate) fn guest() -> Session {
    let mut out = Session {
        session_id: "fixture".into(),
        has_boot_id: true,
        boot_id: "boot-1".into(),
        window_start_ns: 1,
        window_end_ns: 100,
        env_mode: "sev-snp".into(),
        env_detection: "kernel_reported".into(),
        has_exposure: true,
        ..Session::default()
    };
    out.q_terminal.status = "partial".into();
    for (source, text) in [
        ("kernel.release", "7.0.0-1019-aws"),
        ("kernel.build_id", "aa11"),
        ("config.sha256", "cc33"),
    ] {
        out.evidence.push(EvidenceItem {
            item_type: "provenance".into(),
            source: source.into(),
            interpretation: text.into(),
        });
    }
    let calls = [
        (2, 0, sharer("snp_msg_alloc", Some("sev_guest"))),
        (4, 4, sharer("ena_setup", Some("ena"))),
    ];
    out.exposure.sources = vec![row("census.direct-map", 90, 98), row(SOURCE, 2, 99)];
    out.exposure.samples = vec![close()];
    out.exposure.sharing = Some(sharing(&calls));
    out.exposure.guest_facts = Some(GuestFacts::example());
    out
}

fn facts(s: &mut Session) -> &mut GuestFacts {
    s.exposure.guest_facts.as_mut().unwrap()
}

/// What an edit of the later recording changes.
fn after(edit: Edit) -> Changes {
    let mut new = guest();
    edit(&mut new);
    changes(&guest(), &new).expect("comparable")
}

/// Without pool samples.
fn changes(old: &Session, new: &Session) -> Result<Changes, &'static str> {
    super::changes(old, new, [None, None])
}

#[test]
fn a_pool_that_no_sweep_found_is_compared_by_its_samples() {
    let unswept = |s: &mut Session| s.exposure.sources[0].status = "partial".into();
    let (mut old, mut new) = (guest(), guest());
    unswept(&mut new);
    let config =
        |old: &Session, new: &Session, sampled| super::changes(old, new, sampled).unwrap().config;
    let gap = Unknown("bounce-pool-size-not-recorded");
    let (a, b) = (Some(64 << 20), Some(128 << 20));
    // One sweep and one sample are two kinds of sources.
    assert_eq!(config(&old, &new, [None, b]), gap);
    unswept(&mut old);
    assert_eq!(config(&old, &new, [a, a]), Same);
    assert_eq!(config(&old, &new, [a, None]), gap);
    assert_eq!(
        texts(&config(&old, &new, [a, b])),
        ["I/O bounce pool: +64.0 MiB (64.0 MiB -> 128.0 MiB)"]
    );
    // Two sweeps are exact, so samples do not count then.
    assert_eq!(config(&guest(), &guest(), [a, b]), Same);
}

#[test]
fn a_pool_size_needs_equal_samples_of_the_default_pool() {
    let size = |samples: &[(&str, Option<u64>)]| {
        let mut size = PoolSize::default();
        for (pool, bytes) in samples {
            let mut event = Event {
                kind: "pool_sample".into(),
                ..Event::default()
            };
            event.pool.pool_id = pool.to_string();
            event.pool.has_capacity = bytes.is_some();
            event.pool.capacity_bytes = bytes.unwrap_or(0);
            size.add(&event);
        }
        size.bytes()
    };
    let own = POOL_SWIOTLB_POOL_ID;
    assert_eq!(
        size(&[(own, Some(8)), ("other", Some(9)), (own, Some(8))]),
        Some(8)
    );
    assert_eq!(size(&[]), None);
    assert_eq!(size(&[("other", Some(9))]), None);
    assert_eq!(size(&[(own, Some(8)), (own, None), (own, Some(8))]), None);
    assert_eq!(
        size(&[(own, Some(8)), (own, Some(9)), (own, Some(9))]),
        None
    );
}

fn texts(part: &PartChange) -> Vec<String> {
    let text = |change: &Change| match change.gap {
        true => format!("not compared: {} ({})", change.text, change.code),
        false => change.text.clone(),
    };
    match part {
        Changed(all) => all.iter().map(text).collect(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn self_compare_of_live_census_is_zero_not_unavailable() {
    let same = Changes {
        platform: Same,
        kernel: Same,
        config: Same,
        total: Same,
        sharers: Same,
    };
    assert_eq!(after(|_| ()), same);
}

#[test]
fn partial_close_sweep_stays_unavailable() {
    let found = after(|s| s.exposure.sources[0].status = "partial".into());
    assert_eq!(found.total, Unknown("sweep-incomplete"));
    // Its pool size is not used either, and nothing else is withheld.
    assert_eq!(found.config, Unknown("bounce-pool-size-not-recorded"));
    assert_eq!((found.platform, found.kernel), (Same, Same));
    assert_eq!(found.sharers, Same);
}

#[test]
fn kernel_update_is_a_change_not_a_refusal() {
    let found = after(|s| {
        s.evidence[0].interpretation = "7.0.0-1021-aws".into();
        s.evidence[1].interpretation = "bb22".into();
    });
    assert_eq!(texts(&found.kernel), ["7.0.0-1019-aws -> 7.0.0-1021-aws"]);
    assert_eq!(found.total, Same);
    let found = after(|s| s.evidence[1].interpretation = "bb22".into());
    assert_eq!(texts(&found.kernel), ["another build of this release"]);
    let found = after(|s| s.evidence[2].interpretation = "dd44".into());
    assert_eq!(texts(&found.kernel), ["another kernel configuration"]);
}

#[test]
fn unread_kernel_fields_are_never_the_same() {
    // One build has one configuration, so that hash is not needed.
    let missing = "unavailable: uncheckable: no config source";
    let mut one = guest();
    one.evidence[2].interpretation = missing.into();
    assert_eq!(changes(&one, &guest()).unwrap().kernel, Same);
    one.evidence[1].interpretation = missing.into();
    let found = changes(&one, &one).unwrap();
    assert_eq!(found.kernel, Unknown("kernel-build-not-recorded"));
    one.evidence.clear();
    let found = changes(&one, &one).unwrap();
    assert_eq!(found.kernel, Unknown("kernel-release-not-recorded"));
}

#[test]
fn other_platform_is_refused() {
    let edits: [(&str, Edit); 5] = [
        ("other-confidential-mode", |s| s.env_mode = "tdx".into()),
        ("other-cpu-family", |s| {
            facts(s).cpu_family = "AuthenticAMD-26".into()
        }),
        ("other-hypervisor", |s| {
            facts(s).hypervisor = "hyper-v".into()
        }),
        ("other-ram-size", |s| facts(s).ram_class_gib = 8),
        ("other-units", |s| {
            s.exposure.samples[0].units = "bytes".into()
        }),
    ];
    for (why, edit) in edits {
        let mut new = guest();
        edit(&mut new);
        assert_eq!(changes(&guest(), &new), Err(why));
        assert_eq!(changes(&new, &guest()), Err(why));
    }
    // Not known is no difference.
    let found = after(|s| s.env_detection = "unverified".into());
    assert_eq!(found.platform, Unknown("guest-type-not-identified"));
    assert_eq!(found.total, Unknown("platform-not-supported"));
    assert_eq!(found.sharers, Unknown("platform-not-supported"));
}

#[test]
fn a_recording_without_the_facts_is_unknown_never_the_same() {
    let mut old = guest();
    old.exposure.guest_facts = None;
    for (a, b) in [(&old, &guest()), (&guest(), &old), (&old, &old)] {
        let found = changes(a, b).expect("comparable");
        assert_eq!(found.platform, Unknown("cpu-family-not-recorded"));
        assert_eq!(found.config, Unknown("guest-facts-not-recorded"));
        assert_eq!((found.kernel, found.total), (Same, Same));
    }
    // Read but empty: each says so.
    let edits: [(&str, Edit); 8] = [
        ("hypervisor-not-recorded", |s| facts(s).hypervisor.clear()),
        ("ram-size-not-recorded", |s| facts(s).ram_class_gib = 0),
        ("kernel-options-not-read", |s| facts(s).options.clear()),
        ("modules-not-read", |s| facts(s).modules.clear()),
        ("device-types-not-read", |s| facts(s).device_types.clear()),
        ("consoles-not-read", |s| facts(s).consoles = None),
        ("crash-dump-not-read", |s| facts(s).crash_dump.clear()),
        ("kernel-option-not-known", |s| {
            facts(s).options[2].1 = UNKNOWN.into()
        }),
    ];
    for (why, edit) in edits {
        let found = after(edit);
        assert!([&found.platform, &found.config].contains(&&Unknown(why)));
    }
}

#[test]
fn new_module_and_new_sharer_are_named() {
    let found = after(|s| {
        let facts = facts(s);
        facts.modules = vec!["ena".into(), "nvme_tcp".into()];
        facts.device_types.push("virtio-net".into());
        facts.consoles = Some(vec!["hvc0".into()]);
        facts.crash_dump = ARMED.into();
        facts.options[0].1 = "131072".into();
        set(s, "pool-slots", 71);
        s.exposure.sharing = Some(sharing(&[
            (2, 0, sharer("snp_msg_alloc", Some("sev_guest"))),
            (4, 4, sharer("ena_setup", Some("ena"))),
            (3, 1, sharer("nvme_init", None)),
        ]));
    });
    assert_eq!(
        texts(&found.config),
        [
            "I/O bounce pool: +4 KiB (280 KiB -> 284 KiB)",
            "option swiotlb: not set -> 131072",
            "new module: nvme_tcp",
            "module not loaded this time: sev_guest",
            "new device type: virtio-net",
            "new console that the host can read: hvc0",
            "console not in use this time: ttyS0",
            "crash dump: not armed -> armed",
        ]
    );
    assert_eq!(
        texts(&found.sharers),
        [
            "sharer not seen last time: nvme_init, no module in the call stack",
            "still shared by nvme_init, no module in the call stack: +8 KiB (0 KiB -> 8 KiB)",
        ]
    );
}

#[test]
fn a_change_beside_a_gap_shows_both() {
    let found = after(|s| {
        facts(s).modules.clear();
        facts(s).options[2].1 = "soft".into();
    });
    assert_eq!(
        texts(&found.config),
        [
            "option iommu: pt -> soft",
            "not compared: modules (modules-not-read)"
        ]
    );
    assert!(!found.config.is_whole());
}

#[test]
fn not_seen_is_never_gone() {
    let found = after(|s| {
        s.exposure.sharing = Some(sharing(&[(
            3,
            0,
            sharer("snp_msg_alloc", Some("sev_guest")),
        )]));
    });
    let texts = texts(&found.sharers);
    assert_eq!(
        texts,
        [
            "sharer not seen this time: ena_setup, called from module ena",
            "still shared by snp_msg_alloc, called from module sev_guest: +4 KiB (8 KiB -> 12 KiB)",
        ]
    );
    let text = crate::render::changes::block(&found, &guest(), &guest());
    assert!(text.contains("not seen this time") && !text.contains("gone"));
}

#[test]
fn sharers_need_two_loss_free_recordings() {
    for reason in INCOMPLETE_REASONS {
        let mut one = guest();
        let sharing = one.exposure.sharing.as_mut().unwrap();
        sharing.complete = false;
        sharing.reason = reason.into();
        for (a, b) in [(&one, &guest()), (&guest(), &one)] {
            let found = changes(a, b).unwrap();
            assert_eq!(found.sharers, Unknown(reason));
            assert_eq!(found.total, Same);
        }
    }
    let edits: [(&str, Edit); 5] = [
        ("sharing-not-recorded", |s| s.exposure.sharing = None),
        ("source-not-recorded", |s| {
            s.exposure.sources.pop();
        }),
        ("not-recorded-throughout", |s| {
            s.exposure.sources[1].status = "partial".into()
        }),
        ("page-tables-differ", |s| {
            let sharing = s.exposure.sharing.as_mut().unwrap();
            sharing.crosscheck = "differs".into();
            sharing.crosscheck_pages = Some(1);
        }),
        ("failed-call", |s| {
            let sharing = s.exposure.sharing.as_mut().unwrap();
            sharing.ranges[0].failed_pages = 1;
            sharing.crosscheck = "unknown".into();
            sharing.crosscheck_reason = "sweep-missing".into();
            sharing.crosscheck_pages = None;
        }),
    ];
    for (why, edit) in edits {
        assert_eq!(after(edit).sharers, Unknown(why));
    }
}

#[test]
fn a_sharer_without_a_full_name_hides_who_is_missing_or_new() {
    // The first range may be the named sharer's of the other recording.
    let doubt: Edit = |s| {
        let ranges = &mut s.exposure.sharing.as_mut().unwrap().ranges;
        ranges[0].sharer.reason = "stack-too-deep".into();
    };
    let mut one = guest();
    doubt(&mut one);
    for (a, b) in [(&one, &one), (&one, &guest()), (&guest(), &one)] {
        let found = changes(a, b).unwrap();
        assert_eq!(found.sharers, Unknown("sharer-not-named"));
    }
    let mut absent = guest();
    absent.exposure.sharing.as_mut().unwrap().ranges[0].sharer = Sharer::unnamed("stack-not-read");
    let found = changes(&guest(), &absent).unwrap();
    assert_eq!(found.sharers, Unknown("sharer-not-named"));
}

#[test]
fn other_names_of_hooks_are_said_beside_the_sharers() {
    let with = |names: &str| {
        let mut out = guest();
        out.evidence.push(crate::model::session::EvidenceItem {
            item_type: "provenance".into(),
            source: "hooks.names".into(),
            interpretation: format!("names from a file: {names}"),
        });
        out
    };
    let named = with("a is b here");
    let sharers = |a, b| changes(a, b).unwrap().sharers;
    assert_eq!(sharers(&named, &named), Same);
    let usual = guest();
    for (a, b) in [(&named, &usual), (&usual, &named)] {
        assert_eq!(sharers(a, b), Unknown("hook-names-differ"));
    }
    // What was not used makes no difference.
    let unused = [with("a is b here; not used: c"), with("none is used here")];
    assert_eq!(sharers(&unused[0], &named), Same);
    assert_eq!(sharers(&unused[1], &usual), Same);
}

#[test]
fn only_the_side_with_every_name_says_who_was_not_seen() {
    let gap = "not compared: sharers without a full name (sharer-not-named)";
    let ena = || sharer("ena_setup", Some("ena"));
    let mut unnamed = ena();
    unnamed.reason = "stack-too-deep".into();
    // One more named sharer, a larger amount, and a range without a name.
    let mut one = guest();
    one.exposure.sharing = Some(sharing(&[
        (3, 0, sharer("snp_msg_alloc", Some("sev_guest"))),
        (4, 0, sharer("nvme_init", None)),
        (4, 4, unnamed),
    ]));
    let found = changes(&guest(), &one).unwrap();
    assert_eq!(
        texts(&found.sharers),
        [
            "sharer not seen last time: nvme_init, no module in the call stack",
            gap
        ]
    );
    let found = changes(&one, &guest()).unwrap();
    assert_eq!(
        texts(&found.sharers),
        [
            "sharer not seen this time: nvme_init, no module in the call stack",
            gap
        ]
    );
}

#[test]
fn equal_ends_never_stand_alone() {
    let big = |pages| {
        let mut s = guest();
        let calls = [(pages, 0, sharer("snp_msg_alloc", Some("sev_guest")))];
        s.exposure.sharing = Some(sharing(&calls));
        s
    };
    let found = changes(&big(1 << 28), &big((1 << 28) + 1)).unwrap();
    let text = &texts(&found.sharers)[0];
    let (_, amounts) = text.split_once(": +4 KiB (").expect("the difference");
    let (old, new) = amounts.trim_end_matches(')').split_once(" -> ").unwrap();
    assert_eq!(old, new);
}

#[test]
fn a_total_with_unread_places_is_never_the_same() {
    let drop = |s: &mut Session, key: &str| {
        s.exposure.samples[0].counts.retain(|(k, _)| k != key);
    };
    let (mut no_pool, mut no_dma, mut no_image) = (guest(), guest(), guest());
    drop(&mut no_pool, "shared-pool-slots");
    drop(&mut no_dma, "dma-pool-slots");
    drop(&mut no_image, "image-shared-slots");
    let cases = [
        (&no_pool, "where it is", "pool-range-not-found"),
        (&no_dma, "where it is", "dma-pools-not-read"),
    ];
    for (one, what, why) in cases {
        for (a, b) in [(one, &guest()), (&guest(), one), (one, one)] {
            assert_eq!(changes(a, b).unwrap().total, Unknown(why));
            // A total that changed keeps its line.
            let mut b = b.clone();
            set(&mut b, "direct-enc-marked-slots", 915);
            let found = changes(a, &b).unwrap().total;
            let texts = texts(&found);
            assert_eq!(texts[0], "+20 KiB (328 KiB -> 348 KiB)");
            let gap = format!("not compared: {what} ({why})");
            assert_eq!(*texts.last().unwrap(), gap);
        }
    }
    let found = changes(&no_image, &no_image).unwrap();
    assert_eq!(found.total, Unknown("kernel-image-not-counted"));
    let mut more = no_image.clone();
    set(&mut more, "direct-enc-marked-slots", 915);
    assert_eq!(
        texts(&changes(&no_image, &more).unwrap().total),
        [
            "+20 KiB (320 KiB -> 340 KiB)",
            "other: +20 KiB",
            "not compared: kernel image (kernel-image-not-counted)",
        ]
    );
}

#[test]
fn a_later_recording_that_starts_first_is_refused() {
    let mut later = guest();
    later.window_start_ns = 2;
    assert!(changes(&guest(), &later).is_ok());
    assert_eq!(changes(&later, &guest()), Err("wrong-order"));
    // Times of two boots, or of an unknown boot, do not order anything.
    let mut other = guest();
    other.boot_id = "boot-2".into();
    assert!(changes(&later, &other).is_ok());
    other.has_boot_id = false;
    assert!(changes(&later, &other).is_ok());
}

#[test]
fn total_says_where_the_difference_is() {
    let found = after(|s| {
        set(s, "direct-enc-marked-slots", 915);
        set(s, "dma-pool-slots", 9);
        set(s, "image-shared-slots", 3);
    });
    assert_eq!(
        texts(&found.total),
        [
            "+24 KiB (328 KiB -> 352 KiB)",
            "DMA pools: +16 KiB",
            "other: +4 KiB",
            "kernel image: +4 KiB",
        ]
    );
    // The same total in other places is a change too.
    let found = after(|s| set(s, "dma-pool-slots", 4));
    assert_eq!(texts(&found.total), ["DMA pools: -4 KiB", "other: +4 KiB"]);
    // Counted in one recording only: the totals do not mean the same.
    let found = after(|s| {
        s.exposure.samples[0]
            .counts
            .retain(|(key, _)| key != "image-shared-slots")
    });
    assert_eq!(found.total, Unknown("kernel-image-counted-only-once"));
}

#[test]
fn boot_id_and_serials_are_not_compared() {
    let found = after(|s| {
        s.boot_id = "boot-2".into();
        s.session_id = "another".into();
        s.window_end_ns = 9000;
        s.product_version = "later".into();
        // More calls by the same sharers, all returned.
        let ena = sharer("ena_setup", Some("ena"));
        s.exposure.sharing = Some(sharing(&[
            (2, 0, sharer("snp_msg_alloc", Some("sev_guest"))),
            (4, 4, ena.clone()),
            (400, 400, ena),
        ]));
    });
    let parts = [
        found.platform,
        found.kernel,
        found.config,
        found.total,
        found.sharers,
    ];
    assert!(parts.iter().all(|part| *part == Same), "{parts:?}");
}

/// A guest whose kernel does not name its type, on a Hyper-V that states one.
fn stated(text: &str) -> Session {
    let mut out = guest();
    (out.env_mode, out.env_detection) = ("unknown".into(), "unverified".into());
    out.evidence.push(EvidenceItem {
        item_type: "provenance".into(),
        source: HYPERVISOR_ISOLATION.into(),
        interpretation: format!("{text} (stated by the hypervisor, not attested)"),
    });
    for row in &mut out.exposure.sources {
        row.platform_cell = "hyper-v".into();
    }
    out
}

const VBS: &str = "vbs paravisor=absent";

#[test]
fn hyper_v_says_what_type_of_guest_it_is() {
    let same = changes(&stated(VBS), &stated(VBS)).expect("one guest");
    assert_eq!(same.platform, Same);
    for other in ["sev-snp paravisor=present", "vbs paravisor=present"] {
        let refused = changes(&stated(VBS), &stated(other)).map(|_| ());
        assert_eq!(refused, Err("other-confidential-mode"), "{other}");
    }
    // Its kernel can name the type too, but only for root.
    let snp = "sev-snp paravisor=absent";
    let mut named = stated(snp);
    (named.env_mode, named.env_detection) = ("sev-snp".into(), "kernel_reported".into());
    for (old, new) in [
        (&named, &stated(snp)),
        (&stated(snp), &named),
        (&named, &named),
    ] {
        assert_eq!(changes(old, new).expect("one guest").platform, Same);
    }
    let mut other = named.clone();
    other.env_mode = "tdx".into();
    let refused = changes(&named, &other).map(|_| ());
    assert_eq!(refused, Err("other-confidential-mode"));
    // Only one of them has a statement: it can have a paravisor.
    let gap = Unknown("guest-type-not-identified");
    let found = changes(&guest(), &named).expect("not refused");
    assert_eq!(found.platform, gap);
}

#[test]
fn a_type_that_nobody_knows_is_not_the_same_type() {
    let mut conflicting = stated(VBS);
    conflicting.env_detection = "conflicting".into();
    for guest in [
        conflicting,
        stated("unknown:unread paravisor=unknown"),
        stated("unknown:5 paravisor=present"),
    ] {
        let found = changes(&guest, &guest).expect("not refused");
        assert_eq!(found.platform, Unknown("guest-type-not-identified"));
    }
}

#[test]
fn totals_of_two_sources_are_not_compared() {
    let of = |listed, mark_shared| SharedTotal {
        listed,
        mark_shared,
        ..total_of(&guest()).expect("a total")
    };
    let why = Some("total-from-another-source");
    assert_eq!(differ(&of(true, false), &of(false, false)), why);
    assert_eq!(differ(&of(false, true), &of(false, false)), why);
    assert_eq!(differ(&of(true, true), &of(true, true)), None);
}

#[test]
fn more_channels_are_a_change_of_the_configuration() {
    let with = |channels: u64| {
        let mut out = stated(VBS);
        let close = &mut out.exposure.samples[0].counts;
        for (name, n) in [
            ("vmbus-ring-slots", 344),
            ("vmbus-channels", channels),
            ("vmbus-hidden-rings", 0),
        ] {
            close.push((name.into(), n));
        }
        out
    };
    let found = changes(&with(5), &with(21)).expect("one guest").config;
    assert_eq!(texts(&found), ["Hyper-V device channels: 5 -> 21"]);
    assert_eq!(changes(&with(5), &with(5)).expect("one guest").config, Same);
    let found = changes(&stated(VBS), &with(5)).expect("one guest").config;
    assert_eq!(found, Unknown("vmbus-devices-not-read"));
}
