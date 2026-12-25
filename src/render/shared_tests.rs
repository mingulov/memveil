// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::capture::{block_facts, network};
use crate::model::exposure::{BLOCK_SCANNER, BaselineSample, CoverageSource, ExposureFact};
use crate::model::fingerprint::GuestFacts;
use crate::model::metric::Metric;
use crate::model::session::{EvidenceItem, SessionExposure};
use crate::model::sharing::{COMPARED, COMPLETE, CROSSCHECK_REASONS, INCOMPLETE_REASONS};
use crate::model::sharing::{ReturnedBefore, SharedRange, Sharer, Sharing};
use crate::model::workload::{WorkloadBoundary, WorkloadReceipt};
use crate::platform::block_stack::{BlockStack, Consumer, Protection, Served, ServedBy};

type Pair = (Report, Session);
const S: u64 = 1_000_000_000;

fn source(id: &str, from: u64, to: u64) -> CoverageSource {
    let mut row = CoverageSource {
        source_id: id.into(),
        platform_cell: "sev-snp".into(),
        status: "available".into(),
        reason: "none".into(),
        window_start_ns: from,
        window_end_ns: to,
        ..CoverageSource::example()
    };
    for channel in &mut row.quality {
        channel.status = "complete_for_scope".into();
        channel.loss = Some(0);
    }
    row
}

fn sample(
    row: &CoverageSource,
    id: &str,
    at: (u64, u64),
    counts: &[(&str, u64)],
) -> BaselineSample {
    BaselineSample {
        sample_id: id.into(),
        source_id: row.source_id.clone(),
        start_ns: at.0,
        end_ns: at.1,
        counts: counts.iter().map(|(k, n)| (k.to_string(), *n)).collect(),
        units: "count".into(),
        visited: 1_310_720,
        returned: 1_310_720,
        bounded: false,
        quality: row.quality.clone(),
    }
}

fn sweep(id: &str, from: u64, to: u64) -> (CoverageSource, BaselineSample) {
    let row = source("census.direct-map", from, to);
    let counts = [
        ("direct-1g-leaves", 0),
        ("direct-2m-leaves", 1929),
        ("direct-4k-slots", 21_603),
        ("direct-enc-marked-slots", 943_289),
        ("direct-unmapped-slots", 301_469),
        ("shared-pool-slots", 65_536),
        ("pool-slots", 65_536),
        ("dma-pool-slots", 384),
        ("image-shared-slots", 1024),
        ("shared-unmarked-slots", 426),
    ];
    let sample = sample(&row, id, (from, to), &counts);
    (row, sample)
}

fn range(id: u64, pages: u64, opened: u64, back: Option<(u64, u64)>) -> SharedRange {
    SharedRange {
        range_id: format!("r-{id}"),
        pages,
        returned_pages: if back.is_some() { pages } else { 0 },
        failed_pages: 0,
        opened: (opened, opened + 1000),
        last_return: back,
        sharer: Sharer::unnamed("stack-not-read"),
    }
}

fn sharing() -> Sharing {
    let mut kept = range(1, 2, 20 * S, None);
    kept.sharer = Sharer {
        function: "snp_msg_alloc".into(),
        module: Some("sev_guest".into()),
        module_loaded_at_end: Some(true),
        reason: "named".into(),
    };
    Sharing {
        complete: true,
        reason: COMPLETE.into(),
        ranges: vec![
            kept,
            range(2, 4, 21 * S, Some((22 * S, 22 * S + 20_000_000))),
            range(3, 1, 23 * S, Some((26_900_000_000, 27 * S))),
        ],
        shared_pages: 7,
        returned_pages: 5,
        returned_unseen_pages: 0,
        failed_unseen_pages: 0,
        returned_before: Vec::new(),
        crosscheck: "agrees".into(),
        crosscheck_reason: COMPARED.into(),
        crosscheck_pages: Some(0),
    }
}

/// A command that ended at 25 s and was followed for ten seconds.
fn boundary() -> WorkloadBoundary {
    WorkloadBoundary {
        readiness_ns: 12 * S,
        active_end_ns: 35 * S,
        requested_follow_up_ns: 10 * S,
        rejected: false,
        receipt: Some(WorkloadReceipt {
            completion_earliest_ns: 24_990_000_000,
            completion_latest_ns: 25 * S,
            received_ns: 25 * S,
            ended: None,
        }),
    }
}

fn disk(kind: &str) -> ExposureFact {
    ExposureFact {
        source_id: "exposure-context".into(),
        caller_class: BLOCK_SCANNER.into(),
        kind: kind.into(),
        ..ExposureFact::example("ev-1", "exposure-context", 1)
    }
}

fn gauge(name: &str, value: u64) -> Metric {
    Metric {
        name: name.into(),
        has_pool_id: true,
        pool_id: "swiotlb-default".into(),
        has_value: true,
        value,
        unit: "bytes".into(),
        measurement: "observed".into(),
        aggregation: "gauge".into(),
        ..Metric::default()
    }
}

/// An SEV-SNP guest with every source complete.
fn snp() -> Pair {
    let (first_row, first) = sweep("direct-map-baseline", 11 * S, 11 * S + 5);
    let (last_row, last) = sweep("direct-map-close", 36 * S, 36 * S + 5);
    let lineage = source("object-lifetimes", 10 * S, 37 * S);
    let context = source("exposure-context", 5 * S, 38 * S);
    let maps = source("mapping-inventory", 5 * S, 38 * S);
    let counts = [
        ("block-plain", 2),
        ("block-crypt", 1),
        ("block-null-cipher", 0),
        ("block-cipher-unread", 0),
        ("block-unknown", 0),
    ];
    let blocks = sample(&context, block_facts::SAMPLE_ID, (6 * S, 6 * S), &counts);
    let counts = [
        ("mmio-entries", 8),
        ("mmio-extents-measured", 8),
        ("mmio-extents-redacted", 0),
        ("mmio-extents-unqualified", 0),
    ];
    let mmio = sample(&maps, "mapping-sweep-count", (35 * S, 35 * S), &counts);
    let counts = [
        ("network-received-bytes", 3 << 20),
        ("network-sent-bytes", 40_960),
        ("network-devices", 1),
        ("network-devices-not-compared", 0),
        ("network-devices-started-again", 0),
    ];
    let network = sample(&context, network::SAMPLE_ID, (6 * S, 37 * S), &counts);
    let counts = [("swap-facts", 0), ("swap-empty-ticks", 32)];
    let swap = sample(&context, CONTEXT, (6 * S, 37 * S), &counts);
    let exposure = SessionExposure {
        sources: vec![first_row, last_row, lineage, context, maps],
        samples: vec![first, last, blocks, network, swap, mmio],
        sharing: Some(sharing()),
        guest_facts: Some(quiet_facts()),
        ..Default::default()
    };
    let session = Session {
        session_id: "fixture".into(),
        synthetic: true,
        window_start_ns: S,
        window_end_ns: 40 * S,
        env_mode: "sev-snp".into(),
        env_detection: "kernel_reported".into(),
        evidence: vec![EvidenceItem {
            item_type: "provenance".into(),
            source: "kernel.release".into(),
            interpretation: "7.0.0-1021-aws".into(),
        }],
        has_exposure: true,
        exposure: exposure.clone(),
        workload_boundary: Some(boundary()),
        ..Session::default()
    };
    let report = Report {
        session_id: "fixture".into(),
        synthetic: true,
        window_start_ns: S,
        window_end_ns: 40 * S,
        integrity_status: "verified".into(),
        exposure,
        has_exposure: true,
        exposure_facts: vec![
            disk("block-root-plain-ext4-nvme0n1p1"),
            disk("block-boot-plain-vfat-nvme0n1p15"),
            disk("block-data-crypt-xfs-dm-0"),
        ],
        metrics: vec![
            gauge("pool_used_bytes", 8 << 20),
            gauge("pool_most_used_bytes", 9778 << 11),
            gauge("pool_capacity_bytes", 256 << 20),
        ],
        ..Report::default()
    };
    (report, session)
}

/// The same edit on both copies, as a recording would carry it.
fn edited(mut pair: Pair, edit: impl FnOnce(&mut Session)) -> Pair {
    edit(&mut pair.1);
    pair.0.exposure = pair.1.exposure.clone();
    pair
}

fn with_sharing(edit: impl FnOnce(&mut Sharing)) -> Pair {
    edited(snp(), |s| edit(s.exposure.sharing.as_mut().unwrap()))
}

/// An ordinary guest: the calls that share memory cannot be recorded.
fn ordinary() -> Pair {
    edited(snp(), |s| {
        s.env_mode = "none".into();
        s.exposure.guest_facts = None;
        s.exposure
            .sources
            .retain(|s| s.source_id != "object-lifetimes");
        s.exposure.sharing = None;
        for source in &mut s.exposure.sources {
            source.platform_cell = "none".into();
        }
        set_marks(s, Some(0));
    })
}

/// Marked slots of both sweeps, or no sweep.
fn set_marks(s: &mut Session, marked: Option<u64>) {
    let Some(marked) = marked else {
        s.exposure
            .samples
            .retain(|s| s.source_id != "census.direct-map");
        return;
    };
    for sample in &mut s.exposure.samples {
        for (key, n) in &mut sample.counts {
            if key == "direct-enc-marked-slots" {
                *n = marked;
            }
        }
    }
}

/// A virtual machine that names no guest type, with this CPU and these marks.
fn vm(cpu: &str, marked: Option<u64>) -> Pair {
    edited(machine_on("kvm"), |s| {
        s.exposure.guest_facts.as_mut().unwrap().cpu_family = cpu.into();
        set_marks(s, marked);
    })
}

/// Without `sev*` flags only the mark in the page tables tells on these.
const NOT_INTEL: [&str; 2] = ["AuthenticAMD-25", "HygonGenuine-24"];

/// An ordinary machine whose recording names this hypervisor.
fn machine_on(hypervisor: &str) -> Pair {
    edited(ordinary(), |s| {
        s.exposure.guest_facts = Some(GuestFacts {
            hypervisor: hypervisor.into(),
            ..quiet_facts()
        });
    })
}

/// No console and no crash dump, so no line about them.
fn quiet_facts() -> GuestFacts {
    GuestFacts {
        consoles: Some(Vec::new()),
        crash_dump: NOT_ARMED.into(),
        device_types: vec!["pci-network-0200".into(), "pci-storage-0108".into()],
        ..GuestFacts::default()
    }
}

/// The page without line breaks inside an answer.
fn text(screen: &Screen) -> String {
    page_text(screen, usize::MAX)
}

fn show((rep, session): &Pair) -> Screen {
    screen(rep, session)
}

fn fact<'a>(screen: &'a Screen, id: &str) -> &'a Fact {
    let mut found = screen.lines.iter().filter(|f| f.id == id);
    let fact = found
        .next()
        .unwrap_or_else(|| panic!("no {id}: {screen:?}"));
    assert!(found.next().is_none(), "two of {id}");
    fact
}

fn value<'a>(fact: &'a Fact, key: &str) -> &'a str {
    let found = fact.values.iter().find(|(k, _)| *k == key);
    &found.unwrap_or_else(|| panic!("no {key}: {fact:?}")).1
}

fn line<'a>(text: &'a str, start: &str) -> &'a str {
    let found = text.lines().find(|l| l.trim_start().starts_with(start));
    found.unwrap_or_else(|| panic!("no {start}: {text}"))
}

/// Every pair the tests build, to check words and formats on all of them.
fn every() -> Vec<Pair> {
    let mut out = vec![snp(), ordinary(), machine_on("kvm"), machine_on("none")];
    out.push(vm("GenuineIntel-6", None));
    out.extend(NOT_INTEL.map(|cpu| vm(cpu, None)));
    out.push(vm("AuthenticAMD-25", Some(900_000)));
    out.push(edited(machine_on("none"), |s| set_marks(s, None)));
    out.extend([sev_flag(None), sev_flag(Some(0)), sev_flag(Some(900_000))]);
    for reason in INCOMPLETE_REASONS {
        out.push(with_sharing(|s| {
            s.complete = false;
            s.reason = reason.into();
        }));
    }
    for reason in CROSSCHECK_REASONS {
        out.push(with_sharing(|s| {
            s.crosscheck = "unknown".into();
            s.crosscheck_reason = reason.into();
            s.crosscheck_pages = None;
        }));
    }
    out.push(with_sharing(|s| {
        s.crosscheck = "differs".into();
        s.crosscheck_pages = Some(-4);
    }));
    for mode in ["tdx", "sev", "unknown"] {
        out.push(edited(ordinary(), |s| {
            s.env_mode = mode.into();
            if mode == "unknown" {
                s.env_detection = "unverified".into();
            }
        }));
    }
    out.push(edited(snp(), |s| s.end_reason = "in_progress".into()));
    out.push(edited(snp(), |s| s.exposure.samples.clear()));
    out.push(edited(snp(), |s| s.exposure.sources.clear()));
    out.push(edited(snp(), |s| s.workload_boundary = None));
    out.push(without(&["shared-pool-slots"]));
    out.push(beside(true, &[UNCLEAR, AT_END]));
    out.push(beside(false, &[AT_END]));
    out.push(with_sharing(|s| {
        let who = &mut s.ranges[0].sharer;
        who.function = "unknown".into();
        (who.module, who.module_loaded_at_end) = (None, None);
        who.reason = "stack-not-read".into();
    }));
    out.push(without(&["image-shared-slots", "dma-pool-slots"]));
    out.push(with_sharing(|s| {
        s.ranges[0].failed_pages = 1;
        s.crosscheck = "unknown".into();
        s.crosscheck_reason = "sweep-missing".into();
        s.crosscheck_pages = None;
    }));
    out
}

#[test]
fn the_whole_screen_of_an_snp_guest() {
    assert_eq!(
        super::text(&show(&snp())),
        "\
Memory this guest shares with the host
AMD SEV-SNP, kernel 7.0.0-1021-aws
State at the end of the recording, as the guest kernel sees it.

SHARED AT THE END     261.7 MiB of 3.85 GiB mapped RAM (6.6%)
  since the start     no change
  I/O bounce pool     256.0 MiB: in use 8.0 MiB, highest seen 19.1 MiB
  DMA pools           1.5 MiB, kernel reserve for device buffers
  kernel image        4.0 MiB
  other               168 KiB, owner not identified
    kernel            168 KiB, in use by it or given back a moment ago

SHARED DURING THE RECORDING
  by driver           sev_guest: 8 KiB shared, 0 KiB given back, +8 KiB
                      caller not known: 20 KiB shared, 20 KiB given back, no
                      change
  still shared        8 KiB in 1 range, open for at least 16.9 s
    called from       snp_msg_alloc, module sev_guest, 8 KiB in 1 range
  given back          20 KiB, held for at most 4.00 s
  could not be undone none seen
  page tables         agree with the recorded calls

GIVEN BACK LATE       1 range, at most 4 KiB, 1.90-2.01 s after the workload
                      ended

HOST DEVICES          pci-network-0200, pci-storage-0108: their drivers here
                      take data from the host
DISKS                 2 not encrypted by dm-crypt: the host can read their
                      blocks unless encrypted higher up
  no dm-crypt         root on nvme0n1p1 (ext4), boot on nvme0n1p15 (vfat)
  dm-crypt            data on dm-0 (xfs)
NETWORK               3.0 MiB received and 40 KiB sent while recording, by 1
                      device: the host can read what programs do not encrypt
DEVICE MEMORY         8 ranges listed, outside RAM and not in the total

This shows what the host CAN read. It cannot show what the host DID read.
It trusts the guest kernel. It is not attestation and not a verdict.
"
    );
}

#[test]
fn no_line_is_wider_than_a_serial_console() {
    let mut pairs = every();
    pairs.push(pool_of(900, 1024, None, 0, "force"));
    pairs.push(pool_of(10, 1024, Some(20), 9, "force"));
    pairs.push(edited(snp(), |s| {
        let facts = s.exposure.guest_facts.as_mut().unwrap();
        facts.consoles = Some(vec!["hvc0".into(), "ttyS0".into()]);
        facts.crash_dump = "armed".into();
    }));
    let guest = crate::analysis::changes::tests::guest;
    for pair in pairs {
        let mut screen = show(&pair);
        let found = crate::analysis::changes::changes(&guest(), &pair.1, [None; 2]);
        screen.since = Some(match found {
            Ok(found) => crate::render::changes::block(&found, &guest(), &pair.1),
            Err(why) => crate::render::changes::no_block(why),
        });
        let page = super::text(&screen);
        for line in page.lines() {
            assert!(line.chars().count() <= WIDTH, "{line}\n{page}");
            assert_eq!(line, line.trim_end(), "{page}");
        }
        // The breaks change nothing else.
        let words = |page: &str| {
            page.split_whitespace()
                .map(str::to_string)
                .collect::<Vec<_>>()
        };
        assert_eq!(words(&page), words(&text(&screen)));
    }
}

#[test]
fn a_long_word_keeps_its_line_whole() {
    assert_eq!(fold("ab cd ef", 0, 5), "ab cd\nef");
    assert_eq!(fold("a  bc de fg", 3, 8), "a  bc de\n   fg");
    assert_eq!(fold("a  abcdefghij b", 3, 8), "a  abcdefghij\n   b");
    assert_eq!(fold("short", 22, 78), "short");
}

/// The default pool: slots of 1 MiB in use now, in all, and at most since the
/// start of the machine, which was `days` ago.
fn pool_of(used: u64, size: u64, ever: Option<u64>, days: u64, option: &str) -> Pair {
    let (mut rep, session) = edited(snp(), |s| {
        s.window_end_ns = days * DAY_NS + 40 * S;
        s.exposure.guest_facts.as_mut().unwrap().options = vec![("swiotlb".into(), option.into())];
    });
    rep.window_end_ns = session.window_end_ns;
    rep.metrics = vec![
        gauge("pool_used_bytes", used << 20),
        gauge("pool_most_used_bytes", used << 20),
        gauge("pool_capacity_bytes", size << 20),
    ];
    rep.metrics
        .extend(ever.map(|ever| gauge("pool_hiwater_bytes", ever << 20)));
    (rep, session)
}

#[test]
fn advice_about_the_pool_only_when_its_use_speaks_clearly() {
    let said = |pair: Pair| {
        let screen = show(&pair);
        let found = screen.lines.iter().find(|f| f.id == "bounce-pool-size");
        found.map(|f| format!("{} {}", f.reason, value(f, "option")))
    };
    let none = None::<String>;
    // More than 80 percent, now or ever.
    assert_eq!(
        said(pool_of(52, 64, None, 0, "not-set")),
        some("nearly-full swiotlb=65536")
    );
    assert_eq!(said(pool_of(51, 64, None, 0, "not-set")), none);
    assert_eq!(
        said(pool_of(1, 64, Some(60), 0, "force")),
        some("nearly-full swiotlb=65536,force")
    );
    // Too big needs the peak of a whole day, not of one recording.
    assert_eq!(said(pool_of(1, 1024, None, 9, "not-set")), none);
    assert_eq!(said(pool_of(1, 1024, Some(20), 0, "not-set")), none);
    assert_eq!(
        said(pool_of(1, 1024, Some(20), 1, "not-set")),
        some("mostly-unused swiotlb=65536")
    );
    assert_eq!(said(pool_of(1, 1024, Some(256), 9, "not-set")), none);
    assert_eq!(said(pool_of(1, 128, Some(1), 9, "not-set")), none);
    // 32768 slots are the kernel's default: as an option they change nothing.
    for (ever, size) in [(1, 256), (10, 1024), (16, 1024)] {
        assert_eq!(
            said(pool_of(1, size, Some(ever), 9, "not-set")),
            some("mostly-unused swiotlb=65536")
        );
    }
    assert_eq!(
        said(pool_of(30, 32, None, 0, "not-set")),
        some("nearly-full swiotlb=65536")
    );
    assert_eq!(
        said(pool_of(90, 100, None, 0, "not-set")),
        some("nearly-full swiotlb=131072")
    );
    // Everything else in the option stays; a lost word could switch force off.
    for (now, new) in [
        ("524288,force,track_hiwater", "65536,force,track_hiwater"),
        ("524288,8,force", "65536,8,force"),
        ("track_hiwater", "65536,track_hiwater"),
    ] {
        assert_eq!(
            said(pool_of(1, 1024, Some(20), 1, now)),
            some(&format!("mostly-unused swiotlb={new}"))
        );
    }
    let unread = show(&pool_of(1, 1024, Some(20), 1, "unknown"));
    let page = text(&unread)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        page.contains("Advice: make it 128.0 MiB with the boot option swiotlb="),
        "{page}"
    );
    let page = text(&show(&pool_of(1, 1024, Some(20), 3, "not-set")));
    let pool = "I/O bounce pool     256.0 MiB: in use 1.0 MiB, highest since start 20.0 MiB\n";
    assert!(page.contains(pool), "{page}");
    let page = page.split_whitespace().collect::<Vec<_>>().join(" ");
    let size = "its size less than 25% is the highest use that the kernel has counted; \
        root can have set this back. Advice: \
        swiotlb=65536 at boot makes it 128.0 MiB, and less is shared";
    assert!(page.contains(size), "{page}");
    let page = text(&show(&pool_of(60, 64, None, 0, "not-set")));
    assert!(page.contains("more than 80% was in use"), "{page}");
}

#[test]
fn refused_requests_are_said_and_no_size_is_blamed() {
    let screen = |refused: Option<u64>, used: bool| {
        let mut pair = pool_of(1, 256, Some(20), 0, "not-set");
        if !used {
            pair.0.metrics.clear();
        }
        pair.0.metrics.extend(refused.map(|n| Metric {
            unit: "count".to_string(),
            aggregation: "sum".to_string(),
            ..gauge("pool_refused_requests", n)
        }));
        show(&pair)
    };
    for used in [true, false] {
        // Also where the use of the pool could not be read.
        let page = text(&screen(Some(3), used));
        let line = "    refused           3 requests for a buffer while recording\n";
        assert!(page.contains(line), "{page}");
        assert!(!page.contains("its size"), "{page}");
    }
    let page = text(&screen(Some(1), true));
    assert!(page.contains("1 request for a buffer"));
    for quiet in [None, Some(0)] {
        let page = text(&screen(quiet, true));
        assert!(!page.contains("refused"), "{page}");
    }
    let unasked = screen(None, true);
    assert!(unasked.lines.iter().all(|f| f.id != "bounce-pool-refused"));
}

#[test]
fn a_kernel_that_does_not_let_refused_requests_be_counted_is_unknown() {
    let mut pair = pool_of(1, 256, Some(20), 0, "not-set");
    let part = &crate::platform::hooks::LIFETIMES_REFUSED;
    let gap = crate::capture::judge::not_counted_item("object-lifetimes", part, "why");
    pair.1.evidence.push(gap);
    let screen = show(&pair);
    let fact = fact(&screen, "bounce-pool-refused");
    assert_eq!(fact.status, Status::Unknown);
    assert_eq!(fact.get("requests"), None);
    assert!(!text(&screen).contains("refused"));
}

fn some(text: &str) -> Option<String> {
    Some(text.to_string())
}

#[test]
fn console_and_crash_dump_are_shown_when_there_is_one() {
    let with = |hypervisor: &str, consoles: Option<&[&str]>, dump: &str| {
        let page = text(&show(&edited(snp(), |s| {
            let facts = s.exposure.guest_facts.as_mut().unwrap();
            facts.hypervisor = hypervisor.into();
            facts.consoles = consoles.map(|list| list.iter().map(|n| n.to_string()).collect());
            facts.crash_dump = dump.into();
        })));
        let of = |label| {
            page.lines()
                .find(|l| l.starts_with(label))
                .map(str::to_string)
        };
        (of("CONSOLE"), of("CRASH DUMP"))
    };
    assert_eq!(with("kvm", Some(&[]), "not-armed"), (None, None));
    let (console, dump) = with("kvm", Some(&["hvc0", "ttyS0"]), "armed");
    assert_eq!(
        console.unwrap(),
        "CONSOLE               the kernel's messages go to hvc0, ttyS0: the host can read them"
    );
    assert!(dump.unwrap().contains(" armed: after a crash "));
    let (console, dump) = with("kvm", None, "");
    assert!(console.unwrap().contains(" unknown: the list of consoles "));
    assert!(dump.unwrap().contains(" unknown: the kernel's setting "));
    // A real serial port.
    assert_eq!(with("none", Some(&["ttyS0"]), "not-armed"), (None, None));
    // Not armed is a fact for scripts.
    let screen = show(&snp());
    assert_eq!(fact(&screen, "crash-dump").reason, "not-armed");
    assert_eq!(fact(&screen, "console").reason, "none");
}

fn named(function: &str, module: Option<&str>) -> Sharer {
    Sharer {
        function: function.into(),
        module: module.map(str::to_string),
        module_loaded_at_end: module.map(|_| true),
        reason: NAMED.into(),
    }
}

/// A recording of these shares, as pages and pages given back, and of these
/// returns of older memory. The closing sweep finds exactly their sum.
fn balanced(shares: &[(Sharer, u64, u64)], old: &[(Sharer, u64)]) -> Pair {
    let of = |shares: u64, back: u64| i128::from(shares) - i128::from(back);
    let change = shares.iter().map(|s| of(s.1, s.2)).sum::<i128>()
        + old.iter().map(|o| of(0, o.1)).sum::<i128>();
    edited(snp(), |s| {
        let sharing = s.exposure.sharing.as_mut().unwrap();
        let ranges = shares.iter().zip(1..).map(|((sharer, pages, back), id)| {
            let last = (*back > 0).then_some((22 * S, 23 * S));
            SharedRange {
                returned_pages: *back,
                sharer: sharer.clone(),
                ..range(id, *pages, 20 * S, last)
            }
        });
        sharing.ranges = ranges.collect();
        sharing.shared_pages = shares.iter().map(|s| s.1).sum();
        sharing.returned_pages = shares.iter().map(|s| s.2).sum();
        sharing.returned_unseen_pages = old.iter().map(|o| o.1).sum();
        let groups = old.iter().map(|(caller, pages)| ReturnedBefore {
            caller: caller.clone(),
            ..before(*pages, (20 * S, 21 * S), (22 * S, 23 * S))
        });
        sharing.returned_before = groups.collect();
        sharing.validate().expect("coherent");
        let close = &mut s.exposure.samples[1].counts;
        for (key, n) in close {
            match key.as_str() {
                "direct-enc-marked-slots" => *n = (i128::from(*n) - change) as u64,
                "shared-unmarked-slots" => *n = (i128::from(*n) + change) as u64,
                _ => {}
            }
        }
    })
}

/// The lines `by driver`, and the one about the total since the start.
fn balance(pair: &Pair) -> (Vec<String>, String) {
    let screen = show(pair);
    let numbers = |id: &str| -> Vec<i128> {
        let facts = screen.lines.iter().filter(|f| f.id == id);
        facts
            .map(|f| value(f, "change-pages").parse().unwrap())
            .collect()
    };
    // What the drivers changed is what the page tables say.
    assert_eq!(value(fact(&screen, "page-table-check"), CHECKED), "0");
    let drivers: i128 = numbers("by-driver").iter().sum();
    assert_eq!(numbers("shared-at-start"), [drivers]);
    let page = text(&screen);
    let during = page.split_once("SHARED DURING THE RECORDING\n").unwrap().1;
    let during = during.split_once("  still shared").unwrap().0;
    let lines = during.lines().enumerate().map(|(at, line)| {
        let (label, line) = line.split_at(22);
        assert_eq!(label.trim(), if at == 0 { "by driver" } else { "" });
        line.to_string()
    });
    let since = line(&page, "since the start")[22..].to_string();
    (lines.collect(), since)
}

const CHECKED: &str = "pages-more-shared-than-the-calls-say";

#[test]
fn each_driver_has_a_balance_and_they_add_up_to_the_total() {
    let a = || named("a_alloc", Some("driver_a"));
    let b = || named("b_free", Some("driver_b"));
    // There and back: new memory in place of the old.
    let healthy = balanced(&[(a(), 4, 4), (a(), 8, 0)], &[(a(), 8)]);
    assert_eq!(
        balance(&healthy),
        (
            vec!["driver_a: 48 KiB shared, 48 KiB given back, no change".to_string()],
            "no change".to_string()
        )
    );
    // The old memory was forgotten.
    let (drivers, since) = balance(&balanced(&[(a(), 4, 4), (a(), 8, 0)], &[]));
    assert_eq!(
        drivers,
        ["driver_a: 48 KiB shared, 16 KiB given back, +32 KiB"]
    );
    assert_eq!(since, "+32 KiB (261.7 MiB -> 261.7 MiB): other +32 KiB");
    // The same, and another driver gives back as much: the total hides it.
    let masked = balanced(&[(a(), 4, 4), (a(), 8, 0)], &[(b(), 8)]);
    let (drivers, since) = balance(&masked);
    assert_eq!(
        drivers,
        [
            "driver_a: 48 KiB shared, 16 KiB given back, +32 KiB",
            "driver_b: 0 KiB shared, 32 KiB given back, -32 KiB",
        ]
    );
    assert_eq!(since, "no change");
    let json = json(&show(&masked));
    for want in [
        r#""by_driver":[{"status":"known","reason":"named","values":{"module":"driver_a","shared_pages":"12","shared_bytes":"49152","given_back_pages":"4","given_back_bytes":"16384","given_back_old_pages":"0","given_back_old_bytes":"0","change_pages":"8","change_bytes":"32768","exact":true}},"#,
        r#""given_back_old_pages":"8","given_back_old_bytes":"32768","change_pages":"-8","change_bytes":"-32768","exact":true}}]"#,
        r#""gave_back":[{"status":"known","reason":"named","values":{"function":"b_free","module":"driver_b","calls":"2","pages":"8","bytes":"32768"}}]"#,
    ] {
        assert!(json.contains(want), "{want}: {json}");
    }
    // Nothing happened: no line.
    let nothing = balanced(&[], &[]);
    assert_eq!(balance(&nothing), (Vec::new(), "no change".to_string()));
    let page = text(&show(&nothing));
    assert!(line(&page, "still shared").ends_with("none: no new sharing was seen"));
}

#[test]
fn drivers_without_a_module_and_pools_have_their_own_words() {
    let pair = balanced(
        &[
            (named("swiotlb_dyn_alloc", None), 1024, 0),
            (named("dma_direct_alloc", None), 2, 0),
            (Sharer::unnamed("stack-not-read"), 2, 1),
            (Sharer::unnamed("stack-not-kept"), 1, 0),
        ],
        &[],
    );
    assert_eq!(
        balance(&pair).0,
        [
            "the I/O bounce pool grew: +4.0 MiB",
            "caller not known: 12 KiB shared, 4 KiB given back, +8 KiB",
            "built into the kernel: 8 KiB shared, 0 KiB given back, +8 KiB",
        ]
    );
    let json = json(&show(&pair));
    for want in [
        r#"{"status":"known","reason":"pool-grew","values":{"function":"swiotlb_dyn_alloc","shared_pages""#,
        r#"{"status":"known","reason":"caller-not-known","values":{"shared_pages""#,
        r#"{"status":"known","reason":"named","values":{"built_in":true,"shared_pages""#,
    ] {
        assert!(json.contains(want), "{want}: {json}");
    }
}

#[test]
fn many_drivers_are_cut_in_the_text_only() {
    let shares: Vec<_> = (1..=8)
        .map(|n| (named("f", Some(&format!("m{n}"))), n, 0))
        .collect();
    let pair = balanced(&shares, &[]);
    let (lines, _) = balance(&pair);
    assert_eq!(lines.len(), 7);
    assert!(lines[0].starts_with("m8: ") && lines[5].starts_with("m3: "));
    assert_eq!(lines[6], "and 2 more (--format json lists all)");
    let screen = show(&pair);
    let all = screen.lines.iter().filter(|f| f.id == "by-driver");
    assert_eq!(all.count(), 8);
}

#[test]
fn a_balance_is_exact_when_the_calls_are_proven() {
    // Pages with a failed return: of new and of old memory. The tables agree or
    // were not compared; other old memory came back or did not.
    let of = |failed: u64, failed_old: u64, agrees: bool, old: u64| {
        let a = || named("a_alloc", Some("driver_a"));
        let back: Vec<_> = (old > 0).then(|| (a(), old)).into_iter().collect();
        let pair = edited(balanced(&[(a(), 4, 0)], &back), |s| {
            let sharing = s.exposure.sharing.as_mut().unwrap();
            sharing.ranges[0].failed_pages = failed;
            sharing.failed_unseen_pages = failed_old;
            if old > 0 {
                sharing.returned_before[0].failed_pages = failed_old;
            } else if failed_old > 0 {
                sharing.returned_before = vec![ReturnedBefore {
                    caller: a(),
                    ..failed_before(failed_old)
                }];
            }
            if !agrees {
                sharing.crosscheck = "unknown".into();
                sharing.crosscheck_reason = "sweep-missing".into();
                sharing.crosscheck_pages = None;
            }
            sharing.validate().expect("coherent");
        });
        let screen = show(&pair);
        let line = line(&text(&screen), "by driver")[22..].to_string();
        let exact = value(fact(&screen, "by-driver"), "exact");
        assert_eq!(exact == "false", line.contains(", not exact: "), "{line}");
        line.split_once(", not exact: ")
            .map_or(String::new(), |(_, why)| why.to_string())
    };
    let failed = "a return failed";
    for (case, want) in [
        ((0, 0, false, 0), ""),
        ((0, 0, true, 8), ""),
        // Equal sums: the failed calls changed nothing.
        ((2, 0, true, 0), ""),
        ((0, 2, true, 0), ""),
        ((2, 0, false, 0), failed),
        ((0, 2, false, 0), failed),
        // One of them hides the other.
        ((2, 0, true, 8), failed),
        ((0, 2, true, 8), failed),
        ((0, 0, false, 8), "32 KiB not seen being shared"),
    ] {
        assert_eq!(of(case.0, case.1, case.2, case.3), want, "{case:?}");
    }
}

/// The failed return of one driver and the old memory of another can hide each
/// other, so neither is exact.
#[test]
fn a_failed_return_puts_the_old_memory_of_another_driver_in_doubt() {
    let a = || named("a_alloc", Some("driver_a"));
    let b = || named("b_free", Some("driver_b"));
    let pair = edited(balanced(&[(a(), 4, 0)], &[(b(), 8)]), |s| {
        s.exposure.sharing.as_mut().unwrap().ranges[0].failed_pages = 2;
    });
    assert_eq!(
        balance(&pair).0.join(" "),
        "driver_b: 0 KiB shared, 32 KiB given back, -32 KiB, not exact: 32 KiB not seen \
         being shared driver_a: 16 KiB shared, 0 KiB given back, +16 KiB, not exact: a \
         return failed"
    );
    let page = text(&show(&pair));
    assert!(line(&page, "given back").contains("32 KiB more came back, not seen"));
}

/// A pool that gave memory back did not only grow.
#[test]
fn a_pool_that_shrank_has_a_neutral_name() {
    let pair = balanced(&[(named("atomic_pool_expand", None), 4, 4)], &[]);
    let line = "a pool of the kernel: 16 KiB shared, 16 KiB given back, no change";
    assert_eq!(balance(&pair).0, [line]);
}

#[test]
fn no_balance_where_the_calls_cannot_be_relied_on() {
    let screen = show(&with_sharing(|s| {
        s.complete = false;
        s.reason = "records-lost".into();
    }));
    let [driver, kept] = ["by-driver", "still-shared"].map(|id| fact(&screen, id));
    assert_eq!(driver.status, Status::Unknown);
    assert_eq!(driver.reason, kept.reason);
    let page = text(&screen);
    assert!(!page.contains("by driver"), "{page}");
    assert!(json(&screen).contains(r#""gave_back":[]"#));
}

#[test]
fn a_function_that_says_why_is_explained() {
    for (function, why) in [
        ("swiotlb_dyn_alloc", "the I/O bounce pool grew"),
        (
            "system_heap_allocate",
            "a program asked for it through /dev/dma_heap",
        ),
    ] {
        let page = text(&show(&with_sharing(|s| {
            let who = &mut s.ranges[0].sharer;
            who.function = function.into();
            (who.module, who.module_loaded_at_end) = (None, None);
        })));
        let page = page.split_whitespace().collect::<Vec<_>>().join(" ");
        let said = format!("called from {function}: {why},");
        assert!(page.contains(&said), "{page}");
    }
}

#[test]
fn non_snp_guest_withholds_the_total() {
    let screen = show(&ordinary());
    let total = fact(&screen, "shared-at-end");
    assert_eq!(total.status, Status::Known);
    assert_eq!(total.reason, "no-memory-encryption");
    assert!(
        total
            .values
            .iter()
            .all(|(k, _)| *k != "shared-bytes" && *k != "shared-pages")
    );
    // The text has one answer instead; the facts stay as they are.
    for id in [
        "still-shared",
        "given-back",
        "failed-returns",
        "page-table-check",
        "given-back-late",
    ] {
        assert_eq!(fact(&screen, id).reason, "no-memory-encryption", "{id}");
    }
    assert_eq!(
        value(fact(&screen, "guest"), "platform"),
        "ordinary guest, no memory encryption"
    );
    // What does not need SNP is still there.
    assert_eq!(fact(&screen, "disks").status, Status::Known);
    assert!(!has_unknown(&screen));
    // A Hyper-V guest also says SNP; only the cell tells.
    let hyperv = edited(snp(), |s| {
        for source in &mut s.exposure.sources {
            source.platform_cell = "hyper-v".into();
        }
    });
    let screen = show(&hyperv);
    assert_eq!(fact(&screen, "shared-at-end").status, Status::Unknown);
    assert_eq!(
        value(fact(&screen, "guest"), "platform"),
        "AMD SEV-SNP on Hyper-V"
    );
}

/// The same recording from a guest of another type. On TDX the kernel counts
/// `kernel` pages.
fn guest_of(mode: &str, cell: &str, kernel: Option<u64>) -> Pair {
    edited(snp(), |s| {
        s.env_mode = mode.into();
        for source in &mut s.exposure.sources {
            source.platform_cell = cell.into();
        }
        let Some(kernel) = kernel else { return };
        for sample in &mut s.exposure.samples {
            let marks = |(key, _): &mut (String, u64)| key == "direct-enc-marked-slots";
            if sample.counts.extract_if(.., marks).count() > 0 {
                let new = [
                    ("direct-shared-marked-slots", 65_962),
                    ("kernel-shared-slots", kernel),
                ];
                let new = new.map(|(key, n)| (key.to_string(), n));
                sample.counts.extend(new);
                sample.counts.sort();
            }
        }
    })
}

#[test]
fn a_type_that_nobody_tested_says_so() {
    let ask = "Please tell us what you see: https://github.com/mingulov/memveil/issues\n";
    for (mode, cell, kernel, name) in [
        ("sev", "sev", None, "AMD SEV"),
        ("sev-es", "sev-es", None, "AMD SEV-ES"),
        ("tdx", "tdx", Some(65_962), "Intel TDX"),
    ] {
        let screen = show(&guest_of(mode, cell, kernel));
        let total = fact(&screen, "shared-at-end");
        assert_eq!(total.status, Status::Known, "{name}: {total:?}");
        assert_eq!(value(fact(&screen, "guest"), "tested"), "false");
        let page = text(&screen);
        let line = format!("Not tested on a real {name} guest. {ask}");
        assert!(page.contains(&line), "{page}");
        assert_eq!(fact(&screen, "page-table-check").status, Status::Known);
    }
    assert!(!text(&show(&snp())).contains("Not tested"));
    let hyperv = show(&guest_of("tdx", "hyper-v", Some(65_962)));
    assert_eq!(fact(&hyperv, "shared-at-end").status, Status::Unknown);
    let page = text(&hyperv);
    assert!(!page.contains("Not tested"));
    let why = "on Hyper-V, and nothing that can be relied on says how it isolates this guest";
    assert!(line(&page, "SHARED AT THE END").ends_with(why), "{page}");
}

/// A guest that only Hyper-V names, with these pages in its kernel's list.
fn listed(kind: &str, classes: &[(&str, u64)]) -> Pair {
    edited(snp(), |s| {
        (s.env_mode, s.env_detection) = ("unknown".into(), "unverified".into());
        for source in &mut s.exposure.sources {
            source.platform_cell = "hyper-v".into();
        }
        for sample in &mut s.exposure.samples {
            for (key, n) in &mut sample.counts {
                if key == "direct-enc-marked-slots" {
                    *n = 0;
                    let more = classes.iter().map(|(key, n)| (key.to_string(), *n));
                    sample.counts.extend(more);
                    sample.counts.sort();
                    break;
                }
            }
        }
        s.evidence.push(EvidenceItem {
            item_type: "provenance".into(),
            source: HYPERVISOR_ISOLATION.into(),
            interpretation: format!("{kind} paravisor=absent (stated by the hypervisor)"),
        });
    })
}

const VBS: [(&str, u64); 10] = [
    ("dma-pool-slots", 384),
    ("kernel-shared-slots", 70_619),
    ("pool-slots", 65_536),
    ("shared-pool-slots", 65_536),
    ("shared-unmarked-slots", 5083),
    ("vmbus-channels", 5),
    ("vmbus-hidden-buffers", 0),
    ("vmbus-hidden-rings", 0),
    ("vmbus-network-slots", 4351),
    ("vmbus-ring-slots", 344),
];

#[test]
fn an_isolated_guest_of_hyperv_has_its_own_places() {
    let screen = show(&listed("vbs", &VBS));
    let guest = fact(&screen, "guest");
    assert_eq!(guest.status, Status::Known);
    assert_eq!(guest.reason, "stated-by-the-hypervisor");
    assert_eq!(value(guest, "type"), "vbs");
    assert_eq!(guest.get("tested"), None);
    let total = fact(&screen, "shared-at-end");
    assert_eq!(value(total, "shared-pages"), "70619");
    let rings = fact(&screen, "vmbus-rings");
    assert_eq!(rings.reason, "pages-in-the-kernels-list-of-shared-pages");
    for (key, n) in [
        ("pages", "344"),
        ("vmbus-channels", "5"),
        ("vmbus-hidden-rings", "0"),
        ("vmbus-hidden-buffers", "0"),
    ] {
        assert_eq!(value(rings, key), n);
    }
    // It is in the list, without a name.
    assert!(screen.lines.iter().all(|f| f.id != "kernel-image"));
    let page = text(&screen);
    for want in [
        "Hyper-V with VBS isolation, memory is not encrypted, stated by the hypervisor",
        "  I/O bounce pool     256.0 MiB",
        "  network buffers     17.0 MiB, receive and send buffers of the Hyper-V",
        "  device messages     1.3 MiB, 5 device channels, readable by the host",
        "  other               16 KiB, owner not identified",
    ] {
        assert!(page.contains(want), "{want}\n{page}");
    }
    assert!(!page.contains("Not tested"), "{page}");

    // Nobody had one of the others.
    for (kind, name) in [
        ("sev-snp", "AMD SEV-SNP on Hyper-V"),
        ("tdx", "Intel TDX on Hyper-V"),
        ("unknown", "Hyper-V with isolation"),
    ] {
        let page = text(&show(&listed(kind, &VBS)));
        let line = format!("Not tested on a real {name} guest.");
        assert!(page.contains(&line), "{page}");
    }
    let page = |counts: &[(&str, u64)]| {
        let page = text(&show(&listed("vbs", counts)));
        page.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    for (rings, data, want) in [
        (
            5,
            5,
            "the host cannot read the messages of 5 and the data of 5 of them",
        ),
        (
            3,
            0,
            "the host cannot read the messages of 3 and the data of 0 of them",
        ),
        (
            0,
            1,
            "the host cannot read the messages of 0 and the data of 1 of them",
        ),
    ] {
        let mut hidden = VBS;
        for (key, n) in [
            ("vmbus-hidden-rings", rings),
            ("vmbus-hidden-buffers", data),
        ] {
            let at = hidden.iter().position(|row| row.0 == key);
            hidden[at.expect("a row")].1 = n;
        }
        let page = page(&hidden);
        let want = format!("5 device channels, {want}");
        assert!(page.contains(&want), "{want}\n{page}");
    }
    let mut hidden: Vec<_> = VBS.to_vec();
    hidden.retain(|row| !row.0.starts_with("vmbus-hidden"));
    hidden.push(("vmbus-hidden-rings", 3));
    let want = "the messages of 3 of them, their data: not known";
    assert!(page(&hidden).contains(want), "{}", page(&hidden));
    hidden.pop();
    hidden.push(("vmbus-hidden-rings", 0));
    let want = "the host can read their messages, their data: not known";
    assert!(page(&hidden).contains(want), "{}", page(&hidden));

    // Without a look at the devices, and without the list.
    let screen = show(&listed("vbs", &VBS[..5]));
    for id in ["vmbus-rings", "vmbus-network"] {
        assert_eq!(fact(&screen, id).status, Status::Unknown);
    }
    let page = text(&show(&listed("vbs", &[])));
    let why = "unknown: this kernel keeps no list of the pages that it shares, or does not let it be found";
    let line = line(&page, "SHARED AT THE END");
    assert!(line.ends_with(why), "{line}");
}

#[test]
fn network_bytes_and_host_devices_have_a_line() {
    let guest = |counts: Option<[u64; 5]>, types: &[&str], hypervisor: &str| {
        show(&edited(snp(), |s| {
            let samples = &mut s.exposure.samples;
            let at = samples
                .iter()
                .position(|s| s.sample_id == network::SAMPLE_ID);
            let at = at.expect("a sample");
            match counts {
                Some(counts) => {
                    for (row, n) in samples[at].counts.iter_mut().zip(counts) {
                        row.1 = n;
                    }
                }
                None => drop(samples.remove(at)),
            }
            let facts = s.exposure.guest_facts.as_mut().expect("facts");
            facts.device_types = types.iter().map(|t| t.to_string()).collect();
            facts.hypervisor = hypervisor.into();
        }))
    };
    let kinds = ["virtio-block", "virtio-network"];
    let screen = guest(Some([5 << 20, 2048, 1, 0, 0]), &kinds, "kvm");
    let network = fact(&screen, "network");
    assert_eq!(network.reason, "counted-by-the-network-devices");
    assert_eq!(value(network, "received-bytes"), "5242880");
    let page = text(&screen);
    for want in [
        "HOST DEVICES          virtio-block, virtio-network: their drivers here take data",
        "NETWORK               5.0 MiB received and 2 KiB sent while recording, by 1",
    ] {
        assert!(page.contains(want), "{want}\n{page}");
    }
    let screen = guest(Some([0, 0, 1, 2, 0]), &kinds, "kvm");
    let network = fact(&screen, "network");
    assert_eq!(network.reason, "not-every-network-device");
    assert!(network.is_lower_bound());
    let page = text(&screen);
    let least = "at least 0 KiB received and at least 0 KiB sent while recording, by 1 device, 2";
    assert!(page.contains(least), "{page}");
    // New buffers of a driver, as with `ethtool -G`.
    let screen = guest(Some([12 << 10, 4 << 10, 1, 0, 1]), &kinds, "Microsoft Hv");
    let network = fact(&screen, "network");
    assert_eq!(network.reason, "counters-started-again");
    assert!(network.is_lower_bound() && network.status == Status::Known);
    let page = text(&screen);
    let page = page.split_whitespace().collect::<Vec<_>>().join(" ");
    let least = "at least 12 KiB received and at least 4 KiB sent while recording, by 1 device whose counters started again:";
    assert!(page.contains(least), "{page}");
    // Nothing was compared: no number.
    let screen = guest(Some([0, 0, 0, 1, 0]), &kinds, "kvm");
    let network = fact(&screen, "network");
    assert_eq!(network.status, Status::Unknown);
    assert_eq!(network.get("received-bytes"), None);
    let page = text(&guest(Some([0; 5]), &kinds, "kvm"));
    assert!(page.contains("no network device is visible here"), "{page}");
    // Not read is not zero.
    let screen = guest(None, &[], "kvm");
    for id in ["network", "host-devices"] {
        assert_eq!(fact(&screen, id).status, Status::Unknown);
    }
    // Real devices are nobody's gift.
    let screen = guest(Some([0, 0, 1, 0, 0]), &kinds, "none");
    assert!(screen.lines.iter().all(|f| f.id != "host-devices"));
}

#[test]
fn tdx_counts_that_differ_are_both_named() {
    let screen = show(&guest_of("tdx", "tdx", Some(512)));
    assert_eq!(
        fact(&screen, "shared-at-end").reason,
        "kernel-count-differs"
    );
    let page = text(&screen);
    let line = line(&page, "SHARED AT THE END");
    let both = "the kernel counts 512 shared pages, the page tables show 65962";
    assert!(line.ends_with(both), "{line}");
}

const LEFT_OUT: [&str; 6] = [
    "not supported here yet",
    "SHARED AT THE END",
    "SHARED DURING THE RECORDING",
    "GIVEN BACK LATE",
    "I/O bounce pool",
    "total",
];

#[test]
fn an_ordinary_vm_gets_one_answer() {
    for hypervisor in ["kvm", "hyper-v"] {
        let screen = show(&machine_on(hypervisor));
        let page = text(&screen);
        assert_eq!(
            page,
            "\
Memory this guest shares with the host
ordinary VM, no memory encryption, kernel 7.0.0-1021-aws

SHARED WITH THE HOST  all of it: without memory encryption the host can read all memory of this VM

DISKS                 2 not encrypted by dm-crypt: the host can read their blocks unless encrypted higher up
  no dm-crypt         root on nvme0n1p1 (ext4), boot on nvme0n1p15 (vfat)
  dm-crypt            data on dm-0 (xfs)
NETWORK               3.0 MiB received and 40 KiB sent while recording, by 1 device: the host can read what programs do not encrypt
DEVICE MEMORY         8 ranges listed, outside RAM

This shows what the host CAN read. It cannot show what the host DID read.
It trusts the guest kernel. It is not attestation and not a verdict.
"
        );
        for word in LEFT_OUT {
            assert!(!page.contains(word), "{word}: {page}");
        }
        // The facts and --strict do not depend on the hypervisor, only the
        // sentence does.
        assert!(!has_unknown(&screen));
        let other = show(&edited(ordinary(), |s| {
            s.exposure.guest_facts = Some(quiet_facts());
        }));
        let facts = |screen: &Screen| -> Vec<_> {
            let lines = screen.lines.iter();
            lines.map(|f| (f.id, f.status, f.reason.clone())).collect()
        };
        assert_eq!(facts(&screen), facts(&other));
        assert!(json(&screen).contains("the host can read all memory of this VM"));
        assert!(json(&other).contains("all of it, if this is a virtual machine: "));
    }
}

#[test]
fn a_machine_without_a_hypervisor_gets_one_answer() {
    let mut pair = machine_on("none");
    pair.0.exposure_facts.extend([
        disk("served-data-host-9p"),
        disk("served-data-network-nfs4"),
    ]);
    let pair = edited(pair, |s| {
        let sample = &mut s.exposure.samples[2];
        let served = [("served-host", 1), ("served-network", 1)];
        let served = served.map(|(k, n): (&str, u64)| (k.to_string(), n));
        sample.counts.extend(served);
    });
    let screen = show(&pair);
    let page = text(&screen);
    assert_eq!(
        page,
        "\
Memory shared with a host
no hypervisor is reported, kernel 7.0.0-1021-aws

SHARED WITH THE HOST  unknown: no hypervisor is reported. On real hardware there is no host; a VM can hide its hypervisor, and then the host can read all memory that is not encrypted

DISKS                 2 not encrypted by dm-crypt: a host, if there is one, can read their blocks unless encrypted higher up
  no dm-crypt         root on nvme0n1p1 (ext4), boot on nvme0n1p15 (vfat)
  dm-crypt            data on dm-0 (xfs)
NOT DISKS             1 shared folder: data (9p)
                      1 over the network: data (nfs4), encryption not known
NETWORK               3.0 MiB received and 40 KiB sent while recording, by 1 device: a host, if there is one, can read what programs do not encrypt
DEVICE MEMORY         8 ranges listed, outside RAM

This shows what the host CAN read. It cannot show what the host DID read.
It trusts the guest kernel. It is not attestation and not a verdict.
"
    );
    for word in LEFT_OUT {
        assert!(!page.contains(word), "{word}: {page}");
    }
    assert!(has_unknown(&screen));
    let line = json(&screen);
    assert!(line.contains(r#""served_by_the_host":"1""#), "{line}");
    assert!(
        line.contains(r#""shared_at_end":{"status":"unknown""#),
        "{line}"
    );
}

#[test]
fn an_ordinary_machine_without_a_named_hypervisor_makes_no_claim() {
    for pair in [ordinary(), machine_on("")] {
        let page = text(&show(&pair));
        let first = "Memory shared with a host\nordinary machine, no memory encryption, kernel 7.0.0-1021-aws\n";
        assert!(page.starts_with(first), "{page}");
        assert_eq!(
            line(&page, "SHARED WITH"),
            "SHARED WITH THE HOST  all of it, if this is a virtual machine: without memory encryption its host can read all memory"
        );
        for word in LEFT_OUT {
            assert!(!page.contains(word), "{word}: {page}");
        }
    }
}

const ALL_OF_IT: &str = "can read all";

#[test]
fn a_vm_without_marked_pages_is_ordinary_on_every_cpu() {
    for cpu in NOT_INTEL.into_iter().chain(["GenuineIntel-6", ""]) {
        let screen = show(&vm(cpu, Some(0)));
        assert_eq!(screen.machine, Machine::OrdinaryVm, "{cpu}");
        assert!(text(&screen).contains(ALL_OF_IT) && json(&screen).contains(ALL_OF_IT));
    }
    // SEV does not exist on Intel, and a TDX guest shows its flag.
    let screen = show(&vm("GenuineIntel-6", None));
    assert_eq!(screen.machine, Machine::OrdinaryVm);
    assert_eq!(
        value(fact(&screen, "guest"), "platform"),
        "ordinary guest, no memory encryption"
    );
    // A sweep that is not complete can still have read the marks.
    let partial = edited(vm("AuthenticAMD-25", Some(0)), |s| {
        s.exposure.samples[1].quality[0].status = "partial".into();
    });
    assert_eq!(show(&partial).machine, Machine::OrdinaryVm);
}

#[test]
fn marked_pages_mean_that_memory_encryption_is_active() {
    for cpu in NOT_INTEL.into_iter().chain([""]) {
        let screen = show(&vm(cpu, Some(900_000)));
        let (page, line) = (text(&screen), json(&screen));
        assert_eq!(screen.machine, Machine::Other, "{cpu}");
        let first = "Memory this guest shares with the host\nmemory encryption is active, type not known, kernel 7.0.0-1021-aws\n";
        assert!(page.starts_with(first), "{page}");
        assert_eq!(
            fact(&screen, "shared-at-end").reason,
            "platform-not-supported"
        );
        assert!(page.contains("SHARED AT THE END     unknown: not supported here yet\n"));
        for said in [&page, &line] {
            for word in [ALL_OF_IT, "no memory encryption", "ordinary"] {
                assert!(!said.contains(word), "{word}: {said}");
            }
        }
    }
    // One sweep with marks is enough.
    let first_only = edited(vm("AuthenticAMD-25", Some(900_000)), |s| {
        let close = &mut s.exposure.samples[1].counts;
        let mark = close.iter_mut().find(|(k, _)| k.contains("enc-marked"));
        mark.unwrap().1 = 0;
    });
    assert_eq!(show(&first_only).machine, Machine::Other);
}

#[test]
fn without_the_marks_only_intel_is_called_ordinary() {
    let nothing_mapped = |s: &mut Session| {
        let sweeps = s.exposure.samples[..2].iter_mut();
        for (key, n) in sweeps.flat_map(|sample| &mut sample.counts) {
            if key != "direct-unmapped-slots" {
                *n = 0;
            }
        }
    };
    let mut pairs: Vec<Pair> = NOT_INTEL.map(|cpu| vm(cpu, None)).into();
    pairs.push(edited(vm("AuthenticAMD-25", Some(0)), nothing_mapped));
    pairs.push(edited(vm("AuthenticAMD-25", Some(0)), |s| {
        for sample in &mut s.exposure.samples[..2] {
            sample.counts.clear();
        }
    }));
    for pair in pairs {
        let screen = show(&pair);
        let (page, line) = (text(&screen), json(&screen));
        assert_eq!(screen.machine, Machine::Other);
        let first = "Memory this guest shares with the host\nno sign of memory encryption, not proven on this CPU, kernel 7.0.0-1021-aws\n";
        assert!(page.starts_with(first), "{page}");
        for id in ["shared-at-end", "still-shared", "given-back-late"] {
            assert_eq!(fact(&screen, id).reason, "encryption-not-known", "{id}");
        }
        let why = "SHARED AT THE END     unknown: it is not known whether memory is encrypted\n";
        assert!(page.contains(why), "{page}");
        assert_eq!(page.matches("only the page tables show").count(), 1);
        assert!(page.contains("sudo and a kernel that"), "{page}");
        for said in [&page, &line] {
            for word in [ALL_OF_IT, "ordinary", "supported"] {
                assert!(!said.contains(word), "{word}: {said}");
            }
        }
    }
}

/// A stopped closing sweep does not take the proof of the first one away.
#[test]
fn either_sweep_can_show_that_no_page_is_marked() {
    for gone in ["direct-map-baseline", "direct-map-close"] {
        let pair = edited(vm("AuthenticAMD-25", Some(0)), |s| {
            s.exposure.samples.retain(|s| s.sample_id != gone);
        });
        assert_eq!(show(&pair).machine, Machine::OrdinaryVm, "{gone}");
    }
}

/// A killed recorder leaves no guest facts.
#[test]
fn a_cpu_that_was_not_recorded_is_not_judged() {
    let screen = show(&edited(ordinary(), |s| set_marks(s, None)));
    let (page, line) = (text(&screen), json(&screen));
    assert_eq!(screen.machine, Machine::Other);
    let first = "Memory this guest shares with the host\nno sign of memory encryption, the CPU was not recorded, kernel ";
    assert!(page.starts_with(first), "{page}");
    assert_eq!(
        fact(&screen, "shared-at-end").reason,
        "encryption-not-known"
    );
    assert!(page.contains("let the recording finish"), "{page}");
    for said in [&page, &line] {
        for word in [ALL_OF_IT, "ordinary", "this CPU", "sudo"] {
            assert!(!said.contains(word), "{word}: {said}");
        }
    }
    assert!(!page.contains("sudo memveil"), "{page}");
}

/// The recorder names only the CPU vendors it knows. Recording again does not
/// change that.
#[test]
fn a_cpu_of_another_vendor_is_not_called_unrecorded() {
    let screen = show(&vm("", None));
    let page = text(&screen);
    assert_eq!(screen.machine, Machine::Other);
    let first = "no sign of memory encryption, not proven on this CPU, kernel ";
    assert!(page.contains(first), "{page}");
    assert!(page.contains("only the page tables show"), "{page}");
    assert!(!page.contains("let the recording finish"), "{page}");
    // The page tables settle it.
    assert_eq!(show(&vm("", Some(0))).machine, Machine::OrdinaryVm);
}

/// A guest whose kernel shows the `sev` flag and no guest node.
fn sev_flag(marked: Option<u64>) -> Pair {
    edited(vm("AuthenticAMD-25", marked), |s| {
        s.env_mode = "unknown".into();
        s.env_detection = "unverified".into();
        for source in &mut s.exposure.sources {
            source.platform_cell = "unknown".into();
        }
    })
}

#[test]
fn a_guest_with_the_sev_flag_alone_gets_the_long_screen() {
    let active = "memory encryption is active, type not known";
    for (marked, platform, why) in [
        (Some(900_000), active, "not supported here yet"),
        (
            Some(0),
            "the guest type was not identified",
            "the guest type was not identified",
        ),
        (
            None,
            "the guest type was not identified",
            "the guest type was not identified",
        ),
    ] {
        let screen = show(&sev_flag(marked));
        let (page, line) = (text(&screen), json(&screen));
        assert_eq!(screen.machine, Machine::Other);
        assert_eq!(fact(&screen, "guest").status, Status::Unknown);
        let first = format!("Memory this guest shares with the host\n{platform}, kernel ");
        assert!(page.starts_with(&first), "{page}");
        let total = format!("SHARED AT THE END     unknown: {why}\n");
        assert!(page.contains(&total), "{page}");
        assert!(page.contains("\nDISKS                 2 not encrypted"));
        assert!(page.contains("\nDEVICE MEMORY         8 ranges listed"));
        for said in [&page, &line] {
            for word in [ALL_OF_IT, "no memory encryption", "ordinary"] {
                assert!(!said.contains(word), "{word}: {said}");
            }
        }
        // Only a recorder with root reads the page tables.
        assert_eq!(page.contains("sudo"), marked.is_none(), "{page}");
    }
}

#[test]
fn root_of_a_container_is_not_told_to_use_sudo() {
    let mut screen = show(&ordinary());
    let at = screen.lines.iter().position(|f| f.id == "device-memory");
    let hidden = Fact::unknown("device-memory", "needs-root", "needs root").with("note", "sudo");
    screen.lines[at.unwrap()] = hidden;
    needs_root_outside(&mut screen);
    let page = text(&screen);
    let want = "DEVICE MEMORY         unknown: needs root outside a container, the kernel hides the addresses\n";
    assert!(page.contains(want), "{page}");
    assert!(!json(&screen).contains("sudo"));
}

/// A VM can hide its hypervisor: in no state does that read as good news.
#[test]
fn a_missing_hypervisor_is_never_good_news() {
    let answer = "unknown: no hypervisor is reported. On real hardware there is no host; a VM can hide its hypervisor, and then the host can read all memory that is not encrypted";
    for cpu in NOT_INTEL.into_iter().chain(["GenuineIntel-6", ""]) {
        for marked in [Some(0), None, Some(900_000)] {
            let screen = show(&edited(vm(cpu, marked), |s| {
                s.exposure.guest_facts.as_mut().unwrap().hypervisor = "none".into();
            }));
            let what = format!("{cpu} {marked:?}");
            let (page, line) = (text(&screen), json(&screen));
            assert!(has_unknown(&screen), "{what}");
            assert_eq!(fact(&screen, "shared-at-end").status, Status::Unknown);
            for said in [&page, &line] {
                for word in [
                    "so there is no host",
                    "nothing to show",
                    "not a virtual",
                    "ordinary",
                ] {
                    assert!(!said.contains(word), "{word}: {said}");
                }
                assert!(LIMITS.iter().all(|limit| said.contains(limit)), "{said}");
            }
            let platform = value(fact(&screen, "guest"), "platform");
            if marked == Some(900_000) {
                // Marked pages say more than the flag.
                assert_eq!(screen.machine, Machine::Other, "{what}");
                assert_eq!(platform, "memory encryption is active, type not known");
                assert!(page.contains("SHARED AT THE END     unknown: "), "{page}");
                continue;
            }
            assert_eq!(screen.machine, Machine::NoHypervisor, "{what}");
            assert_eq!(platform, "no hypervisor is reported");
            assert_eq!(
                self::line(&page, "SHARED WITH"),
                format!("SHARED WITH THE HOST  {answer}")
            );
            let why = value(fact(&screen, "shared-at-end"), "why");
            assert_eq!(Some(why), answer.strip_prefix("unknown: "), "{what}");
        }
    }
    // Without root the page tables were not read, and they could tell.
    let hidden = edited(vm("AuthenticAMD-25", None), |s| {
        s.exposure.guest_facts.as_mut().unwrap().hypervisor = "none".into();
    });
    assert!(root_helps(&hidden.1));
    let mut screen = show(&hidden);
    screen
        .lines
        .push(Fact::unknown("root", "root-can-show-more", ""));
    let page = text(&screen);
    assert!(page.contains(answer), "{page}");
    let root = page.matches("Root can show more: sudo memveil shared\n");
    assert_eq!(root.count(), 1, "{page}");
    // A type that was not identified stays that.
    let screen = show(&edited(sev_flag(None), |s| {
        s.exposure.guest_facts.as_mut().unwrap().hypervisor = "none".into();
    }));
    assert_eq!(screen.machine, Machine::Other);
    assert!(text(&screen).contains("unknown: the guest type was not identified"));
}

#[test]
fn a_comparison_leaves_out_what_the_one_answer_covers() {
    use crate::analysis::changes::changes;
    use crate::render::changes::{block, facts};
    let of = |new: &Pair| {
        let found = changes(&new.1, &new.1, [None, None]).unwrap();
        (block(&found, &new.1, &new.1), facts(&found, &new.1, &new.1))
    };
    for pair in [ordinary(), machine_on("kvm"), machine_on("none")] {
        let (block, facts) = of(&pair);
        assert!(block.contains("\n  configuration "), "{block}");
        for word in ["shared total", "sharers", "not supported"] {
            assert!(!block.contains(word), "{word}: {block}");
        }
        assert!(block.contains("  sharing        unknown  not compared: "));
        for id in ["changed-shared-total", "changed-sharers"] {
            let fact = facts.iter().find(|f| f.id == id).unwrap();
            assert_eq!(fact.reason, "no-memory-encryption");
        }
    }
    let (block, _) = of(&vm("AuthenticAMD-25", None));
    let why = "  shared total   unknown  it is not known whether memory is encrypted\n";
    assert!(block.contains(why), "{block}");
    assert!(of(&snp()).0.contains("\n  sharers "));
}

#[test]
fn the_end_of_the_command_stays_on_an_ordinary_machine() {
    let mut screen = show(&machine_on("kvm"));
    let ended = Fact::known("command", "ended").with("exit-status", 3);
    screen.lines.push(ended);
    let page = text(&screen);
    let lines = "of this VM\nCOMMAND               ended with exit status 3\n\nDISKS ";
    assert!(page.contains(lines), "{page}");
    let waited = |ns: u64| {
        let mut screen = show(&machine_on("kvm"));
        let ended = Fact::known("command", "ended").with("exit-status", 0);
        let ended = ended.with(WAITED, ns).with(WAIT_AT_MOST, 30 * S);
        screen.lines.push(ended);
        line(&text(&screen), "COMMAND").to_string()
    };
    let whole = "ended with exit status 0, recorded for 30.0 s more";
    assert!(waited(30 * S).ends_with(whole), "{}", waited(30 * S));
    let early = "ended with exit status 0, recorded for 2.36 s more of at most 30.0 s";
    assert!(
        waited(2_360_000_000).ends_with(early),
        "{}",
        waited(2_360_000_000)
    );
}

/// Memory encryption that is there, stated or in doubt.
#[test]
fn every_other_guest_keeps_the_long_screen() {
    let changed = |edit: fn(&mut Session)| edited(machine_on("hyper-v"), edit);
    let stated = |s: &mut Session| {
        s.evidence.push(EvidenceItem {
            item_type: "provenance".into(),
            source: HYPERVISOR_ISOLATION.into(),
            interpretation: "vbs paravisor=absent".into(),
        });
    };
    let isolated = |s: &mut Session| {
        for source in &mut s.exposure.sources {
            source.platform_cell = "hyper-v".into();
        }
    };
    for pair in [
        changed(|s| s.env_mode = "tdx".into()),
        changed(|s| s.env_mode = "sev".into()),
        changed(|s| s.env_mode = "sev-es".into()),
        changed(|s| s.env_detection = "conflicting".into()),
        changed(stated),
        changed(isolated),
    ] {
        let page = text(&show(&pair));
        assert!(!page.contains("SHARED WITH THE HOST"), "{page}");
        assert!(!page.contains("ordinary VM"), "{page}");
        for said in [&page, &json(&show(&pair))] {
            assert!(!said.contains("all of this guest's memory"), "{said}");
        }
        assert!(
            page.contains("\nState at the end of the recording"),
            "{page}"
        );
        assert!(page.contains("\nSHARED DURING THE RECORDING\n"), "{page}");
        assert!(line(&page, "SHARED AT THE END").contains("unknown: "));
        assert!(line(&page, "GIVEN BACK LATE").contains("unknown: "));
        assert!(page.ends_with(&format!("{}\n{}\n", LIMITS[0], LIMITS[1])));
    }
}

#[test]
fn a_guest_that_was_not_identified_is_not_called_ordinary() {
    let pair = edited(ordinary(), |s| {
        s.env_mode = "unknown".into();
        s.env_detection = "unverified".into();
    });
    let screen = show(&pair);
    assert_eq!(fact(&screen, "guest").status, Status::Unknown);
    let text = text(&screen);
    assert!(!text.contains("ordinary"), "{text}");
    assert!(!text.contains("all of this guest's memory"), "{text}");
    assert!(
        line(&text, "SHARED AT THE END").ends_with("unknown: the guest type was not identified")
    );
}

#[test]
fn unknown_line_names_its_reason() {
    for reason in INCOMPLETE_REASONS {
        let screen = show(&with_sharing(|s| {
            s.complete = false;
            s.reason = reason.into();
        }));
        for id in [
            "still-shared",
            "given-back",
            "failed-returns",
            "given-back-late",
        ] {
            let fact = fact(&screen, id);
            assert_eq!((fact.status, &fact.reason[..]), (Status::Unknown, reason));
        }
        let why = value(fact(&screen, "still-shared"), "why").to_string();
        assert_ne!(why, reason.replace('-', " "), "no words for {reason}");
        assert!(line(&text(&screen), "still shared").contains(&format!("unknown: {why}")));
    }
    for reason in CROSSCHECK_REASONS {
        let screen = show(&with_sharing(|s| {
            s.crosscheck = "unknown".into();
            s.crosscheck_reason = reason.into();
            s.crosscheck_pages = None;
        }));
        let check = fact(&screen, "page-table-check");
        assert_eq!((check.status, &check.reason[..]), (Status::Unknown, reason));
        let why = value(check, "why");
        assert_ne!(why, reason.replace('-', " "), "no words for {reason}");
        assert!(line(&text(&screen), "page tables").contains(&format!("unknown: {why}")));
    }
    let words = words("table-full", &snp().1);
    assert_eq!(words, "more ranges or calls than the recorder can follow");
    // An unknown fact always has a reason and words, whatever the capture.
    for pair in every() {
        for fact in show(&pair).lines {
            if fact.status == Status::Unknown {
                assert!(!fact.reason.is_empty() && !value(&fact, "why").is_empty());
            }
        }
    }
}

#[test]
fn a_difference_withholds_the_ranges_and_gives_the_number() {
    let screen = show(&with_sharing(|s| {
        s.crosscheck = "differs".into();
        s.crosscheck_pages = Some(-4);
    }));
    assert_eq!(fact(&screen, "still-shared").status, Status::Unknown);
    let check = fact(&screen, "page-table-check");
    assert_eq!(check.status, Status::Known);
    assert_eq!(value(check, "pages-fewer-shared-than-the-calls-say"), "4");
    let text = text(&screen);
    assert!(
        line(&text, "page tables").ends_with("16 KiB less shared than the recorded calls say"),
        "{text}"
    );
}

#[test]
fn a_failed_return_is_shown_or_withheld() {
    let failed = |crosscheck: &'static str| {
        show(&with_sharing(move |s| {
            s.ranges[0].failed_pages = 1;
            if crosscheck == "unknown" {
                s.crosscheck = "unknown".into();
                s.crosscheck_reason = "sweep-missing".into();
                s.crosscheck_pages = None;
            }
        }))
    };
    let screen = failed("agrees");
    let line_ = fact(&screen, "failed-returns");
    assert_eq!((line_.status, value(line_, "pages")), (Status::Known, "1"));
    assert!(line(&text(&screen), "could not be undone").ends_with("4 KiB: the return failed"));
    // Without a comparison the kernel may have taken the page back.
    let screen = failed("unknown");
    let line_ = fact(&screen, "failed-returns");
    assert_eq!(
        (line_.status, value(line_, "pages")),
        (Status::Unknown, "1")
    );
    let text = text(&screen);
    let withheld = line(&text, "could not be undone");
    assert!(
        withheld.ends_with("unknown for 4 KiB: a call failed and may have changed some pages"),
        "{withheld}"
    );
    // So the rest is what is still shared at least, for its callers too.
    let kept = fact(&screen, "still-shared");
    assert_eq!(
        (value(kept, "pages"), value(kept, "lower-bound")),
        ("1", "true")
    );
    assert!(
        line(&text, "still shared").contains("at least 4 KiB in 1 range or more, "),
        "{text}"
    );
    let caller = fact(&screen, "called-from");
    assert_eq!(value(caller, "lower-bound"), "true");
    assert!(
        line(&text, "called from").ends_with("module sev_guest, at least 4 KiB in 1 range or more")
    );
    assert_eq!(value(fact(&screen, "given-back"), "lower-bound"), "true");
    // The time of a page in doubt is not known.
    assert!(
        line(&text, "given back").ends_with("at least 20 KiB"),
        "{text}"
    );
    assert!(!json(&screen).contains("held_at_most_ns"));
    // Settled numbers carry no such field.
    assert!(!json(&failed("agrees")).contains("lower_bound"));
    assert!(!json(&show(&snp())).contains("lower_bound"));
}

/// Pages shared before the recording that its caller could not take back.
fn failed_before(failed_pages: u64) -> ReturnedBefore {
    ReturnedBefore {
        caller: Sharer::unnamed("stack-not-read"),
        calls: 0,
        pages: 0,
        failed_pages,
        first: None,
        last: None,
    }
}

/// Pages shared before the recording, back between these two calls.
fn before(pages: u64, first: (u64, u64), last: (u64, u64)) -> ReturnedBefore {
    ReturnedBefore {
        calls: 2,
        pages,
        failed_pages: 0,
        first: Some(first),
        last: Some(last),
        ..failed_before(0)
    }
}

#[test]
fn a_failed_return_of_memory_shared_before_is_shown() {
    let show = |seen: u64, unseen: u64, compared: bool| {
        show(&with_sharing(move |s| {
            s.ranges[0].failed_pages = seen;
            s.failed_unseen_pages = unseen;
            if unseen > 0 {
                s.returned_before = vec![failed_before(unseen)];
            }
            if !compared {
                s.crosscheck = "unknown".into();
                s.crosscheck_reason = "sweep-missing".into();
                s.crosscheck_pages = None;
            }
        }))
    };
    let tail = |screen: &Screen| line(&text(screen), "could not be undone")[22..].to_string();
    let screen = show(0, 2, true);
    assert_eq!(
        tail(&screen),
        "8 KiB: the return failed; not seen being shared"
    );
    let failed = fact(&screen, "failed-returns");
    assert_eq!(
        (failed.status, value(failed, "pages")),
        (Status::Known, "2")
    );
    assert_eq!(value(failed, "of-these-pages-without-a-share-seen"), "2");
    assert_eq!(
        tail(&show(1, 2, true)),
        "12 KiB: the return failed; 8 KiB of it not seen being shared"
    );
    // Without a comparison the kernel may have taken pages back.
    let screen = show(0, 2, false);
    assert_eq!(fact(&screen, "failed-returns").status, Status::Unknown);
    assert_eq!(
        tail(&screen),
        "unknown for 8 KiB: a call failed and may have changed some pages; not seen being shared"
    );
    // What was seen being shared is not in doubt.
    let kept = fact(&screen, "still-shared");
    assert!(kept.values.iter().all(|(key, _)| *key != "lower-bound"));
    assert_eq!(tail(&show(0, 0, true)), "none seen");
}

#[test]
fn nothing_shared_is_said_as_that() {
    for (agrees, want) in [
        (
            true,
            "none; 12 KiB more that was shared before the recording",
        ),
        // Only the page tables tell whether it was shared at all.
        (false, "none; 12 KiB more came back, not seen being shared"),
    ] {
        let screen = show(&old_only(
            agrees,
            before(3, (13 * S, 14 * S), (20 * S, 21 * S)),
        ));
        let text = text(&screen);
        assert!(line(&text, "still shared").ends_with("none: no new sharing was seen"));
        assert!(line(&text, "given back").ends_with(want), "{text}");
        assert!(
            line(&text, "GIVEN BACK LATE").ends_with("none in the 10.0 s after the workload ended"),
            "{text}"
        );
        assert_eq!(
            value(fact(&screen, "given-back-late"), "old-pages-at-most"),
            "0"
        );
        assert_eq!(has_unknown(&screen), !agrees);
    }
}

/// No range, and these pages that were shared before the recording.
fn old_only(agrees: bool, group: ReturnedBefore) -> Pair {
    with_sharing(move |s| {
        s.ranges.clear();
        (s.shared_pages, s.returned_pages) = (0, 0);
        s.returned_unseen_pages = group.pages;
        s.returned_before = vec![group];
        if !agrees {
            s.crosscheck = "unknown".into();
            s.crosscheck_reason = "sweep-missing".into();
            s.crosscheck_pages = None;
        }
    })
}

/// The first call of the old pages: before the end, or after it.
const EARLY: (u64, u64) = (13 * S, 14 * S);
const AFTER: (u64, u64) = (25 * S + 1, 25 * S + 2);
/// The last one: 210 ms to 240 ms after an end of 10 ms.
const OLD_LATE: (u64, u64) = (25_210 * MS, 25_230 * MS);

#[test]
fn old_memory_that_came_back_late_has_its_time() {
    let group = |first, last| before(4608, first, last);
    let lines = |agrees, first| late_lines(&old_only(agrees, group(first, OLD_LATE)));
    let when = "the last of it 210-240 ms after the workload ended";
    let want = format!("18.0 MiB or less, shared before the recording, {when}");
    assert_eq!(lines(true, EARLY), [want]);
    let want = format!("18.0 MiB or less, not seen being shared, {when}");
    assert_eq!(lines(false, EARLY), [want]);
    // Nothing of it came back before the end.
    let want = format!("18.0 MiB, shared before the recording, {when}");
    assert_eq!(lines(true, AFTER), [want]);
    let screen = show(&old_only(true, group(EARLY, OLD_LATE)));
    let late = fact(&screen, "given-back-late");
    for (key, want) in [
        ("ranges", "0"),
        ("old-pages-at-least", "1"),
        ("old-pages-at-most", "4608"),
        ("old-longest-delay-at-least-ns", "210000000"),
        ("old-longest-delay-at-most-ns", "240000000"),
    ] {
        assert_eq!(value(late, key), want, "{key}");
        let text = format!("{}:\"{want}\"", json_key(key));
        assert!(json(&screen).contains(&text), "{text}");
    }
    assert!(!has_unknown(&screen));
}

#[test]
fn old_memory_that_came_back_at_the_end_is_no_late_one() {
    let at_end = before(4, EARLY, AT_END.2);
    let lines = late_lines(&old_only(true, at_end.clone()));
    const OLD: &str =
        "16 KiB or less, shared before the recording, came back just as the workload ended";
    let none = "none later than 8 ms after the workload ended (watched for 10.0 s)";
    assert_eq!(lines, [none, OLD]);
    // Beside a late range, and beside one at the end.
    let old = |mut pair: Pair, group: &ReturnedBefore| {
        for exposure in [&mut pair.0.exposure, &mut pair.1.exposure] {
            let sharing = exposure.sharing.as_mut().unwrap();
            sharing.returned_unseen_pages = group.pages;
            sharing.returned_before = vec![group.clone()];
        }
        late_lines(&pair)
    };
    let lines = old(beside(true, &[]), &at_end);
    assert!(
        lines[0].starts_with("1 range, at most 4 KiB, 1.90-2.01 s"),
        "{lines:?}"
    );
    assert_eq!(lines[1..], [format!("{OLD}, at most 8 ms after it")]);
    let lines = old(beside(false, &[AT_END]), &at_end);
    assert_eq!(lines[0], none);
    assert_eq!(lines[2..], [OLD]);
    // Late old memory comes first when no range was late.
    let late = before(4, AFTER, OLD_LATE);
    let text =
        "16 KiB, shared before the recording, the last of it 210-240 ms after the workload ended";
    let lines = old(beside(false, &[AT_END]), &late);
    assert_eq!(lines[0], text);
    assert!(
        lines[1].starts_with("1 range, at most 16 KiB, came back just"),
        "{lines:?}"
    );
    assert_eq!(lines.len(), 2);
    assert_eq!(old(beside(true, &[]), &late)[1..], [text]);
}

#[test]
fn a_short_follow_up_gives_its_real_length() {
    let screen = show(&edited(snp(), |s| {
        let sharing = s.exposure.sharing.as_mut().unwrap();
        sharing.ranges.pop();
        sharing.shared_pages -= 1;
        sharing.returned_pages -= 1;
        s.workload_boundary.as_mut().unwrap().active_end_ns = 27_360_000_000;
    }));
    assert!(
        line(&text(&screen), "GIVEN BACK LATE")
            .ends_with("none in the 2.36 s after the workload ended")
    );
}

#[test]
fn a_command_that_never_ended_in_the_recording_leaves_late_unknown() {
    let screen = show(&edited(snp(), |s| {
        s.workload_boundary.as_mut().unwrap().receipt = None;
    }));
    let late = fact(&screen, "given-back-late");
    assert_eq!(
        (late.status, &late.reason[..]),
        (Status::Unknown, "workload-end-not-recorded")
    );
}

#[test]
fn no_listed_device_range_is_known_after_a_whole_sweep() {
    let none = |s: &mut Session| {
        for sample in &mut s.exposure.samples {
            for (key, n) in &mut sample.counts {
                if key.starts_with("mmio-") {
                    *n = 0;
                }
            }
        }
    };
    let screen = show(&edited(snp(), none));
    let fact = fact(&screen, "device-memory");
    assert_eq!((fact.status, value(fact, "ranges")), (Status::Known, "0"));
    assert!(
        line(&text(&screen), "DEVICE MEMORY").ends_with("no range with a known label is listed")
    );
}

/// Pages, and entry and exit of the share and of the return.
type Extra = (u64, (u64, u64), (u64, u64));

/// The late page of [`sharing`] with more ranges beside it; the command
/// ended between 24.99 s and 25 s.
fn beside(late: bool, more: &[Extra]) -> Pair {
    with_sharing(|s| {
        if !late {
            s.ranges.pop();
        }
        for (at, (pages, opened, back)) in more.iter().enumerate() {
            let mut range = range(10 + at as u64, *pages, 0, Some(*back));
            range.opened = *opened;
            s.ranges.push(range);
        }
        s.shared_pages = s.ranges.iter().map(|r| r.pages).sum();
        s.returned_pages = s.ranges.iter().map(|r| r.returned_pages).sum();
    })
}

const MS: u64 = 1_000_000;
/// Back at the end, at most 7.2 ms after it.
const AT_END: Extra = (
    4,
    (20 * S, 20 * S + 1),
    (24_997 * MS, 24_997 * MS + 200_000),
);
/// Shared at the end, back 4 s later.
const UNCLEAR: Extra = (2, (24_995 * MS, 24_996 * MS), (29 * S, 29 * S + 1));

/// The line about late returns with the lines that belong to it.
fn late_lines(pair: &Pair) -> Vec<String> {
    let text = text(&show(pair));
    let lines = text
        .lines()
        .skip_while(|l| !l.starts_with("GIVEN BACK LATE"));
    let own = |(at, line): &(usize, &str)| *at == 0 || line.starts_with(' ');
    lines
        .enumerate()
        .take_while(own)
        .map(|(_, line)| line[22..].to_string())
        .collect()
}

#[test]
fn a_late_range_shows_beside_one_that_is_not_certain() {
    const LATE: &str = "at least 1 range and 4 KiB, the longest certain delay 1.90-2.01 s after the workload ended";
    const BACK: &str =
        "1 more range, at most 16 KiB, came back just as the workload ended, at most 8 ms after it";
    const SHARED: &str = "1 more range was shared just as the workload ended; at most 8 KiB of it came back, then or later";
    let pair = beside(true, &[AT_END]);
    assert_eq!(late_lines(&pair), [LATE, BACK]);
    assert!(!has_unknown(&show(&pair)));
    assert_eq!(late_lines(&beside(true, &[UNCLEAR])), [LATE, SHARED]);
    let all = beside(true, &[UNCLEAR, AT_END]);
    assert_eq!(late_lines(&all), [LATE, BACK, SHARED]);
    let screen = show(&all);
    let fact = fact(&screen, "given-back-late");
    assert_eq!(fact.status, Status::Known);
    for (key, want) in [
        ("lower-bound", "true"),
        ("ranges", "1"),
        ("pages", "1"),
        ("bytes", "4096"),
        ("pages-in-late-ranges-at-most", "1"),
        ("longest-certain-delay-at-least-ns", "1900000000"),
        ("longest-certain-delay-at-most-ns", "2010000000"),
        ("ranges-returned-as-the-workload-ended", "1"),
        ("pages-returned-as-the-workload-ended-at-most", "4"),
        ("longest-delay-as-the-workload-ended-at-most-ns", "7200000"),
        ("ranges-shared-as-the-workload-ended", "1"),
        ("returned-pages-in-ranges-shared-as-the-workload-ended", "2"),
    ] {
        assert_eq!(value(fact, key), want, "{key}");
        let key = json_key(key);
        let want = if want == "true" {
            want.to_string()
        } else {
            format!("\"{want}\"")
        };
        assert!(json(&screen).contains(&format!("{key}:{want}")), "{key}");
    }
    // Only the last return of a range is timed: its other pages may have
    // come back before the end.
    let more = beside(
        true,
        &[AT_END, (512, (S * 20, S * 20 + 1), (26 * S, 26 * S + 1))],
    );
    assert!(
        late_lines(&more)[0].starts_with("at least 2 ranges and 8 KiB (up to 2.1 MiB in those), "),
        "{:?}",
        late_lines(&more)
    );
}

#[test]
fn nothing_later_than_the_end_is_known() {
    let pair = beside(false, &[AT_END, AT_END]);
    assert_eq!(
        late_lines(&pair),
        [
            "none later than 8 ms after the workload ended (watched for 10.0 s)",
            "2 ranges, at most 32 KiB, came back just as the workload ended",
        ]
    );
    let screen = show(&pair);
    assert!(!has_unknown(&screen), "--strict does not count it");
    let known = fact(&screen, "given-back-late");
    assert_eq!((known.status, value(known, "ranges")), (Status::Known, "0"));
    assert_eq!(
        value(known, "longest-delay-as-the-workload-ended-at-most-ns"),
        "7200000"
    );
    // Shared at the end: nobody can say.
    for more in [&[UNCLEAR][..], &[UNCLEAR, AT_END]] {
        let screen = show(&beside(false, more));
        assert!(has_unknown(&screen));
        let late = fact(&screen, "given-back-late");
        assert_eq!(late.reason, "shared-while-the-workload-ended");
    }
}

#[test]
fn strict_ignores_not_measured_but_not_unknown() {
    // Every line known.
    assert!(!has_unknown(&show(&snp())));
    // Nobody gave a workload.
    let screen = show(&edited(snp(), |s| s.workload_boundary = None));
    let late = fact(&screen, "given-back-late");
    assert_eq!(late.status, Status::NotMeasured);
    assert!(
        line(&text(&screen), "GIVEN BACK LATE").ends_with("not measured: no workload was given")
    );
    assert!(!has_unknown(&screen));
    // One lost record.
    assert!(has_unknown(&show(&with_sharing(|s| {
        s.complete = false;
        s.reason = "records-lost".into();
    }))));
}

const CONTEXT: &str = "context-resample-count";

/// A guest whose context reading has these counts, and these disks.
fn swapping(counts: &[(&str, u64)], disks: &[&str]) -> Screen {
    let mut pair = edited(snp(), |s| {
        s.exposure
            .samples
            .retain(|sample| sample.sample_id != CONTEXT);
        let sources = s.exposure.sources.iter_mut();
        let context = sources.filter(|row| row.source_id == "exposure-context");
        for row in context {
            let at = (6 * S, 37 * S);
            let sample = sample(row, CONTEXT, at, counts);
            s.exposure.samples.push(sample);
        }
    });
    pair.0
        .exposure_facts
        .extend(disks.iter().map(|kind| disk(kind)));
    show(&pair)
}

#[test]
fn swap_has_a_line_where_an_area_is_in_use_or_pages_moved() {
    let counts = |facts, empty, read, written| {
        [
            ("swap-facts", facts),
            ("swap-empty-ticks", empty),
            ("swap-counter-reads", 4),
            ("swap-counter-pairs", 3),
            ("swap-pages-in", read),
            ("swap-pages-out", written),
        ]
    };
    let line = |screen: &Screen| {
        let text = super::text(screen);
        let mut lines = text.lines().skip_while(|line| !line.starts_with("SWAP "));
        let first = lines.next()?.to_string();
        let more = lines.take_while(|line| line.starts_with(' '));
        Some(more.fold(first, |all, line| all + " " + line.trim_start()))
    };
    let plain = ["block-swap-plain-swap-nvme1n1"];
    let counted = swapping(&counts(4, 0, 0, 3072), &plain);
    let swap = fact(&counted, "swap");
    assert_eq!(
        (swap.status, &*swap.reason),
        (Status::Known, "counted-by-the-kernel")
    );
    let want = [
        ("written-pages", "3072"),
        ("written-bytes", "12582912"),
        ("read-pages", "0"),
        ("read-bytes", "0"),
        ("area", "in-use"),
    ];
    assert_eq!(swap.values, want.map(|(k, v)| (k, v.to_string())));
    let moved =
        "SWAP                  12.0 MiB written to swap and 0 KiB read back while recording";
    assert_eq!(
        line(&counted).unwrap(),
        format!("{moved}: the host can read what is in swap")
    );
    let text = super::text(&counted);
    let at = |start| text.find(start).expect(start);
    assert!(at("\nDISKS ") < at("\nSWAP ") && at("\nSWAP ") < at("\nNETWORK "));
    // Behind dm-crypt, or in memory alone, the host is not named.
    for disks in [&["block-swap-crypt-swap-dm-1"][..], &[]] {
        let screen = swapping(&counts(4, 0, 0, 3072), disks);
        assert_eq!(line(&screen).unwrap(), moved);
    }
    let null = ["block-swap-nullcipher-swap-dm-1"];
    let screen = swapping(&counts(4, 0, 0, 3072), &null);
    assert!(line(&screen).unwrap().ends_with("can read what is in swap"));
    // The area went away, its pages moved before.
    let screen = swapping(&counts(0, 1, 5, 0), &[]);
    assert!(
        line(&screen)
            .unwrap()
            .contains("0 KiB written to swap and 20 KiB read")
    );

    let quiet = swapping(&counts(0, 4, 0, 0), &[]);
    assert_eq!(line(&quiet), None);
    let json = super::json(&quiet);
    assert!(json.contains("\"swap\":{\"status\":\"known\""), "{json}");
    // Without the list and the counters there can be an area.
    let screen = swapping(&[("missing-swap-ticks", 4)], &[]);
    let want = "SWAP                  unknown: the kernel's counters could not be read";
    assert_eq!(line(&screen).unwrap(), want);
    assert!(has_unknown(&screen));
    let screen = swapping(&[("swap-facts", 4)], &plain);
    let why = "unknown how much was written: the kernel's counters could not be read";
    assert!(line(&screen).unwrap().contains(why));
}

#[test]
fn a_disk_that_could_not_be_followed_is_unknown() {
    let mut pair = snp();
    pair.0
        .exposure_facts
        .push(disk("block-data-unknown_too_deep-xfs-dm-3"));
    let screen = show(&edited(pair, |s| {
        let sample = &mut s.exposure.samples[2];
        sample.counts[2].1 = 1;
    }));
    assert!(has_unknown(&screen));
    let text = text(&screen);
    assert!(
        line(&text, "not known").ends_with("data on dm-3 (xfs)"),
        "{text}"
    );
}

/// A guest with exactly these disks and served mounts.
fn with_storage(kinds: &[&str], counts: &[(&str, u64)]) -> Pair {
    let mut pair = snp();
    pair.0.exposure_facts = kinds.iter().map(|kind| disk(kind)).collect();
    edited(pair, |s| {
        let sample = &mut s.exposure.samples[2];
        sample.counts = counts.iter().map(|(k, n)| (k.to_string(), *n)).collect();
    })
}

/// The lines about disks and other storage.
fn storage(text: &str) -> String {
    let from = text.find("DISKS ").expect("DISKS");
    let to = text.find("NETWORK").expect("NETWORK");
    text[from..to].to_string()
}

#[test]
fn every_kind_of_storage_has_its_line() {
    let pair = with_storage(
        &[
            "block-root-plain-ext4-nvme0n1p1",
            "block-boot-plain-vfat-nvme0n1p15",
            "block-data-nullcipher-xfs-dm-1",
            "block-data-crypt-xfs-dm-0",
            "block-data-cipherunread-xfs-dm-2",
            "served-data-host-virtiofs",
            "served-data-network-nfs4",
        ],
        &[
            ("block-plain", 2),
            ("block-crypt", 1),
            ("block-null-cipher", 1),
            ("block-cipher-unread", 1),
            ("served-host", 1),
            ("served-network", 1),
            ("served-program", 2),
        ],
    );
    let mut screen = show(&pair);
    let kernel = storage(&text(&screen));
    assert!(
        kernel.contains("data on dm-2 (xfs): dm-crypt, its cipher could not be read\n"),
        "{kernel}"
    );
    cipher_needs_root(&mut screen);
    assert_eq!(
        storage(&text(&screen)),
        "\
DISKS                 3 not encrypted by dm-crypt: the host can read their blocks unless encrypted higher up
  no dm-crypt         root on nvme0n1p1 (ext4), boot on nvme0n1p15 (vfat)
  null cipher         data on dm-1 (xfs): dm-crypt is set up but writes plain text
  dm-crypt            data on dm-0 (xfs)
  cipher not read     data on dm-2 (xfs): dm-crypt, needs root to read its cipher
NOT DISKS             1 served by the host: data (virtiofs)
                      1 over the network: data (nfs4), encryption not known
                      2 served by a program
"
    );
    let json = json(&screen);
    for part in [
        r#"{"status":"known","reason":"null-cipher""#,
        r#"{"status":"unknown","reason":"cipher-not-read""#,
        r#""not_disks":{"status":"known""#,
        r#""served_by_the_host":"1","over_the_network":"1","served_by_a_program":"2""#,
    ] {
        assert!(json.contains(part), "{part}: {json}");
    }
}

#[test]
fn a_cipher_that_was_not_read_is_unknown_and_a_null_cipher_is_not() {
    let null = with_storage(
        &["block-data-nullcipher-xfs-dm-1"],
        &[("block-null-cipher", 1)],
    );
    let screen = show(&null);
    assert!(!has_unknown(&screen));
    assert!(storage(&text(&screen)).starts_with("DISKS                 1 not encrypted"));
    let unread = with_storage(
        &["block-data-cipherunread-xfs-dm-2"],
        &[("block-cipher-unread", 1)],
    );
    let screen = show(&unread);
    assert!(has_unknown(&screen));
    assert_eq!(
        storage(&text(&screen)),
        "\
DISKS                 no disk without dm-crypt was found, but not all could be judged
  cipher not read     data on dm-2 (xfs): dm-crypt, its cipher could not be read
"
    );
}

/// The screen of a reading as a recording stores it.
fn read_back(stack: BlockStack) -> Screen {
    let reading = block_facts::BlockReading {
        ts_ns: 6 * S,
        stack,
    };
    let mut pair = snp();
    pair.0.exposure_facts = reading.facts(true);
    show(&edited(pair, |s| s.exposure.samples[2] = reading.sample()))
}

fn volumes(n: usize, protection: Protection) -> Vec<Consumer> {
    let one = |n| Consumer {
        role: "data",
        fstype: "xfs".into(),
        device: format!("dm-{n}"),
        protection: protection.clone(),
    };
    (0..n).map(one).collect()
}

fn network(n: usize) -> Vec<Served> {
    let one = Served {
        role: "data",
        by: ServedBy::Network,
        fstype: "nfs4".into(),
    };
    vec![one; n]
}

#[test]
fn more_mounts_than_names_are_counted_and_known() {
    let screen = read_back(BlockStack {
        consumers: volumes(1, Protection::Crypt),
        served: network(70),
        ..BlockStack::default()
    });
    assert!(!has_unknown(&screen));
    assert_eq!(
        storage(&text(&screen)),
        "\
DISKS                 no disk without dm-crypt was found
  dm-crypt            data on dm-0 (xfs)
NOT DISKS             70 over the network: data (nfs4), data (nfs4), data (nfs4), data (nfs4), data (nfs4), data (nfs4) and 64 more (--format json names 64), encryption not known
  not named           6 of these are only counted
"
    );
    assert!(json(&screen).contains(r#""over_the_network":"70""#));
    assert_eq!(value(fact(&screen, "not-named"), "entries"), "6");
    // Without disks the reason is that there are none.
    let screen = read_back(BlockStack {
        served: network(70),
        ..BlockStack::default()
    });
    let page = storage(&text(&screen));
    assert!(
        page.starts_with("DISKS                 unknown: no mounted disk is visible from here\n"),
        "{page}"
    );
    assert!(
        page.contains("NOT DISKS             70 over the network"),
        "{page}"
    );
    assert!(page.contains("  not named           6 of these"), "{page}");
    assert!(!page.contains("could not be read"), "{page}");
    let unknown = screen.lines.iter().filter(|f| f.status == Status::Unknown);
    assert_eq!(unknown.map(|f| f.id).collect::<Vec<_>>(), ["disks"]);
}

#[test]
fn more_disks_than_names_are_counted_by_state() {
    let screen = read_back(BlockStack {
        consumers: volumes(67, Protection::Plain),
        ..BlockStack::default()
    });
    assert!(!has_unknown(&screen));
    let page = storage(&text(&screen));
    assert!(
        page.starts_with("DISKS                 67 not encrypted by dm-crypt"),
        "{page}"
    );
    assert!(
        page.contains(" and 61 more (--format json names 64)\n"),
        "{page}"
    );
    assert!(
        page.contains("  not named           3 of these are only counted\n"),
        "{page}"
    );
    assert!(json(&screen).contains(r#""without_dm_crypt":"67""#));
    // Every state keeps its names, so a late unknown one is not hidden.
    for late in [
        Protection::CryptUnread,
        Protection::Unknown("denied".into()),
    ] {
        let mut consumers = volumes(70, Protection::Crypt);
        consumers.extend(volumes(1, late.clone()));
        let screen = read_back(BlockStack {
            consumers,
            ..BlockStack::default()
        });
        assert!(has_unknown(&screen), "{late:?}");
        let page = storage(&text(&screen));
        let first = "DISKS                 no disk without dm-crypt was found, but not all could be judged\n";
        assert!(page.starts_with(first), "{page}");
        assert!(
            page.contains("  not named           6 of these are only counted\n"),
            "{page}"
        );
    }
}

#[test]
fn a_disk_with_a_second_device_says_so() {
    let second = || Protection::Unknown("second_device".into());
    let words =
        "  not known           it uses a second device that was not followed: data on dm-0 (xfs)\n";
    let first =
        "DISKS                 no disk without dm-crypt was found, but not all could be judged\n";
    let mut consumers = volumes(1, second());
    let alone = read_back(BlockStack {
        consumers: consumers.clone(),
        ..BlockStack::default()
    });
    assert!(has_unknown(&alone));
    assert_eq!(storage(&text(&alone)), format!("{first}{words}"));
    assert!(json(&alone).contains(r#"{"status":"unknown","reason":"second-device""#));
    // Another reason has its own line.
    consumers.extend(volumes(1, Protection::Unknown("denied".into())));
    let page = storage(&text(&read_back(BlockStack {
        consumers,
        ..BlockStack::default()
    })));
    let other =
        "  not known           the layers below it could not be followed: data on dm-0 (xfs)\n";
    assert_eq!(page, format!("{first}{words}{other}"));
}

#[test]
fn a_cut_list_with_several_reasons_does_not_claim_all() {
    let unknown = |n, why: &str| volumes(n, Protection::Unknown(why.into()));
    let page = |consumers| {
        storage(&text(&read_back(BlockStack {
            consumers,
            ..BlockStack::default()
        })))
    };
    let mut cut = unknown(40, "denied");
    cut.extend(unknown(30, "second_device"));
    let cut = page(cut);
    // 64 names: 40 of the first reason and 24 of the second.
    for part in [
        "data on dm-5 (xfs) and at least 34 more (--format json names 64)\n",
        "data on dm-5 (xfs) and at least 18 more (--format json names 64)\n",
        "  not named           6 of these are only counted\n",
    ] {
        assert!(cut.contains(part), "{part}: {cut}");
    }
    assert!(!cut.contains("lists all"), "{cut}");
    // One reason among the names says nothing about the others.
    let one = page(unknown(70, "denied"));
    let part = "and at least 58 more (--format json names 64)\n";
    assert!(one.contains(part), "{one}");
    // With all names the number is exact.
    let mut whole = unknown(40, "denied");
    whole.extend(unknown(24, "second_device"));
    let whole = page(whole);
    for part in [
        "dm-5 (xfs) and 34 more (--format json lists all)\n",
        "dm-5 (xfs) and 18 more (--format json lists all)\n",
    ] {
        assert!(whole.contains(part), "{part}: {whole}");
    }
}

#[test]
fn a_path_that_was_not_followed_has_words() {
    let said = words("block-path-not-followed", &snp().1);
    assert_eq!(said, "the layers below a disk could not be followed");
}

#[test]
fn storage_that_is_only_served_is_named() {
    let pair = with_storage(&["served-root-host-virtiofs"], &[("served-host", 1)]);
    assert_eq!(
        storage(&text(&show(&pair))),
        "\
DISKS                 unknown: no mounted disk is visible from here
NOT DISKS             1 served by the host: root (virtiofs)
"
    );
}

#[test]
fn a_command_that_changes_the_disks_is_seen() {
    let start = |counts: &[(&str, u64)]| {
        let context = source("exposure-context", 5 * S, 38 * S);
        sample(&context, block_facts::BASELINE_ID, (6 * S, 6 * S), counts)
    };
    let was = start(&[
        ("block-plain", 1),
        ("block-null-cipher", 1),
        ("block-crypt", 2),
        ("block-unknown", 1),
    ]);
    let pair = with_storage(
        &["block-data-plain-ext4-sda1"],
        &[("block-plain", 1), ("block-changed", 1)],
    );
    let pair = edited(pair, |s| s.exposure.samples.push(was.clone()));
    let screen = show(&pair);
    assert!(!has_unknown(&screen));
    assert_eq!(
        storage(&text(&screen)),
        "\
DISKS                 1 not encrypted by dm-crypt: the host can read their blocks unless encrypted higher up
  changed             while recording; at the start 2 not encrypted by dm-crypt, 2 encrypted by it, 1 not judged
  no dm-crypt         data on sda1 (ext4)
"
    );
    let json = json(&screen);
    assert!(json.contains("\"changed_while_recording\":true"), "{json}");
    // The last one is gone.
    let pair = with_storage(&[], &[("block-changed", 1)]);
    let pair = edited(pair, |s| {
        s.exposure.samples.push(start(&[("block-plain", 1)]));
    });
    assert_eq!(
        storage(&text(&show(&pair))),
        "\
DISKS                 unknown: no mounted disk is visible from here
  changed             while recording; at the start 1 not encrypted by dm-crypt, 0 encrypted by it
"
    );
    // Not read is not zero.
    let pair = with_storage(
        &["block-data-plain-ext4-sda1"],
        &[
            ("block-plain", 1),
            ("block-changed", 0),
            ("block-start-unread", 1),
        ],
    );
    let pair = edited(pair, |s| {
        s.exposure
            .samples
            .push(start(&[("block-tables-unread", 1)]));
    });
    let screen = show(&pair);
    let line = "  changed             not known: at the start they could not be read in full\n";
    assert!(storage(&text(&screen)).contains(line));
    let json = self::json(&screen);
    assert!(json.contains("\"start_not_read_in_full\":true"), "{json}");
    assert!(!json.contains("_dm_crypt_at_start"), "{json}");
    // Nothing happened, or nobody could look again.
    let same = with_storage(&[], &[("block-changed", 0)]);
    assert!(!storage(&text(&show(&same))).contains("changed"));
    let old = with_storage(
        &["block-data-crypt-ext4-dm-0"],
        &[("block-crypt", 1), ("block-read-at-start", 1)],
    );
    let screen = text(&show(&old));
    let want =
        "  read                at the start of the recording; at the end they could not be read\n";
    assert!(storage(&screen).contains(want), "{screen}");
}

#[test]
fn tables_that_the_kernel_measured_are_counted() {
    let with = |loads: Option<u64>| {
        let pair = with_storage(
            &["block-data-crypt-ext4-dm-0"],
            &[
                ("block-crypt", 1),
                ("block-null-cipher", 0),
                ("block-cipher-unread", 0),
            ],
        );
        edited(pair, |s| {
            let measured = |loads| crate::platform::dm_ima::Measured {
                first: Some(1),
                loads,
            };
            let end = loads.map(|n| (7 * S, measured(4 + n)));
            let sample = block_facts::table_loads(&[Some((6 * S, measured(4))), end]);
            s.exposure.samples.extend(sample);
        })
    };
    for (loads, line, number) in [
        (None, "", "null"),
        // The list does not say whether they are measured at all.
        (Some(0), "", "null"),
        (Some(1), "at least 1 disk table was loaded", "\"1\""),
        (Some(3), "at least 3 disk tables were loaded", "\"3\""),
    ] {
        let screen = show(&with(loads));
        assert!(!has_unknown(&screen), "{}", json(&screen));
        let text = storage(&text(&screen));
        assert_eq!(text.contains("  tables  "), !line.is_empty(), "{text}");
        assert!(text.contains(line), "{text}");
        let json = json(&screen);
        assert!(
            json.contains(&format!("\"table_loads_measured\":{number}")),
            "{json}"
        );
    }
}

#[test]
fn names_of_hooks_from_a_file_are_on_the_screen() {
    let screen = show(&snp());
    assert!(screen.lines.iter().all(|f| f.id != "hook-names"));
    let with = |names: &str| {
        show(&edited(snp(), |s| {
            s.evidence.push(crate::model::session::EvidenceItem {
                item_type: "provenance".to_string(),
                source: "hooks.names".to_string(),
                interpretation: format!("names from a file: {names}"),
            });
        }))
    };
    let screen = with("none is used here; not used: dma_map_phys, virtqueue_kick");
    let want = "\"values\":{\"used\":[],\"not_used\":[\"dma_map_phys\",\"virtqueue_kick\"]}";
    assert!(json(&screen).contains(want), "{}", json(&screen));
    let page = text(&screen);
    assert!(
        page.contains("from a file: none is used here; not used:"),
        "{page}"
    );
    let screen = with("old_name is new\u{1b}name here");
    let page = text(&screen);
    let line = "NAMES OF HOOKS        from a file: old_name is new";
    assert!(page.contains(line) && !page.contains('\u{1b}'), "{page}");
    let json = json(&screen);
    let want = "\"hook_names\":{\"status\":\"known\",\"reason\":\"from-a-file\",\"values\":\
                {\"used\":[\"old_name=new\\u001bname\"],\"not_used\":[]}}";
    assert!(json.contains(want), "{json}");
}

/// The closing sweep without these counts.
fn without(names: &[&str]) -> Pair {
    edited(snp(), |s| {
        for sample in &mut s.exposure.samples {
            sample.counts.retain(|(k, _)| !names.contains(&&k[..]));
        }
    })
}

#[test]
fn a_place_that_was_not_read_is_unknown() {
    let screen = show(&without(&["image-shared-slots", "dma-pool-slots"]));
    let text = text(&screen);
    assert_eq!(
        line(&text, "kernel image"),
        "  kernel image        unknown: its size could not be read, so it is not in the total"
    );
    assert_eq!(fact(&screen, "dma-pools").status, Status::Unknown);
    assert_eq!(value(fact(&screen, "other"), "pages"), "426");
}

#[test]
fn the_kinds_of_other_are_facts_of_their_own() {
    let kinds = |screen: &Screen| -> Vec<(String, String)> {
        let facts = screen.lines.iter().filter(|f| f.id == "other-kind");
        let named = |f: &Fact, key| f.get(key).unwrap_or("-").to_string();
        facts
            .map(|f| (named(f, "kind"), named(f, "pages")))
            .collect()
    };
    let screen = show(&edited(snp(), |s| {
        for sample in &mut s.exposure.samples {
            for (name, n) in &mut sample.counts {
                if name == "shared-unmarked-slots" {
                    *n -= 3;
                }
            }
            if sample.source_id == "census.direct-map" {
                sample.counts.push(("shared-free-slots".into(), 1));
                sample.counts.push(("shared-cache-slots".into(), 2));
            }
        }
    }));
    let want = [("free", "1"), ("file-cache", "2"), ("unmarked", "39")];
    assert_eq!(kinds(&screen), want.map(|(k, n)| (k.into(), n.into())));
    let page = text(&screen);
    let at = page.find("  other  ").unwrap();
    let lines: Vec<_> = page[at..].lines().take(4).collect();
    assert_eq!(
        lines,
        [
            "  other               168 KiB, owner not identified",
            "    free memory       4 KiB, the host can read what is left in it",
            "    cached files      8 KiB, or memory that processes share: the host can read it",
            "    kernel            156 KiB, in use by it or given back a moment ago",
        ]
    );
    // Nothing left over needs no word, with marks or without.
    let none_left = |marks: u64| {
        show(&edited(snp(), |s| {
            for (name, n) in s.exposure.samples.iter_mut().flat_map(|s| &mut s.counts) {
                match &name[..] {
                    "dma-pool-slots" => *n = 426,
                    "shared-unmarked-slots" => *n = marks,
                    _ => {}
                }
            }
        }))
    };
    for marks in [426, 0] {
        assert_eq!(kinds(&none_left(marks)), [], "{marks}");
    }
    // Without marks nobody knows.
    let blind = show(&without(&["shared-unmarked-slots"]));
    assert_eq!(kinds(&blind), [("-".into(), "-".into())]);
    assert_eq!(fact(&blind, "other-kind").reason, "page-kinds-not-recorded");
    assert!(has_unknown(&blind));
    assert_eq!(
        line(&text(&blind), "what it is"),
        "    what it is        unknown: this recording does not say"
    );
}

#[test]
fn a_total_that_is_not_split_says_why() {
    let screen = show(&without(&["shared-pool-slots"]));
    let split = fact(&screen, "places");
    assert_eq!(
        (split.status, &split.reason[..]),
        (Status::Unknown, "pool-range-not-found")
    );
    let page = text(&screen);
    assert!(
        line(&page, "where it is").ends_with("unknown: the I/O bounce pool could not be located"),
        "{page}"
    );
    // The image is known on its own.
    assert_eq!(line(&page, "kernel image"), "  kernel image        4.0 MiB");
    assert!(!page.contains("owner not identified"), "{page}");

    let neither = show(&without(&["shared-pool-slots", "image-shared-slots"]));
    assert_eq!(fact(&neither, "places").reason, "pool-range-not-found");
    assert_eq!(fact(&neither, "kernel-image").status, Status::Unknown);

    let exceed = show(&edited(snp(), |s| {
        for sample in &mut s.exposure.samples {
            for (name, n) in &mut sample.counts {
                if name == "dma-pool-slots" {
                    *n = 5000;
                }
            }
        }
    }));
    assert_eq!(fact(&exceed, "places").reason, "parts-exceed-total");
}

/// One open range of a page for each caller: function, module, reason.
fn called(by: &[(&str, Option<&str>, Option<bool>, &str)]) -> Screen {
    show(&with_sharing(|s| {
        s.ranges.remove(0);
        s.shared_pages = 5 + by.len() as u64;
        for (at, (function, module, loaded, reason)) in by.iter().enumerate() {
            let mut open = range(10 + at as u64, 1, 20 * S, None);
            open.sharer = Sharer {
                function: function.to_string(),
                module: module.map(str::to_string),
                module_loaded_at_end: *loaded,
                reason: reason.to_string(),
            };
            s.ranges.push(open);
        }
    }))
}

#[test]
fn a_name_in_doubt_is_unknown_and_says_why() {
    let deep = "the call stack is longer than what is read";
    let init = "start-up or exit code of the module, which has no name of its own";
    let cases = [
        (
            ("unknown", None, None, "stack-not-read"),
            "unknown, 4 KiB in 1 range: the call stack could not be read".to_string(),
        ),
        (
            ("vring_alloc_queue", None, None, "stack-too-deep"),
            format!("vring_alloc_queue, 4 KiB in 1 range, module unknown: {deep}"),
        ),
        (
            (
                "unknown",
                Some("gve"),
                Some(true),
                "module-function-not-known",
            ),
            format!("unknown, module gve, 4 KiB in 1 range: {init}"),
        ),
    ];
    for (who, want) in cases {
        let screen = called(&[who]);
        let fact = fact(&screen, "called-from");
        assert_eq!((fact.status, &fact.reason[..]), (Status::Unknown, who.3));
        assert_eq!((value(fact, "pages"), value(fact, "ranges")), ("1", "1"));
        assert_eq!(
            line(&text(&screen), "called from"),
            format!("    called from       {want}")
        );
    }
    for reason in crate::model::sharing::UNNAMED_REASONS {
        let screen = called(&[("unknown", None, None, reason)]);
        let why = value(fact(&screen, "called-from"), "why");
        assert_ne!(why, reason.replace('-', " "), "no words for {reason}");
        assert_ne!(why, "the reason is not known", "no words for {reason}");
    }
}

#[test]
fn a_module_that_is_gone_is_named_as_that() {
    const GONE: &str = "the module in this call stack is no longer loaded";
    let screen = called(&[("f_a", Some("m_a"), Some(false), "named")]);
    let page = text(&screen);
    let mut lines = page.lines().skip_while(|l| !l.contains("called from"));
    assert!(
        lines
            .next()
            .unwrap()
            .ends_with("f_a, module m_a, 4 KiB in 1 range")
    );
    assert_eq!(lines.next().unwrap().trim(), GONE);
    assert_eq!(
        value(fact(&screen, "called-from"), "module-loaded-at-end"),
        "false"
    );
    // Loaded, or not known: nothing to say.
    for loaded in [Some(true), None] {
        let page = text(&called(&[("f_a", Some("m_a"), loaded, "named")]));
        assert!(!page.contains("loaded"), "{page}");
    }
}

#[test]
fn the_text_names_six_callers_and_json_all() {
    let names: Vec<String> = (0..9).map(|i| format!("caller_{i}")).collect();
    let mut by: Vec<_> = names
        .iter()
        .map(|n| (&n[..], None, None, "named"))
        .collect();
    by.push(("caller_0", None, None, "named"));
    let screen = called(&by);
    let page = text(&screen);
    assert_eq!(page.matches("called from").count(), 6);
    // Grouped, most pages first.
    assert!(
        line(&page, "called from").ends_with("caller_0, 8 KiB in 2 ranges"),
        "{page}"
    );
    assert!(
        page.contains("and 3 more callers, 12 KiB in 3 ranges (--format json lists all)"),
        "{page}"
    );
    let json = json(&screen);
    let (_, callers) = json.split_once("\"called_from\":[").expect("a list");
    let (callers, _) = callers.split_once(']').expect("its end");
    assert_eq!(callers.matches("\"status\":").count(), 9);
}

#[test]
fn no_forbidden_words() {
    for pair in every() {
        let screen = show(&pair);
        for out in [text(&screen), json(&screen)] {
            let low = out.to_lowercase();
            assert!(!low.is_empty());
            for word in ["safe", "leak", "caused by", "\u{2014}"] {
                assert!(!low.contains(word), "{word}: {out}");
            }
        }
    }
}

#[test]
fn json_and_text_carry_the_same_facts() {
    for pair in every() {
        let screen = show(&pair);
        let (text, json) = (text(&screen), json(&screen));
        // An ordinary machine gets one answer for the facts about sharing.
        let one_answer = text.contains("SHARED WITH THE HOST");
        assert_eq!(json.lines().count(), 1);
        let head = "{\"format\":\"memveil-shared\",\"format_version\":\"0.7\",";
        assert!(json.starts_with(head) && json.ends_with("]}\n"), "{json}");
        // Only a list can have an id twice, and a list is there when empty.
        for (at, fact) in screen.lines.iter().enumerate() {
            let twice = screen.lines[..at].iter().any(|f| f.id == fact.id);
            assert!(!twice || REPEATED.contains(&fact.id), "{fact:?}");
        }
        for id in REPEATED {
            assert!(
                json.contains(&format!("{}:[", json_key(id))),
                "{id}: {json}"
            );
        }
        for fact in &screen.lines {
            let status = match fact.status {
                Status::Known => "known",
                Status::Unknown => "unknown",
                Status::NotMeasured => "not_measured",
            };
            let list = REPEATED.contains(&fact.id);
            let name = if list {
                String::new()
            } else {
                json_key(fact.id) + ":"
            };
            let start = format!(
                "{name}{{\"status\":\"{status}\",\"reason\":\"{}\",\"values\":{{",
                fact.reason
            );
            assert!(json.contains(&start), "{start}: {json}");
            let answered = fact.values.iter().any(|(key, _)| *key == "answer");
            assert!(!answered || one_answer, "{fact:?}");
            if fact.status == Status::Unknown {
                assert!(text.contains(value(fact, "why")), "{fact:?}: {text}");
            }
        }
        // No number for a line that is withheld.
        let unknown = |id| fact(&screen, id).status == Status::Unknown;
        let counted = |id| !unknown(id) && !one_answer;
        let total = json.split_once("\"shared_at_end\":").unwrap().1;
        let total = total.split_once('}').unwrap().0;
        assert_eq!(total.contains("\"shared_bytes\""), counted("shared-at-end"));
        assert_eq!(text.contains("mapped RAM"), counted("shared-at-end"));
        assert_eq!(text.contains("open for"), counted("still-shared"));
    }
}

#[test]
fn sizes_of_limits_round_away_from_the_claim() {
    // 320 pages are 1.25 MiB, 281,600 are 1.07421875 GiB.
    let sizes = |pages: u64| {
        let late = with_sharing(|s| {
            s.ranges[2].pages = pages;
            s.ranges[2].returned_pages = pages;
            s.shared_pages = 6 + pages;
            s.returned_pages = 4 + pages;
        });
        let kept = with_sharing(|s| {
            s.ranges[0].pages = pages + 1;
            s.ranges[0].failed_pages = 1;
            s.shared_pages = 6 + pages;
            s.crosscheck = "unknown".into();
            s.crosscheck_reason = "sweep-missing".into();
            s.crosscheck_pages = None;
        });
        let late = line(&text(&show(&late)), "GIVEN BACK LATE").to_string();
        (late, line(&text(&show(&kept)), "still shared").to_string())
    };
    let (late, kept) = sizes(320);
    assert!(late.contains("at most 1.3 MiB"), "{late}");
    assert!(kept.contains("at least 1.2 MiB"), "{kept}");
    let (late, kept) = sizes(281_600);
    assert!(late.contains("at most 1.08 GiB"), "{late}");
    assert!(kept.contains("at least 1.07 GiB"), "{kept}");
    // Just below a unit.
    let (late, kept) = sizes(262_143);
    assert!(late.contains("at most 1.00 GiB"), "{late}");
    assert!(kept.contains("at least 1023.9 MiB"), "{kept}");
}

#[test]
fn limits_round_away_from_the_claim() {
    assert_eq!(at_least(12_899_999_999), "12.8 s");
    assert_eq!(at_most(12_800_000_001), "12.9 s");
    assert_eq!(at_least(1_029_999_999), "1.02 s");
    assert_eq!(at_most(1_020_000_001), "1.03 s");
    assert_eq!(at_least(999_999), "0 ms");
    assert_eq!(at_most(1), "1 ms");
    assert_eq!(at_most(999_000_001), "1.00 s");
    assert_eq!(at_most(9_999_000_001), "10.0 s");
}

#[test]
fn every_reason_of_a_comparison_has_words() {
    let mut codes = INCOMPLETE_REASONS.to_vec();
    codes.extend([
        "platform-not-supported",
        "no-memory-encryption",
        "encryption-not-known",
        "guest-type-not-identified",
        "cpu-family-not-recorded",
        "hypervisor-not-recorded",
        "ram-size-not-recorded",
        "kernel-release-not-recorded",
        "kernel-build-not-recorded",
        "kernel-config-not-recorded",
        "bounce-pool-size-not-recorded",
        "guest-facts-not-recorded",
        "kernel-options-not-read",
        "kernel-option-not-known",
        "modules-not-read",
        "device-types-not-read",
        "name-not-plain",
        "census-not-recorded",
        "sweep-incomplete",
        "no-encrypted-pages-seen",
        "total-from-another-source",
        "kernel-image-counted-only-once",
        "kernel-image-not-counted",
        "more-than-one-pool",
        "pool-differs",
        "pages-differ",
        "parts-exceed-total",
        "pool-range-not-found",
        "dma-pools-not-read",
        "source-not-recorded",
        "sharing-not-recorded",
        "ambiguous-source",
        "not-recorded-throughout",
        "page-tables-differ",
        "failed-call",
        "reason-not-known",
        "sharer-not-named",
        "hook-names-differ",
    ]);
    for code in codes {
        let text = words(code, &Session::default());
        assert_ne!(text, code.replace('-', " "), "{code}");
        assert!(!text.contains(code), "{text}");
    }
    // One code, one text, also for a caller and for the places.
    let of = |code| words(code, &Session::default());
    assert_eq!(of("name-not-plain"), name_words("name-not-plain"));
    assert_eq!(
        of("parts-exceed-total"),
        no_split_text("parts-exceed-total")
    );
}

#[test]
fn no_text_of_a_recording_is_harmful_on_the_screen() {
    use crate::render::text::is_harmful;
    let hostile: String = ('\0'..='\u{ffff}').filter(|c| is_harmful(*c)).collect();
    let pair = edited(snp(), |s| {
        for item in &mut s.evidence {
            item.interpretation.push_str(&hostile);
        }
        let sharing = s.exposure.sharing.as_mut().unwrap();
        let sharer = &mut sharing.ranges[0].sharer;
        sharer.function = format!("Zq{hostile}");
        sharer.module = Some(format!("Zq{hostile}"));
        s.exposure.guest_facts.as_mut().unwrap().consoles = Some(vec![format!("Zq{hostile}")]);
    });
    let mut screen = show(&pair);
    let saved = Fact::known("saved-in", "named").with("directory", format!("Zq{hostile}"));
    screen.lines.push(saved);
    let (text, json) = (text(&screen), json(&screen));
    assert!(text.matches("Zq").count() >= 4, "{text}");
    assert!(json.matches("Zq").count() >= 4, "{json}");
    assert!(!text.contains(|c| c != '\n' && is_harmful(c)), "{text:?}");
    assert!(!json.trim_end().contains(is_harmful), "{json:?}");
}

#[test]
fn the_first_line_names_the_vmpl_when_it_is_known() {
    let with = |level| {
        edited(snp(), |s| {
            s.exposure.guest_facts.as_mut().unwrap().vmpl = level;
        })
    };
    let known = show(&with(Some(2)));
    let first = text(&known);
    assert!(first.contains("\nAMD SEV-SNP, VMPL 2, kernel 7.0.0-1021-aws\n"));
    assert!(json(&known).contains(r#""vmpl":"2""#));
    let mut unread = with(None);
    unread.1.exposure.guest_facts = None;
    unread.0.exposure.guest_facts = None;
    for pair in [with(None), unread, ordinary()] {
        let screen = show(&pair);
        assert!(!text(&screen).contains("VMPL"));
        assert!(json(&screen).contains(r#""vmpl":null"#));
    }
}

/// [`VBS`], where the page tables mark this many pages, and the comparison.
fn compared(marked: u64, found: &[(&str, u64)]) -> Pair {
    let mut classes = VBS.to_vec();
    classes.extend(found);
    edited(listed("sev-snp", &classes), |s| marked_as_shared(s, marked))
}

/// The page tables mark this many pages as shared.
fn marked_as_shared(s: &mut Session, marked: u64) {
    for sample in &mut s.exposure.samples {
        for (key, n) in &mut sample.counts {
            if key == "direct-enc-marked-slots" {
                (*key, *n) = ("direct-shared-marked-slots".into(), marked);
            }
        }
        sample.counts.sort();
    }
}

fn sizes(both: u64, list: u64, tables: u64) -> [(&'static str, u64); 3] {
    [
        ("listed-and-marked-slots", both),
        ("only-listed-slots", list),
        ("only-marked-slots", tables),
    ]
}

#[test]
fn the_list_of_the_kernel_is_compared_with_the_page_tables() {
    const DIFFERS: &str = "  kernel's list       differs from the page tables: ";
    let page = |pair: &Pair| text(&show(pair));
    let same = compared(70_619, &sizes(70_619, 0, 0));
    assert!(!page(&same).contains("kernel's list "));
    let object = r#""list_and_page_tables":{"status":"known","reason":"compared-page-by-page","values":{"both_pages":"70619","only_list_pages":"0","only_tables_pages":"0"}}"#;
    assert!(json(&show(&same)).contains(object));
    // Another number: no total, and the line says where they differ.
    let other = compared(70_618, &sizes(70_617, 2, 1));
    let shown = page(&other);
    let said = format!("{DIFFERS}8 KiB only in the list, 4 KiB marked as shared only in the");
    assert!(shown.contains(&said), "{shown}");
    let total = fact(&show(&other), "shared-at-end").clone();
    assert_eq!(total.reason, "kernel-count-differs");
    // As many pages, and others.
    let pair = compared(70_619, &sizes(70_618, 1, 1));
    assert_eq!(fact(&show(&pair), "places").reason, "pages-differ");
    let moved = page(&pair);
    assert!(
        moved.contains(DIFFERS) && moved.contains("275.9 MiB of"),
        "{moved}"
    );

    let nothing = r#""values":{"both_pages":null,"only_list_pages":null,"only_tables_pages":null}"#;
    for (pair, reason) in [
        (listed("vbs", &VBS), "no-mark-in-the-page-tables"),
        (listed("vbs", &[]), "no-kernel-list"),
        (compared(70_619, &[]), "not-compared"),
    ] {
        let screen = show(&pair);
        let check = fact(&screen, "list-and-page-tables");
        assert_eq!(
            (check.status, &*check.reason),
            (Status::NotMeasured, reason)
        );
        assert!(json(&screen).contains(nothing));
        assert!(!text(&screen).contains("kernel's list "));
    }
    let ids = |pair: &Pair| show(pair).lines.iter().map(|f| f.id).collect::<Vec<_>>();
    assert!(!ids(&snp()).contains(&"list-and-page-tables"));
}

#[test]
fn a_comparison_that_does_not_fit_gives_no_total() {
    let mut missing = sizes(70_619, 0, 0).to_vec();
    missing.pop();
    for (marked, found) in [
        (70_619, sizes(70_618, 0, 1).to_vec()),
        (70_619, sizes(70_618, 1, 0).to_vec()),
        (70_619, sizes(u64::MAX, 1, 1).to_vec()),
        (70_619, missing),
    ] {
        let screen = show(&compared(marked, &found));
        assert_eq!(fact(&screen, "shared-at-end").reason, "sweep-incomplete");
    }
    // Without a mark, and on a guest that has no such list.
    let mut classes = VBS.to_vec();
    classes.extend(sizes(70_619, 0, 0));
    let screen = show(&listed("vbs", &classes));
    assert_eq!(fact(&screen, "shared-at-end").reason, "sweep-incomplete");
    let mut tdx = guest_of("tdx", "tdx", Some(65_962));
    assert_eq!(fact(&show(&tdx), "shared-at-end").status, Status::Known);
    tdx = edited(tdx, |s| {
        for sample in &mut s.exposure.samples {
            if sample.source_id == "census.direct-map" {
                let more = sizes(65_962, 0, 0).map(|(key, n)| (key.to_string(), n));
                sample.counts.extend(more);
            }
        }
    });
    assert_eq!(
        fact(&show(&tdx), "shared-at-end").reason,
        "sweep-incomplete"
    );
}

/// [`VBS`] with these channels: class, all, and of how many the host cannot
/// read the messages and the data.
fn with_classes(classes: &[(&str, [u64; 3])]) -> Vec<(String, u64)> {
    let names = [
        "vmbus-channels",
        "vmbus-hidden-rings",
        "vmbus-hidden-buffers",
    ];
    let mut out: Vec<_> = VBS.map(|(key, n)| (key.to_string(), n)).to_vec();
    for (at, name) in names.iter().enumerate() {
        let row = out.iter_mut().find(|(key, _)| key == name).unwrap();
        row.1 = classes.iter().map(|(_, n)| n[at]).sum();
        out.extend(
            classes
                .iter()
                .map(|(word, n)| (format!("{name}-{word}"), n[at])),
        );
    }
    out
}

fn of_rows(rows: &[(String, u64)]) -> Pair {
    let rows: Vec<_> = rows.iter().map(|(key, n)| (key.as_str(), *n)).collect();
    listed("vbs", &rows)
}

#[test]
fn channels_are_shown_by_class_only_where_the_classes_differ() {
    let page = |classes: &[(&str, [u64; 3])]| text(&show(&of_rows(&with_classes(classes))));
    let mixed = [
        ("network", [2, 2, 2]),
        ("scsi", [2, 0, 0]),
        ("other", [1, 0, 0]),
    ];
    let shown = page(&mixed);
    let want = "  device messages     1.3 MiB, 5 device channels\n    \
        network           2 device channels, the host cannot read the messages of 2 and the data of 2 of them\n    \
        scsi              2 device channels, readable by the host\n    \
        other             1 device channel, readable by the host\n";
    assert!(shown.contains(want), "{shown}");
    // The same of each: one line, as without the classes.
    for (each, words) in [
        ([1, 0, 0], "3 device channels, readable by the host\n"),
        (
            [2, 1, 2],
            "6 device channels, the host cannot read the messages of 3 and the data of 6 of them\n",
        ),
    ] {
        let shown = page(&[("network", each), ("scsi", each), ("other", each)]);
        assert!(
            shown.contains(&format!("  device messages     1.3 MiB, {words}")),
            "{shown}"
        );
        assert!(!shown.contains("    scsi "), "{shown}");
    }
    // The program that reads has them always.
    let json = |pair: &Pair| json(&show(pair));
    let rows = r#""device_channels":[{"status":"known","reason":"pages-in-the-kernels-list-of-shared-pages","values":{"class":"network","vmbus_channels":"2","vmbus_hidden_rings":"2","vmbus_hidden_buffers":"2"}},"#;
    assert!(json(&of_rows(&with_classes(&mixed))).contains(rows));
    assert!(json(&snp()).contains(r#""device_channels":[]"#));
    // An empty list would say that there are none.
    let without = |key: &str| {
        let mut rows = VBS.to_vec();
        rows.retain(|(name, _)| !name.starts_with(key));
        rows
    };
    for (rows, why) in [
        (VBS.to_vec(), "classes-not-recorded"),
        (without("vmbus-"), "devices-not-read"),
        (vec![], "no-kernel-list"),
    ] {
        let want = format!(
            r#""device_channels":[{{"status":"not_measured","reason":"{why}","values":{{}}}}]"#
        );
        let shown = json(&listed("vbs", &rows));
        assert!(shown.contains(&want), "{want} {shown}");
    }
    // Without the places there is no line for them, so none for the classes.
    let mut rows = with_classes(&mixed);
    let compared = sizes(70_618, 1, 1);
    rows.extend(compared.map(|(key, n)| (key.to_string(), n)));
    let shown = text(&show(&edited(of_rows(&rows), |s| {
        marked_as_shared(s, 70_619)
    })));
    assert!(shown.contains("where it is         unknown"), "{shown}");
    assert!(!shown.contains("device channel"), "{shown}");
}

#[test]
fn channels_by_class_that_do_not_fit_give_no_total() {
    let good = with_classes(&[("network", [2, 1, 1]), ("scsi", [3, 0, 0])]);
    let reason = |rows: &[(String, u64)]| {
        let screen = show(&of_rows(rows));
        fact(&screen, "shared-at-end").reason.clone()
    };
    assert_eq!(reason(&good), "pages-in-the-kernels-list-of-shared-pages");
    let set = |key: &str, n: Option<u64>| {
        let mut rows = good.clone();
        rows.retain(|(name, _)| name != key);
        rows.extend(n.map(|n| (key.to_string(), n)));
        rows
    };
    for (key, n) in [
        // Not the sum, a class without a part, and more than there are.
        ("vmbus-channels", Some(6)),
        ("vmbus-channels-scsi", Some(4)),
        ("vmbus-channels-scsi", Some(u64::MAX)),
        ("vmbus-hidden-rings-scsi", Some(1)),
        ("vmbus-hidden-buffers-network", Some(3)),
        ("vmbus-channels-scsi", None),
        ("vmbus-hidden-rings-scsi", None),
        ("vmbus-hidden-buffers-scsi", None),
        ("vmbus-hidden-buffers", None),
        // Nobody writes a class without a channel, or this one.
        ("vmbus-channels-mouse", Some(0)),
        ("vmbus-channels-toaster", Some(0)),
        // Without the look at the bus.
        ("vmbus-ring-slots", None),
    ] {
        assert_eq!(reason(&set(key, n)), "sweep-incomplete", "{key} {n:?}");
    }
    let more = with_classes(&[("network", [2, 3, 0]), ("scsi", [3, 0, 0])]);
    assert_eq!(reason(&more), "sweep-incomplete");
    // Only Hyper-V has such channels.
    let foreign = edited(snp(), |s| {
        for sample in &mut s.exposure.samples {
            if sample.source_id == "census.direct-map" {
                let rows = good.iter().filter(|(key, _)| key.starts_with("vmbus"));
                sample.counts.extend(rows.cloned());
            }
        }
    });
    assert_eq!(
        fact(&show(&foreign), "shared-at-end").reason,
        "sweep-incomplete"
    );
}
