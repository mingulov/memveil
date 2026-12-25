// SPDX-License-Identifier: GPL-3.0-or-later
//! Live direct-map sweep, compared with the witness module when it is
//! loaded. Needs root, so it is ignored by default; `tools/vm-sweep` runs it
//! in a throwaway VM.

use memveil::capture::collector::ClockSource;
use memveil::capture::direct_map::{
    NativeTraversal, SweepControl, TRAVERSAL_BUDGET, TraversalBackend, capture_traversal,
    plan_traversal, resolve_inputs,
};
use memveil::capture::lifetimes::{
    LifetimesKernel, NativeLifetimes, decode_observation, encode_lifetimes_control,
};
use memveil::platform::reader::open_evidence_reader;

/// Pages one unequal sweep may be away from the walks around it. Loading or
/// unloading one BPF program was seen to change up to 4; this is twice that. A
/// wrong step would miss whole blocks of 512 pages or more.
const NEAR: u64 = 8;
const WITNESS: &str = "/sys/module/memveil_shared_witness/parameters";

struct Uptime(std::time::Instant);

impl ClockSource for Uptime {
    fn utc_seconds(&mut self) -> u64 {
        1_798_171_800
    }

    fn now(&mut self) -> u64 {
        self.0.elapsed().as_nanos() as u64
    }
    fn sleep_ms(&mut self, _ms: i64) {}
}

/// Mapped and shared pages of one witness walk; shared is `None` without
/// memory encryption.
fn witness_walk() -> Pages {
    std::fs::write(format!("{WITNESS}/command"), "walk").expect("witness walks");
    let ledger = std::fs::read_to_string(format!("{WITNESS}/ledger")).expect("ledger");
    let line = ledger.lines().rfind(|line| line.starts_with("walk "));
    let line = line.expect("walk line");
    let field = |name: &str| {
        line.split(' ')
            .find_map(|part| part.strip_prefix(name))
            .and_then(|value| value.parse().ok())
    };
    (field("mapped=").expect("mapped"), field("shared="))
}

/// Pages of all bounce pools as the kernel's own counter has them.
fn kernel_pool_pages() -> Option<u64> {
    let text = std::fs::read_to_string("/sys/kernel/debug/swiotlb/io_tlb_nslabs").ok()?;
    text.trim().parse::<u64>().ok().map(|slabs| slabs / 2)
}

/// Mapped and shared pages; shared is `None` without memory encryption.
type Pages = (u64, Option<u64>);

/// True when each number of the sweep lies between the walks around it, give
/// or take [`NEAR`].
fn near(before: Pages, swept: Pages, after: Pages) -> bool {
    let fits = |a: u64, n: u64, b: u64| n + NEAR >= a.min(b) && n <= a.max(b) + NEAR;
    let shared = match (before.1, swept.1, after.1) {
        (Some(a), Some(n), Some(b)) => fits(a, n, b),
        (None, _, None) => true,
        _ => false,
    };
    fits(before.0, swept.0, after.0) && shared
}

#[test]
fn a_mismatch_of_one_block_is_not_near() {
    let at = |mapped, shared| (mapped, Some(shared));
    assert!(near(at(1000, 90), at(1000, 90), at(1000, 90)));
    assert!(near(at(1004, 90), at(1002, 91), at(1000, 92)));
    assert!(near(at(1000, 90), at(992, 98), at(1000, 90)));
    assert!(near((1000, None), (1001, Some(1001)), (1000, None)));
    assert!(!near(at(1000, 90), at(991, 90), at(1000, 90)));
    assert!(!near(at(1000, 90), at(1009, 90), at(1000, 90)));
    assert!(!near(at(1000, 90), at(1000, 99), at(1000, 90)));
    assert!(!near(at(1000, 90), at(1000 - 512, 90), at(1000, 90)));
    assert!(!near(at(1000, 90), at(1000, 90), (1000, None)));
}

#[test]
#[ignore = "needs root in a throwaway VM"]
fn live_sweep_is_complete_and_matches_the_witness() {
    let witness = std::path::Path::new(WITNESS).exists();
    // Set by tools/vm-sweep --pool.
    let pool_asked = std::env::var_os("MEMVEIL_VM_POOL").is_some();
    let reader = open_evidence_reader("").expect("live reader");
    let levels = resolve_inputs(&reader).expect("inputs resolve").levels;
    let mut backend = NativeTraversal::new();
    // Loading the probe unmaps a few pages, and it stays loaded until the next
    // sweep: the walk after a sweep is the one to equal. Other activity may
    // still come between the two.
    let mut equal = 0;
    for _ in 0..5 {
        let before = witness.then(witness_walk);
        let mut clock = Uptime(std::time::Instant::now());
        let (record, _) = capture_traversal(
            &reader,
            &mut backend,
            "live",
            "live",
            &mut clock,
            &mut SweepControl {
                budget: TRAVERSAL_BUDGET,
                stopped: &mut || false,
                kinds: true,
            },
        );
        let after = witness.then(witness_walk);
        let (at, notes) = (&record.outcome, &record.gap_evidence);
        let mapped = at.counts.slots_4k + at.counts.leaves_2m * 512 + at.counts.leaves_1g * 262_144;
        println!(
            "vm-sweep: levels={levels} mapped={mapped} 2m={} 1g={} marked={} unmapped={} wall_ms={} witness={before:?}..{after:?} {notes:?}",
            at.counts.leaves_2m,
            at.counts.leaves_1g,
            at.counts.marked,
            at.counts.unmapped,
            at.wall_ms,
        );
        assert!(at.complete, "{notes:?}");
        let kernel = kernel_pool_pages();
        println!("vm-sweep: places={:?} kernel_pool={kernel:?}", at.places);
        match (at.places.pool, kernel) {
            (Ok(pool), Some(kernel)) => {
                assert_eq!(pool.slots, kernel);
                // Without encryption every page of the pool counts as shared.
                assert!(pool.shared <= pool.slots);
                assert!(at.counts.marked > 0 || pool.shared == pool.slots);
            }
            (_, None) if pool_asked => panic!("the kernel's pool counter is unreadable"),
            (Err(why), Some(1..)) => panic!("the pools were not counted: {why}"),
            _ => {}
        }
        if let (Some(before), Some(after)) = (before, after) {
            let swept = (mapped, Some(mapped - at.counts.marked));
            assert!(near(before, swept, after), "sweep and walks disagree");
            equal += u32::from(mapped == after.0 && (after.1.is_none() || swept.1 == after.1));
        }
    }
    if witness {
        println!("vm-sweep: {equal} of 5 equal");
        assert!(equal >= 3, "too few sweeps equal the witness");
    }
}

/// Mapped and shared pages of one complete sweep, and how it was read.
fn sweep_now(backend: &mut NativeTraversal) -> (Pages, bool) {
    let (record, _) = capture_traversal(
        &open_evidence_reader("").expect("live reader"),
        backend,
        "live",
        "live",
        &mut Uptime(std::time::Instant::now()),
        &mut SweepControl {
            budget: TRAVERSAL_BUDGET,
            stopped: &mut || false,
            kinds: true,
        },
    );
    let (at, notes) = (record.outcome, record.gap_evidence);
    assert!(at.complete, "{notes:?}");
    let mapped = at.mapped_pages().expect("mapped");
    let shared = mapped - at.counts.marked;
    let by_file = notes.iter().any(|note| note.contains("/proc/kcore"));
    println!(
        "vm-sweep: by_file={by_file} mapped={mapped} {:?}",
        at.counts
    );
    ((mapped, Some(shared)), by_file)
}

#[test]
#[ignore = "needs root in a throwaway VM"]
fn live_without_the_symbols_the_file_gives_the_same_counts() {
    const HIDE: &str = "/proc/sys/kernel/kptr_restrict";
    let was = std::fs::read_to_string(HIDE).expect("kptr_restrict");
    let mut backend = NativeTraversal::new();
    let before = sweep_now(&mut backend);
    // Now even root sees every symbol at address 0.
    std::fs::write(HIDE, "2").expect("symbols hidden");
    let hidden = sweep_now(&mut backend);
    std::fs::write(HIDE, was.trim()).expect("symbols back");
    let after = sweep_now(&mut backend);
    assert_eq!((before.1, hidden.1, after.1), (false, true, false));
    assert!(near(before.0, hidden.0, after.0));
}

#[test]
#[ignore = "needs root in a throwaway VM"]
fn live_sweep_of_wrong_tables_is_never_complete() {
    let reader = open_evidence_reader("").expect("live reader");
    let inputs = resolve_inputs(&reader).expect("inputs resolve");
    let sweep = |root: u64, levels: u16| {
        let mut plan = plan_traversal(inputs.ram_min_slot, inputs.ram_max_slot).expect("plan");
        plan.at = inputs.at;
        plan.at.root = root;
        plan.levels = levels;
        let got = NativeTraversal::new().sweep(&plan, &mut || false);
        assert!(!got.complete);
        got.gaps[0].reason.clone()
    };
    // No kernel maps its first page: every read of the table faults.
    assert_eq!(sweep(0x1000, inputs.levels), "chunk-read-failed");
    // One level too many or too few finds no page of the direct map.
    sweep(inputs.at.root, 9 - inputs.levels);
}

#[test]
#[ignore = "needs root in a throwaway VM"]
fn live_calls_carry_pages_of_the_direct_map() {
    if !std::path::Path::new(WITNESS).exists() {
        return;
    }
    let inputs = resolve_inputs(&open_evidence_reader("").expect("live reader")).expect("inputs");
    let mut kernel = NativeLifetimes::new();
    kernel.setup_embedded();
    let control = |admit| encode_lifetimes_control(1, 1, 0, admit, admit);
    assert!(kernel.prepare(&control(false)).ok);
    kernel.set_base_symbol(inputs.at.base);
    assert!(kernel.attach().ok && kernel.control(&control(true)).ok);
    for command in ["share 1 4", "return 1 0 2", "return 1 2 2"] {
        std::fs::write(format!("{WITNESS}/command"), command).expect(command);
    }
    let base = kernel.direct_map_base().expect("base read by a call");
    let (mut calls, mut first) = (Vec::new(), None);
    loop {
        let polled = kernel.poll(200);
        assert!(polled.ok);
        if polled.data.is_empty() {
            break;
        }
        let call = decode_observation(&polled.data, calls.len() as u64).expect("decodes");
        let slot = call.start_page.checked_sub(base >> 12).expect("direct map");
        assert!(slot >= inputs.ram_min_slot && slot < inputs.ram_max_slot);
        let from = *first.get_or_insert(slot);
        calls.push((slot.wrapping_sub(from), call.pages, call.native_result));
    }
    assert!(kernel.close().ok);
    assert!(calls == [(0, 4, 0), (0, 2, 0), (2, 2, 0)], "wrong pages");
    println!("vm-sweep: 3 calls named their pages");
}
