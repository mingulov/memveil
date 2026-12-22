// SPDX-License-Identifier: GPL-3.0-or-later
//! Live direct-map sweep, compared with the witness module when it is
//! loaded. Needs root, so it is ignored by default; `tools/vm-sweep` runs it
//! in a throwaway VM.

use memveil::capture::collector::ClockSource;
use memveil::capture::direct_map::{
    NativeTraversal, TraversalBackend, capture_traversal, plan_traversal, resolve_inputs,
};
use memveil::platform::reader::open_evidence_reader;
use memveil::platform::runtime::embedded_object;

const WITNESS: &str = "/sys/module/memveil_shared_witness/parameters";

struct Uptime(std::time::Instant);

impl ClockSource for Uptime {
    fn now(&mut self) -> u64 {
        self.0.elapsed().as_nanos() as u64
    }
    fn sleep_ms(&mut self, _ms: i64) {}
}

/// Mapped and shared pages of one witness walk; shared is `None` without
/// memory encryption.
fn witness_walk() -> (u64, Option<u64>) {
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

#[test]
#[ignore = "needs root in a throwaway VM"]
fn live_sweep_is_complete_and_matches_the_witness() {
    let witness = std::path::Path::new(WITNESS).exists();
    let reader = open_evidence_reader("").expect("live reader");
    let levels = resolve_inputs(&reader).expect("inputs resolve").levels;
    let mut backend = NativeTraversal::new(embedded_object("direct-map"));
    // Loading the probe unmaps a few pages, and it stays loaded until the next
    // sweep: the walk after a sweep is the one to equal. Other activity may
    // still come between the two.
    let mut equal = 0;
    for _ in 0..5 {
        let before = witness.then(witness_walk);
        let mut clock = Uptime(std::time::Instant::now());
        let (record, notes) =
            capture_traversal(&reader, &mut backend, "live", "live", "live", &mut clock);
        let after = witness.then(witness_walk);
        let at = &record.outcome;
        let mapped = at.counts.slots_4k + at.counts.leaves_2m * 512 + at.counts.leaves_1g * 262_144;
        println!(
            "vm-sweep: levels={levels} mapped={mapped} 2m={} 1g={} marked={} unmapped={} calls={} wall_ms={} witness={before:?}..{after:?} {notes:?}",
            at.counts.leaves_2m,
            at.counts.leaves_1g,
            at.counts.enc_marked,
            at.counts.unmapped,
            backend.calls(),
            at.wall_ms,
        );
        assert!(at.complete, "{notes:?}");
        equal += u32::from(after.is_none_or(|(want, shared)| {
            mapped == want && shared.is_none_or(|n| n == mapped - at.counts.enc_marked)
        }));
    }
    assert!(equal >= 3, "{equal} of 5 sweeps equal the witness");
}

#[test]
#[ignore = "needs root in a throwaway VM"]
fn live_sweep_of_wrong_tables_is_never_complete() {
    let reader = open_evidence_reader("").expect("live reader");
    let inputs = resolve_inputs(&reader).expect("inputs resolve");
    let sweep = |root: u64, levels: u16| {
        let mut plan = plan_traversal(inputs.ram_min_slot, inputs.ram_max_slot).expect("plan");
        plan.root = root;
        plan.base = inputs.base;
        plan.mask = inputs.mask;
        plan.levels = levels;
        let got = NativeTraversal::new(embedded_object("direct-map")).sweep(&plan);
        assert!(!got.complete);
        got.gaps[0].reason.clone()
    };
    // No kernel maps its first page: every read of the table faults.
    assert_eq!(sweep(0x1000, inputs.levels), "chunk-read-failed");
    // One level too many or too few finds no page of the direct map.
    sweep(inputs.root, 9 - inputs.levels);
}
