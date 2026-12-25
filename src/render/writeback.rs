// SPDX-License-Identifier: GPL-3.0-or-later
//! The lines about how long written data waited in memory.

use super::text::human_bytes;
use crate::capture::writeback::{
    self, HALF, KINDS, LONGEST, NINE_TENTHS, NOT_COUNTED, PAGES, SCOPE, WRITES,
};
use crate::model::exposure::BaselineSample;
use crate::model::report::Report;

/// The probes run only where a page has this size.
const PAGE_BYTES: u64 = 4096;
const TO: [&str; KINDS.len()] = [
    "to disks encrypted by dm-crypt",
    "to disks that are not encrypted",
    "to what is no disk or is not known",
];

/// None without the source.
pub(super) fn lines(rep: &Report) -> Vec<String> {
    let Some(sample) = writeback::sample_of(&rep.exposure) else {
        return Vec::new();
    };
    let mut out = vec![format!("writeback delay (experimental): {SCOPE}")];
    let kinds = KINDS.into_iter().zip(TO);
    out.extend(kinds.map(|(kind, to)| format!("writeback delay, {}", line(sample, kind, to))));
    out
}

fn line(sample: &BaselineSample, kind: &str, to: &str) -> String {
    let get = |what| writeback::count(sample, kind, what);
    let all = sample
        .counts
        .iter()
        .any(|(key, n)| key == NOT_COUNTED && *n == 0);
    let writes = get(WRITES).unwrap_or(0);
    let said = match (writes, all) {
        (0, true) => return format!("{to}: no writes"),
        (0, false) => return format!("{to}: no write was seen, but some were not counted"),
        (1, _) => "1 write".to_string(),
        (n, _) => format!("{n} writes"),
    };
    let low = if all { "" } else { "at least " };
    let size = human_bytes(get(PAGES).unwrap_or(0).saturating_mul(PAGE_BYTES));
    let waits = match (get(HALF), get(NINE_TENTHS), get(LONGEST)) {
        (Some(half), Some(most), Some(longest)) => format!(
            "half of them after at most {}, 9 of 10 after at most {}, the longest at most {}",
            seconds(half),
            seconds(most),
            seconds(longest)
        ),
        _ => "how long they waited is not known: this kernel does not say how long its tick is"
            .to_string(),
    };
    format!("{to}: {low}{said}, {size}: {waits}")
}

/// Rounded up, for each is an "at most".
fn seconds(ms: u64) -> String {
    if ms < 10_000 {
        let tenths = ms.div_ceil(100);
        format!("{}.{} s", tenths / 10, tenths % 10)
    } else {
        format!("{} s", ms.div_ceil(1000))
    }
}
