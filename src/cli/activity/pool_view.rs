// SPDX-License-Identifier: GPL-3.0-or-later
use crate::analysis::pool_windows::{Sample, WindowReport, WindowRow};
use std::fmt::Write as _;

const SCOPE: &str = "capture-wide-copy-not-pool-attribution";

fn copy_status(row: &WindowRow<'_>, measured: bool) -> &'static str {
    if !measured {
        "source-not-measured"
    } else if row.copy.records != 0 {
        "positive-retained"
    } else {
        "no-retained-copy-witness"
    }
}

fn reading(sample: Option<&Sample>) -> String {
    let Some(s) = sample else {
        return "null".into();
    };
    let number = |opt: Option<u64>| opt.map_or_else(|| "null".into(), |n| format!("\"{n}\""));
    let (used, cap) = s.gauges.map_or((None, None), |(u, c)| (Some(u), Some(c)));
    format!(
        "{{\"used_bytes\":{},\"capacity_bytes\":{},\"reported_hiwater_bytes\":{}}}",
        number(used),
        number(cap),
        number(s.hiwater)
    )
}

pub(super) fn write_json(
    out: &mut String,
    result: &Result<WindowReport, &'static str>,
    start: u64,
    measured: bool,
) {
    let report = match result {
        Ok(report) => report,
        Err(reason) => {
            write!(
                out,
                ",\"pool_windows\":{{\"status\":\"unavailable\",\"reason\":\"{reason}\"}}"
            )
            .unwrap();
            return;
        }
    };
    write!(
        out,
        ",\"pool_windows\":{{\"status\":\"available\",\"scope\":\"{SCOPE}\",\"unassigned_before_first_sample\":\"{}\",\"unassigned_sample_timestamp_ties\":\"{}\",\"unlocated_detail_gaps\":\"{}\",\"windows\":[",
        report.before_first, report.at_boundaries, report.unlocated_gaps
    ).unwrap();
    let number = |n: u128| {
        if measured {
            format!("\"{n}\"")
        } else {
            "null".into()
        }
    };
    for (i, row) in report.rows().enumerate() {
        let from = row.left.timestamp.saturating_sub(start);
        let right = row.right.map_or_else(
            || "null".into(),
            |r| format!("\"{}\"", r.timestamp.saturating_sub(start)),
        );
        write!(
            out,
            "{}{{\"left_sample_ns\":\"{from}\",\"right_sample_ns\":{right},\"endpoints\":\"{}\",\"reported_hiwater\":\"{}\",\"copy_status\":\"{}\",\"copy_records\":{},\"outbound_bytes\":{},\"inbound_bytes\":{},\"arrived_after_right_sample\":{},\"intersects_reported_detail_gap\":{},\"left_reading\":{},\"right_reading\":{}}}",
            if i == 0 { "" } else { "," }, row.endpoints_status(), row.hiwater_status(),
            copy_status(&row, measured), number(row.copy.records.into()), number(row.copy.outbound),
            number(row.copy.inbound), if row.right.is_some() { number(row.late_records.into()) } else { "null".into() },
            row.detail_gap, reading(Some(row.left)), reading(row.right)
        ).unwrap();
    }
    out.push_str("]}");
}

pub(super) fn write_text(
    out: &mut String,
    result: &Result<WindowReport, &'static str>,
    start: u64,
    measured: bool,
) {
    let report = match result {
        Ok(report) => report,
        Err(reason) => {
            writeln!(out, "\nSWIOTLB pool-sample windows unavailable: {reason}.").unwrap();
            return;
        }
    };
    let relative = |t: u64| t.saturating_sub(start);
    let mut closed = 0usize;
    let mut repeated = 0usize;
    let mut positive = 0usize;
    let mut examples = String::new();
    let mut after_last = String::new();
    for row in report.rows() {
        let Some(right) = row.right else {
            let witness = if !measured {
                "copy source not measured".into()
            } else if row.copy.records == 0 {
                "no retained copy witness".into()
            } else {
                format!("{} retained copy records", row.copy.records)
            };
            writeln!(
                after_last,
                "After last reading at +{} ns: no right reading in retained data; {witness}{}.",
                relative(row.left.timestamp),
                if row.detail_gap {
                    "; overlaps reported detail gap"
                } else {
                    ""
                },
            )
            .unwrap();
            continue;
        };
        closed += 1;
        if row.endpoints_status() != "equal-used-and-capacity" {
            continue;
        }
        repeated += 1;
        if row.copy.records == 0 {
            continue;
        }
        positive += 1;
        if positive > 16 {
            continue;
        }
        let (used, capacity) = row
            .left
            .gauges
            .expect("equal gauges require both endpoint values");
        writeln!(
            examples,
            "(+{},+{}) ns: used {used} of {capacity} bytes at both readings; {} retained copy records, {} bytes ({} outbound, {} inbound), {} arrived after right reading{}.",
            relative(row.left.timestamp), relative(right.timestamp), row.copy.records,
            row.copy.outbound + row.copy.inbound, row.copy.outbound, row.copy.inbound,
            row.late_records, if row.detail_gap { "; overlaps reported detail gap" } else { "" },
        ).unwrap();
    }
    writeln!(
        out,
        "\nSWIOTLB pool-sample windows: {closed} with two readings, {repeated} with equal used and capacity, {positive} of those with retained copy evidence."
    ).unwrap();
    out.push_str("Copy observations are capture-wide and strictly between the sample timestamps; they are not attributed to this pool or a device. No retained witness does not mean idle.\n");
    out.push_str(&examples);
    if positive > 16 {
        writeln!(out, "Showing 16 of {positive} equal-endpoint windows with copy evidence; use --format json for all windows.").unwrap();
    }
    out.push_str(&after_last);
    if report.at_boundaries != 0 || report.before_first != 0 || report.unlocated_gaps != 0 {
        writeln!(
            out, "Unassigned retained copy records: {} at sample timestamps, {} before the first sample; {} unlocated detail gaps.",
            report.at_boundaries, report.before_first, report.unlocated_gaps,
        ).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use crate::analysis::pool_windows::PoolWindows;
    use crate::model::event::{CopyPayload, Event, PoolSample};

    #[test]
    fn every_number_of_the_json_is_a_string() {
        let mut windows = PoolWindows::default();
        for (ts_ns, kind) in [(10, "pool_sample"), (15, "copy"), (20, "pool_sample")] {
            windows.observe(&Event {
                kind: kind.into(),
                source_hook: "swiotlb:debugfs".into(),
                ts_ns,
                pool: PoolSample {
                    pool_id: "swiotlb-default".into(),
                    has_used: true,
                    used_bytes: 4096,
                    has_capacity: true,
                    capacity_bytes: 65536,
                    ..PoolSample::default()
                },
                copy: CopyPayload {
                    direction: "original_to_bounce".into(),
                    bytes: 6,
                    ..CopyPayload::default()
                },
                ..Event::default()
            });
        }
        let mut json = String::new();
        super::write_json(&mut json, &windows.finish(30), 0, true);
        assert!(
            json.contains(r#""copy_records":"1","outbound_bytes":"6""#),
            "{json}"
        );
        let bare: String = json.split('"').step_by(2).collect();
        assert!(!bare.contains(|c: char| c.is_ascii_digit()), "{bare}");
    }
}
