// SPDX-License-Identifier: GPL-3.0-or-later
//! Differential tail verdicts over bounded map/unmap/sync domains.
//!
//! For every member subset and value cell, the classifier must agree with
//! brute-force completion search: definitive exactly when no completion
//! parses. Tails end in a comma, so completions always add members;
//! the value cells cover every rule input (nullness, zero/nonzero,
//! wire vocabularies, booleans). Empty tails are malformed JSON and
//! stay out: the framing tests own them.
use memveil::capture::reader::partial_record_definitive;
use memveil::model::event::parse_event;

fn line(kind: &str, members: &[(&str, &str)]) -> String {
    let inner: Vec<String> = members
        .iter()
        .map(|(k, v)| format!("\"{k}\":{v}"))
        .collect();
    format!(
        "{{\"schema_version\":\"0.1.2\",\"session_id\":\"adv-bad-seq-int\",\"seq\":\"0\",\"ts_ns\":\"1\",\"kind\":\"{kind}\",\"source\":{{\"hook\":\"h\",\"backend\":\"b\",\"profile_id\":\"p\",\"measurement\":\"observed\",\"correlation\":\"direct\"}},\"data\":{{{}}}}}",
        inner.join(",")
    )
}

fn completions_valid(kind: &str, fixed: &[(&str, &str)], rest: &[(&str, &[&str])]) -> bool {
    fn rec(
        kind: &str,
        fixed: &[(&str, &str)],
        rest: &[(&str, &[&str])],
        acc: &mut Vec<(String, String)>,
    ) -> bool {
        if rest.is_empty() {
            let members: Vec<(&str, &str)> = fixed
                .iter()
                .map(|(k, v)| (*k, *v))
                .chain(acc.iter().map(|(k, v)| (k.as_str(), v.as_str())))
                .collect();
            return parse_event(line(kind, &members).as_bytes()).is_ok();
        }
        let (key, values) = &rest[0];
        for v in *values {
            acc.push((key.to_string(), v.to_string()));
            if rec(kind, fixed, &rest[1..], acc) {
                return true;
            }
            acc.pop();
        }
        false
    }
    rec(kind, fixed, rest, &mut Vec::new())
}

#[test]
fn map_domain_differential() {
    let sid = "adv-bad-seq-int";
    let success = ["__ABS__", "true", "false"];
    let mapping = ["__ABS__", "null", "\"m\""];
    let bytes = ["__ABS__", "null", "\"4\""];
    let ident = ["__ABS__", "null", "\"known\""];
    let wgen = ["__ABS__", "null", "\"0\"", "\"1\""];
    let full_universe: &[(&str, &[&str])] = &[
        ("success", &["true", "false"]),
        ("mapping_id", &["null", "\"m\""]),
        ("mapped_bytes", &["null", "\"4\""]),
        ("wire_identity", &["null", "\"known\"", "\"unassigned\""]),
        ("wire_generation", &["null", "\"0\"", "\"1\""]),
        ("return_code", &["null", "0"]),
    ];
    let mut checked = 0;
    let mut mismatch = 0;
    for s in &success {
        for m in &mapping {
            for b in &bytes {
                for w in &ident {
                    for g in &wgen {
                        let mut fixed: Vec<(&str, &str)> = vec![("operation_id", "\"op\"")];
                        if *s != "__ABS__" {
                            fixed.push(("success", s));
                        }
                        if *m != "__ABS__" {
                            fixed.push(("mapping_id", m));
                        }
                        if *b != "__ABS__" {
                            fixed.push(("mapped_bytes", b));
                        }
                        if *w != "__ABS__" {
                            fixed.push(("wire_identity", w));
                        }
                        if *g != "__ABS__" {
                            fixed.push(("wire_generation", g));
                        }
                        let present: Vec<&str> = fixed.iter().map(|(k, _)| *k).collect();
                        let rest: Vec<(&str, &[&str])> = full_universe
                            .iter()
                            .filter(|(k, _)| !present.contains(k))
                            .map(|(k, v)| (*k, *v))
                            .collect();
                        let valid_exists =
                            !rest.is_empty() && completions_valid("map_result", &fixed, &rest);
                        // tail bytes: fixed members + trailing comma (cut!)
                        let tail_bytes = {
                            let inner: Vec<String> =
                                fixed.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
                            format!(
                                "{{\"schema_version\":\"0.1.2\",\"kind\":\"map_result\",\"data\":{{{},",
                                inner.join(",")
                            )
                            .into_bytes()
                        };
                        let definitive = partial_record_definitive(&tail_bytes, sid, false, false);
                        checked += 1;
                        if definitive == valid_exists {
                            mismatch += 1;
                            if mismatch < 10 {
                                eprintln!(
                                    "MISMATCH fixed={fixed:?} definitive={definitive} valid_exists={valid_exists}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    eprintln!("map domain: checked={checked} mismatch={mismatch}");
    assert!(checked > 0, "map differential checked nothing");
    assert_eq!(mismatch, 0, "map differential mismatches");
}

#[test]
fn unmap_domain_differential() {
    let sid = "adv-bad-seq-int";
    let mapping = ["__ABS__", "null", "\"m\""];
    let wgen = ["__ABS__", "null", "\"0\"", "\"1\""];
    let wid = ["__ABS__", "null", "\"known\"", "\"miss\""];
    let mut checked = 0;
    let mut mismatch = 0;
    for m in &mapping {
        for g in &wgen {
            for w in &wid {
                let mut fixed: Vec<(&str, &str)> = vec![];
                if *m != "__ABS__" {
                    fixed.push(("mapping_id", m));
                }
                if *g != "__ABS__" {
                    fixed.push(("wire_generation", g));
                }
                if *w != "__ABS__" {
                    fixed.push(("wire_identity", w));
                }
                let present: Vec<&str> = fixed.iter().map(|(k, _)| *k).collect();
                let full: &[(&str, &[&str])] = &[
                    ("mapping_id", &["null", "\"m\""]),
                    ("wire_generation", &["null", "\"0\"", "\"1\""]),
                    ("wire_identity", &["null", "\"known\"", "\"miss\""]),
                ];
                let rest: Vec<(&str, &[&str])> = full
                    .iter()
                    .filter(|(k, _)| !present.contains(k))
                    .map(|(k, v)| (*k, *v))
                    .collect();
                let valid_exists = !rest.is_empty() && completions_valid("unmap", &fixed, &rest);
                if fixed.is_empty() {
                    continue;
                }
                let inner: Vec<String> =
                    fixed.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
                let tail_bytes = format!(
                    "{{\"schema_version\":\"0.1.2\",\"kind\":\"unmap\",\"data\":{{{},",
                    inner.join(",")
                )
                .into_bytes();
                let definitive = partial_record_definitive(&tail_bytes, sid, false, false);
                checked += 1;
                if definitive == valid_exists {
                    mismatch += 1;
                    if mismatch < 10 {
                        eprintln!(
                            "MISMATCH fixed={fixed:?} definitive={definitive} valid_exists={valid_exists}"
                        );
                    }
                }
            }
        }
    }
    eprintln!("unmap domain: checked={checked} mismatch={mismatch}");
    assert!(checked > 0, "unmap differential checked nothing");
    assert_eq!(mismatch, 0, "unmap differential mismatches");
}

#[test]
fn sync_domain_differential() {
    let sid = "adv-bad-seq-int";
    let known = ["__ABS__", "true", "false"];
    let offset = ["__ABS__", "null", "\"0\"", "\"5\""];
    let length = ["__ABS__", "\"0\"", "\"1\""];
    let mut checked = 0;
    let mut mismatch = 0;
    for k in &known {
        for o in &offset {
            for l in &length {
                let mut fixed: Vec<(&str, &str)> = vec![("operation_id", "\"op\"")];
                if *k != "__ABS__" {
                    fixed.push(("offset_known", k));
                }
                if *o != "__ABS__" {
                    fixed.push(("offset", o));
                }
                if *l != "__ABS__" {
                    fixed.push(("length", l));
                }
                let present: Vec<&str> = fixed.iter().map(|(k, _)| *k).collect();
                let full: &[(&str, &[&str])] = &[
                    ("mapping_id", &["null", "\"m\""]),
                    ("offset_known", &["true", "false"]),
                    ("offset", &["null", "\"0\"", "\"5\""]),
                    ("length", &["\"0\"", "\"1\""]),
                ];
                let rest: Vec<(&str, &[&str])> = full
                    .iter()
                    .filter(|(k, _)| !present.contains(k))
                    .map(|(k, v)| (*k, *v))
                    .collect();
                let valid_exists =
                    !rest.is_empty() && completions_valid("sync_request", &fixed, &rest);
                if fixed.is_empty() {
                    continue;
                }
                let inner: Vec<String> =
                    fixed.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
                let tail_bytes = format!(
                    "{{\"schema_version\":\"0.1.2\",\"kind\":\"sync_request\",\"data\":{{{},",
                    inner.join(",")
                )
                .into_bytes();
                let definitive = partial_record_definitive(&tail_bytes, sid, false, false);
                checked += 1;
                if definitive == valid_exists {
                    mismatch += 1;
                    if mismatch < 10 {
                        eprintln!(
                            "MISMATCH fixed={fixed:?} definitive={definitive} valid_exists={valid_exists}"
                        );
                    }
                }
            }
        }
    }
    eprintln!("sync domain: checked={checked} mismatch={mismatch}");
    assert!(checked > 0, "sync differential checked nothing");
    assert_eq!(mismatch, 0, "sync differential mismatches");
}

struct DomainCtx<'a> {
    kind: &'a str,
    version: &'a str,
    fixed_keys: &'a [(&'a str, &'a [&'a str])],
    full_universe: &'a [(&'a str, &'a [&'a str])],
}

fn run_domain(
    kind: &str,
    version: &str,
    fixed_keys: &[(&str, &[&str])],
    full_universe: &[(&str, &[&str])],
) -> (usize, usize) {
    let ctx = DomainCtx {
        kind,
        version,
        fixed_keys,
        full_universe,
    };
    let mut checked = 0;
    let mut mismatch = 0;
    fn rec(
        ctx: &DomainCtx,
        idx: usize,
        acc: &mut Vec<(String, String)>,
        checked: &mut usize,
        mismatch: &mut usize,
    ) {
        if idx == ctx.fixed_keys.len() {
            let fixed: Vec<(&str, &str)> =
                acc.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            if fixed.is_empty() {
                return;
            }
            let present: Vec<&str> = fixed.iter().map(|(k, _)| *k).collect();
            let rest: Vec<(&str, &[&str])> = ctx
                .full_universe
                .iter()
                .filter(|(k, _)| !present.contains(k))
                .map(|(k, v)| (*k, *v))
                .collect();
            let line_version = ctx.version;
            let valid_exists = if rest.is_empty() {
                false
            } else {
                completions_valid_versioned(ctx.kind, line_version, &fixed, &rest)
            };
            let inner: Vec<String> = fixed.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
            let tail_bytes = format!(
                "{{\"schema_version\":\"{}\",\"kind\":\"{}\",\"data\":{{{},",
                ctx.version,
                ctx.kind,
                inner.join(",")
            )
            .into_bytes();
            let definitive =
                partial_record_definitive(&tail_bytes, "adv-bad-seq-int", false, false);
            *checked += 1;
            if definitive == valid_exists {
                *mismatch += 1;
                if *mismatch < 10 {
                    eprintln!(
                        "MISMATCH {} fixed={fixed:?} definitive={definitive} valid_exists={valid_exists}",
                        ctx.kind
                    );
                }
            }
            return;
        }
        let (key, values) = &ctx.fixed_keys[idx];
        // absent
        rec(ctx, idx + 1, acc, checked, mismatch);
        for v in *values {
            acc.push((key.to_string(), v.to_string()));
            rec(ctx, idx + 1, acc, checked, mismatch);
            acc.pop();
        }
    }
    rec(&ctx, 0, &mut Vec::new(), &mut checked, &mut mismatch);
    (checked, mismatch)
}

fn completions_valid_versioned(
    kind: &str,
    version: &str,
    fixed: &[(&str, &str)],
    rest: &[(&str, &[&str])],
) -> bool {
    fn rec(
        kind: &str,
        version: &str,
        fixed: &[(&str, &str)],
        rest: &[(&str, &[&str])],
        acc: &mut Vec<(String, String)>,
    ) -> bool {
        if rest.is_empty() {
            let members: Vec<(&str, &str)> = fixed
                .iter()
                .map(|(k, v)| (*k, *v))
                .chain(acc.iter().map(|(k, v)| (k.as_str(), v.as_str())))
                .collect();
            let inner: Vec<String> = members
                .iter()
                .map(|(k, v)| format!("\"{k}\":{v}"))
                .collect();
            let line = format!(
                "{{\"schema_version\":\"{version}\",\"session_id\":\"adv-bad-seq-int\",\"seq\":\"0\",\"ts_ns\":\"1\",\"kind\":\"{kind}\",\"source\":{{\"hook\":\"h\",\"backend\":\"b\",\"profile_id\":\"p\",\"measurement\":\"observed\",\"correlation\":\"direct\"}},\"data\":{{{}}}}}",
                inner.join(",")
            );
            return parse_event(line.as_bytes()).is_ok();
        }
        let (key, values) = &rest[0];
        for v in *values {
            acc.push((key.to_string(), v.to_string()));
            if rec(kind, version, fixed, &rest[1..], acc) {
                return true;
            }
            acc.pop();
        }
        false
    }
    rec(kind, version, fixed, rest, &mut Vec::new())
}

#[test]
fn flat_domain_differential() {
    // Bounce: device/operation ids, u64 bytes, free bool.
    let (c, m) = run_domain(
        "bounce_attempt",
        "0.1.2",
        &[
            ("device_id", &["\"d\""][..]),
            ("requested_bytes", &["\"4\""][..]),
            ("forced", &["true", "false"][..]),
            ("operation_id", &["\"op\""][..]),
        ],
        &[
            ("device_id", &["\"d\""][..]),
            ("requested_bytes", &["\"4\""][..]),
            ("forced", &["true", "false"][..]),
            ("operation_id", &["\"op\""][..]),
        ],
    );
    eprintln!("bounce domain: checked={c} mismatch={m}");
    assert!(c > 0, "bounce differential checked nothing");
    assert_eq!(m, 0, "bounce differential mismatches");
    // Marker: bounded text only.
    let (c, m) = run_domain(
        "marker",
        "0.1.2",
        &[("text", &["\"x\""][..])],
        &[("text", &["\"x\""][..])],
    );
    eprintln!("marker domain: checked={c} mismatch={m}");
    assert!(c > 0, "marker differential checked nothing");
    assert_eq!(m, 0, "marker differential mismatches");
    // Gap: closed channel, nullable count, free reason, u64 window.
    let (c, m) = run_domain(
        "gap",
        "0.1.2",
        &[
            ("channel", &["\"detail\""][..]),
            ("lost_count", &["null", "\"2\""][..]),
            ("reason", &["\"r\""][..]),
            ("window_start_ns", &["\"1\""][..]),
            ("window_end_ns", &["\"2\""][..]),
        ],
        &[
            ("channel", &["\"detail\""][..]),
            ("lost_count", &["null", "\"2\""][..]),
            ("reason", &["\"r\""][..]),
            ("window_start_ns", &["\"1\""][..]),
            ("window_end_ns", &["\"2\""][..]),
        ],
    );
    eprintln!("gap domain: checked={c} mismatch={m}");
    assert!(c > 0, "gap differential checked nothing");
    assert_eq!(m, 0, "gap differential mismatches");
    // Pool: ids, nullable counts, closed unit/reason, positive unit size.
    let (c, m) = run_domain(
        "pool_sample",
        "0.1.2",
        &[
            ("pool_id", &["\"p\""][..]),
            ("used_bytes", &["null", "\"8\""][..]),
            ("capacity_bytes", &["null", "\"9\""][..]),
            ("unit", &["\"bytes\""][..]),
            ("allocator", &["\"a\""][..]),
            ("unit_bytes", &["\"0\"", "\"2\""][..]),
            ("hiwater_bytes", &["null", "\"3\""][..]),
            ("reason", &["\"denied\""][..]),
        ],
        &[
            ("pool_id", &["\"p\""][..]),
            ("used_bytes", &["null", "\"8\""][..]),
            ("capacity_bytes", &["null", "\"9\""][..]),
            ("unit", &["\"bytes\""][..]),
            ("allocator", &["\"a\""][..]),
            ("unit_bytes", &["\"0\"", "\"2\""][..]),
            ("hiwater_bytes", &["null", "\"3\""][..]),
            ("reason", &["\"denied\""][..]),
        ],
    );
    eprintln!("pool domain: checked={c} mismatch={m}");
    assert!(c > 0, "pool differential checked nothing");
    assert_eq!(m, 0, "pool differential mismatches");
    // Copy under 0.1.2: gated flags admit only true.
    let (c, m) = run_domain(
        "copy",
        "0.1.2",
        &[
            ("operation_id", &["\"op\""][..]),
            ("mapping_id", &["null", "\"m\""][..]),
            ("direction", &["\"original_to_bounce\""][..]),
            ("bytes", &["\"4\""][..]),
            ("pool_private", &["true", "false"][..]),
            ("offset_past_allocation", &["true", "false"][..]),
        ],
        &[
            ("operation_id", &["\"op\""][..]),
            ("mapping_id", &["null", "\"m\""][..]),
            ("direction", &["\"original_to_bounce\""][..]),
            ("bytes", &["\"4\""][..]),
            ("pool_private", &["true", "false"][..]),
            ("offset_past_allocation", &["true", "false"][..]),
        ],
    );
    eprintln!("copy domain: checked={c} mismatch={m}");
    assert!(c > 0, "copy differential checked nothing");
    assert_eq!(m, 0, "copy differential mismatches");
    // Copy under 0.1.1: gated flags refuse entirely.
    let (c, m) = run_domain(
        "copy",
        "0.1.1",
        &[
            ("operation_id", &["\"op\""][..]),
            ("mapping_id", &["null", "\"m\""][..]),
            ("direction", &["\"original_to_bounce\""][..]),
            ("bytes", &["\"4\""][..]),
            ("pool_private", &["true", "false"][..]),
            ("offset_past_allocation", &["true", "false"][..]),
        ],
        &[
            ("operation_id", &["\"op\""][..]),
            ("mapping_id", &["null", "\"m\""][..]),
            ("direction", &["\"original_to_bounce\""][..]),
            ("bytes", &["\"4\""][..]),
        ],
    );
    eprintln!("copy-0.1.1 domain: checked={c} mismatch={m}");
    assert!(c > 0, "copy-0.1.1 differential checked nothing");
    assert_eq!(m, 0, "copy-0.1.1 differential mismatches");
}
