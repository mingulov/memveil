// SPDX-License-Identifier: GPL-3.0-or-later
//! Portable local workload reference over an existing verified capture.
//! The manifest is operator context, not authenticated measurement evidence.
use crate::analysis::exposure_compare::{ExtractedSide, extract_side_from_open_files};
use crate::capture::reader::{DEFAULT_MAX_EVENTS_BYTES, DEFAULT_MAX_SESSION_BYTES};
use crate::cli::compare::{DeclaredWork, ReferenceBinding, json_escape, run_compare_bound};
use crate::cli::report::{sanitize_diagnostic, write_stderr};
use crate::model::exposure::is_opaque_id;
use crate::platform::policy_reader::{Json, parse_decimal_u64, parse_json};
use crate::platform::stdout::write_stdout;
use std::ffi::OsString;
use std::io::{Read, Seek, Write};
use std::path::Path;

#[path = "profile_context.rs"]
pub(crate) mod context;
use context::{ContextCheck, Labels};

const MAX_REFERENCE_BYTES: usize = 16 * 1024 * 1024;

pub fn profile_usage() -> String {
    concat!(
        "usage: memveil profile save CAPTURE --output REFERENCE --workload ID --epoch N\n",
        "       [--completed-bytes BYTES] [--input-class ID] [--context KEY=ID ...]\n",
        "   or: memveil profile compare REFERENCE CANDIDATE --workload ID --epoch N\n",
        "       [--completed-bytes BYTES] [--input-class ID] [--context KEY=ID ...] [--vary ID]\n",
        "       [--metric ID ...] [--format text|json]\n",
        "   or: memveil profile residence CAPTURE [--format text|json]\n",
        "   or: memveil profile cleanup CAPTURE --expect temporary-private\n",
        "       --deadline DURATION [--format text|json] [--strict]\n\n",
        "Save a standalone copy of a sealed capture with a versioned reference.\n",
        "Workload is an opaque name, never a path; it, epoch and completed bytes are caller assertions.\n",
        "For live comparisons declare kernel, device, driver, runtime, settings, concurrency and background.\n",
        "Use --vary KEY for one changed context field. Missing or unknown fields withhold deltas.\n",
        "The reference includes the capture; no overwrite. Compare re-verifies it.\n",
        "A local integrity digest establishes consistency, not authenticity.\n",
        "Results are descriptive; a single pair is not a regression or safety verdict.\n",
        "Cleanup is synthetic-only; unqualified live state remains inconclusive.\n"
    )
    .to_string()
}

fn fail(msg: &str) -> i64 {
    let line = format!("memveil profile: {}\n", sanitize_diagnostic(msg));
    if write_stderr(&line).is_err() { 1 } else { 2 }
}

fn label_ok(s: &str) -> bool {
    is_opaque_id(s)
}

fn quote(s: &str, out: &mut String) {
    out.push('"');
    json_escape(s, out);
    out.push('"');
}

// A versioned, interpretable index. Values here are informational only:
// comparisons always re-extract from the verified reference capture.
pub(crate) fn reference_json(
    side: &ExtractedSide,
    workload: &str,
    epoch: u64,
    completed_bytes: Option<u64>,
    input_class: Option<&str>,
    context: &Labels,
) -> Result<String, &'static str> {
    let mut out = String::from("{\"format\":\"memveil-reference-v1\",\"workload\":");
    quote(workload, &mut out);
    out.push_str(",\"workload_provenance\":\"caller-asserted\",\"synthetic\":");
    out.push_str(if !side.synthetic_committed {
        "null"
    } else if side.synthetic {
        "true"
    } else {
        "false"
    });
    out.push_str(",\"synthetic_declared\":");
    out.push_str(if side.synthetic { "true" } else { "false" });
    out.push_str(",\"synthetic_provenance\":");
    quote(
        if side.synthetic_committed {
            "committed-declaration"
        } else {
            "unbound-declaration"
        },
        &mut out,
    );
    out.push_str(",\"epoch\":");
    quote(&epoch.to_string(), &mut out);
    out.push_str(",\"completed_bytes\":");
    match completed_bytes {
        Some(value) => quote(&value.to_string(), &mut out),
        None => out.push_str("null"),
    }
    out.push_str(",\"completed_bytes_provenance\":\"caller-asserted\",\"input_class\":");
    match input_class {
        Some(value) => quote(value, &mut out),
        None => out.push_str("null"),
    }
    out.push_str(",\"input_class_provenance\":\"caller-asserted\"");
    out.push_str(",\"capture_evidence\":\"session.json+events.ndjson\",\"session_sha256\":");
    quote(&side.session_digest, &mut out);
    out.push_str(",\"events_sha256\":");
    quote(&side.event_digest, &mut out);
    if !context.is_empty() {
        out.push_str(r#","context_provenance":"caller-asserted","context":"#);
        out.push_str(&context.json());
        // Cover the declarations and both capture digests. Like the capture
        // commitment, this detects accidental changes, not malicious rewrites.
        let digest = crate::platform::hash::sha256_hex(out.as_bytes());
        out.push_str(r#","context_sha256":"#);
        quote(&digest, &mut out);
    }
    out.push_str(",\"observations\":[");
    let mut first = true;
    for sample in &side.samples {
        for (metric, unit, scope) in &sample.metrics {
            // Escaping can expand each byte to six bytes. Check the
            // worst-case record before allocating its representation.
            let input_len = sample
                .source_id
                .len()
                .checked_add(sample.sample_id.len())
                .and_then(|n| n.checked_add(metric.len()))
                .and_then(|n| n.checked_add(unit.len()))
                .and_then(|n| n.checked_add(scope.len()))
                .and_then(|n| n.checked_add(1024))
                .ok_or("reference index exceeds size limit")?;
            let budget = input_len
                .checked_mul(6)
                .and_then(|n| n.checked_add(512))
                .and_then(|n| n.checked_add(out.len()))
                .ok_or("reference index exceeds size limit")?;
            if budget > MAX_REFERENCE_BYTES {
                return Err("reference index exceeds size limit");
            }
            if !first {
                out.push(',');
            }
            first = false;
            let id = format!("{}/{}/{}", sample.source_id, sample.sample_id, metric);
            out.push_str("{\"metric\":");
            quote(&id, &mut out);
            out.push_str(",\"unit\":");
            quote(unit, &mut out);
            out.push_str(",\"scope\":");
            quote(scope, &mut out);
            match side.retained_readout(&id) {
                Ok((value, reading)) => {
                    out.push_str(",\"value\":");
                    quote(&value.to_string(), &mut out);
                    out.push_str(",\"reason\":null,\"source_status\":");
                    quote(&reading.source_status, &mut out);
                    out.push_str(",\"source_reason\":");
                    quote(&reading.source_reason, &mut out);
                    out.push_str(",\"baseline_quality\":");
                    quote(&reading.baseline_quality, &mut out);
                    out.push_str(",\"baseline_loss\":");
                    match reading.baseline_loss {
                        Some(loss) => quote(&loss.to_string(), &mut out),
                        None => out.push_str("null"),
                    }
                    out.push_str(",\"window_start_offset_ns\":");
                    quote(&reading.start_offset_ns.to_string(), &mut out);
                    out.push_str(",\"window_end_offset_ns\":");
                    quote(&reading.end_offset_ns.to_string(), &mut out);
                    out.push_str(",\"bounded\":");
                    out.push_str(if reading.bounded { "true" } else { "false" });
                    out.push_str(",\"terminal_settled\":");
                    out.push_str(if reading.terminal_settled {
                        "true"
                    } else {
                        "false"
                    });
                    out.push('}');
                }
                Err(reason) => {
                    out.push_str(",\"value\":null,\"reason\":");
                    quote(reason, &mut out);
                    out.push('}');
                }
            }
        }
    }
    out.push_str("]}\n");
    if out.len() > MAX_REFERENCE_BYTES {
        return Err("reference index exceeds size limit");
    }
    Ok(out)
}

fn open_member(source: &Path, name: &str) -> Result<std::fs::File, &'static str> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(source.join(name))
        .map_err(|_| "cannot open capture member safely")?;
    let meta = file
        .metadata()
        .map_err(|_| "cannot inspect capture member")?;
    if !meta.file_type().is_file() || meta.nlink() != 1 {
        return Err("capture member must be a regular, non-hardlinked file");
    }
    Ok(file)
}

fn copy_member(
    input: std::fs::File,
    destination: &Path,
    name: &str,
    cap: usize,
) -> Result<std::fs::File, &'static str> {
    let mut out = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(destination.join(name))
        .map_err(|_| "cannot create reference member")?;
    let bytes = std::io::copy(&mut input.take(cap as u64 + 1), &mut out)
        .map_err(|_| "cannot copy capture member")?;
    if bytes > cap as u64 {
        return Err("capture member exceeds size limit");
    }
    out.sync_all().map_err(|_| "cannot sync reference member")?;
    out.rewind().map_err(|_| "cannot rewind reference member")?;
    Ok(out)
}

fn save(
    capture: &str,
    output: &str,
    workload: &str,
    epoch: u64,
    completed_bytes: Option<u64>,
    input_class: Option<&str>,
    context: &Labels,
) -> Result<(), &'static str> {
    if !label_ok(workload) {
        return Err("workload must be a bounded printable label");
    }
    let source = Path::new(capture);
    let destination = Path::new(output);
    // Pin only regular, unlinked-to-others source members before creating
    // output. The copied bytes are independently verified after the copy.
    let mut session = open_member(source, "session.json")?;
    let mut events = open_member(source, "events.ndjson")?;
    // Verify these exact file descriptions; never reopen the validated path.
    extract_side_from_open_files(
        session
            .try_clone()
            .map_err(|_| "cannot duplicate session")?,
        events.try_clone().map_err(|_| "cannot duplicate events")?,
        workload,
        epoch,
        true,
    )
    .map_err(|_| "input capture is not verifiable")?;
    session.rewind().map_err(|_| "cannot rewind session")?;
    events.rewind().map_err(|_| "cannot rewind events")?;
    let mut builder = std::fs::DirBuilder::new();
    use std::os::unix::fs::DirBuilderExt;
    builder
        .mode(0o700)
        .create(destination)
        .map_err(|_| "cannot create reference (already exists or unavailable)")?;
    let copied_session = copy_member(
        session,
        destination,
        "session.json",
        DEFAULT_MAX_SESSION_BYTES,
    )?;
    let copied_events = copy_member(
        events,
        destination,
        "events.ndjson",
        DEFAULT_MAX_EVENTS_BYTES,
    )?;
    let side = extract_side_from_open_files(copied_session, copied_events, workload, epoch, true)
        .map_err(|_| "copied capture could not be verified; incomplete reference remains")?;
    let text = reference_json(
        &side,
        workload,
        epoch,
        completed_bytes,
        input_class,
        context,
    )?;
    if text.len() > MAX_REFERENCE_BYTES {
        return Err("reference index exceeds size limit");
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination.join("reference.json"))
        .map_err(|_| "cannot create reference index")?;
    file.write_all(text.as_bytes())
        .map_err(|_| "cannot write reference index")?;
    file.sync_all().map_err(|_| "cannot sync reference index")?;
    Ok(())
}

struct ReferenceIndex {
    workload: String,
    epoch: String,
    session_digest: String,
    event_digest: String,
    text: String,
    completed_bytes: Option<u64>,
    input_class: Option<String>,
    context: Labels,
}

fn read_reference(dir: &str) -> Result<ReferenceIndex, &'static str> {
    let input = open_member(Path::new(dir), "reference.json")?;
    let mut bytes = Vec::new();
    input
        .take(MAX_REFERENCE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read reference index")?;
    if bytes.len() > MAX_REFERENCE_BYTES {
        return Err("reference index exceeds size limit");
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| "reference index is not UTF-8")?;
    let root = parse_json(text).map_err(|_| "invalid reference index")?;
    let Json::Obj(fields) = root else {
        return Err("invalid reference index");
    };
    let get = |key: &str| fields.iter().find(|(k, _)| k == key).map(|(_, v)| v);
    let expected_fields = if get("context").is_some() { 18 } else { 15 };
    if fields.len() != expected_fields
        || !fields.iter().all(|(k, _)| {
            matches!(
                k.as_str(),
                "format"
                    | "workload"
                    | "workload_provenance"
                    | "synthetic"
                    | "synthetic_declared"
                    | "synthetic_provenance"
                    | "epoch"
                    | "completed_bytes"
                    | "completed_bytes_provenance"
                    | "input_class"
                    | "input_class_provenance"
                    | "capture_evidence"
                    | "session_sha256"
                    | "events_sha256"
                    | "context"
                    | "context_provenance"
                    | "context_sha256"
                    | "observations"
            )
        })
    {
        return Err("unknown reference fields");
    }
    let s = |key: &str| match get(key) {
        Some(Json::Str(value)) => Some(value.as_str()),
        _ => None,
    };
    if s("format") != Some("memveil-reference-v1")
        || s("workload_provenance") != Some("caller-asserted")
        || s("capture_evidence") != Some("session.json+events.ndjson")
        || s("completed_bytes_provenance") != Some("caller-asserted")
        || s("input_class_provenance") != Some("caller-asserted")
        || !matches!(get("observations"), Some(Json::Arr(_)))
        || !matches!(get("synthetic"), Some(Json::Bool(_) | Json::Null))
        || !matches!(get("synthetic_declared"), Some(Json::Bool(_)))
        || !matches!(
            s("synthetic_provenance"),
            Some("committed-declaration" | "unbound-declaration")
        )
    {
        return Err("unsupported reference format");
    }
    let workload = s("workload")
        .filter(|x| label_ok(x))
        .ok_or("invalid workload")?;
    let epoch = s("epoch")
        .filter(|x| parse_decimal_u64(x).is_ok())
        .ok_or("invalid epoch")?;
    let completed_bytes = match get("completed_bytes") {
        Some(Json::Null) => None,
        Some(Json::Str(value)) => Some(
            parse_decimal_u64(value)
                .ok()
                .filter(|n| *n > 0)
                .ok_or("invalid completed bytes")?,
        ),
        _ => return Err("invalid completed bytes"),
    };
    let input_class = match get("input_class") {
        Some(Json::Null) => None,
        Some(Json::Str(value)) if label_ok(value) => Some(value.clone()),
        _ => return Err("invalid input class"),
    };
    let digest = |key| {
        s(key).filter(|x| {
            x.len() == 64
                && x.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    };
    let session_digest = digest("session_sha256").ok_or("invalid session digest")?;
    let event_digest = digest("events_sha256").ok_or("invalid event digest")?;
    let context = match get("context") {
        Some(value) => Labels::from_index(value)?,
        None => Labels::default(),
    };
    Ok(ReferenceIndex {
        context,
        workload: workload.to_owned(),
        epoch: epoch.to_owned(),
        session_digest: session_digest.to_owned(),
        event_digest: event_digest.to_owned(),
        text: text.to_owned(),
        completed_bytes,
        input_class,
    })
}

pub fn run_profile_os(raw: &[OsString]) -> i64 {
    let words: Option<Vec<String>> = raw.iter().map(|w| w.to_str().map(str::to_owned)).collect();
    let Some(args) = words else {
        return fail("arguments must decode as UTF-8");
    };
    if args.iter().any(|a| a == "--help" || a == "-h") {
        return if write_stdout(&profile_usage()).is_ok() {
            0
        } else {
            1
        };
    }
    let Some(mode) = args.first().map(String::as_str) else {
        return fail("expected save, compare, residence or cleanup");
    };
    if matches!(mode, "cleanup" | "residence") {
        return crate::cli::profile_cleanup::run(&args[1..], mode == "residence");
    }
    let mut pos = Vec::new();
    let mut output: Option<String> = None;
    let mut workload: Option<String> = None;
    let mut epoch: Option<String> = None;
    let mut completed: Option<String> = None;
    let mut input_class: Option<String> = None;
    let mut context = Labels::default();
    let mut vary: Option<String> = None;
    let mut rest = Vec::new();
    let mut i = 1;
    while i < args.len() {
        let w = &args[i];
        if matches!(
            w.as_str(),
            "--output"
                | "--workload"
                | "--epoch"
                | "--completed-bytes"
                | "--input-class"
                | "--context"
                | "--vary"
                | "--metric"
                | "--format"
        ) {
            i += 1;
            let Some(v) = args.get(i) else {
                return fail("option needs a value");
            };
            match w.as_str() {
                "--output" if output.is_none() => output = Some(v.clone()),
                "--workload" if workload.is_none() => workload = Some(v.clone()),
                "--epoch" if epoch.is_none() => epoch = Some(v.clone()),
                "--completed-bytes" if completed.is_none() => completed = Some(v.clone()),
                "--input-class" if input_class.is_none() => input_class = Some(v.clone()),
                "--context" => {
                    let Some((key, value)) = v.split_once('=') else {
                        return fail("expected --context KEY=ID");
                    };
                    if let Err(reason) = context.insert(key, value) {
                        return fail(reason);
                    }
                }
                "--vary" if vary.is_none() && mode == "compare" => vary = Some(v.clone()),
                "--metric" | "--format" if mode == "compare" => {
                    rest.push(w.clone());
                    rest.push(v.clone());
                }
                _ => return fail("duplicate or unsupported option"),
            }
        } else if w.starts_with('-') {
            return fail("unknown option");
        } else {
            pos.push(w.clone());
        }
        i += 1;
    }
    let Some(workload) = workload else {
        return fail("missing workload");
    };
    let Some(epoch) = epoch else {
        return fail("missing epoch");
    };
    if !label_ok(&workload) || parse_decimal_u64(&epoch).is_err() {
        return fail("invalid workload or epoch");
    }
    if input_class.as_deref().is_some_and(|x| !label_ok(x))
        || vary.as_deref().is_some_and(|x| !label_ok(x))
    {
        return fail("input class and varied factor must be opaque labels");
    }
    let completed_bytes = match completed {
        Some(value) => match parse_decimal_u64(&value).ok().filter(|n| *n > 0) {
            Some(value) => Some(value),
            None => return fail("completed bytes must be positive canonical decimal"),
        },
        None => None,
    };
    match mode {
        "save" if pos.len() == 1 && output.is_some() && rest.is_empty() => {
            let epoch = parse_decimal_u64(&epoch).expect("validated");
            match save(
                &pos[0],
                output.as_deref().expect("checked"),
                &workload,
                epoch,
                completed_bytes,
                input_class.as_deref(),
                &context,
            ) {
                Ok(()) => {
                    if write_stdout("Reference saved; workload context is caller-asserted.\n")
                        .is_ok()
                    {
                        0
                    } else {
                        1
                    }
                }
                Err(reason) => fail(reason),
            }
        }
        "compare" if pos.len() == 2 && output.is_none() => {
            // Refuse special, symbolic and hard-linked reference members.
            // Keep descriptors alive while the verified extractor reads.
            let session = match open_member(Path::new(&pos[0]), "session.json") {
                Ok(file) => file,
                Err(reason) => return fail(reason),
            };
            let events = match open_member(Path::new(&pos[0]), "events.ndjson") {
                Ok(file) => file,
                Err(reason) => return fail(reason),
            };
            let reference = match read_reference(&pos[0]) {
                Ok(value) => value,
                Err(reason) => return fail(reason),
            };
            let mut comparison_context =
                match ContextCheck::new(reference.context, context, vary.as_deref()) {
                    Ok(check) => check,
                    Err(reason) => return fail(reason),
                };
            // The checked copy reader and sample extractor each bind to the
            // exact session and event digests before any result is emitted.
            let copy = match crate::cli::profile_copy::CopyPair::read(
                &pos[0],
                &pos[1],
                &mut comparison_context,
            ) {
                Ok(pair) => pair,
                Err(reason) => return fail(reason),
            };
            let mut compare = vec![
                pos[0].clone(),
                pos[1].clone(),
                "--left-role".into(),
                "baseline".into(),
                "--right-role".into(),
                "candidate".into(),
                "--left-workload".into(),
                reference.workload,
                "--right-workload".into(),
                workload,
                "--left-epoch".into(),
                reference.epoch,
                "--right-epoch".into(),
                epoch,
                "--explain".into(),
            ];
            compare.extend(rest);
            run_compare_bound(
                &compare,
                Some(ReferenceBinding {
                    session_digest: &reference.session_digest,
                    event_digest: &reference.event_digest,
                    index_text: &reference.text,
                    completed_bytes: reference.completed_bytes,
                    input_class: reference.input_class.as_deref(),
                    context: &comparison_context.reference,
                }),
                Some((session, events)),
                Some(DeclaredWork {
                    reference_bytes: reference.completed_bytes,
                    candidate_bytes: completed_bytes,
                    reference_input_class: reference.input_class.clone(),
                    candidate_input_class: input_class,
                    varied_factor: vary,
                    context: comparison_context.clone(),
                }),
                Some(copy),
            )
        }
        _ => fail("invalid profile request"),
    }
}
