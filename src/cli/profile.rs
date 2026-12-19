// SPDX-License-Identifier: GPL-3.0-or-later
//! Portable local workload reference over an existing verified capture.
//! The manifest is operator context, not authenticated measurement evidence.
use crate::analysis::exposure_compare::{ExtractedSide, extract_side_from_open_files};
use crate::capture::reader::{DEFAULT_MAX_EVENTS_BYTES, DEFAULT_MAX_SESSION_BYTES};
use crate::cli::compare::{json_escape, run_compare_bound};
use crate::cli::report::{sanitize_diagnostic, write_stderr};
use crate::model::exposure::is_opaque_id;
use crate::platform::policy_reader::{Json, parse_decimal_u64, parse_json};
use crate::platform::stdout::write_stdout;
use std::ffi::OsString;
use std::io::{Read, Seek, Write};
use std::path::Path;

const MAX_REFERENCE_BYTES: usize = 16 * 1024 * 1024;

pub fn profile_usage() -> String {
    concat!(
        "usage: memveil profile save CAPTURE --output REFERENCE --workload ID --epoch N\n",
        "   or: memveil profile compare REFERENCE CANDIDATE --workload ID --epoch N\n",
        "       [--metric ID ...] [--format text|json]\n",
        "   or: memveil profile cleanup CAPTURE --expect temporary-private\n",
        "       --deadline DURATION [--format text|json] [--strict]\n\n",
        "Save a standalone copy of a sealed capture with a versioned reference.\n",
        "Workload is an opaque name, never a path; it and epoch are caller assertions.\n",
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
    out.push_str(",\"capture_evidence\":\"session.json+events.ndjson\",\"session_sha256\":");
    quote(&side.session_digest, &mut out);
    out.push_str(",\"events_sha256\":");
    quote(&side.event_digest, &mut out);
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

fn save(capture: &str, output: &str, workload: &str, epoch: u64) -> Result<(), &'static str> {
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
    let text = reference_json(&side, workload, epoch)?;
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

fn read_reference(dir: &str) -> Result<(String, String, String, String, String), &'static str> {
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
    if fields.len() != 11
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
                    | "capture_evidence"
                    | "session_sha256"
                    | "events_sha256"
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
    let digest = |key| {
        s(key).filter(|x| {
            x.len() == 64
                && x.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    };
    let session_digest = digest("session_sha256").ok_or("invalid session digest")?;
    let event_digest = digest("events_sha256").ok_or("invalid event digest")?;
    Ok((
        workload.to_owned(),
        epoch.to_owned(),
        session_digest.to_owned(),
        event_digest.to_owned(),
        text.to_owned(),
    ))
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
        return fail("expected save, compare or cleanup");
    };
    if mode == "cleanup" {
        return crate::cli::profile_cleanup::run(&args[1..]);
    }
    let mut pos = Vec::new();
    let mut output: Option<String> = None;
    let mut workload: Option<String> = None;
    let mut epoch: Option<String> = None;
    let mut rest = Vec::new();
    let mut i = 1;
    while i < args.len() {
        let w = &args[i];
        if matches!(
            w.as_str(),
            "--output" | "--workload" | "--epoch" | "--metric" | "--format"
        ) {
            i += 1;
            let Some(v) = args.get(i) else {
                return fail("option needs a value");
            };
            match w.as_str() {
                "--output" if output.is_none() => output = Some(v.clone()),
                "--workload" if workload.is_none() => workload = Some(v.clone()),
                "--epoch" if epoch.is_none() => epoch = Some(v.clone()),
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
    match mode {
        "save" if pos.len() == 1 && output.is_some() && rest.is_empty() => {
            let epoch = parse_decimal_u64(&epoch).expect("validated");
            match save(
                &pos[0],
                output.as_deref().expect("checked"),
                &workload,
                epoch,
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
            let (left_workload, left_epoch, session_digest, event_digest, index_text) =
                match read_reference(&pos[0]) {
                    Ok(value) => value,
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
                left_workload,
                "--right-workload".into(),
                workload,
                "--left-epoch".into(),
                left_epoch,
                "--right-epoch".into(),
                epoch,
                "--explain".into(),
            ];
            compare.extend(rest);
            run_compare_bound(
                &compare,
                Some((&session_digest, &event_digest, &index_text)),
                Some((session, events)),
            )
        }
        _ => fail("invalid profile request"),
    }
}
