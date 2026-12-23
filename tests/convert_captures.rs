// SPDX-License-Identifier: GPL-3.0-or-later
//! Convert tracked synthetic and example captures to the one ordinary
//! format in place: only version strings and digests change.

use std::fs;
use std::path::{Path, PathBuf};

use memveil::model::encode::canonical_commitment;
use memveil::model::session::{Session, parse_session};
use memveil::platform::hash::sha256_hex;

const SESSION: (&str, &str) = ("0.1.6", "0.1.7");

/// The commitment of one ordinary or other session. It covers the
/// session version, which the encoder picks: set it to the new one.
fn commitment(session: &Session, to_new: bool) -> String {
    let mut text = canonical_commitment(session).expect("canonical");
    if to_new {
        text = text.replace(
            "\"schema_version\":\"0.1.6\"",
            "\"schema_version\":\"0.1.7\"",
        );
    }
    sha256_hex(text.as_bytes())
}

/// Replace the value of every `schema_version` key equal to `old`.
fn set_version(raw: &[u8], old: &str, new: &str) -> (Vec<u8>, usize) {
    assert_eq!(old.len(), new.len(), "byte counts are sealed");
    let key = b"\"schema_version\"";
    let want = format!("\"{old}\"");
    let mut out = raw.to_vec();
    let mut count = 0;
    let mut at = 0;
    while let Some(found) = raw[at..].windows(key.len()).position(|part| part == key) {
        at += found + key.len();
        let gap = raw[at..]
            .iter()
            .take_while(|byte| b" \t:".contains(byte))
            .count();
        let value = at + gap;
        if raw[value..].starts_with(want.as_bytes()) {
            out[value + 1..value + 1 + new.len()].copy_from_slice(new.as_bytes());
            count += 1;
        }
    }
    (out, count)
}

/// Replace one digest string; true when it was there.
fn swap_digest(doc: &mut Vec<u8>, old: &str, new: &str) -> bool {
    let Some(at) = doc.windows(64).position(|part| part == old.as_bytes()) else {
        return false;
    };
    doc[at..at + 64].copy_from_slice(new.as_bytes());
    true
}

/// The version of ordinary lines, by the blocks the session carries.
fn line_version(session: &[u8]) -> &'static str {
    let has = |key: &[u8]| session.windows(key.len()).any(|part| part == key);
    if has(b"\"journal\":") {
        "0.2.0"
    } else if has(b"\"exposure\":") {
        "0.3.0"
    } else {
        "0.1.2"
    }
}

fn sealed_bytes(doc: &[u8]) -> Option<usize> {
    let key = b"\"events_bytes\"";
    let at = doc.windows(key.len()).position(|part| part == key)? + key.len();
    let digits: String = doc[at..]
        .iter()
        .skip_while(|byte| b" :\"".contains(byte))
        .take_while(|byte| byte.is_ascii_digit())
        .map(|byte| char::from(*byte))
        .collect();
    digits.parse().ok()
}

fn convert_directory(dir: &Path) {
    let events_path = dir.join("events.ndjson");
    let old_events = fs::read(&events_path).ok();
    let mut target = "0.1.2";
    for name in ["session.json", "checkpoint.json"] {
        if let Ok(doc) = fs::read(dir.join(name)) {
            target = line_version(&doc);
        }
    }
    let new_events = old_events
        .as_ref()
        .map(|raw| set_version(raw, "0.1.1", target));
    let lines = new_events.as_ref().map_or(0, |(_, count)| *count);
    for name in ["session.json", "checkpoint.json"] {
        let path = dir.join(name);
        let Ok(old) = fs::read(&path) else { continue };
        let (mut new, count) = set_version(&old, SESSION.0, SESSION.1);
        let mut digest = "same";
        if let (Some(before), Some((after, _))) = (&old_events, &new_events)
            && before != after
        {
            let end = if name == "checkpoint.json" {
                sealed_bytes(&old).map_or(before.len(), |bytes| bytes.min(before.len()))
            } else {
                before.len()
            };
            digest = if swap_digest(
                &mut new,
                &sha256_hex(&before[..end]),
                &sha256_hex(&after[..end]),
            ) {
                "resealed"
            } else {
                "wrong-kept"
            };
        }
        let commitment = match (parse_session(&old), parse_session(&new)) {
            (Ok(was), Ok(is)) if was.has_commitment => {
                let sealed = commitment(&is, true);
                if commitment(&was, false) != was.commitment.sealed_sha256 {
                    "wrong-kept"
                } else if sealed == is.commitment.sealed_sha256 {
                    "same"
                } else {
                    assert!(swap_digest(
                        &mut new,
                        &was.commitment.sealed_sha256,
                        &sealed
                    ));
                    "resealed"
                }
            }
            (Ok(_), Ok(_)) => "none",
            _ if old.windows(12).any(|part| part == b"\"commitment\"") => "refused",
            _ => "none-refused",
        };
        if new != old {
            assert_eq!(new.len(), old.len());
            fs::write(&path, &new).expect("write session");
        }
        if new != old || lines > 0 {
            println!(
                "{} versions={count} lines={lines}>{target} events={digest} commitment={commitment}",
                path.display()
            );
        }
    }
    if let Some((after, count)) = new_events
        && count > 0
    {
        fs::write(&events_path, after).expect("write events");
    }
}

fn walk(dir: &Path) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .expect("read directory")
        .map(|entry| entry.expect("entry").path())
        .collect();
    entries.sort();
    convert_directory(dir);
    for path in entries {
        if path.is_symlink() {
            continue;
        }
        if path.is_dir() {
            walk(&path);
        } else if path.extension().is_some_and(|ext| ext == "ndjson")
            && !path.ends_with("events.ndjson")
        {
            let raw = fs::read(&path).expect("read lines");
            let (new, count) = set_version(&raw, "0.1.1", "0.1.2");
            if count > 0 {
                fs::write(&path, new).expect("write lines");
                println!("{} loose lines={count}", path.display());
            }
        }
    }
}

#[test]
#[ignore = "rewrites the tracked captures"]
fn convert_tracked_captures() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for part in ["examples", "tests/fixtures", "tests/package"] {
        walk(&root.join(part));
    }
}
