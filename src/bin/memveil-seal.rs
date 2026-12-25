// SPDX-License-Identifier: GPL-3.0-or-later
//! Test-only sealer: the metadata commitment digest of an edited session.
//!
//! Reads one session document on standard input and prints the digest that
//! its `capture.commitment` must have. The document must
//! already carry a commitment; it is ignored. The bytes come from the same function that the recorder
//! and the reader use, so test scripts need no copy of it.
//! With `--check` it reads lines `session JSON` or `event JSON` instead and
//! prints for each what the parser says: `ok`, or the refusal. The target is
//! excluded from every package (pinned by the packaging suite).

use memveil::helpers::{canonical_commitment, parse_event, parse_session, sha256_hex};
use std::io::{BufRead, Read, Write};

fn digest() -> Result<String, String> {
    let mut text = Vec::new();
    std::io::stdin()
        .read_to_end(&mut text)
        .map_err(|e| e.to_string())?;
    let session = parse_session(&text).map_err(|e| e.told())?;
    let sealed = canonical_commitment(&session).map_err(|e| e.to_string())?;
    Ok(sha256_hex(sealed.as_bytes()))
}

/// One answer for each line of the input.
fn check() -> std::io::Result<()> {
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for line in std::io::stdin().lock().split(b'\n') {
        let line = line?;
        let said = if let Some(text) = line.strip_prefix(b"session ") {
            parse_session(text).map(drop)
        } else {
            parse_event(line.strip_prefix(b"event ").unwrap_or_default()).map(drop)
        };
        match said {
            Ok(()) => writeln!(out, "ok")?,
            Err(e) => writeln!(out, "{}", e.to_string().replace('\n', " "))?,
        }
    }
    Ok(())
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--check") {
        return check().expect("standard input and output work");
    }
    match digest() {
        Ok(digest) => println!("{digest}"),
        Err(e) => {
            eprintln!("memveil-seal: {e}");
            std::process::exit(2);
        }
    }
}
