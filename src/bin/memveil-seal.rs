// SPDX-License-Identifier: GPL-3.0-or-later
//! Test-only sealer: the metadata commitment digest of an edited session.
//!
//! Reads one session document on standard input and prints the digest that
//! its `capture.commitment.sealed_sha256` must have. The document must
//! already carry a commitment block with the wanted version; the digest in
//! it is ignored. The bytes come from the same function that the recorder
//! and the reader use, so test scripts need no copy of it. This target is
//! excluded from every package (pinned by the packaging suite).

use memveil::model::encode::canonical_commitment;
use memveil::model::session::parse_session;
use memveil::platform::hash::sha256_hex;
use std::io::Read;

fn digest() -> Result<String, String> {
    let mut text = Vec::new();
    std::io::stdin()
        .read_to_end(&mut text)
        .map_err(|e| e.to_string())?;
    let session = parse_session(&text).map_err(|e| e.told())?;
    if !session.has_commitment {
        return Err("a journal-only session has no commitment".to_string());
    }
    let sealed = canonical_commitment(&session).map_err(|e| e.to_string())?;
    Ok(sha256_hex(sealed.as_bytes()))
}

fn main() {
    match digest() {
        Ok(digest) => println!("{digest}"),
        Err(e) => {
            eprintln!("memveil-seal: {e}");
            std::process::exit(2);
        }
    }
}
