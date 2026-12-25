// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline replay scope.
use std::process::{Command, Output};

fn top(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_memveil"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .arg("top")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn existing_refresh_explicitly_names_file_order_scope() {
    let output = top(&[
        "--full",
        "--no-wait",
        "--interval",
        "25ms",
        "--refresh-range",
        "26800ms:26825ms",
        "examples/lifecycle-copy",
    ]);
    assert_eq!(output.status.code(), Some(0));
    let out = String::from_utf8(output.stdout).unwrap();
    assert!(out.contains("integrity: unverified replay prefix (file order)"));
    assert!(out.contains("copy_original_to_bounce_bytes = 425984 bytes"));
    assert!(out.contains("copy_original_to_bounce_bytes = 688128 bytes"));
}
