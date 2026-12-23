// SPDX-License-Identifier: GPL-3.0-or-later
//! Every string the program can show, searched for words that mislead a user.

use std::path::{Path, PathBuf};

/// Sources of the program, without the files that only tests compile.
fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("source dir") {
        let path = entry.expect("source entry").path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if path.is_dir() {
            sources(&path, out);
        } else if name.ends_with(".rs") && !name.ends_with("_tests.rs") && name != "test_support.rs"
        {
            out.push(path);
        }
    }
}

/// The string literals of a source text. Literals that only commas and blanks
/// separate are one string, so a text split for `concat!` is read whole.
fn literals(source: &str) -> Vec<String> {
    let chars: Vec<char> = source.chars().collect();
    let at = |i: usize| chars.get(i).copied().unwrap_or('\0');
    let mut out: Vec<String> = Vec::new();
    // Nothing but commas and blanks since the last literal.
    let mut joins = false;
    let mut i = 0;
    while i < chars.len() {
        let c = at(i);
        if c == '/' && at(i + 1) == '/' {
            while i < chars.len() && at(i) != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '\'' {
            // A char literal holds one char or an escape; else it is a lifetime.
            if at(i + 1) == '\\' {
                i += 3;
                while i < chars.len() && at(i) != '\'' {
                    i += 1;
                }
            } else if at(i + 2) == '\'' {
                i += 2;
            }
            i += 1;
            joins = false;
            continue;
        }
        let mut hashes = 0;
        while c == 'r' && at(i + 1 + hashes) == '#' {
            hashes += 1;
        }
        let raw = c == 'r' && at(i + 1 + hashes) == '"';
        if c != '"' && !raw {
            joins &= c == ',' || c.is_whitespace();
            i += 1;
            continue;
        }
        i += if raw { 2 + hashes } else { 1 };
        let mut text = String::new();
        while i < chars.len() {
            if at(i) == '"' && (0..hashes).all(|k| at(i + 1 + k) == '#') {
                break;
            }
            if !raw && at(i) == '\\' {
                if at(i + 1) == '\n' {
                    i += 2;
                    while at(i).is_whitespace() {
                        i += 1;
                    }
                    continue;
                }
                text.push(if at(i + 1) == 'n' { ' ' } else { at(i + 1) });
                i += 2;
                continue;
            }
            text.push(at(i));
            i += 1;
        }
        i += 1 + hashes;
        match out.last_mut() {
            Some(last) if joins => last.push_str(&text),
            _ => out.push(text),
        }
        joins = true;
    }
    out
}

/// True when the text makes a kernel release a condition: `6.11+`, or a
/// release right after `kernel` or `Linux`.
fn names_a_release(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    (0..bytes.len()).any(|i| {
        if !(b'3'..=b'9').contains(&bytes[i])
            || bytes.get(i + 1) != Some(&b'.')
            || (i > 0 && (bytes[i - 1].is_ascii_digit() || bytes[i - 1] == b'.'))
        {
            return false;
        }
        let minor = bytes[i + 2..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        let before = &lower[..i];
        minor > 0
            && (bytes.get(i + 2 + minor) == Some(&b'+')
                || ["kernel ", "kernels ", "linux "]
                    .iter()
                    .any(|word| before.ends_with(word)))
    })
}

fn why_refused(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    if names_a_release(&lower) {
        return Some("a kernel release as a condition");
    }
    let removed = [
        "memveil qualify",
        "bind-profile",
        "profile residence",
        "profile cleanup",
    ];
    if removed.iter().any(|word| lower.contains(word)) {
        return Some("a removed command");
    }
    if lower.contains("libbpf") {
        return Some("a library the program does not use");
    }
    let recorded = lower.contains("signature") && lower.contains("record");
    let frozen =
        lower.contains("frozen") && (lower.contains("hook") || lower.contains("signature"));
    if recorded || frozen {
        return Some("a recorded or frozen signature");
    }
    None
}

#[test]
fn the_search_sees_what_it_must() {
    let split = concat!("concat!(\"record on a 6.\",\n", " \"11+ kernel\")");
    assert_eq!(literals(split), ["record on a 6.11+ kernel"]);
    let code = "let a = '\"'; // \"no\"\nfn f<'a>() -> &'a str { r#\"raw \"q\" text\"# }";
    assert_eq!(literals(code), ["raw \"q\" text"]);
    for bad in [
        "record on a 6.11+ kernel",
        "needs Linux 7.3",
        "re-prove with memveil qualify",
        "tracefs reads follow libbpf's order",
        "a signature that the profile does not record",
        "binds no frozen {cap} hook",
    ] {
        assert!(why_refused(bad).is_some(), "{bad}");
    }
    for good in [
        "version 0.6.1+ of nothing",
        "linux-7.0.14-x86-lifetimes-snp",
        "older captures need memveil 0.5.0 or older",
    ] {
        assert_eq!(why_refused(good), None, "{good}");
    }
}

#[test]
fn no_refusal_names_a_release_or_a_removed_command() {
    let mut files = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(files.len() > 50, "the search found too few files");
    let mut bad = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).expect("source reads");
        // Test modules quote old texts to refuse them.
        let program = text.split("#[cfg(test)]\nmod ").next().unwrap_or("");
        for literal in literals(program) {
            if let Some(why) = why_refused(&literal) {
                bad.push(format!("{}: {why}: {literal}", file.display()));
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
