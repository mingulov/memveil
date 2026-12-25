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

/// A source text without its comments: string literals and the other chars.
enum Token {
    Text(String),
    Code(char),
}

fn tokens(source: &str) -> Vec<Token> {
    let chars: Vec<char> = source.chars().collect();
    let at = |i: usize| chars.get(i).copied().unwrap_or('\0');
    let mut out = Vec::new();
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
            out.push(Token::Code('\''));
            continue;
        }
        let mut hashes = 0;
        while c == 'r' && at(i + 1 + hashes) == '#' {
            hashes += 1;
        }
        let raw = c == 'r' && at(i + 1 + hashes) == '"';
        if c != '"' && !raw {
            out.push(Token::Code(c));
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
        out.push(Token::Text(text));
    }
    out
}

/// The chars from `from` up to the next literal.
fn code_at(tokens: &[Token], from: usize) -> impl Iterator<Item = char> + '_ {
    tokens[from..].iter().map_while(|t| match t {
        Token::Code(c) => Some(*c),
        Token::Text(_) => None,
    })
}

/// Where the test module that starts at `from` ends; `None` when none starts.
fn test_module_end(tokens: &[Token], from: usize) -> Option<usize> {
    let mark = "#[cfg(test)]";
    if !code_at(tokens, from).take(mark.len()).eq(mark.chars()) {
        return None;
    }
    let head: String = code_at(tokens, from + mark.len()).take(64).collect();
    let item = head.trim_start().trim_start_matches("pub(crate) ");
    if !item.trim_start_matches("pub ").starts_with("mod ") {
        return None;
    }
    let mut depth = 0;
    for (i, token) in tokens.iter().enumerate().skip(from + mark.len()) {
        match token {
            Token::Code('{') => depth += 1,
            Token::Code('}') if depth == 1 => return Some(i + 1),
            Token::Code('}') => depth -= 1,
            Token::Code(';') if depth == 0 => return Some(i + 1),
            _ => {}
        }
    }
    panic!("a test module does not end");
}

/// The string literals of the program in a source text: test modules quote old
/// texts to refuse them. Literals that only commas and blanks separate are one
/// string, so a text split for `concat!` is read whole.
fn literals(source: &str) -> Vec<String> {
    let tokens = tokens(source);
    let mut out: Vec<String> = Vec::new();
    // Nothing but commas and blanks since the last literal.
    let mut joins = false;
    let mut i = 0;
    while i < tokens.len() {
        if let Some(end) = test_module_end(&tokens, i) {
            joins = false;
            i = end;
            continue;
        }
        match &tokens[i] {
            Token::Text(text) => {
                match out.last_mut() {
                    Some(last) if joins => last.push_str(text),
                    _ => out.push(text.clone()),
                }
                joins = true;
            }
            Token::Code(c) => joins &= *c == ',' || c.is_whitespace(),
        }
        i += 1;
    }
    out
}

/// Where a release such as `6.11` starts, with its length.
fn releases(text: &str) -> impl Iterator<Item = (usize, usize)> + '_ {
    let bytes = text.as_bytes();
    let digits = |from: usize| {
        bytes[from.min(bytes.len())..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count()
    };
    (0..bytes.len()).filter_map(move |i| {
        let first = (b'3'..=b'9').contains(&bytes[i])
            && (i == 0 || !(bytes[i - 1].is_ascii_digit() || bytes[i - 1] == b'.'));
        if !first {
            return None;
        }
        let minor = digits(i + 2);
        (bytes.get(i + 1) == Some(&b'.') && minor > 0).then_some((i, 2 + minor))
    })
}

/// True when the text makes a kernel release a condition: `6.11+`, `6.11 or
/// newer`, `>= 6.11`, or a release right after `kernel` or `Linux`.
fn names_a_release(lower: &str) -> bool {
    releases(lower).any(|(at, length)| {
        let (before, after) = (&lower[..at], &lower[at + length..]);
        ["+", " or newer", " or later"]
            .iter()
            .any(|word| after.starts_with(word))
            || [
                "kernel ",
                "kernels ",
                "linux ",
                ">= ",
                ">=",
                "\u{2265} ",
                "\u{2265}",
            ]
            .iter()
            .any(|word| before.ends_with(word))
    })
}

/// True when the text holds the name of a kernel with a release in it.
fn names_a_release_in_an_id(lower: &str) -> bool {
    lower.split_whitespace().any(|word| {
        word.find("linux-").is_some_and(|at| {
            let id = &word[at..];
            releases(id).next().is_some() || id.contains("6plus")
        })
    })
}

const ID_WITH_RELEASE: &str = "a name with a release in it";

fn why_refused(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    if names_a_release(&lower) {
        return Some("a kernel release as a condition");
    }
    let removed = ["memveil qualify", "bind-profile"];
    if lower.contains("profile") && lower != "profile_id" {
        return Some("a document that is gone");
    }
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
    names_a_release_in_an_id(&lower).then_some(ID_WITH_RELEASE)
}

#[test]
fn the_search_sees_what_it_must() {
    let split = concat!("concat!(\"record on a 6.\",\n", " \"11+ kernel\")");
    assert_eq!(literals(split), ["record on a 6.11+ kernel"]);
    let code = "let a = '\"'; // \"no\"\nfn f<'a>() -> &'a str { r#\"raw \"q\" text\"# }";
    assert_eq!(literals(code), ["raw \"q\" text"]);
    let around = concat!(
        "fn a() -> &str { \"before\" }\n#[cfg(test)]\nmod tests {\n",
        "    fn b() { let x = (\"}\", '}', \"inside\"); }\n}\n",
        "#[cfg(test)]\nmod other_tests;\nfn c() -> &str { \"after\" }\n",
    );
    assert_eq!(literals(around), ["before", "after"]);
    for bad in [
        "record on a 6.11+ kernel",
        "needs 6.11 or newer",
        "needs 6.11 or later",
        "a kernel >= 6.11",
        "linux-7.0.14-x86-dma-ordinary records the events",
        "try linux-x86_64-6plus-reference",
        "--profile takes a shipped id",
        "needs Linux 7.3",
        "re-prove with memveil qualify",
        "tracefs reads follow libbpf's order",
        "a signature that the program does not record",
        "binds no frozen {cap} hook",
    ] {
        assert!(why_refused(bad).is_some(), "{bad}");
    }
    for good in [
        "version 0.6.1+ of nothing",
        "--capability dma-paths records page mappings",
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
        for literal in literals(&text) {
            // An id or a path alone is a name the program reads, not a text.
            let name = !literal.contains(char::is_whitespace);
            if let Some(why) =
                why_refused(&literal).filter(|why| !(name && *why == ID_WITH_RELEASE))
            {
                bad.push(format!("{}: {why}: {literal}", file.display()));
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn no_text_shows_a_value_in_the_form_of_the_source() {
    let mut files = Vec::new();
    sources(
        Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src")),
        &mut files,
    );
    for path in files {
        let source = std::fs::read_to_string(&path).expect("source text");
        for text in literals(&source) {
            assert!(!text.contains(":?}"), "{}: {text}", path.display());
        }
    }
}
