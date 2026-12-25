// SPDX-License-Identifier: GPL-3.0-or-later
//! Other names of the hooked functions, from a file of the user: a later
//! kernel can rename one. The checks of the running kernel stay the same.

use crate::bpf::attach::AttachKind;
use crate::model::scan::{
    Scanner, array_is_empty, array_next, expect_colon, object_is_empty, object_next,
};
use crate::model::validate::ValidationError;
use crate::platform::hooks::SOURCES;
use crate::say::Refusal;
use std::ffi::OsStr;
use std::io::{ErrorKind, Read as _};
use std::os::unix::fs::OpenOptionsExt;

/// Most bytes of such a file.
const MAX_BYTES: u64 = 64 << 10;
/// A kernel symbol is shorter.
const MAX_NAME: usize = 255;
const WHAT: &str = "the file";

/// For a hooked function the names to try before its own, in their order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HookNames(Vec<(&'static str, Vec<String>)>);

impl HookNames {
    /// The names to try first for this function of the table.
    pub(crate) fn of(&self, function: &str) -> &[String] {
        let mut all = self.0.iter();
        all.find(|(hook, _)| *hook == function)
            .map_or(&[], |(_, names)| names)
    }

    /// The functions of the table that the file has names for.
    pub(crate) fn hooks(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.0.iter().map(|(hook, _)| *hook)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Read and check a file. It is opened once more by a recorder that gets
    /// the option passed on, so it must be a file and no pipe.
    pub(crate) fn read(path: &OsStr) -> Result<Self, Refusal> {
        let unread = |why: String| {
            let fix = "name a file that this user can read";
            let reason = format!("--hooks: {why}");
            Refusal::new(reason, "hooks-file-unreadable", fix)
        };
        let mut open = std::fs::OpenOptions::new();
        let opened = open.read(true).custom_flags(libc::O_NONBLOCK).open(path);
        let file = opened.map_err(|e| {
            unread(match e.kind() {
                ErrorKind::NotFound => "the file does not exist".to_string(),
                _ => format!("the file cannot be opened: {e}"),
            })
        })?;
        if !file.metadata().is_ok_and(|info| info.is_file()) {
            return Err(unread("this is not a regular file".to_string()));
        }
        let mut raw = Vec::new();
        file.take(MAX_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|e| unread(format!("the file cannot be read: {e}")))?;
        Self::parse(&raw).map_err(|why| {
            let fix = "write {\"HOOK\": [\"NAME\", ...]} as docs/troubleshooting.md shows";
            let reason = format!("--hooks: {why}");
            Refusal::new(reason, "hooks-file-wrong", fix)
        })
    }

    pub(crate) fn parse(raw: &[u8]) -> Result<Self, String> {
        if raw.len() as u64 > MAX_BYTES {
            return Err("the file is larger than 64 KiB".to_string());
        }
        let bad = |e: ValidationError| format!("not the JSON that is expected: {e}");
        let mut scan = Scanner::new(raw);
        let mut out = Self::default();
        scan.skip_ws();
        scan.begin_object(WHAT).map_err(bad)?;
        if object_is_empty(&mut scan, WHAT).map_err(bad)? {
            return Err("the file names no hook".to_string());
        }
        loop {
            scan.skip_ws();
            let key = scan.parse_string(WHAT).map_err(bad)?;
            let hook = hooked(&key).ok_or_else(|| match plain(&key) {
                true => format!("{key} is no function that a hook of MemVeil uses"),
                false => "a key is no name of a kernel function".to_string(),
            })?;
            if !out.of(hook).is_empty() {
                return Err(format!("{hook} is there twice"));
            }
            expect_colon(&mut scan, WHAT).map_err(bad)?;
            let names = list(&mut scan, hook).map_err(|no| match no {
                No::Json(e) => bad(e),
                No::Names(why) => why,
            })?;
            for name in &names {
                if let Some((other, _)) = out.0.iter().find(|(_, had)| had.contains(name)) {
                    return Err(format!("{name} is there for {other} and for {hook}"));
                }
            }
            out.0.push((hook, names));
            if !object_next(&mut scan, WHAT).map_err(bad)? {
                break;
            }
        }
        scan.end_object(WHAT).map_err(bad)?;
        scan.skip_ws();
        if !scan.at_end() {
            return Err("there is more after the JSON object".to_string());
        }
        Ok(out)
    }
}

enum No {
    Json(ValidationError),
    Names(String),
}

impl From<ValidationError> for No {
    fn from(error: ValidationError) -> Self {
        Self::Json(error)
    }
}

/// The names for one hook.
fn list(scan: &mut Scanner, hook: &str) -> Result<Vec<String>, No> {
    let mut names: Vec<String> = Vec::new();
    scan.begin_array(WHAT)?;
    if array_is_empty(scan, WHAT)? {
        return Err(No::Names(format!("the list of {hook} is empty")));
    }
    loop {
        scan.skip_ws();
        let name = scan.parse_string(WHAT)?;
        let why = if !plain(&name) {
            Some("has a text that is no name of a kernel function".to_string())
        } else if names.contains(&name) {
            Some(format!("has {name} twice"))
        } else if name != hook && hooked(&name).is_some() {
            // It would be recorded as the other one.
            Some(format!("has {name}, which is another hook"))
        } else {
            None
        };
        if let Some(why) = why {
            return Err(No::Names(format!("the list of {hook} {why}")));
        }
        names.push(name);
        if !array_next(scan, WHAT)? {
            break;
        }
    }
    scan.end_array(WHAT)?;
    Ok(names)
}

/// The functions of the table. A tracepoint is none.
fn functions() -> impl Iterator<Item = &'static str> {
    let hooks = SOURCES.into_iter().flat_map(|source| source.all_hooks());
    let functions = hooks.filter(|hook| hook.kind != AttachKind::Tracepoint);
    functions.map(|hook| hook.first().name)
}

/// The function of the table with this name.
fn hooked(name: &str) -> Option<&'static str> {
    functions().find(|known| *known == name)
}

/// Whether C could have a function of this name.
fn plain(name: &str) -> bool {
    let first = name.bytes().next();
    first.is_some_and(|b| !b.is_ascii_digit())
        && name.len() <= MAX_NAME
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::test_support::TestDir;

    #[test]
    fn the_page_lists_every_function_that_a_file_can_name() {
        let page = concat!(env!("CARGO_MANIFEST_DIR"), "/docs/troubleshooting.md");
        let page = std::fs::read_to_string(page).expect("the page");
        let (_, list) = page
            .split_once("The left side is one of these functions:")
            .expect("the list");
        let (list, _) = list.split_once("\n\n").expect("the end of the list");
        let listed: std::collections::BTreeSet<&str> = list.split('`').skip(1).step_by(2).collect();
        assert_eq!(listed, functions().collect());
    }

    #[test]
    fn names_keep_their_order_and_belong_to_one_hook() {
        let text = r#" {"set_memory_decrypted": ["b", "a", "set_memory_decrypted"],
            "dma_map_phys":["c"]} "#;
        let names = HookNames::parse(text.as_bytes()).expect("fits");
        assert_eq!(
            names.of("set_memory_decrypted"),
            ["b", "a", "set_memory_decrypted"]
        );
        assert_eq!(names.of("dma_map_phys"), ["c"]);
        assert!(names.of("set_memory_encrypted").is_empty());
        assert!(HookNames::default().is_empty() && !names.is_empty());
    }

    #[test]
    fn what_a_file_cannot_say() {
        let long = "x".repeat(MAX_NAME + 1);
        for (text, want) in [
            ("", "not the JSON"),
            ("[]", "not the JSON"),
            ("{", "not the JSON"),
            (r#"{"dma_map_phys": "a"}"#, "not the JSON"),
            (r#"{"dma_map_phys": [1]}"#, "not the JSON"),
            (r#"{"dma_map_phys": ["a",]}"#, "not the JSON"),
            ("{}", "names no hook"),
            (r#"{"dma_map_phys": ["a"]} x"#, "more after"),
            (
                r#"{"dma_map_phys": []}"#,
                "the list of dma_map_phys is empty",
            ),
            (r#"{"dma_map_phys": ["a", "a"]}"#, "has a twice"),
            (
                r#"{"dma_map_phys": ["a"], "dma_map_phys": ["b"]}"#,
                "dma_map_phys is there twice",
            ),
            (r#"{"kfree": ["a"]}"#, "kfree is no function that a hook"),
            // A program of ours and a tracepoint are no functions of the kernel.
            (r#"{"mv_lt_dec_exit": ["a"]}"#, "is no function that a hook"),
            (r#"{"swiotlb:swiotlb_bounced": ["a"]}"#, "a key is no name"),
            (r#"{"a\u001b[2J": ["a"]}"#, "a key is no name"),
            (
                r#"{"set_memory_decrypted": ["set_memory_encrypted"]}"#,
                "which is another hook",
            ),
            (
                r#"{"set_memory_decrypted": ["a"], "set_memory_encrypted": ["a"]}"#,
                "a is there for set_memory_decrypted and for set_memory_encrypted",
            ),
            (r#"{"dma_map_phys": ["a.isra.0"]}"#, "no name of a kernel"),
            (r#"{"dma_map_phys": ["1a"]}"#, "no name of a kernel"),
            (r#"{"dma_map_phys": [""]}"#, "no name of a kernel"),
            (
                &format!(r#"{{"dma_map_phys": ["{long}"]}}"#),
                "no name of a kernel",
            ),
        ] {
            let got = HookNames::parse(text.as_bytes()).expect_err(text);
            assert!(got.contains(want), "{text}: {got}");
        }
    }

    #[test]
    fn a_file_is_read_whole_or_refused_with_its_code() {
        let dir = TestDir::create("memveil-hooks").expect("mkdtemp");
        let at = |name: &str| dir.path().join(name).into_os_string();
        let text = r#"{"dma_map_phys": ["a"]}"#;
        let padded = |size: usize| text.to_string() + &" ".repeat(size - text.len());
        std::fs::write(at("full"), padded(64 << 10)).expect("file");
        std::fs::write(at("large"), padded((64 << 10) + 1)).expect("file");
        assert_eq!(HookNames::read(&at("full")).expect("fits").0.len(), 1);
        for (path, code, want) in [
            (at("large"), "hooks-file-wrong", "larger than 64 KiB"),
            (at("none"), "hooks-file-unreadable", "does not exist"),
            (
                dir.path().into(),
                "hooks-file-unreadable",
                "not a regular file",
            ),
        ] {
            let no = HookNames::read(&path).expect_err(want);
            assert_eq!(no.code, code);
            assert!(no.reason.contains(want) && !no.fix.is_empty(), "{no:?}");
            assert!(!no.reason.contains("memveil-hooks"), "no path: {no:?}");
        }
    }
}
