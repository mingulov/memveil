// SPDX-License-Identifier: GPL-3.0-or-later
//! The file of `shared --junit`: one test suite, with a test case for the
//! recording and one for each entry of the list `checks`.

use super::limits::title;
use crate::platform::new_file::NewFile;
use crate::render::shared::{Check, Verdict};
use crate::render::text::escape_text;
use crate::say::Refusal;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;

pub(super) const JUNIT: &str = "--junit";
const SUITE: &str = "memveil shared";
const CLASS: &str = "memveil.shared";

/// What the suite says about the recording itself.
pub(super) struct Recorded {
    /// UTC, as in the recording.
    pub at: String,
    pub duration_ns: u64,
    /// Why there is none, or none that is whole.
    pub problem: Option<String>,
}

/// Text for an attribute or an element: no byte of it is markup, and none is
/// one that XML 1.0 does not have.
fn xml(text: &str) -> String {
    let mut out = String::new();
    for c in escape_text(text).chars() {
        match c {
            '&' => out += "&amp;",
            '<' => out += "&lt;",
            '>' => out += "&gt;",
            '"' => out += "&quot;",
            '\'' => out += "&apos;",
            '\u{fffe}' | '\u{ffff}' => out.push('\u{fffd}'),
            c => out.push(c),
        }
    }
    out
}

fn case(name: &str, time: &str, verdict: Verdict, text: &str) -> String {
    let (name, text) = (xml(name), xml(text));
    let inside = match verdict {
        Verdict::Ok if text.is_empty() => String::new(),
        Verdict::Ok => format!("<system-out>{text}</system-out>"),
        Verdict::Over => format!("<failure type=\"over\" message=\"{text}\"/>"),
        Verdict::NotJudged => format!("<error type=\"not-judged\" message=\"{text}\"/>"),
    };
    format!(
        "  <testcase classname=\"{CLASS}\" name=\"{name}\" time=\"{time}\">{inside}</testcase>\n"
    )
}

pub(super) fn suite(recorded: &Recorded, checks: &[Check]) -> String {
    let ms = recorded.duration_ns / 1_000_000;
    let time = format!("{}.{:03}", ms / 1000, ms % 1000);
    let broken = recorded.problem.is_some();
    let count = |verdict| checks.iter().filter(|c| c.verdict == verdict).count();
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    writeln!(
        out,
        "<testsuite name=\"{SUITE}\" tests=\"{}\" failures=\"{}\" errors=\"{}\" skipped=\"0\" \
         time=\"{time}\" timestamp=\"{}\">",
        checks.len() + 1,
        count(Verdict::Over),
        count(Verdict::NotJudged) + usize::from(broken),
        xml(recorded.at.trim_end_matches('Z')),
    )
    .unwrap();
    let verdict = if broken {
        Verdict::NotJudged
    } else {
        Verdict::Ok
    };
    let problem = recorded.problem.as_deref().unwrap_or_default();
    out += &case("recording", &time, verdict, problem);
    for check in checks {
        out += &case(&title(check), "0", check.verdict, &check.text);
    }
    out + "</testsuite>\n"
}

/// Write the whole file, or nothing.
pub(super) fn write(path: &Path, text: &str) -> Result<(), Refusal> {
    let mut new = NewFile::create(path, JUNIT)?;
    let done = new.write_all(text.as_bytes()).and_then(|()| new.publish());
    done.map_err(|e| format!("cannot write the file of {JUNIT}: {e}").into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(option: &'static str, typed: &str, verdict: Verdict, text: &str) -> Check {
        Check {
            option,
            typed: typed.into(),
            name: None,
            allowed: None,
            found: None,
            possible: None,
            verdict,
            why: None,
            text: text.into(),
        }
    }

    fn recorded(problem: Option<&str>) -> Recorded {
        Recorded {
            at: "2026-12-24T10:00:00Z".into(),
            duration_ns: 12_045_600_000,
            problem: problem.map(str::to_string),
        }
    }

    #[test]
    fn each_verdict_has_its_element() {
        let checks = [
            check("--fail-if-kept", "0:a", Verdict::Ok, "nothing"),
            check("--fail-if-grown", "8M", Verdict::Over, "9 MiB more"),
            check("--fail-if-over", "1G", Verdict::NotJudged, "no total"),
        ];
        let want = r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="memveil shared" tests="4" failures="1" errors="1" skipped="0" time="12.045" timestamp="2026-12-24T10:00:00">
  <testcase classname="memveil.shared" name="recording" time="12.045"></testcase>
  <testcase classname="memveil.shared" name="--fail-if-kept 0:a" time="0"><system-out>nothing</system-out></testcase>
  <testcase classname="memveil.shared" name="--fail-if-grown 8M" time="0"><failure type="over" message="9 MiB more"/></testcase>
  <testcase classname="memveil.shared" name="--fail-if-over 1G" time="0"><error type="not-judged" message="no total"/></testcase>
</testsuite>
"#;
        assert_eq!(suite(&recorded(None), &checks), want);
        let broken = suite(&recorded(Some("cut")), &checks);
        assert!(broken.contains("errors=\"2\""), "{broken}");
        assert!(broken.contains("time=\"12.045\"><error type=\"not-judged\" message=\"cut\"/>"));
    }

    #[test]
    fn no_text_is_markup() {
        let bad = "a<b> & \"c\" 'd' ]]>\n\u{1b}\u{0}\u{ffff}\u{e9}";
        let text = suite(
            &recorded(None),
            &[check("--fail-if-kept", bad, Verdict::Over, bad)],
        );
        let want =
            "a&lt;b&gt; &amp; &quot;c&quot; &apos;d&apos; ]]&gt;\\n\u{fffd}\u{fffd}\u{fffd}\u{e9}";
        assert!(text.contains(&format!("name=\"--fail-if-kept {want}\"")));
        assert!(text.contains(&format!("message=\"{want}\"")), "{text}");
    }
}
