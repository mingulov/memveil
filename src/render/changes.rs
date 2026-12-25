// SPDX-License-Identifier: GPL-3.0-or-later
//! The block `CHANGED SINCE LAST`: what changed, never whether that is good.
use crate::analysis::changes::{Change, Changes, PartChange};
use crate::analysis::shared_total::{Machine, counts_shared, machine};
use crate::model::session::Session;
use crate::render::{
    escape_text,
    shared::{Fact, fold, words},
};

/// Where the text of a row begins.
const CHANGE_AT: usize = 26;
/// In place of all rows.
pub(super) const NOT_COMPARED: &str = "  not compared: ";
/// Most entries of one part in the text.
const SHOWN: usize = 12;
const TITLE: &str = "CHANGED SINCE LAST";
/// Id of the part about sharers in a list of facts.
pub(crate) const SHARERS_ID: &str = "changed-sharers";
const SHARERS: &str = "sharers";
/// Ids of the parts that are one line in the text of a machine without
/// memory encryption.
const ABOUT_SHARING: [&str; 2] = ["shared-total", SHARERS];
/// Ids of the parts in a list of facts, in the order of [`lines`].
const FACT_IDS: [&str; 5] = [
    "changed-platform",
    "changed-kernel",
    "changed-configuration",
    "changed-shared-total",
    SHARERS_ID,
];
pub(crate) const NOTE: &str = "A recording sees only sharing that happens while it runs: not seen does not mean that it ended.";

/// One line of the block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChangeLine {
    pub id: &'static str,
    /// `same`, `changed` or `unknown`.
    pub status: &'static str,
    /// Why it is unknown.
    pub reason: Option<&'static str>,
    pub values: Vec<Change>,
}

/// The five parts, always all of them.
pub(crate) fn lines(changes: &Changes) -> [ChangeLine; 5] {
    [
        ("platform", &changes.platform),
        ("kernel", &changes.kernel),
        ("configuration", &changes.config),
        ("shared-total", &changes.total),
        (SHARERS, &changes.sharers),
    ]
    .map(|(id, part)| {
        let (status, reason, values) = match part {
            PartChange::Same => ("same", None, Vec::new()),
            PartChange::Changed(values) => ("changed", None, values.clone()),
            PartChange::Unknown(why) => ("unknown", Some(*why), Vec::new()),
        };
        ChangeLine {
            id,
            status,
            reason,
            values,
        }
    })
}

/// Whether some part, or something in it, could not be compared.
pub(crate) fn has_unknown(changes: &Changes) -> bool {
    let Changes {
        platform,
        kernel,
        config,
        total,
        sharers,
    } = changes;
    [platform, kernel, config, total, sharers]
        .into_iter()
        .any(|part| !part.is_whole())
}

/// A reason in the words of the screen, for the recording that has it.
fn pair_words(why: &str, old: &Session, new: &Session) -> String {
    let fine = match why {
        "guest-type-not-identified" => {
            old.env_detection == "kernel_reported" && old.env_mode != "unknown"
        }
        _ => counts_shared(old),
    };
    words(why, if fine { new } else { old })
}

/// The block as text.
pub(crate) fn block(changes: &Changes, old: &Session, new: &Session) -> String {
    let mut out = format!("{TITLE}\n");
    let nothing_shared = match machine(new) {
        Machine::Other => None,
        Machine::NoHypervisor => Some("no hypervisor is reported"),
        Machine::OrdinaryVm | Machine::Ordinary => Some("no memory encryption"),
    };
    for line in lines(changes) {
        if let Some(why) = nothing_shared
            && ABOUT_SHARING.contains(&line.id)
        {
            if line.id == SHARERS {
                let row = format!("  {:<14} {:<8} not compared: {why}\n", "sharing", "unknown");
                out.push_str(&row);
            }
            continue;
        }
        let id = line.id.replace('-', " ");
        // Gaps are never cut.
        let texts = |gap| {
            let of = line.values.iter().filter(move |change| change.gap == gap);
            of.map(|change| {
                let text = escape_text(&change.text);
                if gap {
                    let why = pair_words(change.code, old, new);
                    format!("not compared: {text} ({why})")
                } else {
                    text
                }
            })
            .collect()
        };
        let (gaps, mut texts): (Vec<String>, Vec<String>) = (texts(true), texts(false));
        if texts.len() > SHOWN {
            let more = texts.split_off(SHOWN).len();
            texts.push(format!("and {more} more"));
        }
        texts.extend(gaps);
        texts.extend(line.reason.map(|why| pair_words(why, old, new)));
        if texts.is_empty() {
            texts.push(String::new());
        }
        for (i, text) in texts.iter().enumerate() {
            let (id, status) = if i == 0 {
                (&*id, line.status)
            } else {
                ("", "")
            };
            let row = format!("  {id:<14} {status:<8} {text}");
            out.push_str(row.trim_end());
            out.push('\n');
        }
    }
    if let PartChange::Changed(_) = changes.sharers {
        out.push_str(&format!("  {NOTE}\n"));
    }
    out
}

/// The block with no line wider than `width`.
pub(crate) fn folded(block: &str, width: usize) -> String {
    let mut out = String::new();
    for line in block.lines() {
        let at = match line.starts_with(' ') {
            true if line.ends_with(NOTE) || line.starts_with(NOT_COMPARED) => 2,
            true => CHANGE_AT,
            false => 0,
        };
        out.push_str(&fold(line, at, width));
        out.push('\n');
    }
    out
}

/// The block when the two are not compared at all.
pub(crate) fn no_block(words: &str) -> String {
    format!("{TITLE}\n{NOT_COMPARED}{}\n", escape_text(words))
}

/// The same in the list of facts.
pub(crate) fn no_facts(why: &str, words: &str) -> Vec<Fact> {
    vec![Fact::unknown("changed-since-last", why, words)]
}

/// One fact for each part, and behind it one `change` for each entry. What
/// was not compared is unknown.
pub(crate) fn facts(changes: &Changes, old: &Session, new: &Session) -> Vec<Fact> {
    let mut out = Vec::new();
    for (id, line) in FACT_IDS.into_iter().zip(lines(changes)) {
        out.push(match line.reason {
            Some(why) => Fact::unknown(id, why, &pair_words(why, old, new)),
            None => Fact::known(id, line.status),
        });
        for change in line.values {
            let mut fact = if change.gap {
                Fact::unknown("change", change.code, &pair_words(change.code, old, new))
            } else {
                Fact::known("change", change.code)
            };
            fact = fact.with("part", line.id);
            for (key, value) in change.values {
                fact = fact.with(key, value);
            }
            out.push(fact);
        }
    }
    out
}

/// Why two recordings are not compared at all, in words.
pub(crate) fn refusal(why: &str, old: &Session, new: &Session) -> String {
    let gib = |s: &Session| {
        s.exposure
            .guest_facts
            .as_ref()
            .map_or(0, |f| f.ram_class_gib)
    };
    match why {
        "other-ram-size" => {
            return format!(
                "the guests have different RAM sizes, {} GiB and {} GiB",
                gib(old),
                gib(new)
            );
        }
        "wrong-order" => {
            "the later recording started before the earlier one, swap the two directories"
        }
        "other-confidential-mode" => "the guests have different confidential modes",
        "other-cpu-family" => "the guests have different CPU families",
        "other-hypervisor" => "the guests run on different hypervisors",
        _ => "the recordings count in different units",
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(text: &str, gap: bool) -> Change {
        Change {
            code: "code",
            gap,
            text: text.into(),
            values: Vec::new(),
        }
    }

    fn show(changes: &Changes) -> String {
        block(changes, &Session::default(), &Session::default())
    }

    fn same() -> Changes {
        Changes {
            platform: PartChange::Same,
            kernel: PartChange::Same,
            config: PartChange::Same,
            total: PartChange::Same,
            sharers: PartChange::Same,
        }
    }

    #[test]
    fn block_shows_every_part() {
        let mut found = same();
        found.kernel = PartChange::Changed(vec![entry("7.0.0-1 -> 7.0.0-2", false)]);
        found.total = PartChange::Unknown("sweep-incomplete");
        assert_eq!(
            show(&found),
            "CHANGED SINCE LAST\n  platform       same\n  kernel         changed  7.0.0-1 -> 7.0.0-2\n  configuration  same\n  shared total   unknown  the page tables could not be read in full\n  sharers        same\n"
        );
        assert!(has_unknown(&found));
        assert!(!has_unknown(&same()));
    }

    #[test]
    fn long_lists_are_cut_but_gaps_and_control_bytes_are_not_hidden() {
        let mut found = same();
        let mut values: Vec<Change> = (0..20)
            .map(|i| entry(&format!("new module: m{i}"), false))
            .collect();
        values[0].text = "new module: a\nb".into();
        values.push(entry("option iommu", true));
        found.config = PartChange::Changed(values);
        let text = show(&found);
        assert!(text.contains("m11\n") && !text.contains("m12\n"), "{text}");
        assert!(text.contains("and 8 more\n"));
        assert!(text.contains("not compared: option iommu ("));
        assert!(!text.contains("a\nb"));
        assert_eq!(lines(&found)[2].values.len(), 21);
        assert!(has_unknown(&found));
    }
}
