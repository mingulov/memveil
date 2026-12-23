// SPDX-License-Identifier: GPL-3.0-or-later
//! The block `CHANGED SINCE LAST`: what changed, never whether that is good.
use crate::analysis::changes::{Changes, NOT_COMPARED, PartChange};
use crate::model::session::Session;
use crate::render::escape_text;

/// Most entries of one part in the text.
const SHOWN: usize = 12;
const NOTE: &str = "A recording sees only sharing that happens while it runs: not seen does not mean that it ended.";

/// One line of the block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChangeLine {
    pub id: &'static str,
    /// `same`, `changed` or `unknown`.
    pub status: &'static str,
    /// Why it is unknown.
    pub reason: Option<&'static str>,
    pub values: Vec<String>,
}

/// The five parts, always all of them.
pub(crate) fn lines(changes: &Changes) -> [ChangeLine; 5] {
    [
        ("platform", &changes.platform),
        ("kernel", &changes.kernel),
        ("configuration", &changes.config),
        ("shared-total", &changes.total),
        ("sharers", &changes.sharers),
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

/// The block as text.
pub(crate) fn block(changes: &Changes) -> String {
    let mut out = String::from("CHANGED SINCE LAST\n");
    for line in lines(changes) {
        let id = line.id.replace('-', " ");
        // Gaps are never cut.
        let (gaps, mut texts): (Vec<String>, Vec<String>) = line
            .values
            .iter()
            .map(|v| escape_text(v))
            .partition(|text| text.starts_with(NOT_COMPARED));
        if texts.len() > SHOWN {
            let more = texts.split_off(SHOWN).len();
            texts.push(format!("and {more} more"));
        }
        texts.extend(gaps);
        texts.extend(line.reason.map(str::to_string));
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
        found.kernel = PartChange::Changed(vec!["7.0.0-1 -> 7.0.0-2".into()]);
        found.total = PartChange::Unknown("sweep-incomplete");
        assert_eq!(
            block(&found),
            "CHANGED SINCE LAST\n  platform       same\n  kernel         changed  7.0.0-1 -> 7.0.0-2\n  configuration  same\n  shared total   unknown  sweep-incomplete\n  sharers        same\n"
        );
        assert!(has_unknown(&found));
        assert!(!has_unknown(&same()));
    }

    #[test]
    fn long_lists_are_cut_but_gaps_and_control_bytes_are_not_hidden() {
        let mut found = same();
        let mut values: Vec<String> = (0..20).map(|i| format!("new module: m{i}")).collect();
        values[0] = "new module: a\nb".into();
        values.push(format!(
            "{NOT_COMPARED}option iommu (kernel-option-not-known)"
        ));
        found.config = PartChange::Changed(values);
        let text = block(&found);
        assert!(text.contains("m11\n") && !text.contains("m12\n"), "{text}");
        assert!(text.contains("and 8 more\n"));
        assert!(text.contains("not compared: option iommu"));
        assert!(!text.contains("a\nb"));
        assert_eq!(lines(&found)[2].values.len(), 21);
        assert!(has_unknown(&found));
    }
}
