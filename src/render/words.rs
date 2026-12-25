// SPDX-License-Identifier: GPL-3.0-or-later
//! Sizes, and the parts of the shared total, in words.
use crate::capture::page_kinds::{KINDS_DIFFER, KINDS_NO_MARKS, KINDS_NOT_TWICE};

pub(crate) fn size_text(bytes: u128) -> String {
    size_rounded(bytes, |n, unit| (n + unit / 2) / unit)
}

/// A size, with the division that rounds it.
pub(crate) fn size_rounded(bytes: u128, div: fn(u128, u128) -> u128) -> String {
    const MIB: u128 = 1 << 20;
    const GIB: u128 = 1 << 30;
    let kib = div(bytes, 1 << 10);
    if kib < 1024 {
        return format!("{kib} KiB");
    }
    let tenths = div(bytes * 10, MIB);
    // The unit follows the rounded value: never `1024.0 MiB`.
    if tenths < 10_240 {
        return format!("{}.{} MiB", tenths / 10, tenths % 10);
    }
    let cents = div(bytes * 100, GIB);
    format!("{}.{:02} GiB", cents / 100, cents % 100)
}

/// `257.7 MiB of 3.85 GiB mapped RAM (6.5%)`; rounding never says none or all.
pub(crate) fn total_text(shared: u128, mapped: u128) -> Option<String> {
    let tenths = (shared * 1000 + mapped / 2).checked_div(mapped)?;
    let percent = match tenths {
        0 if shared > 0 => "<0.1".to_string(),
        1000 if shared < mapped => ">99.9".to_string(),
        _ => format!("{}.{}", tenths / 10, tenths % 10),
    };
    Some(format!(
        "{} of {} mapped RAM ({percent}%)",
        size_text(shared),
        size_text(mapped)
    ))
}

/// Why the total is not split, in words.
pub(crate) fn no_split_text(why: &str) -> &'static str {
    match why {
        "more-than-one-pool" => {
            "the kernel uses more than one I/O bounce pool, and they could not all be counted"
        }
        "pool-differs" => {
            "the kernel's list and its page tables disagree about the I/O bounce pool"
        }
        "pages-differ" => "the kernel's list and its page tables have other pages",
        "parts-exceed-total" => "the parts do not fit into the total",
        _ => "the I/O bounce pool could not be located",
    }
}

/// Why nobody can say what the pages of `other` are, in words.
pub(crate) fn no_kinds_text(why: &str) -> &'static str {
    match why {
        KINDS_NO_MARKS => "the kernel's marks of its pages (/proc/kpageflags) could not be read",
        KINDS_NOT_TWICE => "the pages could not be looked at twice",
        KINDS_DIFFER => "the pages do not add up, perhaps they changed meanwhile",
        _ => "this recording does not say",
    }
}

pub(crate) fn channel_count(channels: u128) -> String {
    match channels {
        1 => "1 device channel".to_string(),
        n => format!("{n} device channels"),
    }
}

/// Of how many device channels the host can read the messages, and the data.
pub(crate) fn channels_text(channels: u128, rings: u128, data: Option<u128>) -> String {
    let all = channel_count(channels);
    match (rings, data) {
        (0, Some(0)) => format!("{all}, readable by the host"),
        (0, None) => {
            format!("{all}, the host can read their messages, their data: not known")
        }
        (_, Some(data)) => format!(
            "{all}, the host cannot read the messages of {rings} and the data of {data} of them"
        ),
        (_, None) => format!(
            "{all}, the host cannot read the messages of {rings} of them, their data: not known"
        ),
    }
}

/// The kind in one of `OTHER_KINDS`.
pub(crate) fn kind_code(key: &str) -> &str {
    key.trim_start_matches("other-").trim_end_matches("-bytes")
}

/// A name for one kind of pages, and what follows its size.
pub(crate) fn kind_text(kind: &str) -> [&'static str; 2] {
    match kind {
        "free" => ["free memory", ", the host can read what is left in it"],
        "process" => ["process memory", ", the host can read it"],
        "file-cache" => [
            "cached files",
            ", or memory that processes share: the host can read it",
        ],
        "slab" => ["kernel objects", ", the host can read them"],
        "page-table" => ["page tables", ", the host can read them"],
        "reserved" => [
            "reserved",
            ", set aside by the kernel or not usable as memory",
        ],
        "unmarked" => ["kernel", ", in use by it or given back a moment ago"],
        "changed" => ["changed", " while it was looked at"],
        _ => ["not known", ", more than MemVeil looks at"],
    }
}
