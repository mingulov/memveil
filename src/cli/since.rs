// SPDX-License-Identifier: GPL-3.0-or-later
//! `memveil report --since OLD NEW`: what changed between two recordings.

use super::report::{
    EXIT_INCOMPLETE, EXIT_INTERNAL, EXIT_INVALID, EXIT_OK, sanitize_diagnostic, write_stderr,
};
use crate::analysis::changes::{PoolSize, changes};
use crate::capture::reader::{default_limits, read_capture_os};
use crate::model::session::Session;
use crate::platform::stdout::write_stdout;
use crate::render::changes::{block, folded, has_unknown, refusal};
use crate::render::escape_text;
use crate::render::shared::WIDTH;
use std::ffi::OsStr;

/// A recording and the size of its bounce pool by [`PoolSize`].
pub(crate) type Loaded = (Session, Option<u64>);

/// Read a whole finished recording and check its seals.
pub(crate) fn load(dir: &OsStr) -> Result<Loaded, String> {
    let mut reader = read_capture_os(dir, false, default_limits()).map_err(|e| {
        if e.message.contains("--allow-partial") {
            "it was cut off, so nothing can be compared with it; what is left of it: memveil report --allow-partial".into()
        } else {
            e.message
        }
    })?;
    let mut pool = PoolSize::default();
    while reader.has_more().map_err(|e| e.message)? {
        pool.add(&reader.next_event().map_err(|e| e.message)?);
    }
    let whole = reader.session.finalized() && !reader.partial && !reader.checkpoint_prefix;
    if !whole || !reader.integrity_verified {
        return Err("the recording is not finished".into());
    }
    if !reader.commitment_verified {
        return Err("the recording has no verified metadata seal".into());
    }
    Ok((std::mem::take(&mut reader.session), pool.bytes()))
}

fn refused(message: &str) -> i64 {
    let line = format!("memveil report: {}\n", sanitize_diagnostic(message));
    match write_stderr(&line) {
        Ok(()) => EXIT_INVALID,
        Err(_) => EXIT_INTERNAL,
    }
}

fn header(label: &str, session: &Session) -> String {
    let tenths = session.window_end_ns.abs_diff(session.window_start_ns) / 100_000_000;
    let synthetic = if session.synthetic { ", synthetic" } else { "" };
    format!(
        "{label}: {}, {}.{} s{synthetic}\n",
        escape_text(&session.session_id),
        tenths / 10,
        tenths % 10
    )
}

pub(crate) fn run(old: &OsStr, new: &OsStr, strict: bool) -> i64 {
    let (old, old_pool) = match load(old) {
        Ok(loaded) => loaded,
        Err(why) => return refused(&format!("cannot read the earlier capture: {why}")),
    };
    let (new, new_pool) = match load(new) {
        Ok(loaded) => loaded,
        Err(why) => return refused(&format!("cannot read the later capture: {why}")),
    };
    let found = match changes(&old, &new, [old_pool, new_pool]) {
        Ok(found) => found,
        Err(why) => {
            return refused(&format!(
                "cannot compare: {} ({why})",
                refusal(why, &old, &new)
            ));
        }
    };
    let text = header("earlier", &old)
        + &header("later", &new)
        + "\n"
        + &folded(&block(&found, &old, &new), WIDTH);
    if write_stdout(&text).is_err() {
        let _ = write_stderr("memveil report: cannot write stdout\n");
        return EXIT_INTERNAL;
    }
    if strict && has_unknown(&found) {
        return EXIT_INCOMPLETE;
    }
    EXIT_OK
}
