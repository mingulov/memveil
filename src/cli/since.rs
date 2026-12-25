// SPDX-License-Identifier: GPL-3.0-or-later
//! `memveil report --since OLD NEW`: what changed between two recordings.

use super::report::{EXIT_INCOMPLETE, EXIT_INVALID, EXIT_OK, stdout_failed};
use crate::analysis::changes::{PoolSize, changes};
use crate::capture::reader::{ReadError, default_limits, read_capture_os};
use crate::model::session::Session;
use crate::platform::stdout::write_stdout;
use crate::render::changes::{block, folded, has_unknown, refusal};
use crate::render::escape_text;
use crate::render::shared::WIDTH;
use crate::say::{Refusal, refuse};
use std::ffi::OsStr;

/// A recording and the size of its bounce pool by [`PoolSize`].
pub(crate) type Loaded = (Session, Option<u64>);

/// Read a whole finished recording and check its seals.
pub(crate) fn load(dir: &OsStr) -> Result<Loaded, Refusal> {
    let mut reader = read_capture_os(dir, false, default_limits())
        .map_err(|e| not_whole(e, "memveil report --allow-partial shows what is left of it"))?;
    let mut pool = PoolSize::default();
    while reader.has_more()? {
        pool.add(&reader.next_event()?);
    }
    let whole = reader.session.finalized() && !reader.partial && !reader.checkpoint_prefix;
    if !whole || !reader.integrity_verified {
        return Err("the recording is not finished".into());
    }
    Ok((std::mem::take(&mut reader.session), pool.bytes()))
}

/// A recording that was cut off has a way to read the rest.
pub(crate) fn not_whole(error: ReadError, advice: &str) -> Refusal {
    if error.message.contains("--allow-partial") {
        Refusal::new("it was cut off", "", advice)
    } else {
        error.into()
    }
}

fn refused(why: impl Into<Refusal>) -> i64 {
    refuse("report", why, EXIT_INVALID)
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
        Err(why) => return refused(why.after("cannot read the earlier capture: ")),
    };
    let (new, new_pool) = match load(new) {
        Ok(loaded) => loaded,
        Err(why) => return refused(why.after("cannot read the later capture: ")),
    };
    let found = match changes(&old, &new, [old_pool, new_pool]) {
        Ok(found) => found,
        Err(why) => {
            return refused(format!(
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
        return stdout_failed("report");
    }
    if strict && has_unknown(&found) {
        return EXIT_INCOMPLETE;
    }
    EXIT_OK
}
