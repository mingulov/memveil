// SPDX-License-Identifier: GPL-3.0-or-later
//! `memveil report --since OLD NEW`: what changed between two recordings.

use super::report::{EXIT_INCOMPLETE, EXIT_INVALID, EXIT_OK, stdout_failed};
use super::shared::{analyzed, has_sharing};
use crate::analysis::changes::changes;
use crate::analysis::first_run::sealed;
use crate::capture::reader::{ReadError, default_limits, read_capture_os};
use crate::model::report::Report;
use crate::model::session::Session;
use crate::platform::stdout::write_stdout;
use crate::render::changes::{block, folded, has_unknown, refusal};
use crate::render::escape_text;
use crate::render::shared::{WIDTH, quoted};
use crate::render::traffic::{Side, traffic};
use crate::say::{Refusal, refuse};
use std::ffi::OsStr;

/// A recording and the size of its bounce pool by [`PoolSize`](crate::analysis::changes::PoolSize).
pub(crate) type Loaded = (Session, Option<u64>);

/// Read a whole finished recording and check its seals.
pub(crate) fn load(dir: &OsStr) -> Result<Loaded, Refusal> {
    Ok(load_report(dir)?.1)
}

/// The same with the numbers that `report` prints.
fn load_report(dir: &OsStr) -> Result<(Report, Loaded), Refusal> {
    let reader = read_capture_os(dir, false, default_limits())
        .map_err(|e| not_whole(e, "memveil report --allow-partial shows what is left of it"))?;
    let (rep, loaded) = analyzed(reader)?;
    if !sealed(&rep, &loaded.0) {
        return Err("the recording is not finished".into());
    }
    Ok((rep, loaded))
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
    let dirs = [new, old].map(|dir| quoted(&dir.to_string_lossy()));
    let (old_rep, (old, old_pool)) = match load_report(old) {
        Ok(loaded) => loaded,
        Err(why) => return refused(why.after("cannot read the earlier capture: ")),
    };
    let (new_rep, (new, new_pool)) = match load_report(new) {
        Ok(loaded) => loaded,
        Err(why) => return refused(why.after("cannot read the later capture: ")),
    };
    let found = match changes(&old, &new, [old_pool, new_pool]) {
        Ok(found) => found,
        Err(why) => {
            let why = format!("cannot compare: {} ({why})", refusal(why, &old, &new));
            return refuse("report", why, EXIT_INCOMPLETE);
        }
    };
    let traffic = traffic(&Side::of(&old_rep, &old), &Side::of(&new_rep, &new));
    let mut text = header("earlier", &old)
        + &header("later", &new)
        + "\n"
        + &folded(&block(&found, &old, &new), WIDTH)
        + "\n"
        + &traffic.text;
    if has_sharing(&old) && has_sharing(&new) {
        let [new, old] = dirs;
        text += &format!("\nSharing: memveil shared --from {new} --since {old}\n");
    }
    if write_stdout(&text).is_err() {
        return stdout_failed("report");
    }
    if strict && (has_unknown(&found) || traffic.unknown) {
        return EXIT_INCOMPLETE;
    }
    EXIT_OK
}
