// SPDX-License-Identifier: GPL-3.0-or-later
//! How much memory the guest shares with the host, from its page tables.
use super::first_run::{count, sealed};
use crate::capture::direct_map::{
    TRAVERSAL_CLOSE_HANDLE, TRAVERSAL_NAMESPACE, TRAVERSAL_PHASE, TRAVERSAL_SCOPE,
    TRAVERSAL_SOURCE_ID, TRAVERSAL_SUBJECT_ID, TRAVERSAL_UNIT, coverage_for,
};
use crate::model::{
    exposure::Quality,
    report::Report,
    session::{Session, SessionExposure},
};

const PAGES_PER_2M: u64 = 512;
const PAGES_PER_1G: u64 = 262_144;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SharedTotal {
    pub mapped_pages: u64,
    /// Mapped pages without the encryption mark.
    pub shared_pages: u64,
    /// State time of the sweep, start and end.
    pub sample: (u64, u64),
    pub profile_id: String,
}

/// Last complete closing sweep, or why there is no total.
pub(crate) fn shared_total(rep: &Report, session: &Session) -> Result<SharedTotal, &'static str> {
    if !sealed(rep, session)
        || rep.has_exposure != session.has_exposure
        || rep.exposure != session.exposure
    {
        return Err("capture-or-metadata-unverified");
    }
    if !identified_snp(session) {
        return Err("platform-not-supported");
    }
    let exposure = &session.exposure;
    let recorded = exposure
        .sources
        .iter()
        .any(|s| s.source_id == TRAVERSAL_SOURCE_ID)
        || exposure
            .samples
            .iter()
            .any(|s| s.source_id == TRAVERSAL_SOURCE_ID);
    if !recorded {
        return Err("census-not-recorded");
    }
    let sweep = closing_sweep(session).ok_or("sweep-incomplete")?;
    // No mark at all means the mark was not understood, not that all is shared.
    if sweep.marked == 0 {
        return Err("no-encrypted-pages-seen");
    }
    let shared_pages = sweep
        .mapped
        .checked_sub(sweep.marked)
        .ok_or("sweep-incomplete")?;
    Ok(SharedTotal {
        mapped_pages: sweep.mapped,
        shared_pages,
        sample: sweep.sample,
        profile_id: sweep.profile_id,
    })
}

/// SNP under a Hyper-V paravisor also says `sev_snp`; only the cell tells.
fn identified_snp(session: &Session) -> bool {
    session.env_mode == "sev_snp"
        && session.env_detection == "kernel_reported"
        && session
            .exposure
            .sources
            .iter()
            .all(|s| s.platform_cell == "sev-snp")
}

struct Sweep {
    mapped: u64,
    marked: u64,
    sample: (u64, u64),
    profile_id: String,
}

fn whole(quality: &Quality) -> bool {
    quality
        .iter()
        .all(|c| c.status == "complete_for_scope" && c.loss.unwrap_or(0) == 0)
}

/// The closing sweep when it is complete, the last one, and adds up.
fn closing_sweep(session: &Session) -> Option<Sweep> {
    let exposure: &SessionExposure = &session.exposure;
    let ours = || {
        exposure
            .samples
            .iter()
            .filter(|s| s.source_id == TRAVERSAL_SOURCE_ID)
    };
    let close = ours().find(|s| s.sample_id == TRAVERSAL_CLOSE_HANDLE)?;
    let row = coverage_for(exposure, close)?;
    // Every other sweep ended before this one began, so the join is unique.
    let samples = ours().filter(|s| s.end_time > close.start_time).count();
    let rows = exposure
        .sources
        .iter()
        .filter(|s| s.source_id == TRAVERSAL_SOURCE_ID && s.window_end_ns > close.start_time)
        .count();
    let last = samples == 1
        && rows == 1
        && close.start_time >= session.window_start_ns
        && close.end_time <= session.window_end_ns;
    let complete = row.status == "available"
        && row.reason == "none"
        && whole(&row.quality)
        && whole(&close.quality)
        && !close.bounded
        && close.returned == close.visited;
    let expected = row.phase == TRAVERSAL_PHASE
        && row.subject_id == TRAVERSAL_SUBJECT_ID
        && row.address_namespace == TRAVERSAL_NAMESPACE
        && close.scope == TRAVERSAL_SCOPE
        && close.units == TRAVERSAL_UNIT;
    if !(last && complete && expected) {
        return None;
    }
    let small = count(close, "direct-4k-slots")?;
    let two_m = count(close, "direct-2m-leaves")?.checked_mul(PAGES_PER_2M)?;
    let one_g = count(close, "direct-1g-leaves")?.checked_mul(PAGES_PER_1G)?;
    let mapped = small.checked_add(two_m)?.checked_add(one_g)?;
    let unmapped = count(close, "direct-unmapped-slots")?;
    if mapped.checked_add(unmapped)? != close.returned {
        return None;
    }
    Some(Sweep {
        mapped,
        marked: count(close, "direct-enc-marked-slots")?,
        sample: (close.start_time, close.end_time),
        profile_id: row.profile_id.clone(),
    })
}

#[cfg(test)]
#[path = "shared_total_tests.rs"]
mod tests;
