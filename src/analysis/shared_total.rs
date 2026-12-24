// SPDX-License-Identifier: GPL-3.0-or-later
//! How much memory the guest shares with the host, from its page tables.
use super::first_run::{count, sealed};
use super::mappings::PrivatePools;
use crate::capture::direct_map::{
    TRAVERSAL_CLOSE_HANDLE, TRAVERSAL_NAMESPACE, TRAVERSAL_PHASE, TRAVERSAL_SCOPE,
    TRAVERSAL_SOURCE_ID, TRAVERSAL_SUBJECT_ID, TRAVERSAL_UNIT, coverage_for,
};
use crate::capture::shared_places::{
    DMA_POOL_CLASS, IMAGE_CLASS, MORE_THAN_ONE_POOL, POOL_CLASS, POOL_RANGE_NOT_FOUND,
    POOL_SHARED_CLASS,
};
use crate::model::{
    exposure::{BaselineSample, CoverageSource, Quality},
    report::Report,
    session::{HYPERVISOR_ISOLATION, Session, SessionExposure},
};

const PAGES_PER_2M: u64 = 512;
const PAGES_PER_1G: u64 = 262_144;

/// What the total leaves out.
pub(crate) const NOT_COUNTED: &str = "Read from the guest's own page tables, not the host's page state. Not counted: memory shared only through another mapping, such as the kernel image's decrypted section.";

/// The same when the total holds the image section.
pub(crate) const NOT_COUNTED_ELSEWHERE: &str = "Read from the guest's own page tables, not the host's page state. The kernel image's decrypted section is counted from its size. Not counted: memory shared only through any other mapping outside the direct map.";

/// No split: the parts do not fit into the total.
pub(crate) const PARTS_EXCEED_TOTAL: &str = "parts-exceed-total";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SharedTotal {
    pub mapped_pages: u64,
    /// Mapped pages without the encryption mark, and `image_pages`.
    pub shared_pages: u64,
    /// Used pages of the kernel image's decrypted section, part of
    /// `shared_pages`; `None` when they are not counted.
    pub image_pages: Option<u64>,
    /// Who the pages without the mark belong to, or why that is not said.
    pub split: Result<Split, &'static str>,
    /// State time of the sweep, start and end.
    pub sample: (u64, u64),
    pub profile_id: String,
}

/// The mapped pages without the encryption mark, by owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Split {
    pub pool: u64,
    /// `None` when they were not read: they are in `other` then.
    pub dma_pools: Option<u64>,
    /// No owner identified.
    pub other: u64,
}

/// Last complete closing sweep, or why there is no total.
pub(crate) fn shared_total(rep: &Report, session: &Session) -> Result<SharedTotal, &'static str> {
    if !sealed(rep, session)
        || rep.has_exposure != session.has_exposure
        || rep.exposure != session.exposure
    {
        return Err("capture-or-metadata-unverified");
    }
    total_of(session)
}

/// The same for a session whose seal the caller has checked.
pub(crate) fn total_of(session: &Session) -> Result<SharedTotal, &'static str> {
    if !identified_snp(session) {
        return Err(not_supported(session));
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
    let unmarked = sweep
        .mapped
        .checked_sub(sweep.marked)
        .ok_or("sweep-incomplete")?;
    // Its direct-map pages carry the mark: it adds to the rest.
    let image_pages = sweep.image;
    let image = image_pages.unwrap_or(0);
    if image > sweep.marked {
        return Err("sweep-incomplete");
    }
    Ok(SharedTotal {
        mapped_pages: sweep.mapped,
        shared_pages: unmarked + image,
        image_pages,
        split: split(&sweep, session, unmarked),
        sample: sweep.sample,
        profile_id: sweep.profile_id,
    })
}

/// Split the pages without the mark; every doubt withholds it.
fn split(sweep: &Sweep, session: &Session, unmarked: u64) -> Result<Split, &'static str> {
    if let Some(why) = recorded_refusal(session) {
        return Err(why);
    }
    let (Some(pool), Some(size)) = sweep.pool else {
        return Err(POOL_RANGE_NOT_FOUND);
    };
    let other = unmarked
        .checked_sub(pool)
        .and_then(|rest| rest.checked_sub(sweep.dma_pools.unwrap_or(0)))
        .filter(|_| pool <= size)
        .ok_or(PARTS_EXCEED_TOTAL)?;
    Ok(Split {
        pool,
        dma_pools: sweep.dma_pools,
        other,
    })
}

/// Why the recorder left the pool out, from its lines about the closing sweep.
fn recorded_refusal(session: &Session) -> Option<&'static str> {
    session
        .evidence
        .iter()
        .filter(|item| item.source == TRAVERSAL_SOURCE_ID)
        .find_map(|item| {
            let line = item.interpretation.strip_prefix(TRAVERSAL_CLOSE_HANDLE)?;
            (line.strip_prefix(": no split: ") == Some(MORE_THAN_ONE_POOL))
                .then_some(MORE_THAN_ONE_POOL)
        })
}

/// Size of the one bounce pool that a finished closing sweep found.
pub(crate) fn pool_pages(session: &Session) -> Option<u64> {
    match recorded_refusal(session) {
        Some(_) => None,
        None => closing_sweep(session)?.pool.1,
    }
}

/// SNP under a Hyper-V paravisor also says `sev_snp`; only the cell tells.
pub(crate) fn identified_snp(session: &Session) -> bool {
    session.env_mode == "sev_snp"
        && session.env_detection == "kernel_reported"
        && session
            .exposure
            .sources
            .iter()
            .all(|s| s.platform_cell == "sev-snp")
}

/// What a recording says about memory encryption where the guest kernel names
/// no type of confidential guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Encryption {
    Off,
    /// Pages carry the mark.
    On,
    /// Only the page tables could tell, and they were not read.
    NotKnown,
    /// The same, and nobody knows whether this CPU can have SEV.
    CpuNotRecorded,
}

/// `None` where the kernel names a type, or nothing that can be relied on;
/// without an identified type only marked pages say something.
///
/// The kernel shows the `sev*` flags only when the host passes on a register,
/// so without them a guest can still have plain SEV. Intel has no SEV, and a
/// TDX guest shows its flag.
pub(crate) fn encryption(session: &Session) -> Option<Encryption> {
    let plain = match session.env_detection.as_str() {
        "kernel_reported" if session.env_mode == "none" => true,
        "unverified" => false,
        _ => return None,
    };
    let sweeps = || {
        let samples = session.exposure.samples.iter();
        samples.filter(|s| s.source_id == TRAVERSAL_SOURCE_ID)
    };
    let marked = |s: &BaselineSample| count(s, "direct-enc-marked-slots");
    if sweeps().any(|s| marked(s).is_some_and(|n| n > 0)) {
        return Some(Encryption::On);
    }
    if !plain {
        return None;
    }
    let facts = session.exposure.guest_facts.as_ref();
    // Empty for a vendor that the recorder does not know.
    let cpu = facts.map(|facts| facts.cpu_family.as_str());
    let unmarked = sweeps().any(|s| marked(s) == Some(0) && mapped(s));
    Some(
        if unmarked || cpu.is_some_and(|cpu| cpu.starts_with("GenuineIntel-")) {
            Encryption::Off
        } else if cpu.is_none() {
            Encryption::CpuNotRecorded
        } else {
            Encryption::NotKnown
        },
    )
}

fn mapped(sample: &BaselineSample) -> bool {
    ["direct-4k-slots", "direct-2m-leaves", "direct-1g-leaves"]
        .iter()
        .any(|key| count(sample, key).is_some_and(|n| n > 0))
}

/// Whether the recorder read page tables, which only root can.
fn swept(session: &Session) -> bool {
    let samples = &session.exposure.samples;
    samples
        .iter()
        .any(|s| s.source_id == TRAVERSAL_SOURCE_ID && mapped(s))
}

pub(crate) fn on_hyperv(session: &Session) -> bool {
    let sources = &session.exposure.sources;
    sources.iter().any(|s| s.platform_cell == "hyper-v")
}

/// What can be said about a machine without memory encryption.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Machine {
    /// Memory encryption that is there, stated or in doubt.
    #[default]
    Other,
    OrdinaryVm,
    /// The CPU names no hypervisor. A VM can hide it.
    NoHypervisor,
    /// No encryption, and the hypervisor was not named.
    Ordinary,
}

pub(crate) fn machine(session: &Session) -> Machine {
    let encryption = match encryption(session) {
        // Marked pages say more than a flag that is not there.
        None | Some(Encryption::On) => return Machine::Other,
        Some(encryption) => encryption,
    };
    if on_hyperv(session) || hypervisor_states_isolation(session) {
        return Machine::Other;
    }
    let facts = session.exposure.guest_facts.as_ref();
    match facts.map_or("", |facts| &facts.hypervisor) {
        "none" => Machine::NoHypervisor,
        _ if encryption != Encryption::Off => Machine::Other,
        "" => Machine::Ordinary,
        _ => Machine::OrdinaryVm,
    }
}

/// Whether a copy that is marked as in a private pool can be in one.
pub(crate) fn private_pools(session: &Session) -> PrivatePools {
    // A paravisor can encrypt memory without a word from the kernel.
    if on_hyperv(session) || hypervisor_states_isolation(session) {
        return PrivatePools::Possible;
    }
    match encryption(session) {
        Some(Encryption::On) => PrivatePools::Possible,
        Some(Encryption::Off) => PrivatePools::Impossible,
        None if session.env_detection == "kernel_reported" => PrivatePools::Possible,
        _ => PrivatePools::NotKnown,
    }
}

/// What the host can read of a machine without memory encryption.
pub(crate) fn one_answer(machine: Machine) -> Option<&'static str> {
    match machine {
        Machine::Other => None,
        Machine::OrdinaryVm => {
            Some("all of it: without memory encryption the host can read all memory of this VM")
        }
        Machine::NoHypervisor => Some(
            "unknown: no hypervisor is reported. On real hardware there is no host; a VM can hide its hypervisor, and then the host can read all memory that is not encrypted",
        ),
        Machine::Ordinary => Some(
            "all of it, if this is a virtual machine: without memory encryption its host can read all memory",
        ),
    }
}

/// Why a guest that is not [`identified_snp`] gets no answer about sharing.
pub(crate) fn not_supported(session: &Session) -> &'static str {
    match encryption(session) {
        Some(Encryption::Off) if machine(session) != Machine::Other => "no-memory-encryption",
        Some(Encryption::NotKnown | Encryption::CpuNotRecorded) => "encryption-not-known",
        _ => "platform-not-supported",
    }
}

struct Sweep {
    mapped: u64,
    marked: u64,
    /// Shared and all pages of the bounce pool.
    pool: (Option<u64>, Option<u64>),
    dma_pools: Option<u64>,
    image: Option<u64>,
    sample: (u64, u64),
    profile_id: String,
}

/// An unknown loss is normal here: a sweep reads state, so there are no events
/// to lose, and what it could not read is a gap in the status.
fn whole(quality: &Quality) -> bool {
    quality
        .iter()
        .all(|c| c.status == "complete_for_scope" && c.loss.unwrap_or(0) == 0)
}

/// The closing sweep and its row, complete or not. `None` unless every other
/// sweep came before it, which also makes the join by window unique.
pub(crate) fn closing_row(
    exposure: &SessionExposure,
) -> Option<(&CoverageSource, &BaselineSample)> {
    let samples = || {
        exposure
            .samples
            .iter()
            .filter(|s| s.source_id == TRAVERSAL_SOURCE_ID)
    };
    let close = samples().find(|s| s.sample_id == TRAVERSAL_CLOSE_HANDLE)?;
    let row = coverage_for(exposure, close)?;
    let before = |from: u64, to: u64| from < close.start_time && to <= close.start_time;
    let last = samples()
        .filter(|s| !std::ptr::eq(*s, close))
        .all(|s| before(s.start_time, s.end_time))
        && exposure
            .sources
            .iter()
            .filter(|s| s.source_id == TRAVERSAL_SOURCE_ID && !std::ptr::eq(*s, row))
            .all(|s| before(s.window_start_ns, s.window_end_ns));
    last.then_some((row, close))
}

/// Whether a sweep of the page tables read all of its range and adds up. It
/// reads state, so nothing that happens after it can change what it says.
pub(crate) fn is_finished(session: &Session, row: &CoverageSource, close: &BaselineSample) -> bool {
    finished(session, row, close).is_some()
}

/// The closing sweep when it is complete and adds up.
fn closing_sweep(session: &Session) -> Option<Sweep> {
    let (row, close) = closing_row(&session.exposure)?;
    finished(session, row, close)
}

fn finished(session: &Session, row: &CoverageSource, close: &BaselineSample) -> Option<Sweep> {
    let inside =
        close.start_time >= session.window_start_ns && close.end_time <= session.window_end_ns;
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
    if !(inside && complete && expected) {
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
        pool: (count(close, POOL_SHARED_CLASS), count(close, POOL_CLASS)),
        dma_pools: count(close, DMA_POOL_CLASS),
        image: count(close, IMAGE_CLASS),
        sample: (close.start_time, close.end_time),
        profile_id: row.profile_id.clone(),
    })
}

/// The hypervisor states isolation. Only Hyper-V does, and no recording
/// gives a total there.
pub(crate) fn hypervisor_states_isolation(session: &Session) -> bool {
    let mut evidence = session.evidence.iter();
    evidence.any(|item| item.source == HYPERVISOR_ISOLATION)
}

/// What to do about a refusal, from what the recording holds.
pub(crate) fn next_step(why: &str, session: &Session) -> &'static str {
    if matches!(why, "no-memory-encryption" | "encryption-not-known")
        && let Some(answer) = one_answer(machine(session))
    {
        return answer;
    }
    match why {
        "platform-not-supported"
            if session.env_detection == "unverified" && hypervisor_states_isolation(session) =>
        {
            "The hypervisor states isolation, not attested. The total is not supported on Hyper-V."
        }
        "platform-not-supported"
            if session.env_detection == "unverified"
                && encryption(session) != Some(Encryption::On)
                && !swept(session) =>
        {
            "The guest type was not identified. If the recording ran without root, record again with sudo."
        }
        "platform-not-supported" => {
            "The total is supported only on an AMD SEV-SNP guest that is not on Hyper-V."
        }
        "encryption-not-known" if encryption(session) == Some(Encryption::CpuNotRecorded) => {
            "The recording does not name the CPU. Record again and let the recording finish."
        }
        "encryption-not-known" => {
            "On this CPU only the page tables show whether memory is encrypted. Reading them needs sudo and a kernel that lists their symbols."
        }
        "census-not-recorded" => {
            "On an SEV-SNP guest that is not on Hyper-V, record with sudo and --capability census."
        }
        "no-encrypted-pages-seen" => {
            "No page carries the encryption mark, so the sweep cannot tell shared from private."
        }
        "sweep-incomplete" => sweep_step(session),
        _ => "Record again and let the recording finish.",
    }
}

/// Why the closing sweep failed, else why a try before it did: the first known
/// fault in the lines the recorder wrote about it.
fn sweep_fault(session: &Session) -> Option<&'static str> {
    const FAULTS: [&str; 4] = [
        "stopped",
        "memory-changed",
        "chunk-read-failed",
        "coverage-mismatch",
    ];
    let fault = |kind: &str| {
        session
            .evidence
            .iter()
            .filter(|item| item.source == TRAVERSAL_SOURCE_ID)
            .filter_map(|item| item.interpretation.strip_prefix(TRAVERSAL_CLOSE_HANDLE))
            .filter_map(|line| line.strip_prefix(kind))
            .flat_map(|line| line.split(['(', ')', ',', ' ']))
            .find_map(|word| FAULTS.into_iter().find(|fault| *fault == word))
    };
    fault(": gaps:").or_else(|| fault(": sweep retries:"))
}

/// The text, with the limit named too when the sweep also reached it.
macro_rules! also_limit {
    ($bounded:expr, $text:literal) => {
        if $bounded {
            concat!(
                $text,
                " The sweep also reached its limit, 16 TiB or 30 seconds."
            )
        } else {
            $text
        }
    };
}

fn sweep_step(session: &Session) -> &'static str {
    let Some((row, close)) = closing_row(&session.exposure) else {
        return "The recording has no usable closing sweep. Record again and let it finish.";
    };
    let hidden = matches!(row.reason.as_str(), "access-denied" | "no-safe-source");
    match sweep_fault(session) {
        _ if hidden => {}
        Some("stopped") => {
            return also_limit!(
                close.bounded,
                "A second stop signal ended the closing sweep. Record again and let it finish after the first one."
            );
        }
        Some("memory-changed") => {
            return also_limit!(
                close.bounded,
                "Memory was added to or removed from this guest during the sweep. Record again when that is over."
            );
        }
        Some("chunk-read-failed") => {
            return also_limit!(
                close.bounded,
                "The sweep could not read some page tables, or they changed while it read them. Record again when the guest is less busy; if it repeats, check doctor --capability census."
            );
        }
        Some(_) => {
            return also_limit!(
                close.bounded,
                "The counts of the sweep did not add up. Record again; if it repeats, check doctor --capability census."
            );
        }
        None => {}
    }
    // A sweep that never started has a better reason than its limit.
    if close.bounded && row.status != "unavailable" {
        return "The sweep reached its limit, 16 TiB or 30 seconds, before the end of this guest's memory. Recording again under the same load will not help.";
    }
    match (row.status.as_str(), row.reason.as_str()) {
        (_, "access-denied") => {
            "The kernel hid its memory map or symbol addresses. Record as root with CAP_SYS_ADMIN and CAP_SYSLOG, and check kernel.kptr_restrict; doctor --capability census names what is hidden."
        }
        (_, "no-safe-source") => {
            "The sweep does not support this kernel's page-table layout or cannot find its symbols. Recording again will not help; doctor --capability census names the cause."
        }
        ("unavailable", _) => {
            "The sweep could not run or gave no usable counts. Check doctor --capability census before recording again."
        }
        _ => {
            "The closing sweep has gaps or counts that do not add up. Record again; if it repeats, check doctor --capability census."
        }
    }
}

#[cfg(test)]
#[path = "shared_total_tests.rs"]
mod tests;
