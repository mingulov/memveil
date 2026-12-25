// SPDX-License-Identifier: GPL-3.0-or-later
//! How much memory the guest shares with the host, from its page tables.
use super::first_run::{count, sealed};
use super::mappings::PrivatePools;
use crate::capture::direct_map::{
    KERNEL_COUNT_CLASS, TRAVERSAL_BASELINE_HANDLE, TRAVERSAL_CLOSE_HANDLE, TRAVERSAL_SHARED_CLASS,
    TRAVERSAL_SOURCE_ID, TRAVERSAL_UNIT, coverage_for,
};
use crate::capture::opened::{
    BusMemory, CHANNEL_CLASS, ClassChannels, DEVICE_CLASSES, HIDDEN_DATA_CLASS, HIDDEN_RING_CLASS,
    LIST_NOT_READ, NETWORK_CLASS, NO_LIST, RING_CLASS, class_name, class_word,
};
use crate::capture::page_kinds::{
    KIND_CLASSES, KINDS_DIFFER, KINDS_NO_MARKS, KINDS_NOT_RECORDED, KINDS_NOT_TWICE, NO_KINDS,
};
use crate::capture::shared_places::{
    AGAINST_CLASSES, Against, DMA_POOL_CLASS, IMAGE_CLASS, MORE_THAN_ONE_POOL, POOL_CLASS,
    POOL_DIFFERS, POOL_RANGE_NOT_FOUND, POOL_SHARED_CLASS,
};
use crate::model::guest::GuestType;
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
pub(crate) const NOT_COUNTED_ELSEWHERE: &str = "Read from the guest's own page tables, not the host's page state. The kernel image's decrypted section is counted. Not counted: memory shared only through any other mapping outside the direct map.";

/// The same when the kernel keeps a list of the shared pages.
pub(crate) const FROM_THE_LIST: &str = "Read from the guest kernel's own list of the pages that it opened to the host, not the host's page state. It has the pages that Linux opened itself, under every address. A page that a paravisor opened before Linux started is not in it.";

/// No total: this kernel has no list of the shared pages.
const NO_KERNEL_LIST: &str = "no-kernel-list";
/// The list is there and was not read.
const LIST_NOT_USED: &str = "kernel-list-not-read";

/// No split: the parts do not fit into the total.
pub(crate) const PARTS_EXCEED_TOTAL: &str = "parts-exceed-total";
/// The list and the page tables have as many pages, but not the same ones.
pub(crate) const PAGES_DIFFER: &str = "pages-differ";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SharedTotal {
    pub mapped_pages: u64,
    /// Mapped pages that the host can read, and `image_pages`.
    pub shared_pages: u64,
    /// The mark of the pages says shared, and the kernel counts as many:
    /// Intel TDX.
    pub mark_shared: bool,
    /// From the kernel's own list, on Hyper-V: the kernel image is in it.
    pub listed: bool,
    /// What the VMBus devices use, when it was read.
    pub bus: Option<BusMemory>,
    /// Shared pages of the kernel image's decrypted section, part of
    /// `shared_pages`; `None` when they are not counted.
    pub image_pages: Option<u64>,
    /// Who the shared pages belong to, or why that is not said.
    pub split: Result<Split, &'static str>,
    /// State time of the sweep, start and end.
    pub sample: (u64, u64),
}

impl SharedTotal {
    /// Whether the shared pages of the kernel image are in it.
    pub(crate) fn has_image(&self) -> bool {
        self.listed || self.image_pages.is_some()
    }
}

/// The shared pages of the direct map, by owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Split {
    pub pool: u64,
    /// `None` when they were not read: they are in `other` then.
    pub dma_pools: Option<u64>,
    /// Message rings and network buffers of the VMBus devices of Hyper-V;
    /// `None` when they were not read.
    pub rings: Option<u64>,
    pub network: Option<u64>,
    /// No owner identified.
    pub other: u64,
    /// What `other` is, by the keys of [`OTHER_KINDS`]: only kinds with pages.
    /// Or why nobody can say.
    pub kinds: Result<Vec<(&'static str, u64)>, &'static str>,
}

/// Keys for the kinds of pages, in the order of [`KIND_CLASSES`].
pub(crate) const OTHER_KINDS: [&str; KIND_CLASSES.len()] = [
    "other-free-bytes",
    "other-process-bytes",
    "other-file-cache-bytes",
    "other-slab-bytes",
    "other-page-table-bytes",
    "other-reserved-bytes",
    "other-unmarked-bytes",
    "other-changed-bytes",
    "other-unread-bytes",
];
/// The first of them have no reason to be shared: free memory, programs, files,
/// kernel objects and page tables.
const STRAY: usize = 5;
const UNMARKED: usize = 6;
const UNREAD: usize = 8;

/// Shared pages that nobody shares on purpose.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Stray {
    /// By kind, as in [`Split`].
    pub kinds: Vec<(&'static str, u64)>,
    /// Pages that were not looked at and can be some too.
    pub unread: u64,
}

/// A page that changed while it was looked at does not count: it was only just
/// given back.
pub(crate) fn stray(split: &Split) -> Result<Stray, &'static str> {
    let kinds = match &split.kinds {
        Ok(kinds) => kinds,
        Err(_) if split.other == 0 => return Ok(Stray::default()),
        Err(why) => return Err(why),
    };
    let of = |wanted: &[&str]| {
        let kinds = kinds.iter().copied();
        kinds.filter(|(kind, _)| wanted.contains(kind)).collect()
    };
    let unread: Vec<_> = of(&[OTHER_KINDS[UNREAD]]);
    Ok(Stray {
        kinds: of(&OTHER_KINDS[..STRAY]),
        unread: unread.iter().map(|(_, pages)| pages).sum(),
    })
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
    swept_at_all(session)?;
    let sweep = closing_sweep(session).ok_or("sweep-incomplete")?;
    total_by(session, &sweep, TRAVERSAL_CLOSE_HANDLE)
}

/// The total when the recording started, by the rule of the one at its end.
pub(crate) fn total_at_start(session: &Session) -> Result<SharedTotal, &'static str> {
    swept_at_all(session)?;
    let exposure = &session.exposure;
    let mut sweeps = exposure
        .samples
        .iter()
        .filter(|s| s.source_id == TRAVERSAL_SOURCE_ID);
    let open = sweeps.find(|s| s.sample_id == TRAVERSAL_BASELINE_HANDLE);
    let open = open.ok_or("sweep-missing")?;
    let sweep = coverage_for(exposure, open).and_then(|row| finished(session, row, open));
    let sweep = sweep.ok_or("sweep-incomplete")?;
    total_by(session, &sweep, TRAVERSAL_BASELINE_HANDLE)
}

/// Whether this guest has a total, and somebody read the page tables for it.
fn swept_at_all(session: &Session) -> Result<(), &'static str> {
    if !counts_shared(session) {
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
    Ok(())
}

/// The total of one sweep; `handle` begins the recorder's lines about it.
fn total_by(session: &Session, sweep: &Sweep, handle: &str) -> Result<SharedTotal, &'static str> {
    let no_list = line_after(session, handle, NO_LIST).filter(|_| isolated_on_hyperv(session));
    // Intel TDX without a paravisor keeps a count of its own in place of a list.
    if let Some(why) = no_list
        && (session.env_mode != "tdx" || !sweep.mark_shared)
    {
        return Err(why_no_list(why));
    }
    let listed = isolated_on_hyperv(session) && no_list.is_none();
    // The other rule would turn the answer round.
    if !listed && sweep.mark_shared != (session.env_mode == "tdx") {
        return Err("sweep-incomplete");
    }
    let shared = if listed {
        shared_by_list(sweep)?
    } else {
        shared_by_mark(sweep)?
    };
    let private = sweep.mapped.checked_sub(shared).ok_or("sweep-incomplete")?;
    // Its direct-map pages are private: it adds to the rest. A list has it.
    let image_pages = sweep.image.filter(|_| !listed);
    let image = image_pages.unwrap_or(0);
    if image > private {
        return Err("sweep-incomplete");
    }
    Ok(SharedTotal {
        mapped_pages: sweep.mapped,
        shared_pages: shared + image,
        mark_shared: sweep.mark_shared,
        listed,
        bus: sweep.bus,
        image_pages,
        split: split(sweep, session, handle, shared),
        sample: sweep.sample,
    })
}

/// Shared pages of the direct map, by the rule of this guest's mark.
fn shared_by_mark(sweep: &Sweep) -> Result<u64, &'static str> {
    if sweep.mark_shared {
        // Nobody has tested this on a real guest: the kernel is the judge.
        return match sweep.kernel_count {
            None => Err("no-kernel-count"),
            Some(count) if count == sweep.marked => Ok(count),
            Some(_) => Err("kernel-count-differs"),
        };
    }
    // No mark at all means the mark was not understood, not that all is shared.
    if sweep.marked == 0 {
        return Err("no-encrypted-pages-seen");
    }
    sweep
        .mapped
        .checked_sub(sweep.marked)
        .ok_or("sweep-incomplete")
}

/// Shared pages of the kernel's own list. Where the pages have a mark too,
/// both must say the same: nobody has tested that on a real guest.
fn shared_by_list(sweep: &Sweep) -> Result<u64, &'static str> {
    let count = sweep.kernel_count.ok_or(NO_KERNEL_LIST)?;
    let by_mark = match sweep.marked {
        marked if sweep.mark_shared => Some(marked),
        0 => None,
        marked => sweep.mapped.checked_sub(marked),
    };
    if by_mark.is_some_and(|marked| marked != count) {
        return Err("kernel-count-differs");
    }
    Ok(count)
}

/// Only one of the reasons is worth another recording.
fn why_no_list(why: &str) -> &'static str {
    match why {
        LIST_NOT_READ => LIST_NOT_USED,
        _ => NO_KERNEL_LIST,
    }
}

/// Shared pages as the kernel counts them, and as its page tables show them,
/// where the two differ at the end.
pub(crate) fn both_counts(session: &Session) -> Option<(u64, u64)> {
    let sweep = closing_sweep(session).filter(|sweep| sweep.mark_shared)?;
    let counts = (sweep.kernel_count?, sweep.marked);
    (counts.0 != counts.1).then_some(counts)
}

/// The kernel's list page by page against the page tables, or why a guest of
/// Hyper-V has no such numbers. They are there when the two differ, too.
pub(crate) fn list_and_tables(rep: &Report, session: &Session) -> Result<Against, &'static str> {
    if !sealed(rep, session) {
        return Err("capture-or-metadata-unverified");
    }
    let sweep = closing_sweep(session).ok_or("sweep-incomplete")?;
    if sweep.kernel_count.is_none()
        || line_after(session, TRAVERSAL_CLOSE_HANDLE, NO_LIST).is_some()
    {
        return Err(NO_KERNEL_LIST);
    }
    if !sweep.mark_shared && sweep.marked == 0 {
        return Err("no-mark-in-the-page-tables");
    }
    sweep.against.ok_or("not-compared")
}

/// Split the shared pages; every doubt withholds it.
fn split(
    sweep: &Sweep,
    session: &Session,
    handle: &str,
    shared: u64,
) -> Result<Split, &'static str> {
    if let Some(why) = recorded_refusal(session, handle) {
        return Err(why);
    }
    // The total is that of both, but nobody knows whose parts are right.
    if sweep
        .against
        .is_some_and(|a| (a.only_list, a.only_tables) != (0, 0))
    {
        return Err(PAGES_DIFFER);
    }
    let (Some(pool), Some(size)) = sweep.pool else {
        return Err(POOL_RANGE_NOT_FOUND);
    };
    let other = shared
        .checked_sub(pool)
        .and_then(|rest| rest.checked_sub(sweep.owned()?))
        .filter(|_| pool <= size)
        .ok_or(PARTS_EXCEED_TOTAL)?;
    Ok(Split {
        pool,
        dma_pools: sweep.dma_pools,
        rings: sweep.bus.map(|bus| bus.ring_pages),
        network: sweep.bus.and_then(|bus| bus.network_pages),
        other,
        kinds: match line_after(session, handle, NO_KINDS) {
            Some(why) => Err(why_no_kinds(why)),
            None if other > 0 && sweep.kinds == [0; KIND_CLASSES.len()] => Err(KINDS_NOT_RECORDED),
            None => other_kinds(sweep, other).ok_or(KINDS_DIFFER),
        },
    })
}

/// The kinds of pages without those of the DMA pools and the VMBus devices,
/// which have no mark.
fn other_kinds(sweep: &Sweep, other: u64) -> Option<Vec<(&'static str, u64)>> {
    let mut kinds = sweep.kinds;
    if kinds[UNREAD] > 0 {
        // Nobody knows on which side these are.
        kinds[UNREAD] += std::mem::take(&mut kinds[UNMARKED]);
    }
    let rest = if kinds[UNREAD] > 0 { UNREAD } else { UNMARKED };
    kinds[rest] = kinds[rest].checked_sub(sweep.owned()?)?;
    let sum = kinds.iter().try_fold(0u64, |sum, n| sum.checked_add(*n))?;
    let named = OTHER_KINDS.into_iter().zip(kinds);
    (sum == other).then(|| named.filter(|(_, pages)| *pages > 0).collect())
}

/// What a line of the recorder about this sweep says after these words.
fn line_after<'a>(session: &'a Session, handle: &str, words: &str) -> Option<&'a str> {
    let lines = session.evidence.iter();
    let mut lines = lines.filter(|item| item.source == TRAVERSAL_SOURCE_ID);
    lines.find_map(|item| {
        let line = item.interpretation.strip_prefix(handle)?;
        line.strip_prefix(words)
    })
}

/// Why the recorder left the pool out.
fn recorded_refusal(session: &Session, handle: &str) -> Option<&'static str> {
    let why = line_after(session, handle, ": no split: ");
    let known = [MORE_THAN_ONE_POOL, POOL_DIFFERS];
    known.into_iter().find(|known| why == Some(known))
}

/// Only the words that the recorder has.
fn why_no_kinds(why: &str) -> &'static str {
    let known = [KINDS_NO_MARKS, KINDS_NOT_TWICE, KINDS_DIFFER];
    let found = known.into_iter().find(|known| *known == why);
    found.unwrap_or(KINDS_NOT_RECORDED)
}

/// Size of the one bounce pool that a finished closing sweep found.
pub(crate) fn pool_pages(session: &Session) -> Option<u64> {
    match recorded_refusal(session, TRAVERSAL_CLOSE_HANDLE) {
        Some(_) => None,
        None => closing_sweep(session)?.pool.1,
    }
}

/// Open channels of the devices of Hyper-V at the end of the recording.
pub(crate) fn channels(session: &Session) -> Option<u64> {
    Some(closing_sweep(session)?.bus?.channels)
}

/// Whether the hypervisor, always Hyper-V, states isolation and nothing
/// contradicts it. The kernel then keeps a list of the pages it shares, and its
/// marks need not have the usual meaning.
pub(crate) fn isolated_on_hyperv(session: &Session) -> bool {
    session.env_detection != "conflicting" && hypervisor_states_isolation(session)
}

/// Whether this guest can say which of its pages the host can read. Only the
/// cell tells of a Hyper-V that states nothing.
pub(crate) fn counts_shared(session: &Session) -> bool {
    if isolated_on_hyperv(session) {
        return true;
    }
    let encrypted = matches!(
        GuestType::parse(&session.env_mode),
        Some(GuestType::Sev | GuestType::SevEs | GuestType::SevSnp | GuestType::Tdx)
    );
    if !encrypted {
        return false;
    }
    let cell = session.env_mode.as_str();
    let sources = &session.exposure.sources;
    session.env_detection == "kernel_reported" && sources.iter().all(|s| s.platform_cell == cell)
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

/// Why a guest that is not [`counts_shared`] gets no answer about sharing.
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
    /// The mark says shared: Intel TDX.
    mark_shared: bool,
    /// The kernel's own count of shared pages.
    kernel_count: Option<u64>,
    /// Shared and all pages of the bounce pool.
    pool: (Option<u64>, Option<u64>),
    dma_pools: Option<u64>,
    bus: Option<BusMemory>,
    image: Option<u64>,
    /// Shared pages outside the bounce pool, by [`KIND_CLASSES`].
    kinds: [u64; KIND_CLASSES.len()],
    against: Option<Against>,
    sample: (u64, u64),
}

impl Sweep {
    /// Shared pages outside the bounce pool with an owner.
    fn owned(&self) -> Option<u64> {
        let bus = self.bus.unwrap_or_default();
        self.dma_pools
            .unwrap_or(0)
            .checked_add(bus.ring_pages)?
            .checked_add(bus.network_pages.unwrap_or(0))
    }
}

/// The open channels by class of device at the end, only classes that have one.
/// None in a recording that does not tell them apart.
pub(crate) fn device_classes(total: &SharedTotal) -> Vec<(&'static str, ClassChannels)> {
    let all = total
        .bus
        .map_or([ClassChannels::default(); DEVICE_CLASSES], |bus| {
            bus.by_class
        });
    let named = all.into_iter().enumerate();
    let named = named.map(|(class, own)| (class_word(class), own));
    named.filter(|(_, own)| own.channels > 0).collect()
}

/// The channels by class of device; `Err` when they do not fit the sums. A
/// recording without any does not tell them apart.
fn by_class(
    close: &BaselineSample,
    bus: Option<&BusMemory>,
) -> Result<[ClassChannels; DEVICE_CLASSES], ()> {
    let mut out = [ClassChannels::default(); DEVICE_CLASSES];
    let of_a_class = |name: &str| {
        let counts = [CHANNEL_CLASS, HIDDEN_RING_CLASS, HIDDEN_DATA_CLASS];
        let word = |count| name.strip_prefix(count)?.strip_prefix('-');
        counts.into_iter().any(|count| word(count).is_some())
    };
    let mut left = close
        .counts
        .iter()
        .filter(|(name, _)| of_a_class(name))
        .count();
    if left == 0 {
        return Ok(out);
    }
    let bus = bus.ok_or(())?;
    let mut sum = ClassChannels::default();
    for (class, own) in out.iter_mut().enumerate() {
        let number = |name| count(close, &class_name(name, class));
        let Some(channels) = number(CHANNEL_CLASS) else {
            continue;
        };
        let rings = number(HIDDEN_RING_CLASS).ok_or(())?;
        let data = number(HIDDEN_DATA_CLASS);
        if data.is_some() != bus.hidden_data.is_some() {
            return Err(());
        }
        left -= 2 + usize::from(data.is_some());
        *own = ClassChannels {
            channels,
            hidden_rings: rings,
            hidden_data: data.unwrap_or(0),
        };
        if channels == 0 || rings > channels || own.hidden_data > channels {
            return Err(());
        }
        let add = |sum: &mut u64, n| sum.checked_add(n).map(|all| *sum = all).ok_or(());
        add(&mut sum.channels, channels)?;
        add(&mut sum.hidden_rings, rings)?;
        add(&mut sum.hidden_data, own.hidden_data)?;
    }
    let whole = ClassChannels {
        channels: bus.channels,
        hidden_rings: bus.hidden_rings,
        hidden_data: bus.hidden_data.unwrap_or(0),
    };
    // What is left is of a class that nobody knows, or without its channels.
    if left != 0 || sum != whole {
        return Err(());
    }
    Ok(out)
}

fn bus(close: &BaselineSample) -> Option<BusMemory> {
    Some(BusMemory {
        ring_pages: count(close, RING_CLASS)?,
        network_pages: count(close, NETWORK_CLASS),
        channels: count(close, CHANNEL_CLASS)?,
        hidden_rings: count(close, HIDDEN_RING_CLASS)?,
        hidden_data: count(close, HIDDEN_DATA_CLASS),
        by_class: Default::default(),
    })
}

/// The numbers of the comparison; `Err` when they do not fit the others.
fn against(
    close: &BaselineSample,
    kernel_count: Option<u64>,
    by_mark: Option<u64>,
) -> Result<Option<Against>, ()> {
    match AGAINST_CLASSES.map(|class| count(close, class)) {
        [None, None, None] => Ok(None),
        [Some(both), Some(only_list), Some(only_tables)]
            if kernel_count.is_some_and(|all| both.checked_add(only_list) == Some(all))
                && by_mark.is_some_and(|all| both.checked_add(only_tables) == Some(all)) =>
        {
            Ok(Some(Against {
                both,
                only_list,
                only_tables,
            }))
        }
        _ => Err(()),
    }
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
    let before = |from: u64, to: u64| from < close.start_ns && to <= close.start_ns;
    let last = samples()
        .filter(|s| !std::ptr::eq(*s, close))
        .all(|s| before(s.start_ns, s.end_ns))
        && exposure
            .sources
            .iter()
            .filter(|s| s.source_id == TRAVERSAL_SOURCE_ID && !std::ptr::eq(*s, row))
            .all(|s| before(s.window_start_ns, s.window_end_ns));
    last.then_some((row, close))
}

/// The closing sweep when it is complete and adds up.
fn closing_sweep(session: &Session) -> Option<Sweep> {
    let (row, close) = closing_row(&session.exposure)?;
    finished(session, row, close)
}

fn finished(session: &Session, row: &CoverageSource, close: &BaselineSample) -> Option<Sweep> {
    let inside = close.start_ns >= session.window_start_ns && close.end_ns <= session.window_end_ns;
    let complete = row.status == "available"
        && row.reason == "none"
        && whole(&row.quality)
        && whole(&close.quality)
        && !close.bounded
        && close.returned == close.visited;
    if !(inside && complete && close.units == TRAVERSAL_UNIT) {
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
    let private = count(close, "direct-enc-marked-slots");
    let shared = count(close, TRAVERSAL_SHARED_CLASS);
    if private.is_some() == shared.is_some() {
        return None;
    }
    let kernel_count = count(close, KERNEL_COUNT_CLASS);
    let by_mark = match private {
        // No mark at all.
        Some(0) => None,
        Some(private) => mapped.checked_sub(private),
        None => shared,
    };
    let against = against(close, kernel_count, by_mark).ok()?;
    let mut bus = bus(close);
    let by_class = by_class(close, bus.as_ref()).ok()?;
    let classes = by_class.iter().any(|own| own.channels > 0);
    // Nobody else has such a list, or such devices in it.
    if (against.is_some() || classes) && !hypervisor_states_isolation(session) {
        return None;
    }
    if let Some(bus) = &mut bus {
        bus.by_class = by_class;
    }
    Some(Sweep {
        mapped,
        marked: private.or(shared)?,
        mark_shared: shared.is_some(),
        kernel_count,
        against,
        pool: (count(close, POOL_SHARED_CLASS), count(close, POOL_CLASS)),
        dma_pools: count(close, DMA_POOL_CLASS),
        bus,
        image: count(close, IMAGE_CLASS),
        kinds: KIND_CLASSES.map(|class| count(close, class).unwrap_or(0)),
        sample: (close.start_ns, close.end_ns),
    })
}

/// The hypervisor states isolation. Only Hyper-V does.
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
            if session.env_detection == "unverified"
                && encryption(session) != Some(Encryption::On)
                && !swept(session) =>
        {
            "The guest type was not identified. If the recording ran without root, record again with sudo."
        }
        "platform-not-supported" => {
            "The total is supported on an AMD SEV or Intel TDX guest, and on Hyper-V when it states isolation."
        }
        "encryption-not-known" if encryption(session) == Some(Encryption::CpuNotRecorded) => {
            "The recording does not name the CPU. Record again and let the recording finish."
        }
        "encryption-not-known" => {
            "On this CPU only the page tables show whether memory is encrypted. Reading them needs sudo and a kernel that lists their symbols."
        }
        "census-not-recorded" => {
            "On an AMD SEV or Intel TDX guest and on an isolated guest of Hyper-V, record with sudo and --capability census."
        }
        NO_KERNEL_LIST => {
            "On Hyper-V the total comes from the kernel's own list of these pages. This kernel has none, or hides it."
        }
        LIST_NOT_USED => {
            "On Hyper-V the total comes from the kernel's own list of these pages, and it must be the same before and after the reading of the page tables. Record again, best while little is shared and given back. A kernel that never fills its list has no total here."
        }
        "no-kernel-count" => {
            "The total of an Intel TDX guest is shown only when the kernel counts the same. This kernel does not list such a count, or hides its symbols."
        }
        "kernel-count-differs" => {
            "The kernel counts another number of shared pages than its page tables show, so neither is shown. Please report it, with this recording's counts from memveil report."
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
    const FAULTS: [&str; 5] = [
        "stopped",
        "memory-changed",
        "sharing-changed",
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
        Some("sharing-changed") => {
            return also_limit!(
                close.bounded,
                "Memory was shared or given back during the sweep. Record again when the guest is less busy."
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
