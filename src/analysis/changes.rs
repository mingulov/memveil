// SPDX-License-Identifier: GPL-3.0-or-later
//! What changed between two recordings of one guest. Each part is judged on
//! its own: a gap in one withholds that part only.
use super::shared_total::{
    SharedTotal, channels, closing_row, counts_shared, not_supported, pool_pages, total_at_start,
    total_of,
};
use super::sharing::{FAILED_CALL, SOURCE, all_doubtful, kept_pages, settled};
use crate::capture::pools::POOL_SWIOTLB_POOL_ID;
use crate::model::{
    event::Event,
    fingerprint::{Config, Fingerprint, GuestFacts, Kernel, NOT_SET, Platform},
    session::{HOOK_NAMES, HYPERVISOR_ISOLATION, Session, used_names},
    sharing::{NAMED, UNKNOWN},
};
use crate::render::words::size_text;
use std::collections::{BTreeMap, BTreeSet};

const PAGE_BYTES: u64 = 4096;

/// Size of the default bounce pool in the samples of one recording.
#[derive(Default)]
pub(crate) struct PoolSize(Option<Option<u64>>);

impl PoolSize {
    pub(crate) fn add(&mut self, event: &Event) {
        if event.kind != "pool_sample" || event.pool.pool_id != POOL_SWIOTLB_POOL_ID {
            return;
        }
        let size = event.pool.has_capacity.then_some(event.pool.capacity_bytes);
        self.0 = Some(match self.0 {
            Some(before) if before != size => None,
            _ => size,
        });
    }

    /// `None` without a sample, or unless all say the same.
    pub(crate) fn bytes(&self) -> Option<u64> {
        self.0.flatten()
    }
}

/// One change, or something that could not be compared beside the changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Change {
    /// What changed, or why it was not compared.
    pub code: &'static str,
    pub gap: bool,
    /// The change, or what was not compared.
    pub text: String,
    /// The same as `text`, exact and by name.
    pub values: Vec<(&'static str, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PartChange {
    Same,
    Changed(Vec<Change>),
    Unknown(&'static str),
}

impl PartChange {
    /// Whether everything in this part was compared.
    pub(crate) fn is_whole(&self) -> bool {
        match self {
            Self::Same => true,
            Self::Changed(all) => !all.iter().any(|change| change.gap),
            Self::Unknown(_) => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Changes {
    pub platform: PartChange,
    pub kernel: PartChange,
    pub config: PartChange,
    pub total: PartChange,
    pub sharers: PartChange,
}

type Values = Vec<(&'static str, String)>;

/// Collects the changes of one part, and what could not be compared.
#[derive(Default)]
struct Part {
    changed: Vec<Change>,
    gaps: Vec<(String, &'static str)>,
}

impl Part {
    fn add(&mut self, code: &'static str, text: String, values: Values) {
        self.changed.push(Change {
            code,
            gap: false,
            text,
            values,
        });
    }

    fn gap(&mut self, what: impl Into<String>, why: &'static str) {
        self.gaps.push((what.into(), why));
    }

    fn verdict(mut self) -> PartChange {
        if self.changed.is_empty() {
            return match self.gaps.first() {
                Some((_, why)) => PartChange::Unknown(why),
                None => PartChange::Same,
            };
        }
        self.changed
            .extend(self.gaps.into_iter().map(|(what, why)| Change {
                code: why,
                gap: true,
                text: what.clone(),
                values: vec![("not-compared", what)],
            }));
        PartChange::Changed(self.changed)
    }
}

/// Compare two sessions whose seals the caller has checked. `Err` when they
/// are not recordings of one kind of guest, count in different units, or are
/// given in the wrong order. `sampled` are both sizes of [`PoolSize`].
pub(crate) fn changes(
    old: &Session,
    new: &Session,
    sampled: [Option<u64>; 2],
) -> Result<Changes, &'static str> {
    let (a, b) = (fingerprint(old), fingerprint(new));
    let platform = platform(&a.platform, &b.platform)?;
    same_units(old, new)?;
    // One boot has one clock.
    let one_boot = old.has_boot_id && new.has_boot_id && old.boot_id == new.boot_id;
    if one_boot && new.window_start_ns < old.window_start_ns {
        return Err("wrong-order");
    }
    Ok(Changes {
        platform,
        kernel: kernel(&a.kernel, &b.kernel),
        config: config(old, new, &a.config, &b.config, sampled),
        total: total(old, new),
        sharers: sharers(old, new),
    })
}

/// The type of guest that its kernel identifies, and what Hyper-V states, with
/// the paravisor. Either can be empty; signs that contradict each other say nothing.
fn guest_types(session: &Session) -> [String; 2] {
    let identified = session.env_detection == "kernel_reported" && session.env_mode != "unknown";
    let mode = if identified { &session.env_mode } else { "" };
    let stated = evidence(session, HYPERVISOR_ISOLATION);
    let stated = stated.split(" (stated").next().unwrap_or_default();
    let usable = session.env_detection != "conflicting" && !stated.starts_with("unknown");
    [mode, if usable { stated } else { "" }].map(str::to_string)
}

/// Whether somebody said which type of guest this is.
pub(crate) fn has_guest_type(session: &Session) -> bool {
    guest_types(session).iter().any(|text| !text.is_empty())
}

fn evidence(session: &Session, source: &str) -> String {
    let found = session.evidence.iter().find(|item| item.source == source);
    found
        .map(|item| item.interpretation.clone())
        .filter(|text| !text.starts_with("unavailable"))
        .unwrap_or_default()
}

/// Gather the fingerprint from where the capture holds each field.
pub(crate) fn fingerprint(session: &Session) -> Fingerprint {
    let evidence = |source| evidence(session, source);
    let [mode, stated] = guest_types(session);
    let facts = session.exposure.guest_facts.clone();
    let GuestFacts {
        cpu_family,
        hypervisor,
        ram_class_gib,
        options,
        modules,
        device_types,
        consoles,
        crash_dump,
        vmpl: _,
    } = facts.unwrap_or_default();
    Fingerprint {
        platform: Platform {
            mode,
            stated,
            cpu_family,
            hypervisor,
            ram_class_gib,
        },
        kernel: Kernel {
            release: evidence("kernel.release"),
            build_id: evidence("kernel.build_id"),
            config_hash: evidence("config.sha256"),
        },
        config: Config {
            pool_bytes: pool_pages(session).and_then(|pages| pages.checked_mul(PAGE_BYTES)),
            options,
            modules,
            device_types,
            consoles,
            crash_dump,
        },
    }
}

const NO_GUEST_TYPE: &str = "guest-type-not-identified";

/// Any known difference is another guest.
fn platform(old: &Platform, new: &Platform) -> Result<PartChange, &'static str> {
    let ram = |p: &Platform| match p.ram_class_gib {
        0 => String::new(),
        gib => gib.to_string(),
    };
    let mut part = Part::default();
    // The kernel can name its type in one recording only, for example without
    // root in the other: what both have is compared.
    let of = |a: &str, b: &str| match (a, b) {
        ("", "") => None,
        ("", _) | (_, "") => Some(Err("one")),
        _ => Some(Ok(a == b)),
    };
    let types = [of(&old.mode, &new.mode), of(&old.stated, &new.stated)];
    if types.contains(&Some(Ok(false))) {
        return Err("other-confidential-mode");
    }
    if !types.contains(&Some(Ok(true))) || matches!(types[1], Some(Err(_))) {
        part.gap(NO_GUEST_TYPE, NO_GUEST_TYPE);
    }
    for (a, b, differs, unread) in [
        (
            old.cpu_family.clone(),
            new.cpu_family.clone(),
            "other-cpu-family",
            "cpu-family-not-recorded",
        ),
        (
            old.hypervisor.clone(),
            new.hypervisor.clone(),
            "other-hypervisor",
            "hypervisor-not-recorded",
        ),
        (
            ram(old),
            ram(new),
            "other-ram-size",
            "ram-size-not-recorded",
        ),
    ] {
        if a.is_empty() || b.is_empty() {
            part.gap(unread, unread);
        } else if a != b {
            return Err(differs);
        }
    }
    Ok(part.verdict())
}

/// The closing sweeps must count the same thing in the same unit.
fn same_units(old: &Session, new: &Session) -> Result<(), &'static str> {
    let close = |s| closing_row(s).map(|(_, sample)| &sample.units);
    match (close(&old.exposure), close(&new.exposure)) {
        (Some(a), Some(b)) if a != b => Err("other-units"),
        _ => Ok(()),
    }
}

fn kernel(old: &Kernel, new: &Kernel) -> PartChange {
    let mut part = Part::default();
    let known = |a: &str, b: &str| !a.is_empty() && !b.is_empty();
    let release = known(&old.release, &new.release);
    let build = known(&old.build_id, &new.build_id);
    if !release {
        part.gap("release", "kernel-release-not-recorded");
    } else if old.release != new.release {
        part.add(
            "kernel-release",
            format!("{} -> {}", old.release, new.release),
            ends(&old.release, &new.release),
        );
    }
    if build && old.build_id != new.build_id && old.release == new.release {
        part.add(
            "kernel-build",
            "another build of this release".into(),
            Vec::new(),
        );
    }
    // Another release is another build.
    if !build && (!release || old.release == new.release) {
        part.gap("build", "kernel-build-not-recorded");
    }
    if known(&old.config_hash, &new.config_hash) {
        if old.config_hash != new.config_hash {
            part.add(
                "kernel-configuration",
                "another kernel configuration".into(),
                Vec::new(),
            );
        }
    } else if !build || old.build_id != new.build_id {
        // One build has one configuration.
        part.gap("kernel configuration", "kernel-config-not-recorded");
    }
    part.verdict()
}

fn config(
    old_session: &Session,
    new_session: &Session,
    old: &Config,
    new: &Config,
    sampled: [Option<u64>; 2],
) -> PartChange {
    let mut part = Part::default();
    let recorded = [old_session, new_session]
        .iter()
        .all(|s| s.exposure.guest_facts.is_some());
    if !recorded {
        part.gap(
            "kernel options, modules, device types, consoles, crash dump",
            "guest-facts-not-recorded",
        );
    }
    // Both from the same source: two sources can count in different ways.
    let swept = old.pool_bytes.zip(new.pool_bytes);
    let [before, after] = sampled;
    match swept.or(before.zip(after)) {
        Some((a, b)) => {
            let (a, b) = (a / PAGE_BYTES, b / PAGE_BYTES);
            if let Some(text) = change(a, b) {
                let text = format!("I/O bounce pool: {text}");
                part.add("bounce-pool-size", text, sizes(a, b));
            }
        }
        None => part.gap("I/O bounce pool size", "bounce-pool-size-not-recorded"),
    }
    // Each channel has its own rings, and more processors can mean more channels.
    match (channels(old_session), channels(new_session)) {
        (Some(a), Some(b)) if a != b => {
            let text = format!("Hyper-V device channels: {a} -> {b}");
            part.add("vmbus-channels", text, ends(&a.to_string(), &b.to_string()));
        }
        (None, Some(_)) | (Some(_), None) => part.gap("Hyper-V device channels", VMBUS_NOT_READ),
        _ => {}
    }
    if !recorded {
        return part.verdict();
    }
    if old.options.is_empty() || new.options.is_empty() {
        part.gap("kernel options", "kernel-options-not-read");
    }
    for ((name, a), (_, b)) in old.options.iter().zip(&new.options) {
        if a == UNKNOWN || b == UNKNOWN {
            part.gap(format!("option {name}"), "kernel-option-not-known");
        } else if a != b {
            let shown = |v: &str| if v == NOT_SET { "not set" } else { v }.to_string();
            let mut values = vec![("name", name.clone())];
            values.extend(ends(a, b));
            part.add(
                "kernel-option",
                format!("option {name}: {} -> {}", shown(a), shown(b)),
                values,
            );
        }
    }
    for (a, b, came, went, what, why) in [
        (
            &old.modules,
            &new.modules,
            ("module-new", "new module: "),
            ("module-not-loaded", "module not loaded this time: "),
            "modules",
            "modules-not-read",
        ),
        (
            &old.device_types,
            &new.device_types,
            ("device-type-new", "new device type: "),
            (
                "device-type-not-present",
                "device type not present this time: ",
            ),
            "device types",
            "device-types-not-read",
        ),
    ] {
        if a.is_empty() || b.is_empty() {
            part.gap(what, why);
            continue;
        }
        let (a, b): (BTreeSet<_>, BTreeSet<_>) = (a.iter().collect(), b.iter().collect());
        for (names, (code, start)) in [(b.difference(&a), came), (a.difference(&b), went)] {
            for name in names.filter(|name| name.as_str() != UNKNOWN) {
                let text = format!("{start}{name}");
                part.add(code, text, vec![("name", name.to_string())]);
            }
        }
        if a.union(&b).any(|name| name.as_str() == UNKNOWN) {
            part.gap(what, "name-not-plain");
        }
    }
    match (&old.consoles, &new.consoles) {
        (Some(a), Some(b)) => {
            for name in b.iter().filter(|name| !a.contains(name)) {
                let text = format!("new console that the host can read: {name}");
                part.add("console-new", text, vec![("name", name.clone())]);
            }
            for name in a.iter().filter(|name| !b.contains(name)) {
                let text = format!("console not in use this time: {name}");
                part.add("console-not-in-use", text, vec![("name", name.clone())]);
            }
        }
        _ => part.gap("consoles", "consoles-not-read"),
    }
    let (a, b) = (&old.crash_dump, &new.crash_dump);
    if a.is_empty() || b.is_empty() {
        part.gap("crash dump", "crash-dump-not-read");
    } else if a != b {
        let shown = |state: &str| state.replace('-', " ");
        let text = format!("crash dump: {} -> {}", shown(a), shown(b));
        part.add("crash-dump", text, ends(a, b));
    }
    part.verdict()
}

/// `+8.0 MiB`, or `None` for no difference.
fn difference(old: u64, new: u64) -> Option<String> {
    let sign = if new > old { '+' } else { '-' };
    let bytes = u128::from(new.abs_diff(old)) * u128::from(PAGE_BYTES);
    (bytes > 0).then(|| format!("{sign}{}", size_text(bytes)))
}

fn ends(old: &str, new: &str) -> Values {
    vec![("from", old.to_string()), ("to", new.to_string())]
}

fn sizes(old: u64, new: u64) -> Values {
    let bytes = |pages| (u128::from(pages) * u128::from(PAGE_BYTES)).to_string();
    vec![("from-bytes", bytes(old)), ("to-bytes", bytes(new))]
}

/// `+8.0 MiB (257.7 MiB -> 265.7 MiB)`. The ends can look equal, the
/// difference cannot.
fn change(old: u64, new: u64) -> Option<String> {
    let delta = difference(old, new)?;
    let size = |pages| size_text(u128::from(pages) * u128::from(PAGE_BYTES));
    Some(format!("{delta} ({} -> {})", size(old), size(new)))
}

const IMAGE_ONCE: &str = "kernel-image-counted-only-once";

/// Why two totals do not count the same thing.
pub(crate) fn differ(a: &SharedTotal, b: &SharedTotal) -> Option<&'static str> {
    if (a.listed, a.mark_shared) != (b.listed, b.mark_shared) {
        return Some("total-from-another-source");
    }
    // One total holds a part that the other leaves out.
    let one = a.image_pages.is_some() != b.image_pages.is_some();
    one.then_some(IMAGE_ONCE)
}

fn total(old: &Session, new: &Session) -> PartChange {
    let (a, b) = match (total_of(old), total_of(new)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(why), _) | (_, Err(why)) => return PartChange::Unknown(why),
    };
    if let Some(why) = differ(&a, &b) {
        return PartChange::Unknown(why);
    }
    let mut part = Part::default();
    let (from, to) = (a.shared_pages, b.shared_pages);
    if let Some(text) = change(from, to) {
        part.add("shared-total", text, sizes(from, to));
    }
    places(&mut part, &a, &b);
    part.verdict()
}

const VMBUS_NOT_READ: &str = "vmbus-devices-not-read";

/// One place of the shared memory in two totals, in pages.
struct Place {
    id: &'static str,
    name: &'static str,
    old: u64,
    new: u64,
}

/// The places that both totals know, and why the others are not compared.
fn places_of(old: &SharedTotal, new: &SharedTotal) -> (Vec<Place>, Option<&'static str>) {
    let mut places = Vec::new();
    let mut add = |id, name, old, new| places.push(Place { id, name, old, new });
    let unread = match (&old.split, &new.split) {
        (Ok(a), Ok(b)) => {
            add("bounce-pool", "I/O bounce pool", a.pool, b.pool);
            let mut unread = None;
            for (id, name, before, after, why) in [
                (
                    "dma-pools",
                    "DMA pools",
                    a.dma_pools,
                    b.dma_pools,
                    "dma-pools-not-read",
                ),
                (
                    "vmbus-network",
                    "network buffers",
                    a.network,
                    b.network,
                    VMBUS_NOT_READ,
                ),
                (
                    "vmbus-rings",
                    "device messages",
                    a.rings,
                    b.rings,
                    VMBUS_NOT_READ,
                ),
            ] {
                match (before, after) {
                    (Some(before), Some(after)) => add(id, name, before, after),
                    // Not on Hyper-V.
                    (None, None) if why == VMBUS_NOT_READ && !new.listed => {}
                    // They are inside `other` then.
                    _ => unread = unread.or(Some(why)),
                }
            }
            if unread.is_none() {
                add("other", "other", a.other, b.other);
            }
            unread
        }
        (Err(why), _) | (_, Err(why)) => Some(*why),
    };
    if let Some((a, b)) = old.image_pages.zip(new.image_pages) {
        add("kernel-image", "kernel image", a, b);
    }
    (places, unread)
}

/// Where the difference is. The total holds without it, but pages can move
/// between places that were not read, so those are gaps.
fn places(part: &mut Part, old: &SharedTotal, new: &SharedTotal) {
    let (places, unread) = places_of(old, new);
    for place in places {
        if let Some(delta) = difference(place.old, place.new) {
            let mut values = vec![("place", place.id.to_string())];
            values.extend(sizes(place.old, place.new));
            part.add(
                "shared-in-place",
                format!("{}: {delta}", place.name),
                values,
            );
        }
    }
    if let Some(why) = unread {
        part.gap("where it is", why);
    }
    let image = old.image_pages.is_some() && new.image_pages.is_some();
    if !image && !(old.listed && new.listed) {
        part.gap("kernel image", "kernel-image-not-counted");
    }
}

/// What one recording changed in its own total.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SinceStart {
    pub start: SharedTotal,
    pub change_pages: i128,
    /// Only one of the totals has the kernel image: both are compared without it.
    pub without_image: bool,
    /// The change, and where it is.
    pub text: String,
    /// Why some places are not compared.
    pub unread: Option<&'static str>,
}

/// Compare `end`, the total of this session, with the one at its start.
pub(crate) fn since_start(
    session: &Session,
    end: &SharedTotal,
) -> Result<SinceStart, &'static str> {
    let start = total_at_start(session)?;
    let without_image = match differ(&start, end) {
        None => false,
        Some(IMAGE_ONCE) => true,
        Some(why) => return Err(why),
    };
    let [from, to] = [&start, end].map(|total| {
        let image = total.image_pages.filter(|_| without_image);
        total.shared_pages - image.unwrap_or(0)
    });
    let (places, unread) = places_of(&start, end);
    let moved: Vec<String> = places
        .iter()
        .filter_map(|p| Some(format!("{} {}", p.name, difference(p.old, p.new)?)))
        .collect();
    let mut text = match change(from, to) {
        Some(text) => text,
        None if moved.is_empty() && unread.is_none() => "no change".to_string(),
        None => "no change in total".to_string(),
    };
    if without_image {
        text += ", without the kernel image";
    }
    if !moved.is_empty() {
        text = format!("{text}: {}", moved.join(", "));
    }
    Ok(SinceStart {
        change_pages: i128::from(to) - i128::from(from),
        without_image,
        text,
        unread,
        start,
    })
}

/// Everyone seen sharing in one recording.
struct Seen {
    /// Pages still shared, by function and module.
    named: BTreeMap<(String, Option<String>), u64>,
    /// Some range has no full name.
    unnamed: bool,
}

/// Only a recording that missed nothing can say who shared.
fn seen(session: &Session) -> Result<Seen, &'static str> {
    if !counts_shared(session) {
        return Err(not_supported(session));
    }
    let mut rows = session
        .exposure
        .sources
        .iter()
        .filter(|s| s.source_id == SOURCE);
    let row = rows.next().ok_or("source-not-recorded")?;
    if rows.next().is_some() {
        return Err("ambiguous-source");
    }
    let sharing = session.exposure.sharing.as_ref();
    let sharing = sharing.ok_or("sharing-not-recorded")?;
    let ranges = settled(sharing)?;
    if row.status != "available" {
        return Err("not-recorded-throughout");
    }
    if all_doubtful(sharing) > 0 {
        return Err(FAILED_CALL);
    }
    let mut out = Seen {
        named: BTreeMap::new(),
        unnamed: false,
    };
    for range in ranges {
        let sharer = &range.sharer;
        if sharer.reason == NAMED {
            let key = (sharer.function.clone(), sharer.module.clone());
            *out.named.entry(key).or_default() += kept_pages(sharing, range);
        } else {
            out.unnamed = true;
        }
    }
    Ok(out)
}

/// First who shares, then how much. A recording sees only what happened while
/// it ran, so a missing sharer is only not seen. A range without a full name
/// may be anyone's: beside it nobody is missing, and amounts are not whole.
fn sharers(old: &Session, new: &Session) -> PartChange {
    let (a, b) = match (seen(old), seen(new)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(why), _) | (_, Err(why)) => return PartChange::Unknown(why),
    };
    let name = |(function, module): &(String, Option<String>)| match module {
        Some(module) => format!("{function}, called from module {module}"),
        None => format!("{function}, no module in the call stack"),
    };
    let values = |(function, module): &(String, Option<String>)| {
        let mut out = vec![("function", function.clone())];
        out.extend(module.iter().map(|module| ("module", module.clone())));
        out
    };
    let mut part = Part::default();
    let hooks = [old, new].map(|session| evidence(session, HOOK_NAMES));
    if used_names(&hooks[0]) != used_names(&hooks[1]) {
        part.gap("calls of functions named by --hooks", "hook-names-differ");
    }
    let absent = |seen: &Seen, key: &_| !seen.unnamed && !seen.named.contains_key(key);
    for key in b.named.keys().filter(|key| absent(&a, key)) {
        let text = format!("sharer not seen last time: {}", name(key));
        part.add("sharer-not-seen-last-time", text, values(key));
    }
    for key in a.named.keys().filter(|key| absent(&b, key)) {
        let text = format!("sharer not seen this time: {}", name(key));
        part.add("sharer-not-seen-this-time", text, values(key));
    }
    if a.unnamed || b.unnamed {
        part.gap("sharers without a full name", "sharer-not-named");
        return part.verdict();
    }
    for (key, after) in &b.named {
        let before = a.named.get(key).copied().unwrap_or(0);
        if let Some(text) = change(before, *after) {
            let text = format!("still shared by {}: {text}", name(key));
            let mut values = values(key);
            values.extend(sizes(before, *after));
            part.add("still-shared", text, values);
        }
    }
    part.verdict()
}

#[cfg(test)]
#[path = "changes_tests.rs"]
pub(crate) mod tests;
