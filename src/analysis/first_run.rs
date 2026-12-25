// SPDX-License-Identifier: GPL-3.0-or-later
//! The questions of the screen, over an already checked report. An answer
//! does not turn local consistency into producer authenticity.
use super::shared_total::{
    FROM_THE_LIST, NOT_COUNTED, NOT_COUNTED_ELSEWHERE, next_step, shared_total,
};
use crate::capture::{block_facts, network};
use crate::model::{
    exposure::{AGGREGATE, BLOCK_SCANNER, BaselineSample, CoverageSource, DETAIL, SOURCE_REASONS},
    report::Report,
    session::Session,
};

/// One named consumer behind the `block-io-protection` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BlockDevice {
    pub role: String,
    pub device: String,
    pub fstype: String,
    /// `dm-crypt`, `null-cipher`, `no-dm-crypt`, `cipher-not-read`
    /// or `unknown`.
    pub protection: &'static str,
    /// Why it is unknown.
    pub reason: Option<String>,
}

/// One mounted filesystem that is on no disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ServedMount {
    pub role: String,
    /// `served-by-the-host` or `over-the-network`.
    pub by: &'static str,
    pub fstype: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Row {
    pub question: &'static str,
    pub outcome: &'static str,
    pub reason: &'static str,
    /// Set where the screen says it.
    pub next_check: &'static str,
    pub observations: Vec<(&'static str, u128)>,
    pub time_ns: Option<(u64, u64)>,
    /// Set only on the block row.
    pub devices: Option<Vec<BlockDevice>>,
    /// Set only on the block row.
    pub served: Vec<ServedMount>,
    /// Set only on the shared row: why it has no parts.
    pub no_split: Option<&'static str>,
    /// The total is from the kernel's own list, which has every mapping.
    pub listed: bool,
    /// Why nobody can say what the pages of `other` are.
    pub no_kinds: Option<&'static str>,
}

impl Row {
    pub(super) fn new(question: &'static str) -> Self {
        Self {
            question,
            outcome: "unknown",
            reason: "no-usable-observation",
            next_check: "",
            observations: Vec::new(),
            time_ns: None,
            devices: None,
            served: Vec::new(),
            no_split: None,
            listed: false,
            no_kinds: None,
        }
    }

    pub(super) fn unknown(mut self, reason: &'static str) -> Self {
        self.reason = reason;
        self
    }

    pub(super) fn observed(&mut self, reason: &'static str) {
        self.outcome = "observed";
        self.reason = reason;
    }

    pub(super) fn add(&mut self, key: &'static str, number: u64) {
        self.observations.push((key, u128::from(number)));
    }
}

fn matched(rep: &Report, session: &Session) -> bool {
    rep.session_id == session.session_id
        && rep.synthetic == session.synthetic
        && rep.window_start_ns == session.window_start_ns
        && rep.window_end_ns == session.window_end_ns
        && rep.window_start_ns < rep.window_end_ns
}

pub(crate) fn sealed(rep: &Report, session: &Session) -> bool {
    matched(rep, session) && rep.integrity_status == "verified" && session.finalized()
}

pub(super) fn source<'a>(rep: &'a Report, id: &str) -> Result<&'a CoverageSource, &'static str> {
    let mut found = rep.exposure.sources.iter().filter(|s| s.source_id == id);
    let s = found.next().ok_or("source-not-recorded")?;
    if found.next().is_some() {
        return Err("ambiguous-source");
    }
    if !matches!(s.status.as_str(), "available" | "partial") {
        return Err(SOURCE_REASONS
            .into_iter()
            .find(|why| *why == s.reason && *why != "none")
            .unwrap_or("source-unavailable"));
    }
    Ok(s)
}

fn sample<'a>(
    rep: &'a Report,
    session: &Session,
    id: &str,
    name: &str,
) -> Result<(&'a CoverageSource, &'a BaselineSample), &'static str> {
    if !sealed(rep, session) {
        return Err("capture-or-metadata-unverified");
    }
    if rep.exposure != session.exposure {
        return Err("mixed-report-and-session");
    }
    let source = source(rep, id)?;
    let mut found = rep
        .exposure
        .samples
        .iter()
        .filter(|s| s.source_id == id && s.sample_id == name);
    let sample = found.next().ok_or("sample-not-recorded")?;
    if found.next().is_some() {
        return Err("ambiguous-sample");
    }
    if sample.units != "count"
        || sample.start_ns < source.window_start_ns.max(rep.window_start_ns)
        || sample.end_ns >= source.window_end_ns.min(rep.window_end_ns)
        || sample.start_ns > sample.end_ns
    {
        return Err("sample-unverified");
    }
    if sample.quality[AGGREGATE].status == "unavailable" {
        return Err("sample-counter-unavailable");
    }
    Ok((source, sample))
}

pub(super) fn count(sample: &BaselineSample, key: &str) -> Option<u64> {
    sample
        .counts
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, n)| *n)
}

/// Whether the recorder read the cipher of every dm-crypt disk. MemVeil 0.6.0 did not:
/// it counted every dm-crypt disk as `block-crypt`.
pub(crate) fn cipher_was_read(sample: &BaselineSample) -> bool {
    matches!(count(sample, "block-crypt"), None | Some(0))
        || ["block-null-cipher", "block-cipher-unread"]
            .iter()
            .all(|key| count(sample, key).is_some())
}

pub(super) type Sample<'a> = Result<(&'a CoverageSource, &'a BaselineSample), &'static str>;

fn with_sample(row: &mut Row, sample: &BaselineSample) {
    row.time_ns = Some((sample.start_ns, sample.end_ns));
}

pub(crate) const SWAP_LISTED: &str = "swap-area-listed";
pub(crate) const WRITTEN_PAGES: &str = "written-pages";
pub(crate) const READ_PAGES: &str = "read-pages";
pub(crate) const NO_SWAP_AREA: &str = "no-swap-area";

/// Pages that went to swap and came back, and whether an area was listed.
pub(super) fn swap(input: Sample<'_>) -> Row {
    let mut r = Row::new("swap");
    let (source, b) = match input {
        Ok(pair) => pair,
        Err(why) => return r.unknown(why),
    };
    with_sample(&mut r, b);
    let get = |key| count(b, key);
    let some = |key| get(key).is_some_and(|n| n > 0);
    let whole = b.quality[AGGREGATE].loss == Some(0) && source.quality[AGGREGATE].loss == Some(0);
    let none =
        whole && some("swap-empty-ticks") && !some("swap-facts") && !some("missing-swap-ticks");
    if none || some("swap-facts") {
        r.add(SWAP_LISTED, u64::from(!none));
    }
    let pairs = get("swap-counter-pairs").zip(get("swap-counter-reads"));
    let pairs = pairs.filter(|(n, reads)| *n > 0 && n < reads && b.start_ns < b.end_ns);
    let pages = get("swap-pages-in").zip(get("swap-pages-out"));
    if let (true, Some(_), Some((read, written))) = (whole, pairs, pages) {
        r.add(WRITTEN_PAGES, written);
        r.add(READ_PAGES, read);
        r.observed("counted-by-the-kernel");
        return r;
    }
    if none {
        r.observed(NO_SWAP_AREA);
        return r;
    }
    r.unknown(match get("swap-counter-reads") {
        None => "swap-counters-not-read",
        Some(_) if !whole => "swap-readings-lost",
        Some(_) => "no-comparable-counter-pairs",
    })
}

/// What passed the host, but never whether a program encrypted it.
fn network_io(input: Sample<'_>) -> Row {
    let mut r = Row::new("network-io-protection");
    if let Ok(pair) = input {
        with_sample(&mut r, pair.1);
        for (key, shown) in [
            (network::RECEIVED, RECEIVED_BYTES),
            (network::SENT, SENT_BYTES),
            (network::DEVICES, NETWORK_DEVICES),
            (network::NOT_COMPARED, DEVICES_NOT_COMPARED),
            (network::STARTED_AGAIN, DEVICES_STARTED_AGAIN),
        ] {
            if let Some(n) = count(pair.1, key) {
                r.add(shown, n);
            }
        }
    }
    r.unknown("transport-protection-unknown")
}

pub(crate) const NULL_CIPHER: &str = "null-cipher";
pub(crate) const CIPHER_NOT_READ: &str = "cipher-not-read";
pub(crate) const BY_HOST: &str = "served-by-the-host";
pub(crate) const BY_NETWORK: &str = "over-the-network";
pub(crate) const BY_PROGRAM: &str = "served-by-a-program";

fn block_device(kind: &str) -> Option<BlockDevice> {
    let mut slots = kind.strip_prefix("block-")?.splitn(4, '-');
    let role = slots.next()?.to_string();
    let state = slots.next()?;
    let (protection, reason) = match state.split_once('_') {
        Some(("unknown", why)) => ("unknown", Some(why.replace('_', "-"))),
        None if state == "crypt" => ("dm-crypt", None),
        None if state == "plain" => ("no-dm-crypt", None),
        None if state == "nullcipher" => (NULL_CIPHER, None),
        None if state == "cipherunread" => (CIPHER_NOT_READ, None),
        _ => return None,
    };
    Some(BlockDevice {
        role,
        fstype: slots.next()?.to_string(),
        device: slots.next()?.to_string(),
        protection,
        reason,
    })
}

fn served_mount(kind: &str) -> Option<ServedMount> {
    let mut slots = kind.strip_prefix("served-")?.splitn(3, '-');
    let role = slots.next()?.to_string();
    let by = match slots.next()? {
        "host" => BY_HOST,
        "network" => BY_NETWORK,
        _ => return None,
    };
    let fstype = slots.next()?.to_string();
    Some(ServedMount { role, by, fstype })
}

/// The end could not be read: these are the disks of the start.
pub(crate) const READ_AT_START: &str = "read-at-the-start";
/// The disks at the end are not those of the start.
pub(crate) const CHANGED: &str = "changed-while-recording";
/// A part of the start was not read, so a change is not known.
pub(crate) const START_UNREAD: &str = "start-not-read-in-full";
pub(crate) const PLAIN_AT_START: &str = "without-dm-crypt-at-start";
pub(crate) const NULL_AT_START: &str = "null-cipher-at-start";
pub(crate) const CRYPT_AT_START: &str = "with-dm-crypt-at-start";
pub(crate) const OPEN_AT_START: &str = "not-judged-at-start";
/// Tables of disks that the kernel measured while recording.
pub(crate) const TABLE_LOADS: &str = "table-loads-measured";

/// Guest-reported storage layers: which mounts and swap areas reach a
/// device as plain text, and which mounts are on no disk. Never a
/// verdict on the strength of a cipher or on who holds its key.
fn block_io(rep: &Report, input: Sample<'_>, start: Sample<'_>, tables: Sample<'_>) -> Row {
    let mut r = Row::new("block-io-protection");
    let pair = match input {
        Ok(pair) => pair,
        Err(why) => return r.unknown(why),
    };
    with_sample(&mut r, pair.1);
    if let Ok(Some(loads)) = tables.map(|(_, sample)| count(sample, block_facts::TABLE_LOADS)) {
        r.add(TABLE_LOADS, loads);
    }
    let get = |key| count(pair.1, key).unwrap_or(0);
    let (plain, crypt, unknown) = (get("block-plain"), get("block-crypt"), get("block-unknown"));
    let (null, unread) = (get("block-null-cipher"), get("block-cipher-unread"));
    let cipher_was_read = cipher_was_read(pair.1);
    let (crypt, unread) = if cipher_was_read {
        (crypt, unread)
    } else {
        (0, crypt + unread)
    };
    r.add("no-dm-crypt", plain);
    // Not read is not zero.
    if cipher_was_read {
        r.add(NULL_CIPHER, null);
        r.add("dm-crypt", crypt);
    }
    r.add(CIPHER_NOT_READ, unread);
    r.add("unknown", unknown);
    for (key, shown) in [
        ("block-file-backed", "file-backed"),
        ("block-not-listed", "not-listed"),
        ("block-tables-unread", "tables-unread"),
        ("served-host", BY_HOST),
        ("served-network", BY_NETWORK),
        ("served-program", BY_PROGRAM),
    ] {
        if get(key) > 0 {
            r.add(shown, get(key));
        }
    }
    if get(block_facts::READ_AT_START) > 0 {
        r.add(READ_AT_START, 1);
    } else if get(block_facts::START_UNREAD) > 0 {
        r.add(START_UNREAD, 1);
    } else if get(block_facts::CHANGED) > 0
        && let Ok((_, start)) = start
    {
        let at_start = |keys: &[&str]| -> u64 {
            let counts = keys.iter().filter_map(|key| count(start, key));
            counts.sum()
        };
        r.add(CHANGED, 1);
        r.add(PLAIN_AT_START, at_start(&["block-plain"]));
        r.add(NULL_AT_START, at_start(&["block-null-cipher"]));
        r.add(CRYPT_AT_START, at_start(&["block-crypt"]));
        let open = at_start(&["block-cipher-unread", "block-unknown"]);
        r.add(OPEN_AT_START, open);
    }
    let facts = rep.exposure_facts.iter();
    let kinds = facts
        .filter(|f| f.source_id == "exposure-context" && f.caller_class == BLOCK_SCANNER)
        .map(|f| f.kind.as_str());
    let mut devices: Vec<BlockDevice> = kinds.clone().filter_map(block_device).collect();
    for device in devices.iter_mut().filter(|_| !cipher_was_read) {
        if device.protection == "dm-crypt" {
            device.protection = CIPHER_NOT_READ;
        }
    }
    r.served = kinds.filter_map(served_mount).collect();
    let named = (devices.len() + r.served.len()) as u64;
    let served = get("served-host") + get("served-network");
    let listed = plain + null + crypt + unread + unknown + served;
    if named < listed {
        r.add("not-named", listed - named);
    }
    r.devices = Some(devices);
    let incomplete = unread + unknown + get("block-not-listed") + get("block-tables-unread") > 0;
    if plain > 0 {
        r.observed("block-path-without-dm-crypt");
    } else if null > 0 {
        r.observed("dm-crypt-with-a-null-cipher");
    } else if crypt > 0 && !incomplete {
        r.observed("dm-crypt-on-every-listed-path");
    } else if crypt > 0 {
        r.observed("dm-crypt-on-some-paths-others-unresolved");
    } else if unread > 0 {
        r.observed("dm-crypt-with-a-cipher-not-read");
    } else if unknown > 0 {
        r.reason = "block-path-not-followed";
    } else if incomplete {
        r.reason = "block-stack-unreadable";
    } else {
        r.reason = "no-block-device-mounted-in-this-view";
    }
    r
}

/// The kernel hides what the recorder asked for from other users.
pub(crate) const NEEDS_ROOT: &str = "needs-root";

fn device_memory(input: Sample<'_>) -> Row {
    let mut r = Row::new("mmio-extents");
    let pair = match input {
        Ok(pair) => pair,
        Err(why) => return r.unknown(why),
    };
    with_sample(&mut r, pair.1);
    let [
        Some(labels),
        Some(measured),
        Some(redacted),
        Some(unqualified),
    ] = [
        "mmio-entries",
        "mmio-extents-measured",
        "mmio-extents-redacted",
        "mmio-extents-unqualified",
    ]
    .map(|key| count(pair.1, key))
    else {
        if pair.0.reason == "access-denied" {
            return r.unknown(NEEDS_ROOT);
        }
        return r.unknown("extent-breakdown-unavailable");
    };
    if measured
        .checked_add(redacted)
        .and_then(|n| n.checked_add(unqualified))
        != Some(labels)
    {
        return r.unknown("inconsistent-extent-breakdown");
    }
    let whole = !pair.1.bounded && pair.1.quality[DETAIL].loss == Some(0);
    if labels == 0 && whole {
        r.add("labels", 0);
        r.outcome = "measured-zero";
        r.reason = "no-range-with-a-known-label";
        return r;
    }
    if labels == 0 {
        return r.unknown("no-retained-labels-not-absence");
    }
    r.add("labels", labels);
    r.add("measured-extents", measured);
    r.add("redacted-extents", redacted);
    r.add("unqualified-extents", unqualified);
    if measured != 0 {
        r.observed("retained-extent-entries-not-access");
    } else if redacted != 0 {
        r.reason = "extents-redacted";
    } else {
        r.reason = "extents-unqualified";
    }
    r
}

fn pool(rep: &Report, session: &Session) -> Row {
    let mut r = Row::new("pool-occupancy");
    if !sealed(rep, session) {
        return r.unknown("capture-or-metadata-unverified");
    }
    let gauge = |name: &str| {
        rep.metrics.iter().find(|m| {
            m.name == name
                && m.has_pool_id
                && m.pool_id == "swiotlb-default"
                && m.has_value
                && m.unit == "bytes"
                && m.measurement == "observed"
                && m.aggregation == "gauge"
        })
    };
    let mut rows = rep.metrics.iter();
    // Counted by a probe: it stands without the gauges too.
    if let Some(refused) = rows.find(|m| m.name == "pool_refused_requests" && m.has_value) {
        r.add("refused-requests", refused.value);
    }
    if let Some(used) = gauge("pool_used_bytes") {
        r.add("in-use-bytes", used.value);
        for (key, name) in [
            ("pool-total-bytes", "pool_capacity_bytes"),
            ("most-used-bytes", "pool_most_used_bytes"),
            // Of all time since the start, where the kernel counts it.
            ("most-used-since-start-bytes", "pool_hiwater_bytes"),
        ] {
            if let Some(found) = gauge(name) {
                r.add(key, found.value);
            }
        }
        r.observed("gauge-not-continuous-state-or-copy-activity");
        // The native metric has no exact timestamp. Never substitute
        // either the capture end or the last unrelated sampler tick.
    }
    r
}

pub(crate) const SHARED_WITH_HOST: &str = "shared-with-host";
/// The basis of a total without a mark in the page tables.
pub(crate) const IN_THE_LIST: &str = "pages-in-the-kernels-list-of-shared-pages";
/// What the VMBus devices of Hyper-V use.
pub(crate) const RING_BYTES: &str = "vmbus-ring-bytes";
pub(crate) const NETWORK_BYTES: &str = "vmbus-network-bytes";
pub(crate) const CHANNELS: &str = "vmbus-channels";
pub(crate) const HIDDEN_RINGS: &str = "vmbus-hidden-rings";
/// What the network devices moved during the recording.
pub(crate) const RECEIVED_BYTES: &str = "received-bytes";
pub(crate) const SENT_BYTES: &str = "sent-bytes";
pub(crate) const NETWORK_DEVICES: &str = "devices";
pub(crate) const DEVICES_NOT_COMPARED: &str = "devices-not-compared";
pub(crate) const DEVICES_STARTED_AGAIN: &str = "devices-started-again";
pub(crate) const HIDDEN_BUFFERS: &str = "vmbus-hidden-buffers";
const PAGE_BYTES: u128 = 4096;

fn shared_with_host(rep: &Report, session: &Session) -> Row {
    let total = shared_total(rep, session);
    let next = match &total {
        Ok(total) if total.listed => FROM_THE_LIST,
        Ok(total) if total.image_pages.is_some() => NOT_COUNTED_ELSEWHERE,
        Ok(_) => NOT_COUNTED,
        Err(why) => next_step(why, session),
    };
    let mut r = Row::new(SHARED_WITH_HOST);
    r.next_check = next;
    let total = match total {
        Ok(total) => total,
        Err(why) => return r.unknown(why),
    };
    let mut parts = vec![
        ("shared-bytes", Some(total.shared_pages)),
        ("mapped-bytes", Some(total.mapped_pages)),
    ];
    let split = total.split.as_ref();
    parts.extend([
        ("bounce-pool-bytes", split.map(|split| split.pool).ok()),
        (
            "dma-pool-bytes",
            split.ok().and_then(|split| split.dma_pools),
        ),
        (RING_BYTES, split.ok().and_then(|split| split.rings)),
        (NETWORK_BYTES, split.ok().and_then(|split| split.network)),
        ("kernel-image-bytes", total.image_pages),
        ("other-bytes", split.map(|split| split.other).ok()),
    ]);
    let kinds = split.ok().map(|split| &split.kinds);
    if let Some(Ok(kinds)) = kinds {
        parts.extend(kinds.iter().map(|(key, pages)| (*key, Some(*pages))));
    }
    r.no_kinds = kinds.and_then(|kinds| kinds.as_ref().err().copied());
    r.observations = parts
        .into_iter()
        .filter_map(|(key, pages)| Some((key, u128::from(pages?) * PAGE_BYTES)))
        .collect();
    if let Some(bus) = total.bus {
        r.add(CHANNELS, bus.channels);
        r.add(HIDDEN_RINGS, bus.hidden_rings);
        if let Some(hidden) = bus.hidden_data {
            r.add(HIDDEN_BUFFERS, hidden);
        }
    }
    r.listed = total.listed;
    r.no_split = total.split.err();
    r.time_ns = Some(total.sample);
    r.observed(if total.mark_shared {
        "mapped-pages-with-shared-mark-as-the-kernel-counts"
    } else if total.listed {
        IN_THE_LIST
    } else if total.image_pages.is_some() {
        "mapped-pages-without-encryption-mark-and-kernel-image-section"
    } else {
        "mapped-pages-without-encryption-mark"
    });
    r
}

/// Every question except those about the calls: see [`super::sharing::rows`].
pub(crate) fn project(rep: &Report, session: &Session) -> Vec<Row> {
    let context = |id| sample(rep, session, "exposure-context", id);
    vec![
        shared_with_host(rep, session),
        swap(context("context-resample-count")),
        device_memory(sample(
            rep,
            session,
            "mapping-inventory",
            "mapping-sweep-count",
        )),
        pool(rep, session),
        block_io(
            rep,
            context(block_facts::SAMPLE_ID),
            context(block_facts::BASELINE_ID),
            context(block_facts::TABLES_ID),
        ),
        network_io(context(network::SAMPLE_ID)),
    ]
}

#[cfg(test)]
#[path = "first_run_tests.rs"]
mod tests;
