// SPDX-License-Identifier: GPL-3.0-or-later
//! First-run questions over the already checked native report. These rows
//! neither run policy nor turn local consistency into producer authenticity.
use super::profile_copy::{CopyReadout, CopyRefusal};
use super::shared_total::{NOT_COUNTED, NOT_COUNTED_ELSEWHERE, next_step, shared_total};
use super::sharing;
use super::sharing::SharerGroup;
use crate::capture::{block_facts, buffer_ledger::BF_SOURCE};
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
pub(crate) struct AssessmentRow {
    pub question: &'static str,
    pub outcome: &'static str,
    pub reason: &'static str,
    pub scope: &'static str,
    pub evidence: &'static str,
    pub next_check: &'static str,
    pub observations: Vec<(&'static str, u128)>,
    pub time_ns: Option<(u64, u64)>,
    pub profile: Option<String>,
    /// Set only on the block row.
    pub devices: Option<Vec<BlockDevice>>,
    /// Set only on the block row.
    pub served: Vec<ServedMount>,
    /// Set only on the shared row: why it has no parts.
    pub no_split: Option<&'static str>,
    /// Set only on `not-given-back`.
    pub sharers: Option<Vec<SharerGroup>>,
}

impl AssessmentRow {
    pub(super) fn new(
        question: &'static str,
        scope: &'static str,
        evidence: &'static str,
        next_check: &'static str,
    ) -> Self {
        Self {
            question,
            outcome: "unknown",
            reason: "no-usable-observation",
            scope,
            evidence,
            next_check,
            observations: Vec::new(),
            time_ns: None,
            profile: None,
            devices: None,
            served: Vec::new(),
            no_split: None,
            sharers: None,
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
    matched(rep, session)
        && rep.integrity_status == "verified"
        && rep.commitment_status == "verified"
        && session.finalized
        && session.has_commitment
        && matches!(session.commitment.version.as_str(), "3" | "4")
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
    let (subject, namespace) = if id == "egress-controls" {
        ("guest-configuration", "not_applicable")
    } else {
        ("guest-kernel-memory-management", "guest_physical")
    };
    if source.phase != "observed"
        || source.subject_id != subject
        || source.address_namespace != namespace
        || sample.units != "count"
        || sample.scope != "guest-view"
        || sample.atomicity != "interval"
        || sample.start_time < source.window_start_ns.max(rep.window_start_ns)
        || sample.end_time >= source.window_end_ns.min(rep.window_end_ns)
        || sample.start_time > sample.end_time
    {
        return Err("sample-scope-unverified");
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

type Sample<'a> = Result<(&'a CoverageSource, &'a BaselineSample), &'static str>;

fn with_sample(row: &mut AssessmentRow, sample: (&CoverageSource, &BaselineSample)) {
    let (source, sample) = sample;
    row.profile = Some(source.profile_id.clone());
    row.time_ns = Some((sample.start_time, sample.end_time));
}

fn swap_inventory(input: Sample<'_>) -> AssessmentRow {
    let mut r = AssessmentRow::new(
        "swap-inventory",
        "guest-view.sampled-reads",
        "egress-controls/context-resample-count",
        "Inspect subsequent swap inventory points if continuity matters.",
    );
    let pair = match input {
        Ok(pair) => pair,
        Err(why) => return r.unknown(why),
    };
    with_sample(&mut r, pair);
    let empty = count(pair.1, "swap-empty-ticks").filter(|n| *n > 0);
    let listed = count(pair.1, "swap-facts").filter(|n| *n > 0);
    if let Some(n) = empty {
        r.add("empty-inventory-reads", n);
        r.observed("empty-at-recorded-reads-only");
    }
    if let Some(n) = listed {
        r.add("retained-swap-entry-facts", n);
        r.observed("inventory-evidence-retained");
    }
    r
}

fn swap_delta(input: Sample<'_>) -> AssessmentRow {
    let mut r = AssessmentRow::new(
        "swap-counter-delta",
        "guest-view.eligible-vmstat-counter-pairs",
        "egress-controls/context-resample-count",
        "Check /proc/vmstat readability; these pairs do not cover unsampled or reset intervals.",
    );
    let pair = match input {
        Ok(pair) => pair,
        Err(why) => return r.unknown(why),
    };
    with_sample(&mut r, pair);
    let b = pair.1;
    if b.quality[AGGREGATE].loss != Some(0) || pair.0.quality[AGGREGATE].loss != Some(0) {
        return r.unknown("counter-pair-aggregate-loss-unknown-or-nonzero");
    }
    let reads = count(b, "swap-counter-reads");
    let pairs = count(b, "swap-counter-pairs");
    for key in [
        "swap-counter-reads",
        "swap-counter-pairs",
        "swap-counter-reset-pairs",
        "swap-counter-censored-pairs",
    ] {
        if let Some(n) = count(b, key) {
            r.add(key, n);
        }
    }
    let (Some(n), Some(reads), Some(page_in), Some(page_out)) = (
        pairs,
        reads,
        count(b, "swap-pages-in"),
        count(b, "swap-pages-out"),
    ) else {
        return r.unknown("no-comparable-counter-pairs");
    };
    if n == 0 || n >= reads || b.start_time == b.end_time {
        return r.unknown("no-comparable-counter-pairs");
    }
    r.add("swap-pages-in", page_in);
    r.add("swap-pages-out", page_out);
    r.observed("delta-over-eligible-pairs-only");
    if page_in == 0 && page_out == 0 {
        r.outcome = "measured-zero";
    }
    r
}

fn control(
    input: Sample<'_>,
    question: &'static str,
    missing: &str,
    records: &str,
    next: &'static str,
) -> AssessmentRow {
    let mut r = AssessmentRow::new(
        question,
        "guest-view.sampled-reads",
        "egress-controls/context-resample-count",
        next,
    );
    let pair = match input {
        Ok(pair) => pair,
        Err(why) => return r.unknown(why),
    };
    with_sample(&mut r, pair);
    if let Some(n) = count(pair.1, missing).filter(|n| *n > 0) {
        r.add("missing-ticks", n);
        r.reason = "scheduled-reads-unusable";
    }
    if let Some(n) = count(pair.1, records).filter(|n| *n > 0) {
        // The summary counter does not distinguish every retained
        // unsupported mode from a readable strict/permissive point.
        r.add("retained-control-facts", n);
        r.reason = "control-state-needs-point-review";
    }
    r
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

/// Guest-reported storage layers: which mounts and swap areas reach a
/// device as plain text, and which mounts are on no disk. Never a
/// verdict on the strength of a cipher or on who holds its key.
fn block_io(rep: &Report, input: Sample<'_>) -> AssessmentRow {
    let mut r = AssessmentRow::new(
        "block-io-protection",
        "guest-view.mounts-and-swap-at-open",
        "egress-controls/block-stack-count",
        "Blocks without dm-crypt, or with a null cipher, are readable by the host. dm-crypt alone does not detect changed blocks.",
    );
    let pair = match input {
        Ok(pair) => pair,
        Err(why) => return r.unknown(why),
    };
    with_sample(&mut r, pair);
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
    let facts = rep.exposure_facts.iter();
    let kinds = facts
        .filter(|f| f.source_id == "egress-controls" && f.caller_class == BLOCK_SCANNER)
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

fn mapping(input: Sample<'_>, mmio: bool) -> AssessmentRow {
    let (question, keys) = if mmio {
        (
            "mmio-extents",
            [
                "mmio-entries",
                "mmio-extents-measured",
                "mmio-extents-redacted",
                "mmio-extents-unqualified",
            ],
        )
    } else {
        (
            "dax-extents",
            [
                "dax-entries",
                "dax-extents-measured",
                "dax-extents-redacted",
                "dax-extents-unqualified",
            ],
        )
    };
    let mut r = AssessmentRow::new(
        question,
        "guest-view.single-inventory-sweep",
        "mapping-inventory-scan/mapping-sweep-count",
        "Review guest inventory readability; labels and extents cannot show device or host access.",
    );
    let pair = match input {
        Ok(pair) => pair,
        Err(why) => return r.unknown(why),
    };
    with_sample(&mut r, pair);
    let [
        Some(labels),
        Some(measured),
        Some(redacted),
        Some(unqualified),
    ] = keys.map(|k| count(pair.1, k))
    else {
        if pair.0.reason == "access-denied" {
            r.next_check = "Needs root outside a container: the kernel hides the addresses from everybody else. Record again as root of the machine.";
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
    if labels == 0 && mmio && whole {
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

fn pool(rep: &Report, session: &Session) -> AssessmentRow {
    let mut r = AssessmentRow::new(
        "pool-occupancy",
        "default-pool.latest-retained-gauge",
        "metrics/pool_used_bytes",
        "Check the latest valid pool sample and compare it separately from copy activity.",
    );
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
    if let Some(used) = gauge("pool_used_bytes") {
        r.add("in-use-bytes", used.value);
        if let Some(total) = gauge("pool_capacity_bytes") {
            r.add("pool-total-bytes", total.value);
        }
        r.observed("gauge-not-continuous-state-or-copy-activity");
        // The native metric has no exact timestamp. Never substitute
        // either the capture end or the last unrelated sampler tick.
        if session.cap_pool_stats.has_profile_id {
            r.profile = Some(session.cap_pool_stats.profile_id.clone());
        }
    }
    r
}

fn buffer_handoff(rep: &Report, session: &Session) -> AssessmentRow {
    let mut row = AssessmentRow::new(
        "dma-buf-handoff",
        "guest-wide.retained-dma-buf-pairs",
        "heap-dmabuf-objects/buffer-transition",
        "Check final release against the completion interval. Resource lifetime alone cannot establish physical state or workload ownership.",
    );
    if !sealed(rep, session)
        || session.commitment.version != crate::model::integrity::WORKLOAD_COMMITMENT_VERSION
        || !session.has_exposure
        || !rep.has_exposure
        || rep.exposure != session.exposure
    {
        return row.unknown("capture-or-metadata-unverified");
    }
    let Some(window) = &session.workload_boundary else {
        return row.unknown("workload-boundary-not-proved");
    };
    let src = match source(rep, BF_SOURCE) {
        Ok(src) => src,
        Err(why) => return row.unknown(why),
    };
    row.profile = Some(src.profile_id.clone());
    // Native buffer detail has a loss flag but no numeric total. A degraded
    // detail or close could hide a competing endpoint for this generation.
    use crate::model::exposure::{DETAIL, TERMINAL};
    if src.status != "available"
        || src.quality[DETAIL].status != "complete_for_scope"
        || src.quality[DETAIL].loss.is_some_and(|n| n != 0)
        || src.quality[TERMINAL].status != "complete_for_scope"
        || src.quality[TERMINAL].loss != Some(0)
    {
        return row.unknown("buffer-detail-or-settlement-incomplete");
    }
    let result = match super::buffer_residency::handoff(rep, window) {
        Ok(result) => result,
        Err(why) => return row.unknown(why),
    };
    row.time_ns = Some((
        src.window_start_ns.max(window.readiness_ns),
        src.window_end_ns.min(window.active_end_ns),
    ));
    row.add("pairs-spanning-completion", result.pairs);
    row.add("longest-release-delay-lower-ns", result.longest_lower_ns);
    row.add("longest-release-delay-upper-ns", result.longest_upper_ns);
    row.observed("retained-export-and-final-release-span-completion");
    row
}

pub(crate) const SHARED_WITH_HOST: &str = "shared-with-host";
const PAGE_BYTES: u128 = 4096;

fn shared_with_host(rep: &Report, session: &Session) -> AssessmentRow {
    let total = shared_total(rep, session);
    let next = match &total {
        Ok(total) if total.image_pages.is_some() => NOT_COUNTED_ELSEWHERE,
        Ok(_) => NOT_COUNTED,
        Err(why) => next_step(why, session),
    };
    let mut r = AssessmentRow::new(
        SHARED_WITH_HOST,
        "guest-page-tables.end-of-recording",
        "direct-map-census/close",
        next,
    );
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
        ("kernel-image-bytes", total.image_pages),
        ("other-bytes", split.map(|split| split.other).ok()),
    ]);
    r.observations = parts
        .into_iter()
        .filter_map(|(key, pages)| Some((key, u128::from(pages?) * PAGE_BYTES)))
        .collect();
    r.no_split = total.split.err();
    r.time_ns = Some(total.sample);
    r.profile = Some(total.profile_id);
    r.observed(if total.image_pages.is_some() {
        "mapped-pages-without-encryption-mark-and-kernel-image-section"
    } else {
        "mapped-pages-without-encryption-mark"
    });
    r
}

/// Select scoped observations from the existing report; no prior run or
/// attestation is required, and policy results are not read here.
pub(crate) fn project(rep: &Report, session: &Session) -> Vec<AssessmentRow> {
    let egress = sample(rep, session, "egress-controls", "context-resample-count");
    let inventory = sample(
        rep,
        session,
        "mapping-inventory-scan",
        "mapping-sweep-count",
    );
    let mut rows = vec![
        shared_with_host(rep, session),
        swap_inventory(egress),
        swap_delta(egress),
        control(egress, "dump-control", "missing-dump-ticks", "dump-facts",
            "Check the dump setting's guest readability; missing ticks do not mean disabled."),
        control(egress, "hibernation-control", "missing-hibernation-ticks", "hibernation-facts",
            "Check the hibernation setting's guest readability; missing ticks do not mean disabled."),
        mapping(inventory, true),
        mapping(inventory, false),
        pool(rep, session),
        block_io(rep, sample(rep, session, "egress-controls", block_facts::SAMPLE_ID)),
        AssessmentRow::new("network-io-protection", "outside-kernel-visible-evidence", "none",
            "Check that each application encrypts its own connections, for example with TLS.")
            .unknown("transport-protection-unknown"),
        AssessmentRow::new("host-access", "outside-guest-visible-evidence", "none",
            "No guest-only follow-up can observe a host action that leaves no guest-visible evidence.")
            .unknown("not-observable-from-this-guest-history"),
    ];
    if session.workload_boundary.is_some()
        && session
            .exposure
            .sources
            .iter()
            .any(|s| s.source_id == BF_SOURCE)
    {
        rows.push(buffer_handoff(rep, session));
    }
    if session
        .exposure
        .sources
        .iter()
        .any(|s| s.source_id == sharing::SOURCE)
    {
        rows.extend(sharing::rows(rep, session));
    }
    rows
}

/// Show positive directional work separately from sampled occupancy and
/// optional path exercise. Even an otherwise comparable quiet capture
/// cannot prove this path was exercised or that no data moved elsewhere.
pub(crate) fn project_copy(
    rep: &Report,
    session: &Session,
    readout: Option<&CopyReadout>,
) -> [AssessmentRow; 2] {
    ["cpu-copy-original-to-bounce", "cpu-copy-bounce-to-original"].map(|question| {
        let mut r = AssessmentRow::new(
            question, "guest-wide.retained-copy-records", "events.ndjson/copy",
            "Check the native copy hook and a path-specific witness; global work is not workload attribution.",
        );
        let Some(copy) = readout.filter(|_| matched(rep, session)) else {
            return r.unknown("copy-source-unavailable");
        };
        r.profile = copy.source.as_ref().map(|s| s.profile.clone());
        r.time_ns = copy.capture.bounds_ns;
        let Some(retained) = copy.capture.retained else {
            return r.unknown(copy.capture.refusal.map_or("copy-source-unavailable", CopyRefusal::code));
        };
        let (records, bytes) = if question == "cpu-copy-original-to-bounce" {
            (retained.original_to_bounce_records, retained.original_to_bounce_bytes)
        } else {
            (retained.bounce_to_original_records, retained.bounce_to_original_bytes)
        };
        if records == 0 {
            return r.unknown(copy.capture.refusal.map_or("direction-unexercised", CopyRefusal::code));
        }
        r.add("retained-records", records);
        r.observations.push(("retained-copy-bytes", bytes));
        if copy.positive_capture_bound && sealed(rep, session) {
            r.outcome = "retained-lower-bound";
            r.reason = "qualified-records-count-repeated-work-not-unique-data";
        } else {
            r.outcome = "observed";
            r.reason = "retained-records-descriptive-only";
        }
        r
    })
}

#[cfg(test)]
#[path = "first_run_tests.rs"]
mod tests;
