// SPDX-License-Identifier: GPL-3.0-or-later
//! The one-screen answer of `memveil shared`, from a finished capture.
//! It says nothing that the capture does not hold.
use crate::analysis::changes::since_start;
use crate::analysis::first_run::{
    BY_HOST, BY_NETWORK, BY_PROGRAM, BlockDevice, CHANGED, CHANNELS, CIPHER_NOT_READ,
    CRYPT_AT_START, DEVICES_NOT_COMPARED, DEVICES_STARTED_AGAIN, HIDDEN_BUFFERS, HIDDEN_RINGS,
    IN_THE_LIST, NEEDS_ROOT, NETWORK_BYTES, NETWORK_DEVICES, NULL_AT_START, NULL_CIPHER,
    OPEN_AT_START, PLAIN_AT_START, READ_AT_START, READ_PAGES, RECEIVED_BYTES, RING_BYTES, Row,
    SENT_BYTES, SHARED_WITH_HOST, START_UNREAD, SWAP_LISTED, ServedMount, TABLE_LOADS,
    WRITTEN_PAGES, project,
};
use crate::analysis::shared_total::{
    Encryption, Machine, OTHER_KINDS, both_counts, counts_shared, device_classes, encryption,
    hypervisor_states_isolation, isolated_on_hyperv, list_and_tables, machine, on_hyperv,
    one_answer, shared_total,
};
use crate::analysis::sharing::{
    self, Balance, DOUBTFUL, DOUBTFUL_UNSEEN, Driver, FAILED, FAILED_CALL, FAILED_UNSEEN,
    NOT_SEEN_SHARED, SharerGroup,
};
use crate::capture::opened::ClassChannels;
use crate::model::common::recorded_line;
use crate::model::exposure::CAP_OBJECT_LIFETIMES;
use crate::model::fingerprint::{HYPERVISORS, NOT_ARMED, NOT_SET};
use crate::model::report::Report;
use crate::model::session::{
    HOOK_NAMES, HYPERVISOR_ISOLATION, NONE_USED, NOT_USED, Session, not_counted, used_names,
};
use crate::model::sharing::{NAMED, ReturnedBefore, SharedRange, Sharing, UNKNOWN, says_why};
use crate::platform::hooks::LIFETIMES_REFUSED;
use crate::render::changes::{NOTE, SHARERS_ID, folded};
use crate::render::json::{json_head, json_key};
use crate::render::words::{
    channel_count, channels_text, kind_code, kind_text, no_kinds_text, no_split_text, size_rounded,
    size_text, total_text,
};
use crate::render::{escape_json, escape_text};
use std::fmt::Write as _;

pub(crate) const PAGE_BYTES: u64 = 4096;
/// Most disks or callers named in the text; JSON has all.
const NAMED_IN_TEXT: usize = 6;
const LIMITS: [&str; 2] = [
    "This shows what the host CAN read. It cannot show what the host DID read.",
    "It trusts the guest kernel. It is not attestation and not a verdict.",
];

const NO_HYPERVISOR: &str = "no hypervisor is reported";
const ENCRYPTION_ACTIVE: &str = "memory encryption is active, type not known";

/// One line of the screen, with exact numbers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Fact {
    pub id: &'static str,
    pub status: Status,
    pub reason: String,
    pub values: Vec<(&'static str, String)>,
}

impl Fact {
    fn new(id: &'static str, status: Status, reason: &str) -> Self {
        Self {
            id,
            status,
            reason: reason.to_string(),
            values: Vec::new(),
        }
    }

    pub(crate) fn known(id: &'static str, reason: &str) -> Self {
        Self::new(id, Status::Known, reason)
    }

    pub(crate) fn not_measured(id: &'static str, reason: &str) -> Self {
        Self::new(id, Status::NotMeasured, reason)
    }

    pub(crate) fn unknown(id: &'static str, reason: &str, why: &str) -> Self {
        Self::new(id, Status::Unknown, reason).with("why", why)
    }

    pub(crate) fn with(mut self, key: &'static str, value: impl ToString) -> Self {
        #[cfg(test)]
        assert!(
            include_str!("../../schemas/shared-v0.7.schema.json")
                .contains(&format!("            {}: {{", json_key(key))),
            "{key} is not in the schema"
        );
        self.values.push((key, value.to_string()));
        self
    }

    /// One of [`CAN_BE_NULL`]; not known is an empty text here.
    fn with_known(self, key: &'static str, value: Option<impl ToString>) -> Self {
        self.with(key, value.map(|n| n.to_string()).unwrap_or_default())
    }

    /// A size under two names, exact.
    fn sized(self, pages: &'static str, bytes: &'static str, n: u128) -> Self {
        self.with(pages, n).with(bytes, n * u128::from(PAGE_BYTES))
    }

    /// The same for a change; less has a minus sign.
    fn change(self, pages: i128) -> Self {
        self.with(CHANGE_PAGES, pages)
            .with("change-bytes", pages * i128::from(PAGE_BYTES))
    }

    fn pages(self, pages: u64) -> Self {
        self.with("pages", pages)
            .with("bytes", u128::from(pages) * u128::from(PAGE_BYTES))
    }

    /// Some calls failed and changed nobody knows what: the number counts only
    /// what is certain.
    fn lower_bound(self, applies: bool) -> Self {
        if applies {
            self.with("lower-bound", true)
        } else {
            self
        }
    }

    pub(crate) fn is_lower_bound(&self) -> bool {
        self.get("lower-bound").is_some()
    }

    /// The size in words; a lower bound says so and is rounded down.
    fn size(&self) -> String {
        match self.number("bytes") {
            Some(n) if self.is_lower_bound() => {
                format!("at least {}", size_rounded(n, |n, unit| n / unit))
            }
            bytes => size(bytes),
        }
    }

    pub(crate) fn get(&self, key: &str) -> Option<&str> {
        let found = self.values.iter().find(|(k, _)| *k == key);
        found.map(|(_, value)| value.as_str())
    }

    pub(crate) fn number(&self, key: &str) -> Option<u128> {
        self.get(key)?.parse().ok()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Known,
    /// Asked for, but the capture cannot say.
    Unknown,
    /// Nobody asked.
    NotMeasured,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Screen {
    /// Which recording it is.
    pub recorded_at: String,
    pub recorded_by: String,
    pub session_id: String,
    pub window: (u64, u64),
    /// Read from an earlier recording: the text begins with when that was.
    pub past: bool,
    pub lines: Vec<Fact>,
    /// The change since the start of the recording as text; its fact is in
    /// `lines` too.
    pub since_start: Option<String>,
    /// The facts are the same for all; lines, notes and limits are not.
    pub machine: Machine,
    /// The comparison with an earlier recording as text; its facts are in
    /// `lines` too.
    pub since: Option<String>,
    /// What the limits of the caller say. JSON only: people read it on stderr.
    pub checks: Vec<Check>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Ok,
    /// Nobody can tell.
    NotJudged,
    Over,
}

impl Verdict {
    pub(crate) fn words(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::NotJudged => "not judged",
            Self::Over => "over",
        }
    }
}

/// One limit, or another reason why a limit or `--strict` cannot pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Check {
    pub option: &'static str,
    /// The value of the option as it was typed.
    pub typed: String,
    /// The driver, or the fact that is unknown.
    pub name: Option<String>,
    pub allowed: Option<u64>,
    /// What is certain and what is possible, in bytes; less than before has a
    /// minus sign.
    pub found: Option<i128>,
    pub possible: Option<i128>,
    pub verdict: Verdict,
    /// What an answer relies on, or why there is none.
    pub why: Option<String>,
    pub text: String,
}

impl Check {
    fn json(&self) -> String {
        let text = |value: Option<String>| value.map_or("null".to_string(), |v| escape_json(&v));
        format!(
            "{{\"option\":{},\"name\":{},\"allowed_bytes\":{},\"found_bytes\":{},\"possible_bytes\":{},\"verdict\":{},\"why\":{}}}",
            escape_json(self.option),
            text(self.name.clone()),
            text(self.allowed.map(|n| n.to_string())),
            text(self.found.map(|n| n.to_string())),
            text(self.possible.map(|n| n.to_string())),
            escape_json(&self.verdict.words().replace(' ', "-")),
            text(self.why.clone()),
        )
    }
}

/// Project the capture; reads nothing else.
pub(crate) fn screen(rep: &Report, session: &Session) -> Screen {
    let rows = project(rep, session);
    let row = |question: &str| rows.iter().find(|row| row.question == question);
    let mut lines = vec![guest(session)];
    let start = at_start(rep, session);
    let (start, since_start) = start.map_or((None, None), |(fact, text)| (Some(fact), text));
    if let Some(row) = row(SHARED_WITH_HOST) {
        lines.push(total(row, session));
        lines.extend(list_check(rep, session));
        lines.extend(start);
        lines.extend(places(row));
        lines.extend(device_channels(rep, session));
    }
    if let Some(row) = row("pool-occupancy") {
        lines.push(counted(
            "bounce-pool-in-use",
            row,
            session,
            &[
                ("in-use-bytes", "in-use-bytes"),
                ("pool-total-bytes", "pool-bytes"),
                ("most-used-bytes", "most-used-bytes"),
                ("most-used-since-start-bytes", "most-used-since-start-bytes"),
            ],
        ));
        lines.extend(refused_requests(row, session));
        lines.extend(pool_size(row, session));
    }
    lines.extend(calls(rep, session));
    lines.extend(hook_names(session));
    lines.extend(crash_dump(session));
    lines.extend(console(session));
    lines.extend(host_devices(session));
    if let Some(row) = row("block-io-protection") {
        lines.extend(disks(row, session));
    }
    if let Some(row) = row("swap") {
        lines.push(swap(row, session));
    }
    if let Some(row) = row("network-io-protection") {
        lines.push(network(row));
    }
    if let Some(row) = row("mmio-extents") {
        lines.push(counted(
            "device-memory",
            row,
            session,
            &[("labels", "ranges")],
        ));
    }
    settle(&mut lines, machine(session));
    Screen {
        recorded_at: session.recorded_at.clone(),
        recorded_by: session.recorded_by(),
        session_id: session.session_id.clone(),
        window: (session.window_start_ns, session.window_end_ns),
        past: false,
        lines,
        since_start,
        machine: machine(session),
        since: None,
        checks: Vec::new(),
    }
}

/// Without memory encryption the questions about sharing have one answer, and
/// it needs no number. Without a hypervisor nobody can tell: a VM can hide it.
fn settle(lines: &mut [Fact], machine: Machine) {
    let Some(answer) = one_answer(machine) else {
        return;
    };
    let open = ["no-memory-encryption", "encryption-not-known"];
    // Nothing is returned or marked where all of it is readable.
    let about_calls = ["failed-returns", "page-table-check"];
    for fact in lines {
        if fact.status == Status::Unknown && open.contains(&&*fact.reason) {
            if about_calls.contains(&fact.id) {
                *fact = Fact::not_measured(fact.id, &fact.reason);
                continue;
            }
            *fact = match answer.strip_prefix("unknown: ") {
                Some(why) => Fact::unknown(fact.id, "no-host-reported", why),
                None => Fact::known(fact.id, "no-memory-encryption").with("answer", answer),
            };
        }
    }
}

/// Facts that a screen can have any number of; in JSON they are always lists.
const REPEATED: [&str; 9] = [
    "disk",
    "not-disk",
    "not-named",
    "other-kind",
    "called-from",
    BY_DRIVER,
    "gave-back",
    "change",
    DEVICE_CHANNELS,
];
/// Values that are yes or no.
const YES_OR_NO: [&str; 8] = [
    "lower-bound",
    "module-loaded-at-end",
    CHANGED,
    READ_AT_START,
    START_UNREAD,
    "tested",
    "exact",
    "built-in",
];

/// Values that are lists of words in JSON; blanks part them here.
const LISTS: [&str; 4] = ["names", "types", HOOKS_USED, HOOKS_NOT_USED];
const HOOKS_USED: &str = "used";
const HOOKS_NOT_USED: &str = "not-used";

/// Values that are null in JSON when they are not known.
const CAN_BE_NULL: [&str; 5] = ["vmpl", IN_BOTH, ONLY_LIST, ONLY_TABLES, TABLE_LOADS];

/// Whether a line that was asked for is unknown.
pub(crate) fn has_unknown(screen: &Screen) -> bool {
    screen.lines.iter().any(|f| f.status == Status::Unknown)
}

fn evidence<'a>(session: &'a Session, source: &str) -> Option<&'a str> {
    let found = session.evidence.iter().find(|item| item.source == source);
    found.map(|item| item.interpretation.as_str())
}

/// Whether a recording as root would give a total that this one does not, or
/// show that there is no memory encryption.
pub(crate) fn root_helps(session: &Session) -> bool {
    if isolated_on_hyperv(session) {
        return true;
    }
    let guest = match session.env_detection.as_str() {
        "kernel_reported" if session.env_mode == "none" => {
            encryption(session) == Some(Encryption::NotKnown)
        }
        "kernel_reported" => session.env_mode != "unknown",
        "unverified" => {
            !hypervisor_states_isolation(session) && encryption(session) != Some(Encryption::On)
        }
        _ => false,
    };
    guest && !on_hyperv(session)
}

fn guest(session: &Session) -> Fact {
    let hyperv = on_hyperv(session);
    let platform = match session.env_mode.as_str() {
        "sev-snp" => "AMD SEV-SNP",
        "sev" => "AMD SEV",
        "sev-es" => "AMD SEV-ES",
        "tdx" => "Intel TDX",
        "none" if machine(session) == Machine::NoHypervisor => NO_HYPERVISOR,
        "none" => match encryption(session) {
            Some(Encryption::On) => ENCRYPTION_ACTIVE,
            Some(Encryption::NotKnown) => "no sign of memory encryption, not proven on this CPU",
            Some(Encryption::CpuNotRecorded) => {
                "no sign of memory encryption, the CPU was not recorded"
            }
            _ => "ordinary guest, no memory encryption",
        },
        _ => "guest type not identified",
    };
    let platform = if hyperv {
        format!("{platform} on Hyper-V")
    } else {
        platform.to_string()
    };
    let fact = match session.env_detection.as_str() {
        "kernel_reported" if session.env_mode != "unknown" => {
            let fact = Fact::known("guest", "reported-by-the-guest-kernel");
            let fact = fact.with("type", &session.env_mode);
            let fact = fact.with("platform", platform);
            // Nobody had one of the others.
            let tested = session.env_mode == "sev-snp" && !hyperv;
            match counts_shared(session) && !tested {
                true => fact.with("tested", false),
                false => fact,
            }
        }
        "conflicting" => Fact::unknown("guest", "guest-type-conflicting", guest_words(session)),
        _ if isolated_on_hyperv(session) => isolated(session),
        _ if encryption(session) == Some(Encryption::On) => {
            Fact::unknown("guest", "guest-type-not-identified", ENCRYPTION_ACTIVE)
        }
        _ => Fact::unknown("guest", "guest-type-not-identified", guest_words(session)),
    };
    let facts = session.exposure.guest_facts.as_ref();
    let fact = fact.with_known("vmpl", facts.and_then(|facts| facts.vmpl));
    let fact = match evidence(session, HYPERVISOR_ISOLATION) {
        Some(stated) => fact.with("hypervisor-states", stated),
        None => fact,
    };
    match evidence(session, "kernel.release") {
        Some(release) if !release.starts_with("unavailable") => fact.with("kernel", release),
        _ => fact,
    }
}

const STATED: &str = "stated-by-the-hypervisor";

/// A guest whose kernel names no type, but its hypervisor does.
fn isolated(session: &Session) -> Fact {
    let stated = evidence(session, HYPERVISOR_ISOLATION).unwrap_or_default();
    let kind = stated.split(' ').next().unwrap_or_default();
    let platform = match kind {
        // Kept from the host by the hypervisor alone.
        "vbs" => "Hyper-V with VBS isolation, memory is not encrypted",
        "sev-snp" => "AMD SEV-SNP on Hyper-V",
        "tdx" => "Intel TDX on Hyper-V",
        _ => "Hyper-V with isolation",
    };
    let fact = Fact::known("guest", STATED)
        .with("type", kind)
        .with("platform", platform);
    match kind {
        "vbs" => fact,
        _ => fact.with("tested", false),
    }
}

fn guest_words(session: &Session) -> &'static str {
    if on_hyperv(session) || hypervisor_states_isolation(session) {
        return "on Hyper-V, and nothing that can be relied on says how it isolates this guest";
    }
    match session.env_detection.as_str() {
        "conflicting" => "the kernel reports more than one guest type",
        "unverified" if encryption(session) != Some(Encryption::On) => {
            "the guest type was not identified"
        }
        _ => "not supported here yet",
    }
}

/// A row that says nothing, with its reason in words.
fn withheld(id: &'static str, row: &Row, session: &Session) -> Fact {
    Fact::unknown(id, row.reason, &words(row.reason, session)).with("note", row.next_check)
}

fn answered(row: &Row) -> bool {
    row.outcome != "unknown"
}

fn observation(row: &Row, key: &str) -> Option<u128> {
    let found = row.observations.iter().find(|(k, _)| *k == key);
    found.map(|(_, n)| *n)
}

/// A row whose numbers go to the screen under other names.
fn counted(
    id: &'static str,
    row: &Row,
    session: &Session,
    keys: &[(&'static str, &'static str)],
) -> Fact {
    if !answered(row) {
        // The advice of these rows is for readers of the capture.
        return Fact::unknown(id, row.reason, &words(row.reason, session));
    }
    let mut fact = Fact::known(id, row.reason);
    for (from, to) in keys {
        if let Some(n) = observation(row, from) {
            fact = fact.with(to, n);
        }
    }
    fact
}

fn total(row: &Row, session: &Session) -> Fact {
    const ID: &str = "shared-at-end";
    if !answered(row) {
        return withheld(ID, row, session);
    }
    let mut fact = Fact::known(ID, row.reason);
    for (bytes, pages) in [
        ("shared-bytes", "shared-pages"),
        ("mapped-bytes", "mapped-pages"),
    ] {
        if let Some(n) = observation(row, bytes) {
            fact = fact.with(bytes, n).with(pages, n / u128::from(PAGE_BYTES));
        }
    }
    fact.with("note", row.next_check)
}

const LIST_CHECK: &str = "list-and-page-tables";
const IN_BOTH: &str = "both-pages";
const ONLY_LIST: &str = "only-list-pages";
const ONLY_TABLES: &str = "only-tables-pages";

/// Pages in the list of the kernel and in its page tables, on Hyper-V. The
/// numbers are there also when they differ and there is no total.
fn list_check(rep: &Report, session: &Session) -> Option<Fact> {
    if !isolated_on_hyperv(session) {
        return None;
    }
    let found = list_and_tables(rep, session);
    let fact = match found {
        Ok(_) => Fact::known(LIST_CHECK, "compared-page-by-page"),
        Err(why) => Fact::not_measured(LIST_CHECK, why),
    };
    let found = found.ok();
    let fact = fact
        .with_known(IN_BOTH, found.map(|pages| pages.both))
        .with_known(ONLY_LIST, found.map(|pages| pages.only_list))
        .with_known(ONLY_TABLES, found.map(|pages| pages.only_tables));
    Some(fact)
}

/// The total when the recording started, and in words what changed since. None
/// without a total at the end.
fn at_start(rep: &Report, session: &Session) -> Option<(Fact, Option<String>)> {
    const ID: &str = "shared-at-start";
    let end = shared_total(rep, session).ok()?;
    let since = match since_start(session, &end) {
        Ok(since) => since,
        Err(why) => return Some((Fact::unknown(ID, why, &words(why, session)), None)),
    };
    let start = &since.start;
    let how = if since.without_image {
        "compared-without-the-kernel-image"
    } else {
        "counted-as-at-the-end"
    };
    let mut fact = Fact::known(ID, how)
        .sized("shared-pages", "shared-bytes", start.shared_pages.into())
        .change(since.change_pages);
    let split = start.split.as_ref().ok();
    for (key, pages) in [
        ("bounce-pool-bytes", split.map(|s| s.pool)),
        ("dma-pools-bytes", split.and_then(|s| s.dma_pools)),
        ("vmbus-network-bytes", split.and_then(|s| s.network)),
        ("vmbus-rings-bytes", split.and_then(|s| s.rings)),
        ("kernel-image-bytes", start.image_pages),
        ("other-bytes", split.map(|s| s.other)),
    ] {
        if let Some(pages) = pages {
            fact = fact.with(key, u128::from(pages) * u128::from(PAGE_BYTES));
        }
    }
    let mut text = since.text;
    if let Some(why) = since.unread {
        fact = fact.with("places-not-compared", why);
        write!(text, "; places not compared: {}", words(why, session)).unwrap();
    }
    Some((fact, Some(text)))
}

const DEVICE_CHANNELS: &str = "device-channels";

/// The channels to the host by class of device, on Hyper-V. Where nobody knows
/// them the one entry says why: an empty list means that there are none.
fn device_channels(rep: &Report, session: &Session) -> Vec<Fact> {
    if !isolated_on_hyperv(session) {
        return Vec::new();
    }
    let not = |why| vec![Fact::not_measured(DEVICE_CHANNELS, why)];
    let total = match shared_total(rep, session) {
        Ok(total) => total,
        Err(why) => return not(why),
    };
    let Some(bus) = total.bus else {
        return not("devices-not-read");
    };
    let classes = device_classes(&total);
    if classes.is_empty() && bus.channels > 0 {
        return not("classes-not-recorded");
    }
    let data = bus.hidden_data;
    let fact = |(class, own): (&str, ClassChannels)| {
        let fact = Fact::known(DEVICE_CHANNELS, IN_THE_LIST)
            .with("class", class)
            .with(CHANNELS, own.channels)
            .with(HIDDEN_RINGS, own.hidden_rings);
        match data {
            Some(_) => fact.with(HIDDEN_BUFFERS, own.hidden_data),
            None => fact,
        }
    };
    classes.into_iter().map(fact).collect()
}

/// Whether the host can read another part of the channels of one class than of
/// another.
fn classes_differ(classes: &[&Fact]) -> bool {
    let part = |f: &Fact, key| (f.number(key).unwrap_or(0), f.number(CHANNELS).unwrap_or(0));
    [HIDDEN_RINGS, HIDDEN_BUFFERS].into_iter().any(|key| {
        classes.windows(2).any(|pair| {
            let [(a, of_a), (b, of_b)] = [part(pair[0], key), part(pair[1], key)];
            a * of_b != b * of_a
        })
    })
}

/// Where the shared memory is, or why the total is not split.
fn places(row: &Row) -> Vec<Fact> {
    if !answered(row) {
        return Vec::new();
    }
    let place = |id, key, missing: (&str, &str)| {
        let bytes = observation(row, key);
        let pages = bytes.and_then(|n| u64::try_from(n / u128::from(PAGE_BYTES)).ok());
        let how = match row.reason {
            IN_THE_LIST => IN_THE_LIST,
            _ => "counted-in-the-page-tables",
        };
        match pages {
            Some(pages) => Fact::known(id, how).pages(pages),
            None => Fact::unknown(id, missing.0, missing.1),
        }
    };
    let image = place(
        "kernel-image",
        "kernel-image-bytes",
        (
            "size-not-read",
            "its size could not be read, so it is not in the total",
        ),
    );
    // The kernel's list has it, without a name.
    let image = (!row.listed || image.status == Status::Known).then_some(image);
    if let Some(why) = row.no_split {
        let why = Fact::unknown("places", why, no_split_text(why));
        return std::iter::once(why).chain(image).collect();
    }
    let missing = ("not-counted", "it was not counted");
    let pools = (
        "pools-not-read",
        "they could not be read and are part of other",
    );
    let mut lines = vec![
        place("bounce-pool", "bounce-pool-bytes", missing),
        place("dma-pools", "dma-pool-bytes", pools),
    ];
    lines.extend(image);
    if row.listed {
        let devices = (
            "devices-not-read",
            "it could not be read and is part of other",
        );
        lines.push(place("vmbus-network", NETWORK_BYTES, devices));
        let mut rings = place("vmbus-rings", RING_BYTES, devices);
        for key in [CHANNELS, HIDDEN_RINGS, HIDDEN_BUFFERS] {
            if let Some(n) = observation(row, key) {
                rings = rings.with(key, n);
            }
        }
        lines.push(rings);
    }
    lines.push(place("other", "other-bytes", missing));
    let kinds = OTHER_KINDS.into_iter().filter_map(|key| {
        let pages = observation(row, key)? / u128::from(PAGE_BYTES);
        let fact = Fact::known("other-kind", "marked-by-the-kernel").with("kind", kind_code(key));
        Some(fact.pages(u64::try_from(pages).ok()?))
    });
    lines.extend(kinds);
    if let Some(why) = row.no_kinds
        && observation(row, "other-bytes") != Some(0)
    {
        lines.push(Fact::unknown("other-kind", why, no_kinds_text(why)));
    }
    lines
}

/// Requests for a buffer that the kernel refused, where they were counted or
/// where this kernel did not let them be.
fn refused_requests(row: &Row, session: &Session) -> Option<Fact> {
    const ID: &str = "bounce-pool-refused";
    if let Some(refused) = observation(row, "refused-requests") {
        return Some(Fact::known(ID, "counted-while-recording").with("requests", refused));
    }
    let start = not_counted(CAP_OBJECT_LIFETIMES, LIFETIMES_REFUSED.name, "");
    let mut gaps = session.evidence.iter();
    let why = gaps.find_map(|gap| gap.interpretation.strip_prefix(&start))?;
    Some(Fact::unknown(ID, "not-counted-on-this-kernel", why))
}

/// What the kernel takes as one slot of the bounce pool.
const SLOT_BYTES: u128 = 2048;
/// The kernel takes an option of its own default size as none, and a guest with
/// memory encryption then makes its pool 6% of the memory again.
const DEFAULT_POOL: u128 = 64 << 20;
/// The smallest pool that an option can ask for, and never too big.
const SMALL_POOL: u128 = 2 * DEFAULT_POOL;
const DAY_NS: u64 = 86_400_000_000_000;

/// Advice about the size of the bounce pool, only when its use speaks clearly.
fn pool_size(row: &Row, session: &Session) -> Option<Fact> {
    let size = observation(row, "pool-total-bytes")?;
    let ever = observation(row, "most-used-since-start-bytes");
    let most = ever.max(observation(row, "most-used-bytes"))?;
    // The clock of a recording starts with the machine.
    let days = session.window_end_ns / DAY_NS;
    let (reason, better) = if most * 5 > size * 4 {
        // The kernel takes powers of two.
        let double = (size * 2).checked_next_power_of_two()?;
        ("nearly-full", double.max(SMALL_POOL))
    } else if ever.is_some_and(|ever| ever * 4 < size) && size > SMALL_POOL && days > 0 {
        let enough = (most * 4).max(SMALL_POOL).checked_next_power_of_two()?;
        (
            "mostly-unused",
            Some(enough).filter(|enough| *enough < size)?,
        )
    } else {
        return None;
    };
    let facts = session.exposure.guest_facts.as_ref();
    let options = facts.map_or(&[][..], |facts| &facts.options);
    let mut set = options.iter().filter(|(name, _)| name == "swiotlb");
    let fact = Fact::known("bounce-pool-size", reason)
        .with("new-pool-bytes", better)
        .with("days-since-start", days);
    Some(match set.next().map_or(UNKNOWN, |(_, value)| value) {
        // Without the option of now, a new one could drop a word of it.
        UNKNOWN => fact,
        now => fact.with("option", pool_option(better / SLOT_BYTES, now)),
    })
}

/// The boot option for a pool of so many slots, with all else as it is now.
fn pool_option(slots: u128, now: &str) -> String {
    let is_size = |word: &str| word.bytes().all(|b| b.is_ascii_digit());
    let mut words = now.split(',').filter(|word| *word != NOT_SET).peekable();
    words.next_if(|word| is_size(word));
    words.fold(format!("swiotlb={slots}"), |option, word| {
        option + "," + word
    })
}

/// The kernel functions that a file of the user named in place of the usual ones.
fn hook_names(session: &Session) -> Option<Fact> {
    let mut all = session.evidence.iter();
    let item = all.find(|item| item.source == HOOK_NAMES)?;
    let text = &item.interpretation;
    let used = used_names(text).split(", ").filter_map(|one| {
        let (hook, name) = one.strip_suffix(" here")?.split_once(" is ")?;
        Some(format!("{hook}={name}"))
    });
    let unused = text.split_once(NOT_USED).map_or("", |(_, unused)| unused);
    let fact = Fact::known("hook-names", "from-a-file")
        .with(HOOKS_USED, used.collect::<Vec<_>>().join(" "))
        .with(HOOKS_NOT_USED, unused.replace(',', ""));
    Some(fact)
}

/// Whether a crash writes this guest's memory out.
fn crash_dump(session: &Session) -> Option<Fact> {
    const ID: &str = "crash-dump";
    let facts = session.exposure.guest_facts.as_ref()?;
    Some(match &facts.crash_dump[..] {
        "" => Fact::unknown(ID, "not-read", "the kernel's setting could not be read"),
        state => Fact::known(ID, state),
    })
}

/// Where the host gets the kernel's messages.
fn console(session: &Session) -> Option<Fact> {
    const ID: &str = "console";
    let facts = session.exposure.guest_facts.as_ref()?;
    if facts.hypervisor == HYPERVISORS[0] {
        return None;
    }
    Some(match &facts.consoles {
        None => Fact::unknown(ID, "not-read", "the list of consoles could not be read"),
        Some(names) if names.is_empty() => Fact::known(ID, "none"),
        Some(names) => Fact::known(ID, "served-by-the-host").with("names", names.join(" ")),
    })
}

/// The kinds of devices that the host gives this guest. Without a hypervisor
/// they are real ones.
fn host_devices(session: &Session) -> Option<Fact> {
    const ID: &str = "host-devices";
    let facts = session.exposure.guest_facts.as_ref()?;
    if facts.hypervisor == HYPERVISORS[0] {
        return None;
    }
    Some(match &facts.device_types[..] {
        [] => Fact::unknown(
            ID,
            "not-read",
            "the devices could not be listed, or there are none",
        ),
        types => Fact::known(ID, "given-by-the-host").with("types", types.join(" ")),
    })
}

/// What was shared while recording, what came back, and whether the page
/// tables agree.
fn calls(rep: &Report, session: &Session) -> Vec<Fact> {
    let [kept, back, late, check] = sharing::rows(rep, session);
    let recorded = sharing::section(rep, session).ok();
    let end = kept.time_ns.map(|(_, end)| end);
    let doubt = recorded.is_some_and(|s| sharing::all_doubtful(s) > 0);
    let mut out = Vec::new();

    match recorded.map(|s| sharing::by_driver(s, sharing::readings(session))) {
        Some(Ok(drivers)) => out.extend(drivers.iter().map(driver)),
        _ => out.push(withheld(BY_DRIVER, &kept, session)),
    }
    if let (true, Some(s), Some(end)) = (answered(&kept), recorded, end) {
        let open = sharing::still_shared(s).unwrap_or_default();
        let mut fact = Fact::known("still-shared", kept.reason).with("ranges", open.len());
        fact = fact
            .pages(open.iter().map(|r| sharing::kept_pages(s, r)).sum())
            .lower_bound(doubt);
        // True of every range: the one shared last.
        if let Some(since) = open.iter().map(|r| r.opened.1).max() {
            fact = fact.with("open-at-least-ns", end.saturating_sub(since));
        }
        out.push(fact);
        out.extend(callers(s).into_iter().map(|fact| fact.lower_bound(doubt)));
    } else {
        out.push(withheld("still-shared", &kept, session));
    }

    if let (true, Some(s)) = (answered(&back), recorded) {
        let mut fact = Fact::known("given-back", back.reason)
            .pages(s.returned_pages)
            .lower_bound(doubt);
        // Entry of the share to exit of the last return: never too short.
        let held = |r: &SharedRange| match (r.opened.0, r.last_return) {
            (0, Some(_)) => Some(None),
            (from, Some((_, to))) => Some(to.checked_sub(from)),
            (_, None) => None,
        };
        let held: Option<Vec<u64>> = s.ranges.iter().filter_map(held).collect();
        // A page in doubt can be shared for longer.
        let held = held.filter(|_| !doubt);
        if let Some(longest) = held.and_then(|all| all.into_iter().max()) {
            fact = fact.with("held-at-most-ns", longest);
        }
        out.push(fact.with(BACK_NO_SHARE, s.returned_unseen_pages));
        out.extend(s.returned_before.iter().map(gave_back));
    } else {
        out.push(withheld("given-back", &back, session));
    }

    let count = |key| observation(&kept, key).and_then(|n| u64::try_from(n).ok());
    let unseen = count(DOUBTFUL_UNSEEN).or(count(FAILED_UNSEEN)).unwrap_or(0);
    let doubtful = count(DOUBTFUL).or(count(DOUBTFUL_UNSEEN)).is_some();
    out.push(match count(DOUBTFUL).or(count(FAILED)) {
        None => withheld("failed-returns", &kept, session),
        Some(seen) => {
            let fact = if doubtful {
                Fact::unknown("failed-returns", FAILED_CALL, &words(FAILED_CALL, session))
            } else {
                Fact::known("failed-returns", "returns-that-failed")
            };
            fact.pages(seen + unseen).with(FAILED_NO_SHARE, unseen)
        }
    });

    out.push(late_fact(&late, session));

    let differs = [
        "pages-more-shared-than-the-calls-say",
        "pages-fewer-shared-than-the-calls-say",
    ];
    out.push(if answered(&check) {
        let mut fact = Fact::known("page-table-check", check.reason);
        for key in differs {
            if let Some(pages) = observation(&check, key) {
                fact = fact.with(key, pages);
            }
        }
        fact
    } else {
        withheld("page-table-check", &check, session)
    });
    out
}

/// What one driver shared and what came back of its memory.
fn driver((driver, of): &(Driver, Balance)) -> Fact {
    let mut fact = match driver {
        Driver::Module(module) => Fact::known(BY_DRIVER, NAMED).with("module", module),
        Driver::BuiltIn => Fact::known(BY_DRIVER, NAMED).with("built-in", true),
        Driver::Pool(function) => Fact::known(BY_DRIVER, POOL_GREW).with("function", function),
        // The pages are certain, only the name is not.
        Driver::Unknown => Fact::known(BY_DRIVER, "caller-not-known"),
    };
    fact = fact
        .sized("shared-pages", "shared-bytes", of.shared.into())
        .sized("given-back-pages", "given-back-bytes", of.given_back())
        .sized(
            "given-back-old-pages",
            "given-back-old-bytes",
            of.old.into(),
        )
        .change(of.change())
        .with("exact", of.doubt.is_none());
    match of.doubt {
        None => fact,
        Some(why) => fact.with("doubt", why),
    }
}

/// Who gave back memory that was shared before the recording. JSON only, so a
/// caller without a name is no unknown line.
fn gave_back(group: &ReturnedBefore) -> Fact {
    let who = &group.caller;
    let mut fact = Fact::known("gave-back", &who.reason).with("function", &who.function);
    if let Some(module) = &who.module {
        fact = fact.with("module", module);
    }
    fact = fact.with("calls", group.calls).pages(group.pages);
    match group.failed_pages {
        0 => fact,
        failed => fact.with("failed-pages", failed),
    }
}

pub(crate) const BY_DRIVER: &str = "by-driver";
const POOL_GREW: &str = "pool-grew";
const CHANGE_PAGES: &str = "change-pages";
const READ_FINISHED: &str = "memveil report --metrics";
const BACK_NO_SHARE: &str = "pages-returned-without-a-share-seen";
const FAILED_NO_SHARE: &str = "of-these-pages-without-a-share-seen";
const BACK_AT_END: &str = "ranges-returned-as-the-workload-ended";
const BACK_AT_END_PAGES: &str = "pages-returned-as-the-workload-ended-at-most";
const BACK_AT_END_DELAY: &str = "longest-delay-as-the-workload-ended-at-most-ns";
const SHARED_AT_END: &str = "ranges-shared-as-the-workload-ended";
const SHARED_AT_END_PAGES: &str = "returned-pages-in-ranges-shared-as-the-workload-ended";
const LATE_PAGES: &str = "pages-in-late-ranges-at-most";

fn late_fact(late: &Row, session: &Session) -> Fact {
    const ID: &str = "given-back-late";
    let Some(boundary) = &session.workload_boundary else {
        return Fact::not_measured(ID, "no-workload-was-given");
    };
    let (true, Some(end)) = (answered(late), boundary.receipt) else {
        return withheld(ID, late, session);
    };
    let seen = |key| observation(late, key).and_then(|n| u64::try_from(n).ok());
    let count = |key| seen(key).unwrap_or(0);
    let watched = boundary
        .active_end_ns
        .saturating_sub(end.completion_latest_ns);
    let mut fact = Fact::known(ID, late.reason);
    // The pages of these ranges, some perhaps returned before the end.
    if let Some(ranges) = seen("late-ranges-at-least") {
        fact = fact
            .lower_bound(true)
            .with("ranges", ranges)
            .pages(count("late-pages-at-least"));
        if ranges > 0 {
            fact = fact.with(LATE_PAGES, count("returned-pages-in-late-ranges"));
        }
        for (from, to) in [
            (
                "longest-certain-delay-lower-ns",
                "longest-certain-delay-at-least-ns",
            ),
            (
                "longest-certain-delay-upper-ns",
                "longest-certain-delay-at-most-ns",
            ),
            (BACK_AT_END, BACK_AT_END),
            (BACK_AT_END_PAGES, BACK_AT_END_PAGES),
            (
                "longest-delay-as-the-workload-ended-upper-ns",
                BACK_AT_END_DELAY,
            ),
            (SHARED_AT_END, SHARED_AT_END),
            (SHARED_AT_END_PAGES, SHARED_AT_END_PAGES),
        ] {
            if let Some(n) = seen(from) {
                fact = fact.with(to, n);
            }
        }
    } else {
        fact = fact
            .with("ranges", count("ranges"))
            .with("pages-at-most", count("returned-pages-in-these-ranges"))
            .with("longest-delay-at-least-ns", count("longest-delay-lower-ns"))
            .with("longest-delay-at-most-ns", count("longest-delay-upper-ns"));
    }
    fact = fact
        .with("watched-for-ns", watched)
        .with(sharing::OLD_PAGES, count(sharing::OLD_PAGES));
    for key in [
        sharing::OLD_PAGES_SURE,
        sharing::OLD_DELAY_FROM,
        sharing::OLD_DELAY_TO,
    ] {
        if let Some(n) = seen(key) {
            fact = fact.with(key, n);
        }
    }
    fact
}

/// Where the ranges that are still shared were called from.
fn callers(s: &Sharing) -> Vec<Fact> {
    let fact = |group: SharerGroup| {
        let who = group.sharer;
        let fact = if who.reason == NAMED {
            Fact::known("called-from", &who.reason)
        } else {
            Fact::unknown("called-from", &who.reason, name_words(&who.reason))
        };
        let mut fact = fact.with("function", &who.function);
        if let Some(module) = &who.module {
            fact = fact.with("module", module);
        }
        if let Some(loaded) = who.module_loaded_at_end {
            fact = fact.with("module-loaded-at-end", loaded);
        }
        fact.with("ranges", group.ranges).pages(group.pages)
    };
    let groups = sharing::by_sharer(s).unwrap_or_default();
    groups.into_iter().map(fact).collect()
}

/// Why a caller has no name, in words.
pub(super) fn name_words(reason: &str) -> &'static str {
    match reason {
        "names-refused-by-the-kernel" => "this kernel lets nobody read call stacks here",
        "stack-not-read" => "the call stack could not be read",
        "stack-not-kept" => "its call stack was not read, or there were too many different ones",
        "direct-caller-not-known" => "the direct caller could not be told from the stack",
        "stack-too-deep" => "the call stack is longer than what is read",
        "symbol-not-found" => "the kernel has no name for a caller",
        "name-not-plain" => "a name is too long or has unusual characters",
        "only-shared-layers" => "the call stack shows only common kernel layers",
        "module-function-not-known" => {
            "start-up or exit code of the module, which has no name of its own"
        }
        _ => "the reason is not known",
    }
}

const CIPHER_UNREAD: &str = "dm-crypt, its cipher could not be read";

/// Root of a container is not enough, and sudo does not help there.
pub(crate) fn needs_root_outside(screen: &mut Screen) {
    for fact in screen.lines.iter_mut().filter(|f| f.reason == NEEDS_ROOT) {
        for (key, value) in &mut fact.values {
            match *key {
                "why" => {
                    *value =
                        "needs root outside a container, the kernel hides the addresses".into();
                }
                "note" => {
                    *value = "Record again as root of the machine, not of a container.".into()
                }
                _ => {}
            }
        }
    }
}

/// Without root no cipher can be read, so say what would help.
pub(crate) fn cipher_needs_root(screen: &mut Screen) {
    for fact in &mut screen.lines {
        if fact.id == "disk" && fact.reason == CIPHER_NOT_READ {
            for (key, value) in &mut fact.values {
                if *key == "why" {
                    *value = "dm-crypt, needs root to read its cipher".to_string();
                }
            }
        }
    }
}

/// How much the kernel wrote to swap and read back. JSON always has it.
fn swap(row: &Row, session: &Session) -> Fact {
    const ID: &str = "swap";
    let mut fact = if answered(row) {
        Fact::known(ID, row.reason)
    } else {
        Fact::unknown(ID, row.reason, &swap_words(row.reason, session))
    };
    for (pages, bytes) in [(WRITTEN_PAGES, "written-bytes"), (READ_PAGES, "read-bytes")] {
        if let Some(n) = observation(row, pages) {
            fact = fact.with(pages, n).with(bytes, n * u128::from(PAGE_BYTES));
        }
    }
    match observation(row, SWAP_LISTED) {
        Some(0) => fact.with("area", "none"),
        Some(_) => fact.with("area", "in-use"),
        None => fact,
    }
}

fn swap_words(reason: &str, session: &Session) -> String {
    let known = match reason {
        "source-not-recorded" => "it was not read in this recording",
        "swap-counters-not-read" => "the kernel's counters could not be read",
        "swap-readings-lost" => "some readings were lost",
        "no-comparable-counter-pairs" => {
            "the kernel's counters were not read twice in a row, or were reset"
        }
        other => return words(other, session),
    };
    known.to_string()
}

/// How much passed the network devices. The row itself stays unknown: nobody
/// here can see whether a program encrypted it.
fn network(row: &Row) -> Fact {
    const ID: &str = "network";
    let count = |key| observation(row, key);
    let (Some(received), Some(sent)) = (count(RECEIVED_BYTES), count(SENT_BYTES)) else {
        let why = "the counters of the network devices were not read";
        return Fact::unknown(ID, "network-counters-not-read", why);
    };
    let devices = count(NETWORK_DEVICES).unwrap_or(0);
    let open = count(DEVICES_NOT_COMPARED).unwrap_or(0);
    let again = count(DEVICES_STARTED_AGAIN).unwrap_or(0);
    let reason = match (devices, open) {
        (0, 0) => "no-network-device",
        (0, _) => {
            let why = "every network device came, went or could not be read while recording";
            return Fact::unknown(ID, "no-network-device-compared", why);
        }
        (_, 0) if again > 0 => "counters-started-again",
        (_, 0) => "counted-by-the-network-devices",
        _ => "not-every-network-device",
    };
    Fact::known(ID, reason)
        .lower_bound(open + again > 0)
        .with(RECEIVED_BYTES, received)
        .with(SENT_BYTES, sent)
        .with(NETWORK_DEVICES, devices)
        .with(DEVICES_NOT_COMPARED, open)
        .with(DEVICES_STARTED_AGAIN, again)
}

fn disks(row: &Row, session: &Session) -> Vec<Fact> {
    let count = |key| observation(row, key).unwrap_or(0);
    // A disk that was not followed is still there and has its line.
    // The state at the end is on the screen, and how it came to be beside it.
    let times = |fact: Fact| {
        let mut fact = fact.with_known(TABLE_LOADS, observation(row, TABLE_LOADS));
        if count(READ_AT_START) > 0 {
            fact = fact.with(READ_AT_START, true);
        }
        if count(START_UNREAD) > 0 {
            fact = fact.with(START_UNREAD, true);
        }
        if count(CHANGED) > 0 {
            fact = fact.with(CHANGED, true);
            for key in [PLAIN_AT_START, NULL_AT_START, CRYPT_AT_START, OPEN_AT_START] {
                fact = fact.with(key, count(key));
            }
        }
        fact
    };
    if !answered(row) && count("unknown") == 0 {
        let mut out = vec![times(counted("disks", row, session, &[]))];
        out.extend(not_disks(row));
        out.extend(not_named(row));
        return out;
    }
    let sums = Fact::known("disks", row.reason)
        .with("without-dm-crypt", count("no-dm-crypt"))
        .with("null-cipher", count(NULL_CIPHER))
        .with("with-dm-crypt", count("dm-crypt"))
        .with("cipher-not-read", count(CIPHER_NOT_READ))
        .with("not-followed", count("unknown"));
    let mut out = vec![times(sums)];
    let fact = |d: &BlockDevice| {
        let fact = match &d.reason {
            Some(why) if why == "second-device" => {
                Fact::unknown("disk", why, "it uses a second device that was not followed")
            }
            Some(why) => Fact::unknown("disk", why, "the layers below it could not be followed"),
            None if d.protection == CIPHER_NOT_READ => {
                Fact::unknown("disk", CIPHER_NOT_READ, CIPHER_UNREAD)
            }
            None => Fact::known("disk", d.protection),
        };
        fact.with("use", &d.role)
            .with("device", &d.device)
            .with("filesystem", &d.fstype)
    };
    out.extend(row.devices.iter().flatten().map(fact));
    out.extend(not_disks(row));
    out.extend(not_listed(row));
    out.extend(not_named(row));
    out
}

/// Disks and mounts that are in the counts and have no name.
fn not_named(row: &Row) -> Option<Fact> {
    let unnamed = observation(row, "not-named")?;
    // Without a name nobody sees which ones were not judged.
    let judged = [CIPHER_NOT_READ, "unknown"]
        .iter()
        .all(|key| observation(row, key).unwrap_or(0) == 0);
    let fact = if judged {
        Fact::known("not-named", "only-counted")
    } else {
        Fact::unknown("not-named", "only-counted", "not all could be judged")
    };
    Some(fact.with("entries", unnamed))
}

/// Disks or lists of disks that nobody judged.
fn not_listed(row: &Row) -> Option<Fact> {
    let count = |key| observation(row, key).unwrap_or(0);
    let missing = count("not-listed") + count("tables-unread");
    let why = "some disks or lists of disks could not be read";
    let fact = Fact::unknown("disks-not-listed", "disk-list-incomplete", why);
    (missing > 0).then(|| fact.with("entries", missing))
}

/// Mounted storage that is on no disk of this guest.
fn not_disks(row: &Row) -> Vec<Fact> {
    let count = |key| observation(row, key).unwrap_or(0);
    let kinds = [BY_HOST, BY_NETWORK, BY_PROGRAM];
    if kinds.iter().all(|by| count(by) == 0) {
        return Vec::new();
    }
    let sums = Fact::known("not-disks", "mounted-storage-on-no-disk");
    let sums = kinds.iter().fold(sums, |fact, by| fact.with(by, count(by)));
    let named = |s: &ServedMount| {
        Fact::known("not-disk", s.by)
            .with("use", &s.role)
            .with("filesystem", &s.fstype)
    };
    let mut out = vec![sums];
    out.extend(row.served.iter().map(named));
    out
}

/// A reason code in plain words.
pub(crate) fn words(reason: &str, session: &Session) -> String {
    if reason == "kernel-count-differs"
        && let Some((kernel, tables)) = both_counts(session)
    {
        return format!("the kernel counts {kernel} shared pages, the page tables show {tables}");
    }
    let known = match reason {
        "no-kernel-list" => {
            "this kernel keeps no list of the pages that it shares, or does not let it be found"
        }
        "kernel-list-not-read" => {
            "the kernel's list of the pages that it shares was empty, could not be read or changed each time"
        }
        "kernel-count-differs" => {
            "the kernel counts another number of shared pages than the page tables show"
        }
        "no-kernel-count" => "the kernel has no count of shared pages to compare with",
        "platform-not-supported" | "guest-type-not-identified" => guest_words(session),
        "capture-or-metadata-unverified" | "mixed-report-and-session" => {
            "the recording did not finish cleanly"
        }
        "no-memory-encryption" => "there is no memory encryption",
        "encryption-not-known" => "it is not known whether memory is encrypted",
        "census-not-recorded" => "the page tables were not read",
        "source-not-recorded" | "sharing-not-recorded" => "the calls were not recorded",
        "sweep-incomplete" => "the page tables could not be read in full",
        "sweep-missing" => "the page tables were not read twice",
        "sweep-outside-the-window" => "the page tables were read outside the recording",
        "sweeps-differ-in-extent" => "memory was added or removed between the two readings",
        "changed-after-the-last-sweep" => {
            "memory was shared or returned after the last reading of the page tables"
        }
        "no-encrypted-pages-seen" => "no page is marked as encrypted, so the mark says nothing",
        "table-full" => "more ranges or calls than the recorder can follow",
        "records-lost" => "some calls were lost",
        "call-start-unknown" => "the start of a call was not recorded",
        "call-at-the-window-edge" => "a call was running when recording started or ended",
        "page-count-invalid" => "a call named an impossible number of pages",
        "overlapping-operations" => "two calls changed the same pages at the same time",
        "operation-during-a-sweep" => "a call ran while the page tables were read",
        "share-failed" => "a call to share memory failed and may have shared some of it",
        FAILED_CALL => "a call failed and may have changed some pages",
        "other-mapping" => "a call used another address, perhaps for the same memory",
        "direct-map-unknown" => "the addresses of the calls could not be told apart",
        "too-many-ranges" => "too many ranges were shared to list them",
        "page-tables-differ" => "the page tables do not match the recorded calls",
        "workload-end-not-recorded" => "the end of the workload was not recorded",
        "workload-end-rejected" => "the reported end of the workload was not usable",
        "shared-while-the-workload-ended" => "memory was shared just as the workload ended",
        "block-path-not-followed" => "the layers below a disk could not be followed",
        "block-stack-unreadable" => "the storage layers could not be read",
        "no-block-device-mounted-in-this-view" => "no mounted disk is visible from here",
        "no-usable-observation" | "sample-counter-unavailable" | "extent-breakdown-unavailable" => {
            "it could not be read"
        }
        "sample-not-recorded" | "source-unavailable" => "it was not read in this recording",
        "sample-unverified" => "there is no usable reading in this recording",
        "no-retained-labels-not-absence" => {
            "none was listed, which does not mean that there is none"
        }
        "extents-redacted" => "the kernel hides the addresses",
        NEEDS_ROOT => "needs root, the kernel hides the addresses",
        "ambiguous-source" => "the calls were recorded more than once",
        "not-recorded-throughout" => "the calls were not recorded all the time",
        "name-not-plain" => name_words(reason),
        "more-than-one-pool"
        | "pool-differs"
        | "pages-differ"
        | "parts-exceed-total"
        | "pool-range-not-found" => no_split_text(reason),
        // Two recordings.
        "cpu-family-not-recorded" => "the CPU family is missing from one or both recordings",
        "hypervisor-not-recorded" => "the hypervisor is missing from one or both recordings",
        "ram-size-not-recorded" => "the RAM size is missing from one or both recordings",
        "kernel-release-not-recorded" => {
            "the kernel release is missing from one or both recordings"
        }
        "kernel-build-not-recorded" => "the kernel build id is missing from one or both recordings",
        "kernel-config-not-recorded" => {
            "the kernel configuration is missing from one or both recordings"
        }
        "bounce-pool-size-not-recorded" => {
            "the size of the I/O bounce pool is missing from one or both recordings"
        }
        "guest-facts-not-recorded" => {
            "the facts about the guest are missing from one or both recordings"
        }
        "kernel-options-not-read" => "the kernel options are missing from one or both recordings",
        "modules-not-read" => "the modules are missing from one or both recordings",
        "device-types-not-read" => "the device types are missing from one or both recordings",
        "consoles-not-read" => "the consoles are missing from one or both recordings",
        "crash-dump-not-read" => {
            "the state of the crash dump is missing from one or both recordings"
        }
        "kernel-option-not-known" => "its value could not be read or is not one that is kept",
        "total-from-another-source" => {
            "one total is from the kernel's list, the other from the page tables"
        }
        "kernel-image-counted-only-once" => "only one of the totals includes the kernel image",
        "kernel-image-not-counted" => "the size of the kernel image could not be read",
        "dma-pools-not-read" => "the DMA pools could not be read",
        "vmbus-devices-not-read" => "what the devices of Hyper-V use could not be read",
        "sharer-not-named" => "a caller without a full name can be anyone",
        "hook-names-differ" => "one recording has other names of kernel functions, from a file",
        "reason-not-known" => "the reason is not known",
        other => return other.replace('-', " "),
    };
    known.to_string()
}

/// A lower bound: rounded down.
fn at_least(ns: u64) -> String {
    duration(ns, |n, unit| n / unit)
}

/// An upper bound: rounded up.
fn at_most(ns: u64) -> String {
    duration(ns, u64::div_ceil)
}

/// How long the recording went on after its command.
pub(crate) const WAITED: &str = "recorded-after-ns";
pub(crate) const WAIT_AT_MOST: &str = "after-limit-ns";

fn waited_text(f: &Fact) -> String {
    let ns = |key| f.number(key).and_then(|n| u64::try_from(n).ok());
    let (Some(waited), Some(most)) = (ns(WAITED), ns(WAIT_AT_MOST)) else {
        return String::new();
    };
    let limit = if waited < most {
        format!(" of at most {}", at_least(most))
    } else {
        String::new()
    };
    format!(", recorded for {} more{limit}", at_least(waited))
}

fn duration(ns: u64, round: fn(u64, u64) -> u64) -> String {
    let ms = round(ns, 1_000_000);
    let hundredths = round(ns, 10_000_000);
    let tenths = round(ns, 100_000_000);
    if tenths >= 100 && hundredths >= 1000 {
        format!("{}.{} s", tenths / 10, tenths % 10)
    } else if hundredths >= 100 {
        format!("{}.{:02} s", hundredths / 100, hundredths % 100)
    } else {
        format!("{ms} ms")
    }
}

fn size(bytes: Option<u128>) -> String {
    bytes.map_or_else(|| "size not known".to_string(), size_text)
}

fn plural(n: u128, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

/// The first names, and how many of `total` are left out.
fn capped(names: Vec<String>, total: usize) -> String {
    let all = if total > names.len() {
        format!("names {}", names.len())
    } else {
        "lists all".to_string()
    };
    capped_with(names, total, "", &all)
}

fn capped_with(names: Vec<String>, total: usize, least: &str, all: &str) -> String {
    let more = total.max(names.len()).saturating_sub(NAMED_IN_TEXT);
    let mut out = names
        .into_iter()
        .take(NAMED_IN_TEXT)
        .collect::<Vec<_>>()
        .join(", ");
    if more > 0 {
        write!(out, " and {least}{more} more (--format json {all})").unwrap();
    }
    out
}

/// Widest line of the screen but for paths and commands: a serial console has
/// 80 columns.
pub(crate) const WIDTH: usize = 78;
/// Where the text begins behind the labels.
const TEXT_AT: usize = 22;

/// `line` with breaks at blanks, so that no part is wider than `width`; what
/// follows a break begins at column `at`.
pub(crate) fn fold(line: &str, at: usize, width: usize) -> String {
    let mut out = String::new();
    let mut column = 0;
    // The label with its blanks stays as it is.
    let start = line.char_indices().nth(at).map_or(0, |(i, _)| i);
    let (label, text) = line.split_at(start);
    out.push_str(label);
    column += label.chars().count();
    for (i, word) in text.split(' ').enumerate() {
        let long = word.chars().count();
        if i > 0 && column + 1 + long > width && column > at {
            write!(out, "\n{:at$}", "").unwrap();
            column = at;
        } else if i > 0 {
            out.push(' ');
            column += 1;
        }
        out.push_str(word);
        column += long;
    }
    out
}

/// The screen as text; one answer after the other.
struct Page<'a> {
    width: usize,
    facts: &'a [Fact],
    machine: Machine,
    since_start: Option<&'a str>,
    out: String,
    notes: Vec<&'a str>,
}

impl<'a> Page<'a> {
    fn all(&self, id: &str) -> impl Iterator<Item = &'a Fact> + use<'a> {
        let id = id.to_string();
        self.facts.iter().filter(move |f| f.id == id)
    }

    fn line(&mut self, label: &str, text: &str) {
        let line = format!("{label:<21} {}", escape_text(text));
        writeln!(self.out, "{}", fold(&line, TEXT_AT, self.width)).unwrap();
    }

    fn gap(&mut self) {
        self.out.push('\n');
    }

    /// One fact: `say` when known, else why not and once what to do.
    fn fact(&mut self, id: &str, label: &str, say: impl Fn(&Fact) -> String) {
        for fact in self.all(id) {
            let text = match fact.status {
                Status::Known => say(fact),
                Status::Unknown => {
                    let of = fact.number("bytes").map(size_text);
                    let of = of.map(|size| format!(" for {size}")).unwrap_or_default();
                    let why = fact.get("why").unwrap_or_default();
                    format!("unknown{of}: {why}{}", no_share(fact))
                }
                Status::NotMeasured => {
                    format!("not measured: {}", fact.reason.replace('-', " "))
                }
            };
            self.line(label, &text);
            let note = fact.get("note").filter(|_| fact.status == Status::Unknown);
            if let Some(note) = note.filter(|note| !self.notes.contains(note)) {
                self.notes.push(note);
                self.line("", note);
            }
        }
    }
}

/// `2 (SIGINT)`, or the number alone.
pub(crate) fn signal_text(command: &Fact) -> String {
    let number = command.get("signal").unwrap_or(UNKNOWN);
    match command.get("signal-name") {
        Some(name) => format!("{number} ({name})"),
        None => number.to_string(),
    }
}

pub(crate) fn text(screen: &Screen) -> String {
    page_text(screen, WIDTH)
}

fn page_text(screen: &Screen, width: usize) -> String {
    let mut page = Page {
        width,
        facts: &screen.lines,
        machine: screen.machine,
        since_start: screen.since_start.as_deref(),
        out: String::new(),
        notes: Vec::new(),
    };
    if screen.past {
        let line = recorded_line(&screen.recorded_at, &screen.recorded_by);
        let tenths = screen.window.1.saturating_sub(screen.window.0) / 100_000_000;
        let line = format!("{line}, for {}.{} s", tenths / 10, tenths % 10);
        writeln!(page.out, "{}\n", escape_text(&line)).unwrap();
    }
    header(&mut page);
    match one_answer(page.machine) {
        None => sharing_lines(&mut page),
        Some(answer) => page.line(ONE_ANSWER, answer),
    }
    page.fact("command", "COMMAND", |f| {
        let how = match (f.get("exit-status"), f.get("signal")) {
            (Some(code), _) => format!("ended with exit status {code}"),
            (None, Some(_)) => format!("ended by signal {}", signal_text(f)),
            (None, None) => "ended".to_string(),
        };
        how + &waited_text(f)
    });
    page.gap();
    page.fact("hook-names", "NAMES OF HOOKS", |f| {
        let list = |key| f.get(key).unwrap_or_default().split_whitespace();
        let used: Vec<String> = list(HOOKS_USED)
            .map(|pair| format!("{} here", pair.replacen('=', " is ", 1)))
            .collect();
        let unused: Vec<&str> = list(HOOKS_NOT_USED).collect();
        let mut text = "from a file: ".to_string();
        text += if used.is_empty() { NONE_USED } else { "" };
        text += &used.join(", ");
        if !unused.is_empty() {
            text += &format!("{NOT_USED}{}", unused.join(", "));
        }
        if !used.is_empty() {
            text += ". Nobody checked that these functions do the same.";
        }
        text
    });
    // Not armed needs no line.
    if page.all("crash-dump").any(|f| f.reason != NOT_ARMED) {
        page.fact("crash-dump", "CRASH DUMP", |_| {
            "armed: after a crash another kernel writes this guest's memory out, as a \
             rule to a disk or over the network"
                .to_string()
        });
    }
    if page.all("console").any(|f| f.reason != "none") {
        page.fact("console", "CONSOLE", |f| {
            let names = f.get("names").unwrap_or_default().replace(' ', ", ");
            format!("the kernel's messages go to {names}: the host can read them")
        });
    }
    // Where the host reads all memory it needs no driver for that.
    if one_answer(page.machine).is_none() {
        page.fact("host-devices", "HOST DEVICES", |f| {
            let types = f.get("types").unwrap_or_default().replace(' ', ", ");
            format!("{types}: their drivers here take data from the host")
        });
    }
    disk_lines(&mut page);
    swap_line(&mut page);
    network_line(&mut page);
    let with_total = page.machine == Machine::Other;
    page.fact("device-memory", "DEVICE MEMORY", |f| {
        if f.number("ranges") == Some(0) {
            return "no range with a known label is listed".to_string();
        }
        let ranges = plural(f.number("ranges").unwrap_or(0), "range");
        let total = if with_total {
            " and not in the total"
        } else {
            ""
        };
        format!("{ranges} listed, outside RAM{total}")
    });
    page.gap();
    if let Some(block) = &screen.since {
        page.out.push_str(&folded(block, width));
        page.gap();
    }
    for limit in LIMITS {
        writeln!(page.out, "{limit}").unwrap();
    }
    for fact in page.all("saved-in") {
        let path = quoted(fact.get("directory").unwrap_or_default());
        let read = fact.get("read-with").unwrap_or(READ_FINISHED);
        writeln!(page.out, "Saved in {path}\nDetails: {read} {path}").unwrap();
    }
    page.out
}

/// The line in place of all lines about sharing.
const ONE_ANSWER: &str = "SHARED WITH THE HOST";

/// The total, its parts, and what the recorded calls say.
fn sharing_lines(page: &mut Page<'_>) {
    page.fact("shared-at-end", "SHARED AT THE END", |f| {
        let (shared, mapped) = (f.number("shared-bytes"), f.number("mapped-bytes"));
        let total = shared.zip(mapped).and_then(|(s, m)| total_text(s, m));
        total.unwrap_or_else(|| "size not known".to_string())
    });
    for fact in page.all(LIST_CHECK) {
        let [list, tables] = [ONLY_LIST, ONLY_TABLES].map(|key| fact.number(key).unwrap_or(0));
        if list > 0 || tables > 0 {
            let [list, tables] = [list, tables].map(|n| size_text(n * u128::from(PAGE_BYTES)));
            let text = format!(
                "differs from the page tables: {list} only in the list, {tables} marked as \
                 shared only in the page tables"
            );
            page.line("  kernel's list", &text);
        }
    }
    place_lines(page);
    page.gap();
    page.out.push_str("SHARED DURING THE RECORDING\n");
    call_lines(page);
    page.gap();
    let old_words = old_words(page);
    page.fact("given-back-late", "GIVEN BACK LATE", |f| {
        late_text(f, old_words)
    });
    for fact in page.all("given-back-late") {
        for line in at_end_lines(fact, old_words) {
            page.line("", &line);
        }
    }
}

const TELL_US: &str = "Please tell us what you see: https://github.com/mingulov/memveil/issues";

/// The type of the guest, for the screen and for `doctor`.
fn platform_words(machine: Machine, guest: Option<&Fact>) -> String {
    let get = |key| guest.and_then(|f| f.get(key));
    let platform = match machine {
        Machine::Other => get("platform")
            .or(get("why"))
            .unwrap_or("guest type not known"),
        Machine::OrdinaryVm => "ordinary VM, no memory encryption",
        Machine::NoHypervisor => NO_HYPERVISOR,
        Machine::Ordinary => "ordinary machine, no memory encryption",
    };
    let mut platform = platform.to_string();
    if guest.is_some_and(|f| f.reason == STATED) {
        platform.push_str(", stated by the hypervisor, not attested");
    } else if let Some(stated) = get("hypervisor-states") {
        write!(platform, ", hypervisor says {stated}").unwrap();
    }
    platform
}

/// The same for what a recording would find.
pub(crate) fn guest_line(session: &Session) -> String {
    platform_words(machine(session), Some(&guest(session)))
}

fn header(page: &mut Page<'_>) {
    let guest = page.all("guest").next();
    let get = |key| guest.and_then(|f| f.get(key));
    let title = match page.machine {
        Machine::Other | Machine::OrdinaryVm => "Memory this guest shares with the host",
        Machine::NoHypervisor | Machine::Ordinary => "Memory shared with a host",
    };
    let mut platform = platform_words(page.machine, guest);
    if let Some(level) = guest.and_then(|f| f.number("vmpl")) {
        write!(platform, ", VMPL {level}").unwrap();
    }
    if let Some(kernel) = get("kernel") {
        write!(platform, ", kernel {kernel}").unwrap();
    }
    let platform = escape_text(&platform);
    writeln!(page.out, "{title}\n{}", fold(&platform, 0, page.width)).unwrap();
    if page.machine == Machine::Other {
        page.out
            .push_str("State at the end of the recording, as the guest kernel sees it.\n");
    }
    if get("tested") == Some("false") {
        let platform = get("platform").unwrap_or_default();
        let line = format!("Not tested on a real {platform} guest. {TELL_US}");
        let line = fold(&escape_text(&line), 0, page.width);
        writeln!(page.out, "{line}").unwrap();
    }
    for fact in page.all("root") {
        let what = match fact.reason.as_str() {
            "the-shared-total-needs-root" => "The shared total needs root",
            _ => "Root can show more",
        };
        writeln!(page.out, "{what}: sudo memveil shared").unwrap();
    }
    page.gap();
}

fn place_lines(page: &mut Page<'_>) {
    let in_use = |f: &Fact| match f.number("pool-bytes") {
        Some(all) => format!("{} of {}", size(f.number("in-use-bytes")), size_text(all)),
        None => size(f.number("in-use-bytes")),
    };
    let most = |f: &Fact| match f.number("most-used-since-start-bytes") {
        Some(n) => format!(", highest since start {}", size_text(n)),
        None => match f.number("most-used-bytes") {
            Some(n) => format!(", highest seen {}", size_text(n)),
            None => String::new(),
        },
    };
    let since_start = page.since_start.unwrap_or_default();
    page.fact("shared-at-start", "  since the start", |_| {
        since_start.to_string()
    });
    let used = page.all("bounce-pool-in-use").next();
    if page.all("bounce-pool").next().is_some() {
        page.fact("bounce-pool", "  I/O bounce pool", |f| {
            let used = used.filter(|used| used.status == Status::Known);
            let used = used.map(|used| {
                let now = size(used.number("in-use-bytes"));
                format!(": in use {now}{}", most(used))
            });
            size(f.number("bytes")) + &used.unwrap_or_default()
        });
        if used.is_some_and(|used| used.status != Status::Known) {
            page.fact("bounce-pool-in-use", "    in use", in_use);
        }
    } else {
        page.fact("bounce-pool-in-use", "  I/O bounce pool", |f| {
            format!("in use {}{}", in_use(f), most(f))
        });
    }
    let refused = page.all("bounce-pool-refused").next();
    if let Some(n @ 1..) = refused.and_then(|refused| refused.number("requests")) {
        let text = plural(n, "request") + " for a buffer while recording";
        page.line("    refused", &text);
    }
    page.fact("bounce-pool-size", "    its size", |f| {
        let better = size(f.number("new-pool-bytes"));
        let advice = match f.get("option") {
            Some(option) => format!("{option} at boot makes it {better}"),
            None => format!("make it {better} with the boot option swiotlb="),
        };
        match &f.reason[..] {
            "nearly-full" => format!(
                "more than 80% was in use. When it is full, requests of disks and \
                 network cards fail or wait. Advice: {advice}"
            ),
            _ => format!(
                "less than 25% is the highest use that the kernel has counted; root can have \
                 set this back. Advice: {advice}, and less is shared"
            ),
        }
    });
    page.fact("places", "  where it is", |_| String::new());
    page.fact("dma-pools", "  DMA pools", |f| {
        size(f.number("bytes")) + ", kernel reserve for device buffers"
    });
    page.fact("kernel-image", "  kernel image", |f| {
        size(f.number("bytes"))
    });
    page.fact("vmbus-network", "  network buffers", |f| {
        size(f.number("bytes")) + ", receive and send buffers of the Hyper-V network device"
    });
    let who = |f: &Fact| {
        let count = |key| f.number(key).unwrap_or(0);
        let hidden = f.number(HIDDEN_BUFFERS);
        channels_text(count(CHANNELS), count(HIDDEN_RINGS), hidden)
    };
    let classes = page.all(DEVICE_CHANNELS);
    let classes: Vec<&Fact> = classes.filter(|f| f.status == Status::Known).collect();
    let differ = page.all("vmbus-rings").next().is_some() && classes_differ(&classes);
    page.fact("vmbus-rings", "  device messages", |f| {
        let who = match differ {
            true => channel_count(f.number(CHANNELS).unwrap_or(0)),
            false => who(f),
        };
        format!("{}, {who}", size(f.number("bytes")))
    });
    for fact in classes.iter().filter(|_| differ) {
        let class = fact.get("class").unwrap_or_default();
        page.line(&format!("    {class}"), &who(fact));
    }
    page.fact("other", "  other", |f| {
        size(f.number("bytes")) + ", owner not identified"
    });
    let kinds: Vec<&Fact> = page.all("other-kind").collect();
    for fact in kinds {
        if let Some(kind) = fact.get("kind") {
            let [name, about] = kind_text(kind);
            page.line(&format!("    {name}"), &(fact.size() + about));
        } else {
            page.fact("other-kind", "    what it is", |_| String::new());
        }
    }
}

/// `no change`, `+18.0 MiB` or `-4 KiB`.
fn change_text(f: &Fact) -> String {
    let pages = f.get(CHANGE_PAGES).and_then(|n| n.parse::<i128>().ok());
    let pages = pages.unwrap_or(0);
    let size = size_text(pages.unsigned_abs() * u128::from(PAGE_BYTES));
    match pages {
        0 => "no change".to_string(),
        1.. => format!("+{size}"),
        _ => format!("-{size}"),
    }
}

/// What each driver changed. The line about what is still shared says why
/// nobody knows.
fn driver_lines(page: &mut Page<'_>) {
    let known = page.all(BY_DRIVER).filter(|f| f.status == Status::Known);
    let drivers: Vec<&Fact> = known.collect();
    let mut lines: Vec<String> = Vec::new();
    for fact in drivers.iter().take(NAMED_IN_TEXT) {
        let grew = fact.get("function").and_then(says_why);
        let name = match fact.get("module") {
            Some(module) => module,
            None if fact.get("built-in").is_some() => "built into the kernel",
            None => grew.unwrap_or("caller not known"),
        };
        let back = fact.number("given-back-bytes");
        let shrank = grew.is_some() && back != Some(0);
        let name = if shrank { "a pool of the kernel" } else { name };
        let mut line = format!("{name}: ");
        // It went to the pool, which keeps it.
        if grew.is_none() || shrank {
            let shared = size(fact.number("shared-bytes"));
            write!(line, "{shared} shared, {} given back, ", size(back)).unwrap();
        }
        line += &change_text(fact);
        line += &match fact.get("doubt") {
            None => String::new(),
            Some(NOT_SEEN_SHARED) => {
                let old = size(fact.number("given-back-old-bytes"));
                format!(", not exact: {old} not seen being shared")
            }
            Some(_) => ", not exact: a return failed".to_string(),
        };
        lines.push(line);
    }
    if let Some(more @ 1..) = drivers.len().checked_sub(NAMED_IN_TEXT) {
        lines.push(format!("and {more} more (--format json lists all)"));
    }
    for (at, line) in lines.iter().enumerate() {
        page.line(if at == 0 { "  by driver" } else { "" }, line);
    }
}

fn call_lines(page: &mut Page<'_>) {
    driver_lines(page);
    page.fact("still-shared", "  still shared", |f| {
        let ranges = f.number("ranges").unwrap_or(0);
        if ranges == 0 {
            return if f.reason == "nothing-shared-while-recording" {
                "none: no new sharing was seen".to_string()
            } else {
                "none".to_string()
            };
        }
        let more = if f.is_lower_bound() { " or more" } else { "" };
        let each = if ranges > 1 { "each " } else { "" };
        let open = f.number("open-at-least-ns").and_then(|n| n.try_into().ok());
        format!(
            "{} in {}{more}, {each}open for at least {}",
            f.size(),
            plural(ranges, "range"),
            at_least(open.unwrap_or(0))
        )
    });
    caller_lines(page);
    let old = old_words(page);
    page.fact("given-back", "  given back", |f| {
        let mut out = match f.number("pages") {
            Some(0) if f.is_lower_bound() => "none for certain".to_string(),
            Some(0) => "none".to_string(),
            _ => f.size(),
        };
        if let Some(ns) = f.number("held-at-most-ns").and_then(|n| n.try_into().ok()) {
            write!(out, ", held for at most {}", at_most(ns)).unwrap();
        }
        if let Some(pages) = f.number(BACK_NO_SHARE).filter(|n| *n > 0) {
            let what = match old {
                SHARED_BEFORE => "that was shared before the recording",
                _ => "came back, not seen being shared",
            };
            let size = size_text(pages * u128::from(PAGE_BYTES));
            write!(out, "; {size} more {what}").unwrap();
        }
        out
    });
    page.fact("failed-returns", "  could not be undone", |f| {
        match f.number("pages") {
            Some(0) => "none seen".to_string(),
            _ => format!("{}: the return failed{}", f.size(), no_share(f)),
        }
    });
    page.fact("page-table-check", "  page tables", |f| {
        let more = f.number("pages-more-shared-than-the-calls-say");
        let (pages, what) = match more {
            Some(pages) => (Some(pages), "more"),
            None => (f.number("pages-fewer-shared-than-the-calls-say"), "less"),
        };
        match pages {
            Some(0) => "agree with the recorded calls".to_string(),
            _ => {
                let size = size(pages.map(|n| n * u128::from(PAGE_BYTES)));
                format!("{size} {what} shared than the recorded calls say")
            }
        }
    });
}

fn caller_lines(page: &mut Page<'_>) {
    let callers: Vec<&Fact> = page.all("called-from").collect();
    let ranges = |f: &Fact| f.number("ranges").unwrap_or(0);
    let of = |size: String, n: u128, f: &Fact| {
        let more = if f.is_lower_bound() { " or more" } else { "" };
        format!("{size} in {}{more}", plural(n, "range"))
    };
    let (shown, rest) = callers.split_at(callers.len().min(NAMED_IN_TEXT));
    for fact in shown {
        let function = fact.get("function").unwrap_or(UNKNOWN);
        let mut text = function.to_string();
        if let Some(why) = says_why(function) {
            write!(text, ": {why}").unwrap();
        }
        if let Some(module) = fact.get("module") {
            write!(text, ", module {module}").unwrap();
        }
        write!(text, ", {}", of(fact.size(), ranges(fact), fact)).unwrap();
        if let Some(why) = fact.get("why") {
            // The function is known, the first module of the stack is not.
            let what = if function == UNKNOWN {
                ""
            } else {
                ", module unknown"
            };
            write!(text, "{what}: {why}").unwrap();
        }
        page.line("    called from", &text);
        if fact.get("module-loaded-at-end") == Some("false") {
            page.line("", "the module in this call stack is no longer loaded");
        }
    }
    let Some(first) = rest.first() else { return };
    let pages = rest.iter().filter_map(|f| f.number("pages")).sum::<u128>();
    let mut sum = Fact::known("called-from", NAMED).with("bytes", pages * u128::from(PAGE_BYTES));
    sum = sum.lower_bound(first.is_lower_bound());
    let all = of(sum.size(), rest.iter().map(|f| ranges(f)).sum(), first);
    let count = plural(rest.len() as u128, "more caller");
    page.line("", &format!("and {count}, {all} (--format json lists all)"));
}

/// The part of a failed return without a share seen, when there is one.
fn no_share(f: &Fact) -> String {
    match f.number(FAILED_NO_SHARE) {
        None | Some(0) => String::new(),
        all if all == f.number("pages") => "; not seen being shared".to_string(),
        Some(pages) => {
            let size = size_text(pages * u128::from(PAGE_BYTES));
            format!("; {size} of it not seen being shared")
        }
    }
}

/// Whether the calls explain the page tables. A return of pages that were
/// never shared changes nothing, and only the tables can tell.
fn tables_agree(page: &Page<'_>) -> bool {
    let mut check = page.all("page-table-check");
    check.any(|f| f.number("pages-more-shared-than-the-calls-say") == Some(0))
}

const SHARED_BEFORE: &str = "shared before the recording";

/// What pages are that came back without a share seen.
fn old_words(page: &Page<'_>) -> &'static str {
    let mut drivers = page.all(BY_DRIVER);
    if tables_agree(page) && !drivers.any(|f| f.get("doubt").is_some()) {
        SHARED_BEFORE
    } else {
        "not seen being shared"
    }
}

/// Such pages that came back when the workload ended or later, and whether
/// some certainly came later.
fn old_late(f: &Fact, words: &str) -> Option<(String, bool)> {
    let pages = f.number(sharing::OLD_PAGES).filter(|n| *n > 0)?;
    let ns = |key| f.number(key).and_then(|n| n.try_into().ok()).unwrap_or(0);
    let (from, to) = (ns(sharing::OLD_DELAY_FROM), ns(sharing::OLD_DELAY_TO));
    let mut out = pages_at_most(f, sharing::OLD_PAGES);
    if f.number(sharing::OLD_PAGES_SURE) != Some(pages) {
        out += " or less";
    }
    let late = from > 0;
    if late {
        let delay = between(from, to);
        write!(
            out,
            ", {words}, the last of it {delay} after the workload ended"
        )
        .unwrap();
    } else {
        write!(out, ", {words}, came back just as the workload ended").unwrap();
        if f.number("ranges").unwrap_or(0) > 0 {
            write!(out, ", at most {} after it", at_most(to)).unwrap();
        }
    }
    Some((out, late))
}

/// A delay between two bounds, `1.90-2.01 s`.
fn between(from: u64, to: u64) -> String {
    let (from, to) = (at_least(from), at_most(to));
    let unit = |text: &str| text.rsplit(' ').next().map(str::to_string);
    if unit(&from) == unit(&to) {
        format!("{}-{to}", from.split(' ').next().unwrap_or_default())
    } else {
        format!("{from} to {to}")
    }
}

fn late_text(f: &Fact, old_words: &str) -> String {
    let ns = |key| {
        let n = f.number(key).and_then(|n| u64::try_from(n).ok());
        n.unwrap_or(0)
    };
    let ranges = f.number("ranges").unwrap_or(0);
    let watched = at_least(ns("watched-for-ns"));
    let up_to = |key| pages_at_most(f, key);
    let old = old_late(f, old_words);
    match (f.is_lower_bound() || old.is_some(), ranges) {
        (false, 0) => format!("none in the {watched} after the workload ended"),
        (true, 0) => {
            if let Some((text, true)) = old {
                return text;
            }
            let last = ns(BACK_AT_END_DELAY).max(ns(sharing::OLD_DELAY_TO));
            let last = at_most(last);
            format!("none later than {last} after the workload ended (watched for {watched})")
        }
        _ if !f.is_lower_bound() => {
            let longest = if ranges > 1 { "the longest " } else { "" };
            format!(
                "{}, at most {}, {longest}{} after the workload ended",
                plural(ranges, "range"),
                up_to("pages-at-most"),
                between(
                    ns("longest-delay-at-least-ns"),
                    ns("longest-delay-at-most-ns")
                )
            )
        }
        _ => {
            // The size of these ranges, when more than the certain pages.
            let those = if ranges > 1 { "those" } else { "it" };
            let most = if f.number(LATE_PAGES) > f.number("pages") {
                format!(" (up to {} in {those})", up_to(LATE_PAGES))
            } else {
                String::new()
            };
            let size = size_rounded(f.number("bytes").unwrap_or(0), |n, unit| n / unit);
            format!(
                "at least {} and {size}{most}, the longest certain delay {} after the workload ended",
                plural(ranges, "range"),
                between(
                    ns("longest-certain-delay-at-least-ns"),
                    ns("longest-certain-delay-at-most-ns")
                )
            )
        }
    }
}

/// The size of a number of pages that is an upper bound.
fn pages_at_most(f: &Fact, key: &str) -> String {
    let bytes = f.number(key).map(|n| n * u128::from(PAGE_BYTES));
    bytes.map_or_else(|| size(None), |n| size_rounded(n, u128::div_ceil))
}

/// The ranges that a call at the end of the workload keeps from being sorted,
/// and the older pages when the first line does not have them.
fn at_end_lines(f: &Fact, old_words: &str) -> Vec<String> {
    let certain = f.number("ranges").unwrap_or(0) > 0;
    let ranges = |n| plural(n, if certain { "more range" } else { "range" });
    let mut out = Vec::new();
    if let Some(n) = f.number(BACK_AT_END) {
        let mut line = format!(
            "{}, at most {}, came back just as the workload ended",
            ranges(n),
            pages_at_most(f, BACK_AT_END_PAGES)
        );
        let most = f.number(BACK_AT_END_DELAY);
        if let Some(most) = most.and_then(|n| n.try_into().ok()).filter(|_| certain) {
            write!(line, ", at most {} after it", at_most(most)).unwrap();
        }
        out.push(line);
    }
    if let Some(n) = f.number(SHARED_AT_END) {
        let (was, it) = if n == 1 {
            ("was", "it")
        } else {
            ("were", "them")
        };
        out.push(format!(
            "{} {was} shared just as the workload ended; at most {} of {it} came back, then or later",
            ranges(n),
            pages_at_most(f, SHARED_AT_END_PAGES)
        ));
    }
    let old = old_late(f, old_words).filter(|(_, late)| certain || !late);
    out.extend(old.map(|(text, _)| text));
    out
}

fn disk_lines(page: &mut Page<'_>) {
    let host_reads = match page.machine {
        Machine::NoHypervisor => {
            ": a host, if there is one, can read their blocks unless encrypted higher up"
        }
        _ => ": the host can read their blocks unless encrypted higher up",
    };
    page.fact("disks", "DISKS", |f| {
        let count = |key| f.number(key).unwrap_or(0);
        match count("without-dm-crypt") + count("null-cipher") {
            0 if count("cipher-not-read") + count("not-followed") > 0 => {
                "no disk without dm-crypt was found, but not all could be judged".to_string()
            }
            0 => "no disk without dm-crypt was found".to_string(),
            n => format!("{n} not encrypted by dm-crypt{host_reads}"),
        }
    });
    let sums = page.all("disks").next();
    let says = |key| sums.is_some_and(|f| f.get(key).is_some());
    if says(READ_AT_START) {
        let why = "at the start of the recording; at the end they could not be read";
        page.line("  read", why);
    }
    if says(START_UNREAD) {
        let why = "not known: at the start they could not be read in full";
        page.line("  changed", why);
    }
    if says(CHANGED) {
        let at = |key| sums.and_then(|f| f.number(key)).unwrap_or(0);
        let mut was = format!(
            "while recording; at the start {} not encrypted by dm-crypt, {} encrypted by it",
            at(PLAIN_AT_START) + at(NULL_AT_START),
            at(CRYPT_AT_START)
        );
        if at(OPEN_AT_START) > 0 {
            was += &format!(", {} not judged", at(OPEN_AT_START));
        }
        page.line("  changed", &was);
    }
    // The kernel leaves out a line that it has already.
    match sums.and_then(|f| f.number(TABLE_LOADS)).unwrap_or(0) {
        0 => {}
        n => {
            let what = if n == 1 { "table was" } else { "tables were" };
            let text =
                format!("at least {n} disk {what} loaded while recording, as the kernel measured");
            page.line("  tables", &text);
        }
    }
    let named = |f: &Fact| {
        let get = |key| f.get(key).unwrap_or("unknown");
        format!(
            "{} on {} ({})",
            get("use"),
            get("device"),
            get("filesystem")
        )
    };
    let total = |key| {
        let sum = sums.and_then(|f| f.number(key)).unwrap_or(0);
        usize::try_from(sum).unwrap_or(usize::MAX)
    };
    for (label, reason, key) in [
        ("  no dm-crypt", "no-dm-crypt", "without-dm-crypt"),
        ("  null cipher", NULL_CIPHER, "null-cipher"),
        ("  dm-crypt", "dm-crypt", "with-dm-crypt"),
        ("  cipher not read", CIPHER_NOT_READ, "cipher-not-read"),
    ] {
        let of: Vec<_> = page.all("disk").filter(|f| f.reason == reason).collect();
        let Some(first) = of.first() else {
            continue;
        };
        let why = match reason {
            NULL_CIPHER => ": dm-crypt is set up but writes plain text".to_string(),
            CIPHER_NOT_READ => format!(": {}", first.get("why").unwrap_or_default()),
            _ => String::new(),
        };
        let names = capped(of.iter().map(|f| named(f)).collect(), total(key));
        page.line(label, &format!("{names}{why}"));
    }
    let open: Vec<_> = page
        .all("disk")
        .filter(|f| f.status == Status::Unknown && f.reason != CIPHER_NOT_READ)
        .collect();
    let all_open = total("not-followed");
    // One line for each reason, in the order of the first disk.
    let mut said = Vec::new();
    for why in open.iter().filter_map(|f| f.get("why")) {
        if said.contains(&why) {
            continue;
        }
        said.push(why);
        let same = open.iter().filter(|f| f.get("why") == Some(why));
        let names: Vec<_> = same.map(|f| named(f)).collect();
        let known = names.len();
        // Unnamed ones have no reason, so any of them can belong here.
        let names = if all_open > open.len() {
            capped_with(names, known, "at least ", &format!("names {}", open.len()))
        } else {
            capped(names, known)
        };
        page.line("  not known", &format!("{why}: {names}"));
    }
    page.fact("disks-not-listed", "  not listed", |_| String::new());
    not_disk_lines(page);
    for fact in page.all("not-named") {
        let n = fact.number("entries").unwrap_or(0);
        page.line("  not named", &format!("{n} of these are only counted"));
    }
}

/// Only where a swap area is in use, pages moved, or nobody can tell.
fn swap_line(page: &mut Page<'_>) {
    let Some(fact) = page.all("swap").next() else {
        return;
    };
    let areas: Vec<_> = page
        .all("disk")
        .filter(|f| f.get("use") == Some("swap"))
        .collect();
    let (written, read) = (fact.number("written-bytes"), fact.number("read-bytes"));
    let moved = written.max(read) > Some(0);
    let in_use = !areas.is_empty() || fact.get("area") == Some("in-use");
    if !in_use && !moved {
        // An unknown one is never silent.
        if fact.status == Status::Unknown {
            page.fact("swap", "SWAP", |_| String::new());
        }
        return;
    }
    let open = ["no-dm-crypt", NULL_CIPHER];
    let host_reads = match page.machine {
        _ if !areas.iter().any(|f| open.contains(&&*f.reason)) => "",
        Machine::NoHypervisor => ": a host, if there is one, can read what is in swap",
        _ => ": the host can read what is in swap",
    };
    let moved = match written.zip(read) {
        Some((written, read)) => format!(
            "{} written to swap and {} read back while recording",
            size_text(written),
            size_text(read)
        ),
        _ => format!(
            "in use, unknown how much was written: {}",
            fact.get("why").unwrap_or_default()
        ),
    };
    page.line("SWAP", &(moved + host_reads));
}

fn network_line(page: &mut Page<'_>) {
    let host_reads = match page.machine {
        Machine::NoHypervisor => "a host, if there is one, can read",
        _ => "the host can read",
    };
    page.fact("network", "NETWORK", |f| {
        let count = |key| f.number(key).unwrap_or(0);
        let open = count(DEVICES_NOT_COMPARED);
        let devices = plural(count(NETWORK_DEVICES), "device");
        let again = count(DEVICES_STARTED_AGAIN);
        let least = if open + again > 0 { "at least " } else { "" };
        let mut more = match again {
            0 => String::new(),
            n if n == count(NETWORK_DEVICES) => " whose counters started again".to_string(),
            n => format!(", the counters of {n} started again"),
        };
        if open > 0 {
            more += &format!(", {open} more came, went or could not be read");
        }
        if f.reason == "no-network-device" {
            return "no network device is visible here".to_string();
        }
        format!(
            "{least}{} received and {least}{} sent while recording, by {devices}{more}: {host_reads} \
             what programs do not encrypt",
            size(f.number(RECEIVED_BYTES)),
            size(f.number(SENT_BYTES))
        )
    });
}

fn not_disk_lines(page: &mut Page<'_>) {
    let Some(sums) = page.all("not-disks").next() else {
        return;
    };
    let folders = sums.number(BY_HOST).unwrap_or(0);
    let by_host = match (page.machine, folders) {
        (Machine::NoHypervisor, 1) => "shared folder",
        (Machine::NoHypervisor, _) => "shared folders",
        _ => "served by the host",
    };
    let mut label = "NOT DISKS";
    for (by, words, note) in [
        (BY_HOST, by_host, ""),
        (BY_NETWORK, "over the network", ", encryption not known"),
        (BY_PROGRAM, "served by a program", ""),
    ] {
        let n = sums.number(by).unwrap_or(0);
        if n == 0 {
            continue;
        }
        let get = |f: &Fact, key| f.get(key).unwrap_or("unknown").to_string();
        let names: Vec<_> = page
            .all("not-disk")
            .filter(|f| f.reason == by)
            .map(|f| format!("{} ({})", get(f, "use"), get(f, "filesystem")))
            .collect();
        let names = if names.is_empty() {
            String::new()
        } else {
            format!(
                ": {}",
                capped(names, usize::try_from(n).unwrap_or(usize::MAX))
            )
        };
        page.line(label, &format!("{n} {words}{names}{note}"));
        label = "";
    }
}

/// A path as a shell takes it.
pub(crate) fn quoted(path: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"/._-+:=@%,".contains(&b);
    let path = escape_text(path);
    if !path.is_empty() && path.bytes().all(plain) {
        path
    } else {
        format!("'{}'", path.replace('\'', "'\\''"))
    }
}

fn fact_json(fact: &Fact) -> String {
    let value = |(key, value): &(&str, String)| {
        let value = match YES_OR_NO.contains(key) {
            true => value.clone(),
            false if value.is_empty() && CAN_BE_NULL.contains(key) => "null".to_string(),
            false if LISTS.contains(key) => {
                let words: Vec<String> = value.split_whitespace().map(escape_json).collect();
                format!("[{}]", words.join(","))
            }
            false => escape_json(value),
        };
        format!("{}:{value}", json_key(key))
    };
    let values: Vec<String> = fact.values.iter().map(value).collect();
    let status = match fact.status {
        Status::Known => "known",
        Status::Unknown => "unknown",
        Status::NotMeasured => "not_measured",
    };
    format!(
        "{{\"status\":\"{status}\",\"reason\":{},\"values\":{{{}}}}}",
        escape_json(&fact.reason),
        values.join(",")
    )
}

/// The same facts as one line of JSON, each under its id. Numbers are strings.
pub(crate) fn json(screen: &Screen) -> String {
    let mut facts = Vec::new();
    for fact in screen.lines.iter().filter(|f| !REPEATED.contains(&f.id)) {
        facts.push(format!("{}:{}", json_key(fact.id), fact_json(fact)));
    }
    for id in REPEATED {
        let all = screen.lines.iter().filter(|f| f.id == id);
        let all: Vec<String> = all.map(fact_json).collect();
        facts.push(format!("{}:[{}]", json_key(id), all.join(",")));
    }
    let sharers = |f: &Fact| f.id == SHARERS_ID && f.reason == "changed";
    let note = screen.lines.iter().any(sharers).then_some(&NOTE);
    let limits: Vec<String> = LIMITS
        .iter()
        .chain(note)
        .map(|limit| escape_json(limit))
        .collect();
    let mut out = String::from("{");
    let head = json_head(
        "memveil-shared",
        &screen.recorded_at,
        &screen.session_id,
        screen.window,
    );
    for (key, value) in head {
        write!(out, "\"{key}\":{value},").unwrap();
    }
    let checks: Vec<String> = screen.checks.iter().map(Check::json).collect();
    let (facts, checks, limits) = (facts.join(","), checks.join(","), limits.join(","));
    writeln!(
        out,
        "\"facts\":{{{facts}}},\"checks\":[{checks}],\"limits\":[{limits}]}}"
    )
    .unwrap();
    out
}

#[cfg(test)]
#[path = "shared_tests.rs"]
mod tests;
