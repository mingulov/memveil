// SPDX-License-Identifier: GPL-3.0-or-later
//! Object-lifetimes producer: the `lifetimes` channel backend,
//! normalization, and coverage builders.
//!
//! The second attach-based channel (after the conversion
//! journal): a native backend loads the `lifetimes` object
//! transiently per capture, installs the host-resolved birth
//! offset plus the admission control block, attaches the four
//! set_memory hooks (exits before entries), and drains
//! transition records from the ring; fixtures script decoded
//! records and counters. Normalization decodes wire bytes
//! into resolver observations (unattributable markers drop
//! counted), and the builders assemble the `object-lineage`
//! coverage row. Identity resolution itself lives in
//! [`lifetime_resolver`](super::lifetime_resolver).

use super::lifetime_resolver::{JournalCorroboration, LifetimeObservation};
use super::sharer::{MORE_FRAMES, from_caller};
use crate::bpf::attach::{AttachKind, AttachSpec};
use crate::bpf::maps::{BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_HASH, BPF_MAP_TYPE_RINGBUF};
use crate::bpf::poll::open_consumer;
use crate::model::exposure::{ChannelQuality, CoverageSource};
use crate::platform::btf::resolve_btf_member;
use crate::platform::live_hooks::{SET_MEMORY_HOOKS, check_live_hooks};
use crate::platform::narrow::MAX_NARROW_BTF_BYTES;
use crate::platform::outcome::OpOut;
use crate::platform::profiles::read_live_btf;
use crate::platform::reader::{open_evidence_reader, read_host_file};
use crate::platform::runtime::embedded_object;
use aya::maps::{Array, HashMap, Map, MapData, RingBuf};
use aya::programs::fentry::FEntryLinkId;
use aya::programs::fexit::FExitLinkId;
use aya::programs::{FEntry, FExit};
use aya::{Btf, Ebpf, EbpfLoader};
use memveil_ebpf_common::{
    Lifetime, MV_LT_CREATED, MV_LT_DIR_RESTORE, MV_LT_DIR_SHARE, MV_LT_FRAME_BYTES, MV_LT_LIVE,
    MV_LT_QUARANTINED, MV_LT_RELEASED, MV_LT_STACK_BYTES, MV_LT_STACK_FRAMES, decode_lifetime,
    mv_lt_birth_offset_usable,
};
use std::time::{Duration, Instant};

/// `BPF_MAP_TYPE_PERCPU_ARRAY` (`linux/bpf.h`).
const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;

/// Catalog source this producer observes.
pub const LIFETIMES_SOURCE_ID: &str = "object-lineage";
/// Owning capability of the producer.
pub const LIFETIMES_CAPABILITY: &str = "object-lifetimes";
/// Subject class of the producer (frozen catalog entry).
pub const LIFETIMES_SUBJECT_ID: &str = "guest-kernel-allocator";
/// Address namespace of lifetime observations.
pub const LIFETIMES_NAMESPACE: &str = "session_token";
/// Capture phase of the producer.
pub const LIFETIMES_PHASE: &str = "observed";
/// Deferred scan scope of lifetime samples.
pub const LIFETIMES_SCOPE: &str = "guest-view";

/// Refusal code: default or otherwise unbound selection.
pub const LIFETIMES_PROFILE_NOT_ADMITTED: &str = "lifetimes_profile_not_admitted";
/// Refusal code: explicit SNP profile without runtime SNP evidence.
pub const LIFETIMES_RUNTIME_TECHNOLOGY_NOT_BOUND: &str = "lifetimes_runtime_technology_not_bound";
/// Refusal code: the observed peer topology is not bound by
/// the lifetimes profile.
pub const LIFETIMES_PEER_TOPOLOGY_NOT_BOUND: &str = "lifetimes_peer_topology_not_bound";
/// The one retained SNP lifetimes document: the only
/// id-keyed default, so its bytes and every SNP decision
/// stay untouched while other documents declare their own
/// runtime binding.
pub const LIFETIMES_RETAINED_SNP_ID: &str = "linux-7.0.14-x86-lifetimes-snp";

/// Lifetimes control block length in bytes.
pub const CONTROL_LEN: usize = 48;
/// Ring poll sleep step while waiting for a record.
const POLL_STEP: Duration = Duration::from_millis(2);
/// Live BTF path for the task-birth offset resolution.
const VMLINUX_BTF: &str = "/sys/kernel/btf/vmlinux";

/// Expected live geometry: (name, type, key, value, max entries).
pub const EXPECTED_LT_MAPS: [(&str, u32, u32, u32, u32); 11] = [
    ("mv_lt_control", BPF_MAP_TYPE_ARRAY, 4, 48, 1),
    ("mv_lt_counts", BPF_MAP_TYPE_ARRAY, 4, 8, 15),
    ("mv_lt_sequence", BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 1),
    ("mv_lt_tasks", BPF_MAP_TYPE_HASH, 32, 16, 4096),
    ("mv_lt_ops", BPF_MAP_TYPE_HASH, 32, 48, 4096),
    ("mv_lt_ranges", BPF_MAP_TYPE_HASH, 16, 24, 4096),
    ("mv_lifetimes", BPF_MAP_TYPE_RINGBUF, 0, 0, 8388608),
    ("mv_lt_offs", BPF_MAP_TYPE_ARRAY, 4, 8, 3),
    ("mv_lt_stacks", BPF_MAP_TYPE_HASH, 8, 2184, 1024),
    ("mv_lt_scratch", BPF_MAP_TYPE_PERCPU_ARRAY, 4, 2328, 1),
    (".rodata", BPF_MAP_TYPE_ARRAY, 4, 4, 1),
];

/// Declared maximum aggregate charge, non-per-CPU bytes: control
/// 52 + counts 180 + sequence key 4 + tasks 196608 + ops
/// 327680 + ranges 163840 + ring 8388608 + offs 36 + stacks
/// 2244608 + scratch key 4 + constants 8.
pub const LIFETIMES_MAPS_NONPERCPU: u64 = 11321628;
/// Declared maximum aggregate charge per possible CPU.
pub const LIFETIMES_PERCPU_PER_CPU: u64 = 2336;

/// Retained observations per capture: the persistence cap for
/// identity lines doubles as the memory bound. Overflow drops
/// counted with transport loss; detail past the bound is
/// unresolvable, never silently merged.
pub const LIFETIMES_MAX_RETAINED: usize = 65536;
/// Retained journal corroboration rows per capture. Overflow
/// marks transport loss; joining past the bound stays
/// unlinked, never guessed.
pub const LIFETIMES_MAX_CORROBORATION: usize = 4096;

/// Native counter count.
pub const LIFETIMES_NATIVE_COUNTERS: usize = 15;
/// Counter index: entries.
pub const LT_CNT_ENTRIES: usize = 0;
/// Counter index: exits.
pub const LT_CNT_EXITS: usize = 1;
/// Counter index: matched exits.
pub const LT_CNT_MATCHED: usize = 2;
/// Counter index: unmatched exits.
pub const LT_CNT_UNMATCHED: usize = 3;
/// Counter index: emitted records.
pub const LT_CNT_EMITTED: usize = 4;
/// Counter index: ring reserve failures.
pub const LT_CNT_RING_DROPS: usize = 5;
/// Counter index: operation budget exhaustion.
pub const LT_CNT_OP_EXHAUSTION: usize = 6;
/// Counter index: range-table budget exhaustion.
pub const LT_CNT_RANGE_EXHAUSTION: usize = 7;
/// Counter index: token space exhaustion.
pub const LT_CNT_TOKEN_EXHAUSTION: usize = 8;
/// Counter index: task identity read failures.
pub const LT_CNT_IDENTITY_FAILURE: usize = 9;
/// Counter index: nesting budget exhaustion.
pub const LT_CNT_NESTING_EXHAUSTION: usize = 10;
/// Counter index: sticky overflow bits.
pub const LT_CNT_OVERFLOW: usize = 11;
/// Counter index: currently retained operations.
pub const LT_CNT_ACTIVE: usize = 12;
/// Counter index: last assigned object token.
pub const LT_CNT_NEXT_TOKEN: usize = 13;
/// Counter index: quarantined records emitted.
pub const LT_CNT_QUARANTINED: usize = 14;
/// Sticky overflow bit: a range-row update took the
/// generation-overlap fallback. Bits
/// 0-14 keep their counter-wrap meaning; the existing
/// whole-word fold grades this bit as transport loss.
pub const LT_OVERFLOW_OVERLAP_BIT: u32 = 15;

/// Attach specs in attach order (the frozen `attach` list).
pub fn lifetimes_attach_specs() -> Vec<AttachSpec> {
    crate::bpf::attach::lifetimes_specs()
}

/// The optional program that names the caller of a share.
fn name_spec() -> AttachSpec {
    AttachSpec::new(
        "mv_lt_dec_name",
        AttachKind::FEntry,
        "set_memory_decrypted",
        "",
    )
}

/// Stands for a frame whose text was cut; no name looks like it.
const CUT_FRAME: &str = "?";

/// Kernel text of one frame.
fn frame_text(frame: &[u8]) -> String {
    let len = frame.iter().position(|b| *b == 0).unwrap_or(frame.len());
    if len >= MV_LT_FRAME_BYTES - 1 {
        return CUT_FRAME.to_string();
    }
    String::from_utf8_lossy(&frame[..len]).into_owned()
}

/// The frames of one kept stack from the direct caller on. A stack of
/// `limit` frames may go on.
fn decode_stack(raw: &[u8; MV_LT_STACK_BYTES], limit: u64) -> Vec<String> {
    let (count, text) = raw.split_at(8);
    let (text, caller) = text.split_at(MV_LT_STACK_FRAMES * MV_LT_FRAME_BYTES);
    let given = count
        .iter()
        .rev()
        .fold(0, |sum, byte| (sum << 8) | u64::from(*byte));
    let read = usize::try_from(given).map_or(MV_LT_STACK_FRAMES, |n| n.min(MV_LT_STACK_FRAMES));
    let mut frames: Vec<String> = text
        .as_chunks::<MV_LT_FRAME_BYTES>()
        .0
        .iter()
        .take(read)
        .map(|frame| frame_text(frame))
        .collect();
    if given >= limit {
        frames.push(MORE_FRAMES.to_string());
    }
    from_caller(frames, &frame_text(caller))
}

/// Frames this kernel reads of one stack at most; 0 when it does not say.
#[derive(Default)]
struct StackLimit(Option<u64>);

impl StackLimit {
    fn get(&mut self, read: impl FnOnce() -> Option<Vec<u8>>) -> u64 {
        *self.0.get_or_insert_with(|| {
            let parse = |text: Vec<u8>| std::str::from_utf8(&text).ok()?.trim().parse().ok();
            let set: Option<u64> = read().and_then(parse);
            set.unwrap_or(0).min(MV_LT_STACK_FRAMES as u64 + 1)
        })
    }
}

/// Encode one 48-byte admission control block.
pub fn encode_lifetimes_control(
    epoch: u64,
    start_ns: u64,
    end_ns: u64,
    open: bool,
    observe: bool,
) -> [u8; CONTROL_LEN] {
    let mut out = [0u8; CONTROL_LEN];
    out[0..8].copy_from_slice(&epoch.to_le_bytes());
    out[8..16].copy_from_slice(&start_ns.to_le_bytes());
    out[16..24].copy_from_slice(&end_ns.to_le_bytes());
    out[24..32].copy_from_slice(&(open as u64).to_le_bytes());
    out[32..40].copy_from_slice(&(observe as u64).to_le_bytes());
    out
}

/// True when the guest verdict binds the required runtime.
///
/// The required technology comes from the selected
/// document's declaration; an empty requirement never
/// binds. A contradicted verdict never binds.
pub fn lifetimes_runtime_ok(
    guest_tech: &str,
    guest_conflict: &str,
    required_technology: &str,
) -> bool {
    !required_technology.is_empty()
        && guest_tech == required_technology
        && guest_conflict.is_empty()
}

/// Required runtime binding of one lifetimes document: the
/// (technology, topology) pair the runtime legs judge.
///
/// A document carrying the declaration yields its pair; the
/// one retained SNP document without the key yields the SNP
/// standalone pair; any other document without the key
/// yields the empty pair, which refuses at the runtime leg.
/// The declaration is never parsed from the profile id.
pub fn lifetimes_required_binding(doc: &crate::platform::profiles::Profile) -> (String, String) {
    if !doc.runtime_technology.is_empty() || !doc.runtime_topology.is_empty() {
        return (doc.runtime_technology.clone(), doc.runtime_topology.clone());
    }
    if doc.profile_id == LIFETIMES_RETAINED_SNP_ID {
        return ("snp".to_string(), String::new());
    }
    (String::new(), String::new())
}

/// One ring poll outcome.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct LifetimesPoll {
    /// False on transport failure; true with empty data on timeout.
    pub ok: bool,
    /// One raw wire record, or empty on timeout.
    pub data: Vec<u8>,
}

impl std::fmt::Debug for LifetimesPoll {
    // The raw bytes hold a page number.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LifetimesPoll")
            .field("ok", &self.ok)
            .field("data_len", &self.data.len())
            .finish()
    }
}

/// One native counter snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LifetimesCounters {
    /// False when the counters are unreadable.
    pub ok: bool,
    /// Fifteen native counters in `LT_CNT_*` order.
    pub values: Vec<u64>,
}

/// Owned lifetimes tracing transport contract.
///
/// Method signatures only: prepare opens the object, attach
/// enables the hooks, control writes the admission window,
/// poll/counters read records and counters, detach/close
/// release. Mirrors the journal transport one channel over.
pub trait LifetimesKernel {
    /// Open the lifetimes object and check it into a readable state.
    fn prepare(&mut self, control: &[u8]) -> OpOut;
    /// Attach the lifetimes hooks.
    fn attach(&mut self) -> OpOut;
    /// Write the admission control block with readback.
    fn control(&mut self, value: &[u8]) -> OpOut;
    /// Poll one ring record, waiting at most `timeout_ms`.
    fn poll(&mut self, timeout_ms: i64) -> LifetimesPoll;
    /// Read back the native counters.
    fn counters(&mut self) -> LifetimesCounters;
    /// Detach the lifetimes hooks.
    fn detach(&mut self) -> OpOut;
    /// Close the lifetimes object.
    fn close(&mut self) -> OpOut;
    /// Name the kernel variable that holds the direct map's base. Before attach.
    fn set_base_symbol(&mut self, _address: u64) {}
    /// Base address of the direct map, for memory only; `None` until an
    /// admitted call or when it is unknown.
    fn direct_map_base(&mut self) -> Option<u64> {
        None
    }
    /// Kernel text of one kept stack, the direct caller first. It can hold an
    /// address: for memory only.
    fn share_stack(&mut self, _key: u64) -> Option<Vec<String>> {
        None
    }
    /// True when this kernel refused the program that reads the stacks.
    fn names_refused(&self) -> bool {
        false
    }
}

/// Normalize one decoded wire record into a resolver observation.
/// The unattributable marker (token 0) normalizes to `None`: the
/// caller counts it as transport loss evidence, never as an
/// observation. The caller supplies the capture-wide ingest
/// ordinal: ring order in production, scripted order in
/// fixtures and tests.
pub fn normalize_lifetime(record: &Lifetime, ordinal: u64) -> Option<LifetimeObservation> {
    if record.token == 0 {
        return None;
    }
    let transition = match record.transition {
        MV_LT_CREATED | MV_LT_LIVE | MV_LT_RELEASED | MV_LT_QUARANTINED => record.transition,
        _ => return None,
    };
    if record.dir != MV_LT_DIR_SHARE && record.dir != MV_LT_DIR_RESTORE {
        return None;
    }
    Some(LifetimeObservation {
        epoch: record.epoch,
        direction: record.dir,
        pages: record.pages,
        entry_ns: record.entry_ns,
        exit_ns: record.exit_ns,
        native_result: record.result,
        token: record.token,
        generation: record.generation,
        transition,
        seq: record.seq,
        ordinal,
        start_page: record.start_page,
        stack: record.stack,
    })
}

/// Decode one raw ring record into a resolver observation.
/// Returns `None` for undecodable bytes and for the
/// unattributable marker; both count as transport loss.
pub fn decode_observation(raw: &[u8], ordinal: u64) -> Option<LifetimeObservation> {
    normalize_lifetime(&decode_lifetime(raw).ok()?, ordinal)
}

/// One ingest outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Consumed {
    /// A resolved observation retained.
    Observation,
    /// A defined unattributable marker counted.
    Marker,
    /// A valid observation dropped past the retention bound.
    Capped,
    /// Undecodable bytes counted.
    Invalid,
}

/// True when the bytes decode to the defined unattributable
/// marker (token 0): a counted transport signal, never a
/// corruption failure.
pub fn is_unattributable(raw: &[u8]) -> bool {
    matches!(decode_lifetime(raw), Ok(record) if record.token == 0)
}

fn refused(message: &str) -> OpOut {
    OpOut {
        ok: false,
        message: message.to_string(),
    }
}

fn map_data(map: &Map) -> Option<&MapData> {
    match map {
        Map::Array(data) | Map::HashMap(data) | Map::PerCpuArray(data) | Map::RingBuf(data) => {
            Some(data)
        }
        _ => None,
    }
}

/// Live geometry of one loaded map.
fn live_geometry(bpf: &Ebpf, name: &str) -> Option<(u32, u32, u32, u32)> {
    let map = bpf.map(name)?;
    let data = map_data(map)?;
    let info = data.info().ok()?;
    let map_type = info.map_type().ok()? as u32;
    Some((
        map_type,
        info.key_size(),
        info.value_size(),
        info.max_entries(),
    ))
}

fn read_array_u64(bpf: &Ebpf, name: &str, key: u32) -> Option<u64> {
    let map = bpf.map(name)?;
    let array = Array::<_, u64>::try_from(map).ok()?;
    array.get(&key, 0).ok()
}

fn read_array_bytes<const N: usize>(bpf: &Ebpf, name: &str, key: u32) -> Option<[u8; N]> {
    let map = bpf.map(name)?;
    let array = Array::<_, [u8; N]>::try_from(map).ok()?;
    array.get(&key, 0).ok()
}

fn write_array_u64(bpf: &mut Ebpf, name: &str, key: u32, value: u64) -> bool {
    let Some(map) = bpf.map_mut(name) else {
        return false;
    };
    let Ok(mut array) = Array::<_, u64>::try_from(map) else {
        return false;
    };
    array.set(key, value, 0).is_ok()
}

fn write_array_bytes<const N: usize>(bpf: &mut Ebpf, name: &str, key: u32, value: [u8; N]) -> bool {
    let Some(map) = bpf.map_mut(name) else {
        return false;
    };
    let Ok(mut array) = Array::<_, [u8; N]>::try_from(map) else {
        return false;
    };
    array.set(key, value, 0).is_ok()
}

/// One live attach link.
enum LifetimesLink {
    /// Entry program with its link id.
    Enter { program: String, id: FEntryLinkId },
    /// Exit program with its link id.
    Exit { program: String, id: FExitLinkId },
}

/// One owned native lifetimes session.
struct NativeSession {
    /// Loaded object; dropped on close.
    bpf: Ebpf,
    /// Pinned ring consumer for the session's life.
    consumer: RingBuf<MapData>,
    /// Live attach links in attach order.
    links: Vec<LifetimesLink>,
    /// True once the name program could not be loaded or attached.
    names_refused: bool,
    /// Read once, when the first stack is.
    stack_limit: StackLimit,
}

/// Passive preflight verdict: the layout and object checks
/// admission runs before the runtime leg and any loader call.
/// No load, no attach, no allocation — BTF bytes and an
/// object parse only.
pub struct PreflightVerdict {
    /// True when the layout resolved and the object parses.
    pub ok: bool,
    /// True when the evidence was unreadable (unknown), as
    /// opposed to resolved-and-wrong (refused).
    pub unknown: bool,
    /// Checked birth offset, carried into the loader on success.
    pub birth_offset: u64,
    /// Refusal diagnostic on failure.
    pub reason: String,
}

/// Resolve the `task_struct.start_boottime` byte offset from
/// caller-supplied BTF bytes: an unambiguous non-bitfield
/// 64-bit member at a byte offset, or nothing.
pub fn resolve_birth_offset(btf: &[u8]) -> Option<u64> {
    let resolved = resolve_btf_member(btf, "task_struct", "start_boottime");
    if !resolved.ok || !resolved.found || resolved.ambiguous || resolved.bitfield {
        return None;
    }
    if resolved.bit_size != 64 || resolved.bit_offset < 0 || resolved.bit_offset % 8 != 0 {
        return None;
    }
    let off = u64::try_from(resolved.bit_offset / 8).ok()?;
    // The shared usability rule: a present but unusable
    // offset (zero, misaligned, at/past the ceiling) is one
    // the probe would reject on every firing.
    if !mv_lt_birth_offset_usable(off) {
        return None;
    }
    Some(off)
}

/// Parse-check the lifetimes object geometry without
/// loading: the five frozen programs plus the eleven frozen
/// maps at their exact geometry, nothing more.
pub fn check_lifetimes_object_geometry(elf: &[u8]) -> bool {
    let object = match aya_obj::Object::parse(elf) {
        Ok(object) => object,
        Err(_) => return false,
    };
    let specs = lifetimes_attach_specs();
    if object.programs.len() != specs.len() + 1 {
        return false;
    }
    for spec in specs.iter().chain([&name_spec()]) {
        if !object.programs.contains_key(spec.program.as_str()) {
            return false;
        }
    }
    if object.maps.len() != EXPECTED_LT_MAPS.len() {
        return false;
    }
    for (name, want_type, want_key, want_value, want_max) in EXPECTED_LT_MAPS {
        let Some(map) = object.maps.get(name) else {
            return false;
        };
        if map.map_type() != want_type
            || map.key_size() != want_key
            || map.value_size() != want_value
            || map.max_entries() != want_max
        {
            return false;
        }
    }
    true
}

/// Passive preflight under one evidence root: the embedded
/// object must be present and parse at the frozen
/// geometry, and `task_struct.start_boottime` must resolve
/// from the root BTF. Admission refuses case (i) on any
/// failure; the resolved offset carries into the loader.
pub fn lifetimes_preflight(root: &str) -> PreflightVerdict {
    let refused = |reason: String| PreflightVerdict {
        ok: false,
        unknown: false,
        birth_offset: 0,
        reason,
    };
    let unknown = |reason: String| PreflightVerdict {
        ok: false,
        unknown: true,
        birth_offset: 0,
        reason,
    };
    let Some(elf) = embedded_object("lifetimes") else {
        return refused("no object: no lifetimes object available".to_string());
    };
    if !check_lifetimes_object_geometry(elf) {
        return refused("lifetimes map geometry".to_string());
    }
    if let Err(reason) = check_live_hooks(root, &SET_MEMORY_HOOKS) {
        return refused(format!("lifetimes hooks not usable: {reason}"));
    }
    let reader = match open_evidence_reader(root) {
        Ok(reader) => reader,
        Err(e) => return unknown(format!("lifetimes offsets unavailable: {e}")),
    };
    let mut btf = Vec::new();
    let bread = read_live_btf(&reader, &mut btf);
    if !bread.ok {
        if bread.unknown {
            return unknown(format!("lifetimes offsets unavailable: {}", bread.reason));
        }
        return refused(format!("lifetimes offsets unavailable: {}", bread.reason));
    }
    let resolved = resolve_btf_member(&btf, "task_struct", "start_boottime");
    if !resolved.ok {
        return unknown(format!(
            "lifetimes offsets unavailable: {}",
            resolved.message
        ));
    }
    if resolved.ambiguous {
        return refused(
            "lifetimes offsets unavailable: task_struct.start_boottime ambiguous".to_string(),
        );
    }
    if resolved.bitfield {
        return refused(
            "lifetimes offsets unavailable: task_struct.start_boottime is a bitfield".to_string(),
        );
    }
    if !resolved.found {
        return refused(
            "lifetimes offsets unavailable: task_struct.start_boottime not found".to_string(),
        );
    }
    if resolved.bit_size != 64 || resolved.bit_offset < 0 || resolved.bit_offset % 8 != 0 {
        return refused(format!(
            "lifetimes offsets unavailable: task_struct.start_boottime size {}",
            resolved.bit_size
        ));
    }
    // The checks above leave only the usability rule:
    // resolve_birth_offset enforces the same shared
    // definition the probe enforces, so a present but
    // unusable member refuses here before loading.
    match resolve_birth_offset(&btf) {
        Some(birth_offset) => PreflightVerdict {
            ok: true,
            unknown: false,
            birth_offset,
            reason: String::new(),
        },
        None => refused(
            "lifetimes offsets unavailable: task_struct.start_boottime unusable".to_string(),
        ),
    }
}

/// Native lifetimes source: explicit ELF bytes plus one owned session.
///
/// Native diagnostics never export verifier contents: every failure
/// below reports a fixed lifetimes message, never loader, BTF, or
/// verifier text. Geometry is verified live after load and any gate
/// failure unloads again, so a refused session is never left
/// half-loaded.
pub struct NativeLifetimes {
    /// Object bytes to load at prepare.
    elf: Vec<u8>,
    /// Checked birth offset carried from admission preflight.
    preflighted_offset: Option<u64>,
    /// Owned session while open.
    session: Option<NativeSession>,
}

impl NativeLifetimes {
    /// A closed source; call [`NativeLifetimes::setup`] next.
    pub fn new() -> Self {
        Self {
            elf: Vec::new(),
            preflighted_offset: None,
            session: None,
        }
    }

    /// Stage the object bytes.
    pub fn setup(&mut self, elf: Vec<u8>) {
        self.elf = elf;
    }

    /// Carry the admission-preflighted birth offset into the
    /// loader: prepare writes it verbatim instead of
    /// re-resolving.
    pub fn set_preflighted_offset(&mut self, offset: u64) {
        self.preflighted_offset = Some(offset);
    }

    /// Stage the embedded lifetimes object bytes, when present.
    pub fn setup_embedded(&mut self) -> bool {
        match embedded_object("lifetimes") {
            Some(bytes) => {
                self.setup(bytes.to_vec());
                true
            }
            None => false,
        }
    }

    /// Resolve the `task_struct.start_boottime` byte offset from live
    /// BTF: the carried preflight value when admission set
    /// one, else a live re-resolution.
    fn birth_offset(&self) -> Option<u64> {
        if let Some(offset) = self.preflighted_offset {
            return Some(offset);
        }
        let data = read_host_file(VMLINUX_BTF, "btf", MAX_NARROW_BTF_BYTES).ok()?;
        resolve_birth_offset(&data)
    }

    /// Detach every live link in reverse order.
    fn detach_links(session: &mut NativeSession) -> bool {
        let links = std::mem::take(&mut session.links);
        let mut ok = true;
        for link in links.into_iter().rev() {
            let detached = match link {
                LifetimesLink::Enter { program, id } => session
                    .bpf
                    .program_mut(&program)
                    .and_then(|raw| {
                        let typed: Result<&mut FEntry, _> = raw.try_into();
                        typed.ok()
                    })
                    .is_some_and(|typed| typed.detach(id).is_ok()),
                LifetimesLink::Exit { program, id } => session
                    .bpf
                    .program_mut(&program)
                    .and_then(|raw| {
                        let typed: Result<&mut FExit, _> = raw.try_into();
                        typed.ok()
                    })
                    .is_some_and(|typed| typed.detach(id).is_ok()),
            };
            if !detached {
                ok = false;
            }
        }
        ok
    }
}

impl Default for NativeLifetimes {
    fn default() -> Self {
        Self::new()
    }
}

impl LifetimesKernel for NativeLifetimes {
    fn prepare(&mut self, control: &[u8]) -> OpOut {
        if self.session.is_some() {
            return refused("lifetimes already open");
        }
        if self.elf.len() < 64 || self.elf[0..4] != [0x7f, b'E', b'L', b'F'] {
            return refused("lifetimes open/load unavailable");
        }
        let mut loader = EbpfLoader::new();
        let live_btf = Btf::from_sys_fs().ok();
        loader.btf(live_btf.as_ref());
        let mut bpf = match loader.load(&self.elf) {
            Ok(bpf) => bpf,
            Err(_) => return refused("lifetimes open/load unavailable"),
        };
        for (name, want_type, want_key, want_value, want_max) in EXPECTED_LT_MAPS {
            let geometry = live_geometry(&bpf, name);
            if geometry != Some((want_type, want_key, want_value, want_max)) {
                return refused("lifetimes map geometry");
            }
        }
        let Some(offset) = self.birth_offset() else {
            return refused("lifetimes offsets unavailable");
        };
        if !write_array_u64(&mut bpf, "mv_lt_offs", 0, offset)
            || read_array_u64(&bpf, "mv_lt_offs", 0) != Some(offset)
        {
            return refused("lifetimes offsets unavailable");
        }
        let consumer = match bpf.map("mv_lifetimes") {
            Some(map) => match open_consumer(map, "mv_lifetimes") {
                Ok(consumer) => consumer,
                Err(_) => return refused("lifetimes open/load unavailable"),
            },
            None => return refused("lifetimes open/load unavailable"),
        };
        let session = NativeSession {
            bpf,
            consumer,
            links: Vec::new(),
            names_refused: false,
            stack_limit: StackLimit::default(),
        };
        for index in 0..LIFETIMES_NATIVE_COUNTERS {
            match read_array_u64(&session.bpf, "mv_lt_counts", index as u32) {
                Some(0) => {}
                _ => return refused("lifetimes initial counters unavailable"),
            }
        }
        self.session = Some(session);
        self.control(control)
    }

    fn attach(&mut self) -> OpOut {
        let Some(session) = self.session.as_mut() else {
            return refused("lifetimes not open");
        };
        if !session.links.is_empty() {
            return refused("lifetimes attach failed");
        }
        let live_btf = match Btf::from_sys_fs() {
            Ok(btf) => btf,
            Err(_) => return refused("lifetimes attach failed"),
        };
        for spec in lifetimes_attach_specs() {
            // The kernel runs the program attached last first: this one names
            // what the entry program after it retained. Refused, it costs the
            // names only.
            if spec.program == "mv_lt_dec_enter" {
                let name = name_spec();
                let id = session
                    .bpf
                    .program_mut(&name.program)
                    .and_then(|raw| <&mut FEntry>::try_from(raw).ok())
                    .and_then(|typed| {
                        typed.load(&name.target_a, &live_btf).ok()?;
                        typed.attach().ok()
                    });
                match id {
                    Some(id) => session.links.push(LifetimesLink::Enter {
                        program: name.program,
                        id,
                    }),
                    None => session.names_refused = true,
                }
            }
            let loaded = match spec.kind {
                AttachKind::FEntry => session
                    .bpf
                    .program_mut(&spec.program)
                    .and_then(|raw| {
                        let typed: Result<&mut FEntry, _> = raw.try_into();
                        typed.ok()
                    })
                    .is_some_and(|typed| typed.load(&spec.target_a, &live_btf).is_ok()),
                AttachKind::FExit => session
                    .bpf
                    .program_mut(&spec.program)
                    .and_then(|raw| {
                        let typed: Result<&mut FExit, _> = raw.try_into();
                        typed.ok()
                    })
                    .is_some_and(|typed| typed.load(&spec.target_a, &live_btf).is_ok()),
                AttachKind::Tracepoint => false,
            };
            if !loaded {
                Self::detach_links(session);
                return refused("lifetimes attach failed");
            }
            let link = match spec.kind {
                AttachKind::FEntry => session
                    .bpf
                    .program_mut(&spec.program)
                    .and_then(|raw| {
                        let typed: Result<&mut FEntry, _> = raw.try_into();
                        typed.ok()
                    })
                    .and_then(|typed| typed.attach().ok())
                    .map(|id| LifetimesLink::Enter {
                        program: spec.program.clone(),
                        id,
                    }),
                AttachKind::FExit => session
                    .bpf
                    .program_mut(&spec.program)
                    .and_then(|raw| {
                        let typed: Result<&mut FExit, _> = raw.try_into();
                        typed.ok()
                    })
                    .and_then(|typed| typed.attach().ok())
                    .map(|id| LifetimesLink::Exit {
                        program: spec.program.clone(),
                        id,
                    }),
                AttachKind::Tracepoint => None,
            };
            match link {
                Some(link) => session.links.push(link),
                None => {
                    Self::detach_links(session);
                    return refused("lifetimes attach failed");
                }
            }
        }
        OpOut {
            ok: true,
            message: String::new(),
        }
    }

    fn control(&mut self, value: &[u8]) -> OpOut {
        let Some(session) = self.session.as_mut() else {
            return refused("lifetimes control unavailable");
        };
        if value.len() != CONTROL_LEN {
            return refused("lifetimes control unavailable");
        }
        let mut block = [0u8; CONTROL_LEN];
        block.copy_from_slice(value);
        if !write_array_bytes(&mut session.bpf, "mv_lt_control", 0, block) {
            return refused("lifetimes control write/readback failed");
        }
        match read_array_bytes::<CONTROL_LEN>(&session.bpf, "mv_lt_control", 0) {
            Some(actual) if actual == block => OpOut {
                ok: true,
                message: String::new(),
            },
            _ => refused("lifetimes control write/readback failed"),
        }
    }

    fn poll(&mut self, timeout_ms: i64) -> LifetimesPoll {
        let Some(session) = self.session.as_mut() else {
            return LifetimesPoll {
                ok: false,
                data: Vec::new(),
            };
        };
        let wait = u64::from(timeout_ms.clamp(0, u32::MAX as i64) as u32);
        let deadline = Instant::now() + Duration::from_millis(wait);
        loop {
            if let Some(item) = session.consumer.next() {
                return LifetimesPoll {
                    ok: true,
                    data: item.to_vec(),
                };
            }
            if Instant::now() >= deadline {
                return LifetimesPoll {
                    ok: true,
                    data: Vec::new(),
                };
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(remaining.min(POLL_STEP));
        }
    }

    fn counters(&mut self) -> LifetimesCounters {
        let empty = LifetimesCounters {
            ok: false,
            values: Vec::new(),
        };
        let Some(session) = self.session.as_ref() else {
            return empty;
        };
        let mut values = Vec::with_capacity(LIFETIMES_NATIVE_COUNTERS);
        for index in 0..LIFETIMES_NATIVE_COUNTERS {
            match read_array_u64(&session.bpf, "mv_lt_counts", index as u32) {
                Some(value) => values.push(value),
                None => return empty,
            }
        }
        LifetimesCounters { ok: true, values }
    }

    fn set_base_symbol(&mut self, address: u64) {
        if let Some(session) = self.session.as_mut() {
            // A refused write leaves the base unknown.
            let _ = write_array_u64(&mut session.bpf, "mv_lt_offs", 1, address);
        }
    }

    fn direct_map_base(&mut self) -> Option<u64> {
        let session = self.session.as_ref()?;
        read_array_u64(&session.bpf, "mv_lt_offs", 2).filter(|base| *base != 0)
    }

    fn share_stack(&mut self, key: u64) -> Option<Vec<String>> {
        let session = self.session.as_mut()?;
        let limit = session
            .stack_limit
            .get(|| read_host_file("/proc/sys/kernel/perf_event_max_stack", "sysctl", 32).ok());
        let map = session.bpf.map("mv_lt_stacks")?;
        let stacks = HashMap::<_, u64, [u8; MV_LT_STACK_BYTES]>::try_from(map).ok()?;
        stacks
            .get(&key, 0)
            .ok()
            .map(|raw| decode_stack(&raw, limit))
    }

    fn names_refused(&self) -> bool {
        self.session.as_ref().is_some_and(|s| s.names_refused)
    }

    fn detach(&mut self) -> OpOut {
        let Some(session) = self.session.as_mut() else {
            return OpOut {
                ok: true,
                message: String::new(),
            };
        };
        if Self::detach_links(session) {
            OpOut {
                ok: true,
                message: String::new(),
            }
        } else {
            refused("lifetimes detach failed")
        }
    }

    fn close(&mut self) -> OpOut {
        if self.session.is_none() {
            return OpOut {
                ok: true,
                message: String::new(),
            };
        }
        let detach_ok = match self.session.as_mut() {
            Some(session) => Self::detach_links(session),
            None => true,
        };
        if !detach_ok {
            return refused("lifetimes close failed");
        }
        self.session = None;
        OpOut {
            ok: true,
            message: String::new(),
        }
    }
}

/// Fixture lifetimes source: scripted records and counters.
///
/// `poll` serves each scripted record once (in order) as wire
/// bytes, then idles; `counters` serves the scripted vector.
/// Control writes validate the length only. Relative
/// fixtures rebase scripted epochs and timestamps onto the
/// installed control block, so scripted joins stay exact
/// under any scripted clock.
pub struct FixtureLifetimes {
    /// Scripted records in serve order.
    records: Vec<Lifetime>,
    /// Scripted counters.
    counters: Vec<u64>,
    /// True once prepared.
    open: bool,
    /// True when records carry control-relative times.
    relative: bool,
    /// Installed control epoch.
    epoch: u64,
    /// Installed control start.
    base_ns: u64,
    /// Scripted direct-map base.
    direct_map: Option<u64>,
    /// Scripted stacks by key; `None` for a kernel that refuses them.
    stacks: Option<Vec<(u64, Vec<String>)>>,
}

impl FixtureLifetimes {
    /// Script one record/counter outcome.
    pub fn new(records: Vec<Lifetime>, counters: Vec<u64>) -> Self {
        Self {
            records,
            counters,
            open: false,
            relative: false,
            epoch: 0,
            base_ns: 0,
            direct_map: None,
            stacks: Some(Vec::new()),
        }
    }

    /// Script records with entry/exit as offsets from the
    /// admission-open control start (epochs rebase onto
    /// the admission-open control epoch).
    pub fn new_relative(records: Vec<Lifetime>, counters: Vec<u64>) -> Self {
        Self {
            records,
            counters,
            open: false,
            relative: true,
            epoch: 0,
            base_ns: 0,
            direct_map: None,
            stacks: Some(Vec::new()),
        }
    }

    /// Script the direct map's base address.
    pub fn with_direct_map(mut self, base: u64) -> Self {
        self.direct_map = Some(base);
        self
    }

    /// Script the kept stacks, or a kernel that refuses to read them.
    pub fn with_stacks(mut self, stacks: Option<Vec<(u64, Vec<String>)>>) -> Self {
        self.stacks = stacks;
        self
    }

    /// Rebase one scripted record onto the installed control.
    /// A scripted entry of zero is the unmatched-exit marker,
    /// not offset zero: it survives rebasing as unknown.
    fn rebase(&self, record: &Lifetime) -> Lifetime {
        if !self.relative {
            return *record;
        }
        let mut rebased = *record;
        rebased.epoch = self.epoch;
        if record.entry_ns != 0 {
            rebased.entry_ns = self.base_ns.saturating_add(record.entry_ns);
        }
        rebased.exit_ns = self.base_ns.saturating_add(record.exit_ns);
        rebased
    }
}

impl LifetimesKernel for FixtureLifetimes {
    fn prepare(&mut self, _control: &[u8]) -> OpOut {
        self.open = true;
        OpOut {
            ok: true,
            message: String::new(),
        }
    }

    fn attach(&mut self) -> OpOut {
        OpOut {
            ok: self.open,
            message: String::new(),
        }
    }

    fn control(&mut self, value: &[u8]) -> OpOut {
        // Relative fixtures anchor to the admission-open
        // control block: records emit while admission is
        // open, so close-time rewrites (which restate the
        // attach frame) must not move the anchor.
        if self.open && value.len() == CONTROL_LEN {
            let mut open = [0u8; 8];
            open.copy_from_slice(&value[24..32]);
            if u64::from_le_bytes(open) != 0 {
                let mut epoch = [0u8; 8];
                let mut base = [0u8; 8];
                epoch.copy_from_slice(&value[0..8]);
                base.copy_from_slice(&value[8..16]);
                self.epoch = u64::from_le_bytes(epoch);
                self.base_ns = u64::from_le_bytes(base);
            }
        }
        OpOut {
            ok: self.open && value.len() == CONTROL_LEN,
            message: String::new(),
        }
    }

    fn poll(&mut self, _timeout_ms: i64) -> LifetimesPoll {
        if !self.open {
            return LifetimesPoll {
                ok: false,
                data: Vec::new(),
            };
        }
        match self.records.first().cloned() {
            Some(record) => {
                self.records.remove(0);
                let record = self.rebase(&record);
                LifetimesPoll {
                    ok: true,
                    data: memveil_ebpf_common::encode_lifetime(&record).to_vec(),
                }
            }
            None => LifetimesPoll {
                ok: true,
                data: Vec::new(),
            },
        }
    }

    fn counters(&mut self) -> LifetimesCounters {
        LifetimesCounters {
            ok: self.open,
            values: self.counters.clone(),
        }
    }

    fn direct_map_base(&mut self) -> Option<u64> {
        self.direct_map
    }

    fn share_stack(&mut self, key: u64) -> Option<Vec<String>> {
        let mut stacks = self.stacks.iter().flatten();
        stacks.find(|(k, _)| *k == key).map(|(_, f)| f.clone())
    }

    fn names_refused(&self) -> bool {
        self.stacks.is_none()
    }

    fn detach(&mut self) -> OpOut {
        OpOut {
            ok: true,
            message: String::new(),
        }
    }

    fn close(&mut self) -> OpOut {
        self.open = false;
        OpOut {
            ok: true,
            message: String::new(),
        }
    }
}

/// Typed lifetimes ingest: resolved observations plus transport
/// accounting over one capture window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifetimesCapture {
    /// Resolved observations in ring order.
    pub observations: Vec<LifetimeObservation>,
    /// Journal corroboration rows in capture order.
    pub journal: Vec<JournalCorroboration>,
    /// Undecodable records plus unattributable markers so far.
    pub invalid_records: u64,
    /// Valid observations dropped past the retention bound.
    pub unretained: u64,
    /// True when any counter-indicated loss struck the window.
    pub transport_loss: bool,
    /// True when a record or an entry was lost; false when the only gap is an
    /// exit without an entry.
    pub records_lost: bool,
    /// True when a range-row update took the
    /// generation-overlap fallback (sticky overlap bit).
    pub overlap_fallback: bool,
    /// Next capture-wide ingest ordinal, in ring order.
    next_ordinal: u64,
}

impl LifetimesCapture {
    /// Start an empty capture.
    pub fn new() -> Self {
        Self {
            observations: Vec::new(),
            journal: Vec::new(),
            invalid_records: 0,
            unretained: 0,
            transport_loss: false,
            records_lost: false,
            overlap_fallback: false,
            next_ordinal: 0,
        }
    }

    /// Ingest one raw wire record. Decodable attributed records
    /// resolve (bounded: overflow drops counted with transport
    /// loss); undecodable bytes and unattributable markers
    /// count one invalid record and mark transport loss. Every
    /// retained observation stamps the next capture-wide
    /// ordinal, so cross-CPU records stay distinct even when
    /// their per-CPU wire sequences collide.
    pub fn consume(&mut self, raw: &[u8]) -> Consumed {
        let ordinal = self.next_ordinal;
        match decode_observation(raw, ordinal) {
            Some(obs) => {
                self.next_ordinal = self.next_ordinal.saturating_add(1);
                if self.observations.len() >= LIFETIMES_MAX_RETAINED {
                    self.unretained = self.unretained.saturating_add(1);
                    self.lose();
                    Consumed::Capped
                } else {
                    self.observations.push(obs);
                    Consumed::Observation
                }
            }
            None => {
                self.invalid_records = self.invalid_records.saturating_add(1);
                self.transport_loss = true;
                if is_unattributable(raw) {
                    // Only an exit without an entry has no range.
                    Consumed::Marker
                } else {
                    self.records_lost = true;
                    Consumed::Invalid
                }
            }
        }
    }

    /// Note evidence that is missing.
    pub fn lose(&mut self) {
        self.transport_loss = true;
        self.records_lost = true;
    }

    /// Retain one journal result for corroboration (bounded:
    /// overflow marks transport loss, never merges).
    pub fn push_journal(&mut self, row: JournalCorroboration) {
        if self.journal.len() >= LIFETIMES_MAX_CORROBORATION {
            self.lose();
        } else {
            self.journal.push(row);
        }
    }

    /// Fold one native counter snapshot into the loss flag: ring
    /// drops, exhaustions, identity failures, and unmatched exits
    /// all mark transport loss. Short vectors refuse loudly.
    /// The overlap sticky bit additionally latches the named
    /// fallback flag the assembly reports beside the loss.
    pub fn fold_counters(&mut self, counters: &LifetimesCounters) {
        if !counters.ok || counters.values.len() != LIFETIMES_NATIVE_COUNTERS {
            self.lose();
            return;
        }
        let loss = counters.values[LT_CNT_RING_DROPS]
            | counters.values[LT_CNT_OP_EXHAUSTION]
            | counters.values[LT_CNT_RANGE_EXHAUSTION]
            | counters.values[LT_CNT_TOKEN_EXHAUSTION]
            | counters.values[LT_CNT_IDENTITY_FAILURE]
            | counters.values[LT_CNT_NESTING_EXHAUSTION]
            | counters.values[LT_CNT_OVERFLOW];
        if loss != 0 {
            self.lose();
        }
        // An exit without an entry leaves a gap, and nothing was lost.
        self.transport_loss |= counters.values[LT_CNT_UNMATCHED] != 0;
        if counters.values[LT_CNT_OVERFLOW] & (1u64 << LT_OVERFLOW_OVERLAP_BIT) != 0 {
            self.overlap_fallback = true;
        }
    }
}

impl Default for LifetimesCapture {
    fn default() -> Self {
        Self::new()
    }
}

/// Lifetimes close health: control, drain, and detach legs.
///
/// Control covers both close-time control writes; drain
/// covers close-time record/counter collection (a quiet or
/// failed drain leaves the cutoff unsettled); detach covers
/// the detach, counter readback, and close. Any failed leg
/// degrades the persisted coverage row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifetimesCloseHealth {
    /// Both close-time control writes succeeded.
    pub control_ok: bool,
    /// Close-time drain and counter reads succeeded.
    pub drain_ok: bool,
    /// Detach and close succeeded.
    pub detach_ok: bool,
}

impl LifetimesCloseHealth {
    /// A clean close: every leg succeeded.
    pub fn clean() -> Self {
        Self {
            control_ok: true,
            drain_ok: true,
            detach_ok: true,
        }
    }

    /// True when every close leg succeeded.
    pub fn ok(&self) -> bool {
        self.control_ok && self.drain_ok && self.detach_ok
    }
}

/// Build the `object-lineage` coverage row for one capture.
pub fn build_lifetimes_coverage(
    profile_id: &str,
    platform_cell: &str,
    window_start_ns: u64,
    window_end_ns: u64,
    capture: &LifetimesCapture,
    close: &LifetimesCloseHealth,
) -> CoverageSource {
    // Frozen source reasons only (the traversal
    // coarsening rule): transport loss or a failed close
    // leg quarantines the row; specifics ride the bounded
    // evidence line the collector assembles beside.
    // Detail degrades on any loss; aggregate and terminal
    // additionally require a clean close (an unsettled
    // cutoff proves no counts and no terminal evidence);
    // identity and baseline stay complete (each published
    // identity is proved, and no baseline is claimed).
    let lossy = capture.transport_loss || !close.ok();
    let (status, reason) = if lossy {
        ("partial", "quarantined")
    } else {
        ("available", "none")
    };
    let detail = if lossy {
        "partial"
    } else {
        "complete_for_scope"
    };
    let settled = if close.ok() {
        "complete_for_scope"
    } else {
        "partial"
    };
    let settled_loss = if close.ok() { Some(0) } else { None };
    CoverageSource {
        source_id: LIFETIMES_SOURCE_ID.to_string(),
        capability: LIFETIMES_CAPABILITY.to_string(),
        profile_id: profile_id.to_string(),
        subject_id: LIFETIMES_SUBJECT_ID.to_string(),
        platform_cell: platform_cell.to_string(),
        address_namespace: LIFETIMES_NAMESPACE.to_string(),
        phase: LIFETIMES_PHASE.to_string(),
        status: status.to_string(),
        reason: reason.to_string(),
        window_start_ns,
        window_end_ns,
        quality: [
            ChannelQuality {
                status: detail.to_string(),
                loss: None,
            },
            ChannelQuality {
                status: settled.to_string(),
                loss: settled_loss,
            },
            ChannelQuality {
                status: "complete_for_scope".to_string(),
                loss: Some(0),
            },
            ChannelQuality {
                status: "complete_for_scope".to_string(),
                loss: Some(0),
            },
            ChannelQuality {
                status: settled.to_string(),
                loss: settled_loss,
            },
        ],
    }
}

/// Build an unavailable `object-lineage` coverage row: unwritten
/// facts stay visible as quarantined, never a silent skip.
pub fn build_unavailable_lifetimes_coverage(
    profile_id: &str,
    platform_cell: &str,
    window_start_ns: u64,
    window_end_ns: u64,
) -> CoverageSource {
    CoverageSource {
        source_id: LIFETIMES_SOURCE_ID.to_string(),
        capability: LIFETIMES_CAPABILITY.to_string(),
        profile_id: profile_id.to_string(),
        subject_id: LIFETIMES_SUBJECT_ID.to_string(),
        platform_cell: platform_cell.to_string(),
        address_namespace: LIFETIMES_NAMESPACE.to_string(),
        phase: LIFETIMES_PHASE.to_string(),
        status: "unavailable".to_string(),
        reason: "quarantined".to_string(),
        window_start_ns,
        window_end_ns,
        quality: [
            ChannelQuality {
                status: "unavailable".to_string(),
                loss: None,
            },
            ChannelQuality {
                status: "unavailable".to_string(),
                loss: None,
            },
            ChannelQuality {
                status: "unavailable".to_string(),
                loss: None,
            },
            ChannelQuality {
                status: "unavailable".to_string(),
                loss: None,
            },
            ChannelQuality {
                status: "unavailable".to_string(),
                loss: None,
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use memveil_ebpf_common::{MV_LT_LEN, MV_LT_STACK_KEY, encode_lifetime};

    fn sample_record() -> Lifetime {
        Lifetime {
            transition: MV_LT_LIVE,
            dir: MV_LT_DIR_SHARE,
            seq: 3,
            entry_ns: 100,
            exit_ns: 150,
            token: 7,
            generation: 2,
            epoch: 9,
            pages: 4,
            result: 0,
            start_page: 0x47000,
            stack: MV_LT_STACK_KEY | 5,
        }
    }

    #[test]
    fn declared_charge_matches_frozen_formula() {
        // The map-set aggregate accounting rule applied to the
        // fixed eleven-map geometry: ringbuf at byte size; array
        // and hash at max entries times key plus value (keys
        // count); per-CPU values times the possible-CPU count.
        // Any geometry drift breaks this pin, and the catalog
        // declaration must match it exactly.
        let mut nonpercpu: u64 = 0;
        let mut percpu_per_cpu: u64 = 0;
        for (name, map_type, key, value, max) in EXPECTED_LT_MAPS {
            let (key, value, max) = (u64::from(key), u64::from(value), u64::from(max));
            if map_type == BPF_MAP_TYPE_RINGBUF {
                assert_eq!((key, value), (0, 0), "{name} ring geometry");
                nonpercpu += max;
            } else if map_type == BPF_MAP_TYPE_PERCPU_ARRAY {
                nonpercpu += max * key;
                percpu_per_cpu += max * value;
            } else if map_type == BPF_MAP_TYPE_ARRAY || map_type == BPF_MAP_TYPE_HASH {
                nonpercpu += max * (key + value);
            } else {
                panic!("{name} has an unchargeable map type {map_type}");
            }
        }
        assert_eq!(EXPECTED_LT_MAPS.len(), 11);
        assert_eq!(nonpercpu, LIFETIMES_MAPS_NONPERCPU);
        assert_eq!(nonpercpu, 11321628);
        assert_eq!(percpu_per_cpu, LIFETIMES_PERCPU_PER_CPU);
        assert_eq!(percpu_per_cpu, 2336);
        let guard = crate::capture::budget::BudgetLoader::Lifetimes;
        assert_eq!(guard.declared_nonpercpu(), nonpercpu);
        assert_eq!(guard.declared_percpu(), percpu_per_cpu);
    }

    #[test]
    fn probe_source_agrees_with_geometry() {
        // The producer's expected maps, programs, and counter
        // indices name the probe's own tables: drift fails here.
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let probe = std::fs::read_to_string(root.join("crates/ebpf/src/bin/lifetimes.rs"))
            .expect("probe source reads");
        for (name, _, _, _, _) in EXPECTED_LT_MAPS {
            assert!(probe.contains(&format!("\"{name}\"")), "probe names {name}");
        }
        // The name program can be missing: it must not count or pair.
        let name = probe.find("fn mv_retained_share(").expect("name body");
        let end = probe[name..].find("/// Little-endian field").expect("end");
        for call in [
            "mv_count(",
            "mv_key(",
            "mv_poison(",
            "mv_release(",
            "mv_overflow(",
        ] {
            assert!(!probe[name..name + end].contains(call), "{call}");
        }
        for spec in lifetimes_attach_specs().iter().chain([&name_spec()]) {
            assert!(
                probe.contains(&format!("pub fn {}", spec.program)),
                "probe defines {}",
                spec.program
            );
        }
        for (index, token) in [
            (LT_CNT_ENTRIES, "MV_LT_ENTRIES"),
            (LT_CNT_EXITS, "MV_LT_EXITS"),
            (LT_CNT_MATCHED, "MV_LT_MATCHED"),
            (LT_CNT_UNMATCHED, "MV_LT_UNMATCHED"),
            (LT_CNT_EMITTED, "MV_LT_EMITTED"),
            (LT_CNT_RING_DROPS, "MV_LT_RING_DROPS"),
            (LT_CNT_OP_EXHAUSTION, "MV_LT_OPERATION_EXHAUSTION"),
            (LT_CNT_RANGE_EXHAUSTION, "MV_LT_RANGE_EXHAUSTION"),
            (LT_CNT_TOKEN_EXHAUSTION, "MV_LT_TOKEN_EXHAUSTION"),
            (LT_CNT_IDENTITY_FAILURE, "MV_LT_IDENTITY_FAILURE"),
            (LT_CNT_NESTING_EXHAUSTION, "MV_LT_NESTING_EXHAUSTION"),
            (LT_CNT_OVERFLOW, "MV_LT_OVERFLOW"),
            (LT_CNT_ACTIVE, "MV_LT_ACTIVE"),
            (LT_CNT_NEXT_TOKEN, "MV_LT_NEXT_TOKEN"),
            (LT_CNT_QUARANTINED, "MV_LT_QUARANTINED"),
        ] {
            let pin = format!("{token}: u32 = {index}");
            assert!(probe.contains(&pin), "probe pins {pin}");
        }
        assert!(probe.contains("memveil-channel:lifetimes"));
    }

    #[test]
    fn probe_binds_generation_at_entry() {
        // The retained operation carries the joined
        // (token, generation), and an exit whose bound identity
        // no longer matches the range row refuses the update on
        // the bound identity. The probe verifies once per
        // subprogram, so the pin reads its frozen shape: the
        // bound fields, the entry outputs, and the exit
        // mismatch branch.
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let probe = std::fs::read_to_string(root.join("crates/ebpf/src/bin/lifetimes.rs"))
            .expect("probe source reads");
        for marker in [
            "bound_token: u64,",
            "bound_generation: u64,",
            "bound_token: *mut u64,",
            "bound_token != token || bound_generation != generation",
            "refuse the update and quarantine the bound",
        ] {
            assert!(probe.contains(marker), "probe binds {marker}");
        }
        // The bound identity and the stack key widen the retained
        // operation to 48 bytes: the expected geometry carries it, and the
        // charge pin above reprices it.
        assert!(EXPECTED_LT_MAPS.contains(&("mv_lt_ops", BPF_MAP_TYPE_HASH, 32, 48, 4096)));
    }

    #[test]
    fn probe_range_update_is_atomic_under_spin_bit() {
        // The generation check and the status write are
        // atomic under the range row's spin bit in BOTH
        // critical sections: the entry join and the exit
        // transition each acquire with a bounded
        // compare-and-swap and release before returning; a
        // failed acquire takes the conservative overlap
        // path (row untouched, quarantined emission,
        // overlap sticky bit) instead of updating without
        // the bit. The pin scopes each section body
        // separately, so bypassing either lock fails it.
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let probe = std::fs::read_to_string(root.join("crates/ebpf/src/bin/lifetimes.rs"))
            .expect("probe source reads");
        let join_start = probe.find("unsafe fn mv_range_join(").expect("join body");
        let join_end = probe[join_start..]
            .find("\nfn mv_range_enter(")
            .expect("join end");
        let join = &probe[join_start..join_start + join_end];
        let exit_start = probe.find("fn mv_transition(").expect("transition body");
        let exit_end = probe[exit_start..]
            .find("\nfn mv_submit(")
            .expect("transition end");
        let exit = &probe[exit_start..exit_start + exit_end];
        for (section, body) in [("entry join", join), ("exit transition", exit)] {
            assert!(
                body.contains("mv_range_lock("),
                "{section} acquires the spin bit"
            );
            assert!(
                body.contains("mv_range_unlock("),
                "{section} releases the spin bit"
            );
        }
        for marker in [
            "MV_LT_LOCK_RETRIES",
            "MV_LT_OVERLAP_BIT: u32 = 15",
            "1u64 << MV_LT_OVERLAP_BIT",
            "overlap",
            "spin bit",
        ] {
            assert!(probe.contains(marker), "probe closes race: {marker}");
        }
        assert_eq!(LT_OVERFLOW_OVERLAP_BIT, 15);
    }

    #[test]
    fn preflight_helpers_accept_embedded_reject_garbage() {
        // Passive-helper characterization: the passive
        // helpers accept the embedded object and reject
        // garbage on both legs (geometry parse, member
        // resolution). The item pin above proves the
        // admission refusal end to end.
        let elf = crate::platform::runtime::embedded_object("lifetimes")
            .expect("lifetimes object embeds");
        assert!(check_lifetimes_object_geometry(elf));
        assert!(!check_lifetimes_object_geometry(&[]));
        assert!(!check_lifetimes_object_geometry(&elf[..elf.len() / 2]));
        assert!(resolve_birth_offset(&[]).is_none());
        assert!(resolve_birth_offset(&[0u8; 64]).is_none());
    }

    #[test]
    fn birth_offset_usability_rule_pins_values() {
        // The one shared definition preflight and the probe
        // both enforce: usable iff nonzero, divisible by 8,
        // and below the 65536 ceiling.
        use memveil_ebpf_common::MV_LT_BIRTH_OFF_MAX;
        assert_eq!(MV_LT_BIRTH_OFF_MAX, 65536);
        for off in [0, 1, 7, 9, 65536, 65544, u64::MAX] {
            assert!(!mv_lt_birth_offset_usable(off), "{off} unusable");
        }
        for off in [8, 16, 400, 65528] {
            assert!(mv_lt_birth_offset_usable(off), "{off} usable");
        }
    }

    #[test]
    fn probe_entry_holds_active_across_admission() {
        // Entry holds the ACTIVE ref
        // across admission, so a close-time ACTIVE==0 sample
        // after the admission write proves no entry is in
        // progress. The increment precedes the first
        // admission read, and every path that does not
        // retain an operation releases it.
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let probe = std::fs::read_to_string(root.join("crates/ebpf/src/bin/lifetimes.rs"))
            .expect("probe source reads");
        let enter = probe.find("fn mv_enter").expect("entry body");
        let end = probe[enter..]
            .find("/// Little-endian field writers")
            .expect("entry end");
        let body = &probe[enter..enter + end];
        let increment = body
            .find("mv_increment(MV_LT_ACTIVE")
            .expect("ACTIVE increment site");
        let admission = body.find("(*control).epoch").expect("first admission read");
        assert!(
            increment < admission,
            "increment precedes the admission read"
        );
        assert!(
            body.matches("mv_release()").count() >= 8,
            "every non-retain path releases"
        );
    }

    #[test]
    fn probe_exit_releases_active_after_submit() {
        // A matched exit stays counted as active through
        // submission: the exit path releases its ACTIVE ref
        // only after the transition and the ring submission
        // complete, so an ACTIVE==0 sample proves no matched
        // exit is still between pairing and submission.
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let probe = std::fs::read_to_string(root.join("crates/ebpf/src/bin/lifetimes.rs"))
            .expect("probe source reads");
        let exit = probe.find("fn mv_exit(").expect("exit body");
        let end = probe[exit..]
            .find("/// fentry on `set_memory_decrypted`")
            .expect("exit end");
        let body = &probe[exit..exit + end];
        let submit = body.find("mv_submit(&work)").expect("submission site");
        let release = body.find("mv_release()").expect("release site");
        assert!(submit < release, "the exit holds ACTIVE through submission");
    }

    #[test]
    fn probe_and_preflight_share_offset_rule() {
        // The birth-offset usability rule is one shared
        // definition: the probe enforces the shared
        // predicate on every pairing-key build instead of a
        // private ceiling, so preflight and probe can never
        // skew on which offsets are usable.
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let probe = std::fs::read_to_string(root.join("crates/ebpf/src/bin/lifetimes.rs"))
            .expect("probe source reads");
        assert!(
            probe.contains("mv_lt_birth_offset_usable"),
            "probe calls the shared predicate"
        );
        assert!(
            !probe.contains("MV_LT_OFFS_MAX"),
            "no private ceiling beside the shared one"
        );
    }

    #[test]
    fn attach_specs_exit_before_entry() {
        let specs = lifetimes_attach_specs();
        assert_eq!(specs.len(), 4);
        assert!(
            specs
                .iter()
                .take(2)
                .all(|spec| spec.kind == AttachKind::FExit)
        );
        assert!(
            specs
                .iter()
                .skip(2)
                .all(|spec| spec.kind == AttachKind::FEntry)
        );
        let programs: Vec<&str> = specs.iter().map(|spec| spec.program.as_str()).collect();
        assert_eq!(
            programs,
            vec![
                "mv_lt_dec_exit",
                "mv_lt_enc_exit",
                "mv_lt_dec_enter",
                "mv_lt_enc_enter"
            ]
        );
    }

    #[test]
    fn kept_stack_decodes_to_frame_text() {
        use memveil_ebpf_common::{MV_LT_FRAME_BYTES, MV_LT_STACK_BYTES, MV_LT_STACK_FRAMES};
        let caller_at = MV_LT_STACK_BYTES - MV_LT_FRAME_BYTES;
        let kept_at = |limit: u64, count: u64, texts: &[&str]| {
            let mut raw = [0u8; MV_LT_STACK_BYTES];
            raw[..8].copy_from_slice(&count.to_le_bytes());
            for (i, text) in texts.iter().enumerate() {
                let at = 8 + i * MV_LT_FRAME_BYTES;
                raw[at..at + text.len()].copy_from_slice(text.as_bytes());
            }
            // The direct caller has its own place; here it is the first frame.
            let first = texts[0].as_bytes();
            raw[caller_at..caller_at + first.len()].copy_from_slice(first);
            decode_stack(&raw, limit)
        };
        let kept = |count, texts: &[&str]| kept_at(17, count, texts);
        assert_eq!(kept(2, &["f", "g [m]"]), ["f", "g [m]"]);
        // Text that could not be made stays a frame.
        assert_eq!(kept(3, &["f", "", "g"]), ["f", "", "g"]);
        // The kernel cuts text at 127 bytes: it may not be the whole name.
        let cut = "x".repeat(MV_LT_FRAME_BYTES - 1);
        assert_eq!(kept(1, &[&cut]), [CUT_FRAME]);
        assert_eq!(kept(1, &[&cut[1..]]), [&cut[1..]]);
        // More frames than text: the stack goes on.
        let deep = kept(MV_LT_STACK_FRAMES as u64 + 1, &["f"; MV_LT_STACK_FRAMES]);
        assert_eq!(deep.len(), MV_LT_STACK_FRAMES + 1);
        assert_eq!(deep[MV_LT_STACK_FRAMES], MORE_FRAMES);
        let full = kept(MV_LT_STACK_FRAMES as u64, &["f"; MV_LT_STACK_FRAMES]);
        assert_eq!(full, ["f"; MV_LT_STACK_FRAMES]);
        // As many as this kernel reads at all: it may go on too.
        assert_eq!(kept_at(3, 2, &["f", "g"]), ["f", "g"]);
        assert_eq!(kept_at(2, 2, &["f", "g"]), ["f", "g", MORE_FRAMES]);
        // No direct caller in its place: nothing further up is kept.
        let mut raw = [0u8; MV_LT_STACK_BYTES];
        raw[0] = 1;
        raw[8] = b'g';
        assert_eq!(decode_stack(&raw, 17), [crate::capture::sharer::NO_CALLER]);
    }

    #[test]
    fn stack_limit_is_read_once_and_doubt_is_no_limit_known() {
        let mut limit = StackLimit::default();
        assert_eq!(limit.get(|| Some(b"3\n".to_vec())), 3);
        assert_eq!(limit.get(|| panic!("read twice")), 3);
        // One more than the text holds is as good as any number above.
        assert_eq!(StackLimit::default().get(|| Some(b"127\n".to_vec())), 17);
        for bad in [None, Some(b"".to_vec()), Some(b"many".to_vec())] {
            let mut limit = StackLimit::default();
            assert_eq!(limit.get(|| bad), 0);
            assert_eq!(limit.get(|| Some(b"127".to_vec())), 0);
        }
    }

    #[test]
    fn control_block_encodes_admission() {
        let block = encode_lifetimes_control(9, 100, 200, true, true);
        assert_eq!(block.len(), CONTROL_LEN);
        assert_eq!(u64::from_le_bytes(block[0..8].try_into().unwrap()), 9);
        assert_eq!(u64::from_le_bytes(block[8..16].try_into().unwrap()), 100);
        assert_eq!(u64::from_le_bytes(block[16..24].try_into().unwrap()), 200);
        assert_eq!(u64::from_le_bytes(block[24..32].try_into().unwrap()), 1);
        assert_eq!(u64::from_le_bytes(block[32..40].try_into().unwrap()), 1);
        assert_eq!(u64::from_le_bytes(block[40..48].try_into().unwrap()), 0);
    }

    #[test]
    fn normalize_maps_record_fields() {
        let obs = normalize_lifetime(&sample_record(), 11).expect("normalizes");
        assert_eq!(obs.token, 7);
        assert_eq!(obs.generation, 2);
        assert_eq!(obs.transition, MV_LT_LIVE);
        assert_eq!(obs.direction, MV_LT_DIR_SHARE);
        assert_eq!((obs.entry_ns, obs.exit_ns), (100, 150));
        assert_eq!(obs.seq, 3);
        assert_eq!(obs.ordinal, 11);
        assert_eq!(obs.start_page, sample_record().start_page);
        assert_eq!(obs.stack, sample_record().stack);
    }

    /// Neither notation of the planted page 0x5EC2E7, nor its bytes.
    fn assert_page_free(text: &str) {
        let text = text.to_lowercase();
        for bad in ["6210279", "5ec2e7", "231, 194, 94", "e7c25e"] {
            assert!(!text.contains(bad), "{bad} in {text}");
        }
    }

    #[test]
    fn debug_text_hides_the_page() {
        let record = Lifetime {
            start_page: 0x5EC2E7,
            stack: 0x5EC2E7,
            ..sample_record()
        };
        let raw = encode_lifetime(&record).to_vec();
        let obs = decode_observation(&raw, 0).expect("decodes");
        assert_eq!(obs.start_page, 0x5EC2E7);
        let poll = LifetimesPoll {
            ok: true,
            data: raw.clone(),
        };
        let mut capture = LifetimesCapture::new();
        capture.consume(&raw);
        for text in [
            format!("{obs:?} {obs:#?}"),
            format!("{poll:?}"),
            format!("{capture:?}"),
        ] {
            assert_page_free(&text);
        }
        assert!(format!("{obs:?}").contains("start_page: <hidden>, stack: <hidden>"));
        // Every way the decoder refuses the same bytes.
        for at in 0..raw.len() {
            let mut bad = raw.clone();
            bad[at] ^= 0xff;
            assert_page_free(&format!("{:?}", decode_lifetime(&bad).err()));
        }
        assert_page_free(&format!("{:?}", decode_lifetime(&raw[..70]).err()));
    }

    #[test]
    fn normalize_drops_marker_and_bad_transition() {
        let marker = Lifetime {
            token: 0,
            generation: 0,
            transition: MV_LT_QUARANTINED,
            ..sample_record()
        };
        assert!(normalize_lifetime(&marker, 0).is_none());
        let bad = Lifetime {
            transition: 9,
            ..sample_record()
        };
        assert!(normalize_lifetime(&bad, 0).is_none());
        let bad_dir = Lifetime {
            dir: 3,
            ..sample_record()
        };
        assert!(normalize_lifetime(&bad_dir, 0).is_none());
    }

    #[test]
    fn fixture_serves_records_then_idles() {
        let mut fixture =
            FixtureLifetimes::new(vec![sample_record()], vec![0u64; LIFETIMES_NATIVE_COUNTERS]);
        assert!(fixture.prepare(&[0u8; CONTROL_LEN]).ok);
        assert!(fixture.attach().ok);
        let first = fixture.poll(0);
        assert!(first.ok);
        assert_eq!(first.data.len(), MV_LT_LEN);
        assert_eq!(
            decode_observation(&first.data, 0).expect("decodes").token,
            7
        );
        let idle = fixture.poll(0);
        assert!(idle.ok);
        assert!(idle.data.is_empty());
        assert_eq!(
            decode_observation(&first.data, 4).expect("decodes").ordinal,
            4
        );
        let counters = fixture.counters();
        assert!(counters.ok);
        assert_eq!(counters.values.len(), LIFETIMES_NATIVE_COUNTERS);
        assert!(fixture.detach().ok);
        assert!(fixture.close().ok);
    }

    #[test]
    fn ingest_stamps_capture_wide_ordinals() {
        // Ring order stamps ordinals 0, 1 even when the
        // per-CPU wire sequences rewind or collide: the
        // ordinal is the capture-wide identity.
        use super::Consumed;
        let mut capture = LifetimesCapture::new();
        let rewind = Lifetime {
            seq: 10,
            ..sample_record()
        };
        let collide = Lifetime {
            seq: 10,
            entry_ns: 200,
            exit_ns: 250,
            ..sample_record()
        };
        assert_eq!(
            capture.consume(&encode_lifetime(&rewind)),
            Consumed::Observation
        );
        assert_eq!(
            capture.consume(&encode_lifetime(&collide)),
            Consumed::Observation
        );
        assert_eq!(capture.observations.len(), 2);
        assert_eq!(capture.observations[0].ordinal, 0);
        assert_eq!(capture.observations[1].ordinal, 1);
        assert_eq!(capture.observations[0].seq, 10);
        assert_eq!(capture.observations[1].seq, 10);
    }

    #[test]
    fn capture_counts_invalid_and_folds_loss() {
        use super::Consumed;
        let mut capture = LifetimesCapture::new();
        assert_eq!(
            capture.consume(&encode_lifetime(&sample_record())),
            Consumed::Observation
        );
        assert_eq!(capture.consume(&[0u8; 10]), Consumed::Invalid);
        let marker = Lifetime {
            token: 0,
            generation: 0,
            transition: MV_LT_QUARANTINED,
            ..sample_record()
        };
        assert_eq!(capture.consume(&encode_lifetime(&marker)), Consumed::Marker);
        assert_eq!(capture.observations.len(), 1);
        assert_eq!(capture.invalid_records, 2);
        assert!(capture.transport_loss);
        let mut clean = LifetimesCapture::new();
        clean.fold_counters(&LifetimesCounters {
            ok: true,
            values: vec![0u64; LIFETIMES_NATIVE_COUNTERS],
        });
        assert!(!clean.transport_loss);
        let mut lossy = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
        lossy[LT_CNT_UNMATCHED] = 1;
        clean.fold_counters(&LifetimesCounters {
            ok: true,
            values: lossy.clone(),
        });
        assert!(clean.transport_loss && !clean.records_lost);
        assert!(capture.records_lost, "the ten bytes");
        // A marker alone is an exit without an entry too.
        let mut late = LifetimesCapture::new();
        late.consume(&encode_lifetime(&marker));
        assert!(late.transport_loss && !late.records_lost);
        lossy[LT_CNT_RING_DROPS] = 1;
        clean.fold_counters(&LifetimesCounters {
            ok: true,
            values: lossy,
        });
        assert!(clean.records_lost);
    }

    #[test]
    fn coverage_row_validates() {
        let clean = LifetimesCapture::new();
        let close = LifetimesCloseHealth::clean();
        let row = build_lifetimes_coverage("synthetic-lt-1", "sev-snp", 100, 200, &clean, &close);
        assert_eq!(row.status, "available");
        assert_eq!(row.reason, "none");
        row.validate().expect("clean row validates");
        let mut lossy = LifetimesCapture::new();
        lossy.transport_loss = true;
        let row = build_lifetimes_coverage("synthetic-lt-1", "sev-snp", 100, 200, &lossy, &close);
        assert_eq!(row.status, "partial");
        assert_eq!(row.reason, "quarantined");
        row.validate().expect("lossy row validates");
    }

    #[test]
    fn close_health_grades_coverage_row() {
        // A failed close leg quarantines the row
        // and unproves the cutoff — terminal leaves
        // complete_for_scope with no zero-loss claim — while
        // a clean close keeps terminal complete.
        use crate::model::exposure::{AGGREGATE, DETAIL, TERMINAL};
        let clean = LifetimesCapture::new();
        let close = LifetimesCloseHealth::clean();
        let row = build_lifetimes_coverage("synthetic-lt-1", "sev-snp", 100, 200, &clean, &close);
        assert_eq!(row.quality[TERMINAL].status, "complete_for_scope");
        assert_eq!(row.quality[TERMINAL].loss, Some(0));
        for failed in [
            LifetimesCloseHealth {
                control_ok: false,
                ..LifetimesCloseHealth::clean()
            },
            LifetimesCloseHealth {
                drain_ok: false,
                ..LifetimesCloseHealth::clean()
            },
            LifetimesCloseHealth {
                detach_ok: false,
                ..LifetimesCloseHealth::clean()
            },
        ] {
            let row =
                build_lifetimes_coverage("synthetic-lt-1", "sev-snp", 100, 200, &clean, &failed);
            assert_eq!(row.status, "partial");
            assert_eq!(row.reason, "quarantined");
            assert_eq!(row.quality[DETAIL].status, "partial");
            assert_eq!(row.quality[AGGREGATE].status, "partial");
            assert_eq!(row.quality[TERMINAL].status, "partial");
            assert_eq!(row.quality[TERMINAL].loss, None);
            row.validate().expect("graded row validates");
        }
    }

    #[test]
    fn embedded_object_parses_with_frozen_inventory() {
        // Offline loadable-shape proof (no kernel needed):
        // the embedded object parses, carries the five
        // frozen programs and eleven frozen maps, and keeps
        // BTF for the verifier.
        let bytes = crate::platform::runtime::embedded_object("lifetimes")
            .expect("lifetimes object embedded");
        let object = aya_obj::Object::parse(bytes).expect("object parses");
        for program in [
            "mv_lt_dec_enter",
            "mv_lt_dec_exit",
            "mv_lt_enc_enter",
            "mv_lt_enc_exit",
            "mv_lt_dec_name",
        ] {
            assert!(object.programs.contains_key(program), "program {program}");
        }
        assert_eq!(object.programs.len(), 5);
        for (name, _, _, _, _) in EXPECTED_LT_MAPS {
            assert!(object.maps.contains_key(name), "map {name}");
        }
        assert_eq!(object.maps.len(), 11);
        assert!(object.btf.is_some(), "object keeps BTF");
    }

    #[test]
    fn runtime_leg_requires_snp_without_conflict() {
        assert!(lifetimes_runtime_ok("snp", "", "snp"));
        assert!(!lifetimes_runtime_ok("ordinary", "", "snp"));
        assert!(!lifetimes_runtime_ok("snp", "conflict", "snp"));
        assert!(!lifetimes_runtime_ok("", "", "snp"));
        assert!(!lifetimes_runtime_ok("snp", "", ""));
    }

    #[test]
    fn runtime_leg_generalizes_per_required_technology() {
        // The leg judges the required technology, never a
        // hardcoded one: TDX evidence binds a TDX-required
        // leg and refuses an SNP-required one, and the
        // mirror holds for SNP evidence.
        assert!(lifetimes_runtime_ok("tdx", "", "tdx"));
        assert!(!lifetimes_runtime_ok("snp", "", "tdx"));
        assert!(!lifetimes_runtime_ok("tdx", "", "snp"));
        assert!(!lifetimes_runtime_ok("tdx", "conflict", "tdx"));
    }

    #[test]
    fn required_binding_three_arms() {
        // A declared document yields its pair; the retained
        // SNP document without the key yields the SNP
        // standalone pair; any other document without the
        // key yields the empty pair, which refuses.
        use crate::platform::profiles::Profile;
        let declared = Profile {
            profile_id: "linux-7.0.14-x86-lifetimes-tdx".to_string(),
            runtime_technology: "tdx".to_string(),
            ..Profile::default()
        };
        assert_eq!(
            lifetimes_required_binding(&declared),
            ("tdx".to_string(), String::new())
        );
        let paravisor = Profile {
            profile_id: "linux-7.0.14-x86-lifetimes-hyperv-snp-paravisor".to_string(),
            runtime_technology: "snp".to_string(),
            runtime_topology: "hyperv-paravisor".to_string(),
            ..Profile::default()
        };
        assert_eq!(
            lifetimes_required_binding(&paravisor),
            ("snp".to_string(), "hyperv-paravisor".to_string())
        );
        let retained = Profile {
            profile_id: LIFETIMES_RETAINED_SNP_ID.to_string(),
            ..Profile::default()
        };
        assert_eq!(
            lifetimes_required_binding(&retained),
            ("snp".to_string(), String::new())
        );
        let other = Profile {
            profile_id: "linux-x86_64-7.0-reference".to_string(),
            ..Profile::default()
        };
        assert_eq!(
            lifetimes_required_binding(&other),
            (String::new(), String::new())
        );
    }
}
