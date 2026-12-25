// SPDX-License-Identifier: GPL-3.0-or-later
//! Object-lifetimes producer: the `lifetimes` channel backend,
//! normalization, and coverage builders.
//!
//! An attach-based channel: a native backend loads the `lifetimes` object
//! transiently per capture, installs the host-resolved birth
//! offset plus the admission control block, attaches the four
//! set_memory hooks (exits before entries), and drains
//! transition records from the ring; fixtures script decoded
//! records and counters. Normalization decodes wire bytes
//! into resolver observations (unattributable markers drop
//! counted), and the builders assemble the `object-lifetimes`
//! coverage row. Identity resolution itself lives in
//! [`lifetime_resolver`](super::lifetime_resolver).

use super::dma::{MissingPart, refused_by_kernel, short_error};
use super::lifetime_resolver::LifetimeObservation;
use super::sharer::{MORE_FRAMES, from_caller};
use crate::bpf::attach::{AttachKind, AttachSpec};
use crate::bpf::maps::{BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_HASH, BPF_MAP_TYPE_RINGBUF};
use crate::bpf::poll::open_consumer;
use crate::model::exposure::{ChannelQuality, CoverageSource};
use crate::platform::btf::MAX_KERNEL_BTF_BYTES;
use crate::platform::btf::resolve_btf_member;
use crate::platform::hooks::{self, LIFETIMES_REFUSED};
use crate::platform::live_types::{LiveVerdict, live_refuse, live_unknown};
use crate::platform::outcome::OpOut;
use crate::platform::reader::read_host_file;
use crate::platform::runtime::object;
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
pub const LIFETIMES_SOURCE_ID: &str = "object-lifetimes";
/// Owning capability of the producer.
pub const LIFETIMES_CAPABILITY: &str = "object-lifetimes";
/// Subject class of the producer (frozen catalog entry).
pub const LIFETIMES_SUBJECT_ID: &str = "guest-kernel-allocator";
/// Address namespace of lifetime observations.
pub const LIFETIMES_NAMESPACE: &str = "session_token";
/// Capture phase of the producer.
pub const LIFETIMES_PHASE: &str = "observed";

/// Refusal code: this kernel lacks a hook or a field.
pub const LIFETIMES_NOT_AVAILABLE: &str = "object-lifetimes-not-available";
/// Refusal code: no identified AMD SEV or TDX guest.
pub const LIFETIMES_RUNTIME_TECHNOLOGY_NOT_BOUND: &str = "lifetimes_runtime_technology_not_bound";
/// Refusal code: the signs of Hyper-V contradict each other.
pub const LIFETIMES_PEER_TOPOLOGY_NOT_BOUND: &str = "lifetimes_peer_topology_not_bound";
/// Lifetimes control block length in bytes.
pub const CONTROL_LEN: usize = 48;
/// Ring poll sleep step while waiting for a record.
const POLL_STEP: Duration = Duration::from_millis(2);
/// Live BTF path for the task-birth offset resolution.
const VMLINUX_BTF: &str = "/sys/kernel/btf/vmlinux";

/// Expected live geometry: (name, type, key, value, max entries).
pub const EXPECTED_LT_MAPS: [(&str, u32, u32, u32, u32); 12] = [
    ("mv_lt_control", BPF_MAP_TYPE_ARRAY, 4, 48, 1),
    ("mv_lt_counts", BPF_MAP_TYPE_ARRAY, 4, 8, 15),
    ("mv_lt_sequence", BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 1),
    ("mv_lt_tasks", BPF_MAP_TYPE_HASH, 32, 16, 4096),
    ("mv_lt_ops", BPF_MAP_TYPE_HASH, 32, 48, 4096),
    ("mv_lt_ranges", BPF_MAP_TYPE_HASH, 16, 24, 4096),
    ("mv_lifetimes", BPF_MAP_TYPE_RINGBUF, 0, 0, 8388608),
    ("mv_lt_offs", BPF_MAP_TYPE_ARRAY, 4, 8, 3),
    ("mv_lt_refused", BPF_MAP_TYPE_ARRAY, 4, 8, 1),
    ("mv_lt_stacks", BPF_MAP_TYPE_HASH, 8, 2184, 1024),
    ("mv_lt_scratch", BPF_MAP_TYPE_PERCPU_ARRAY, 4, 2328, 1),
    (".rodata", BPF_MAP_TYPE_ARRAY, 4, 4, 1),
];

/// Retained observations per capture: the persistence cap for
/// identity lines doubles as the memory bound. Overflow drops
/// counted with transport loss; detail past the bound is
/// unresolvable, never silently merged.
pub const LIFETIMES_MAX_RETAINED: usize = 65536;
/// Native counter count.
pub const LIFETIMES_NATIVE_COUNTERS: usize = 15;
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
/// Sticky overflow bit: a range-row update took the
/// generation-overlap fallback. Bits
/// 0-14 keep their counter-wrap meaning; the existing
/// whole-word fold grades this bit as transport loss.
pub const LT_OVERFLOW_OVERLAP_BIT: u32 = 15;

/// Attach specs in attach order (the frozen `attach` list).
pub fn lifetimes_attach_specs() -> Vec<AttachSpec> {
    hooks::specs(hooks::LIFETIMES.hooks)
}

/// The optional programs: one names the caller of a share, one counts the
/// requests for a buffer that the kernel refused.
fn optional_specs() -> Vec<AttachSpec> {
    let parts = hooks::LIFETIMES.parts.iter();
    parts.flat_map(|part| hooks::specs(part.hooks)).collect()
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
/// release.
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
    /// Requests for a buffer in the I/O bounce pool that the kernel refused
    /// since the attach; `None` where they are not counted.
    fn refused_maps(&self) -> Option<u64> {
        None
    }
    /// Parts that do not record, and why: the attach adds what the kernel
    /// refuses.
    fn missing(&self) -> Vec<MissingPart> {
        Vec::new()
    }
}

/// Normalize one decoded wire record into a resolver observation.
/// The unattributable marker (token 0) normalizes to `None`: the
/// caller counts it as transport loss evidence, never as an
/// observation. The caller supplies the capture-wide ingest
/// ordinal: ring order in production, scripted order in
/// fixtures and tests.
pub fn normalize_lifetime(record: &Lifetime, ordinal: u64) -> Option<LifetimeObservation> {
    // A damaged record can end before it starts. An unseen entry is 0.
    if record.token == 0 || record.entry_ns > record.exit_ns {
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
    /// True once the program that counts refused requests is attached.
    counts_refused: bool,
    /// Read once, when the first stack is.
    stack_limit: StackLimit,
}

/// Load and attach one exit program.
fn attach_exit(bpf: &mut Ebpf, spec: &AttachSpec, types: &Btf) -> Result<LifetimesLink, String> {
    let program = spec.program.clone();
    let raw = bpf.program_mut(&program);
    let raw = raw.ok_or_else(|| format!("no program {program}"))?;
    let typed: &mut FExit = raw.try_into().map_err(|e| short_error(&e))?;
    typed
        .load(&spec.target_a, types)
        .map_err(|e| short_error(&e))?;
    let id = typed.attach().map_err(|e| short_error(&e))?;
    Ok(LifetimesLink::Exit { program, id })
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
/// loading: the six frozen programs plus the twelve frozen
/// maps at their exact geometry, nothing more.
#[cfg(test)]
fn check_lifetimes_object_geometry(elf: &[u8]) -> bool {
    let object = match aya_obj::Object::parse(elf) {
        Ok(object) => object,
        Err(_) => return false,
    };
    let specs = lifetimes_attach_specs();
    let optional = optional_specs();
    if object.programs.len() != specs.len() + optional.len() {
        return false;
    }
    for spec in specs.iter().chain(&optional) {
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

/// The byte offset of `task_struct.start_boottime`, or why it is unusable.
pub(crate) fn checked_birth_offset(btf: &[u8]) -> Result<u64, LiveVerdict> {
    let resolved = resolve_btf_member(btf, "task_struct", "start_boottime");
    if !resolved.ok {
        return Err(live_unknown(format!(
            "object-lifetimes offsets unavailable: {}",
            resolved.message
        )));
    }
    if resolved.ambiguous {
        return Err(live_refuse(
            "object-lifetimes offsets unavailable: task_struct.start_boottime ambiguous"
                .to_string(),
        ));
    }
    if resolved.bitfield {
        return Err(live_refuse(
            "object-lifetimes offsets unavailable: task_struct.start_boottime is a bitfield"
                .to_string(),
        ));
    }
    if !resolved.found {
        return Err(live_refuse(
            "object-lifetimes offsets unavailable: task_struct.start_boottime not found"
                .to_string(),
        ));
    }
    if resolved.bit_size != 64 || resolved.bit_offset < 0 || resolved.bit_offset % 8 != 0 {
        return Err(live_refuse(format!(
            "object-lifetimes offsets unavailable: task_struct.start_boottime size {}",
            resolved.bit_size
        )));
    }
    // What is left is the usability rule that the probe enforces too.
    resolve_birth_offset(btf).ok_or_else(|| {
        live_refuse(
            "object-lifetimes offsets unavailable: task_struct.start_boottime unusable".to_string(),
        )
    })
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
    pub(crate) preflighted_offset: Option<u64>,
    /// Where the programs attach, in order.
    pub(crate) sites: Vec<AttachSpec>,
    /// Where the programs attach that can be missing.
    pub(crate) optional: Vec<AttachSpec>,
    /// Parts that do not record, and why.
    missing: Vec<MissingPart>,
    /// Owned session while open.
    session: Option<NativeSession>,
}

impl NativeLifetimes {
    /// A closed source; call [`NativeLifetimes::setup`] next.
    pub fn new() -> Self {
        Self {
            elf: Vec::new(),
            preflighted_offset: None,
            sites: lifetimes_attach_specs(),
            optional: optional_specs(),
            missing: Vec::new(),
            session: None,
        }
    }

    /// Stage the object bytes.
    pub fn setup(&mut self, elf: Vec<u8>) {
        self.elf = elf;
    }

    /// Attach where the check of the kernel found the hooks, and the programs
    /// that can be missing.
    pub fn set_sites(
        &mut self,
        sites: Vec<AttachSpec>,
        optional: Vec<AttachSpec>,
        missing: Vec<MissingPart>,
    ) {
        (self.sites, self.optional, self.missing) = (sites, optional, missing);
    }

    /// Where an optional program attaches, if it does.
    fn optional(&self, program: &str) -> Option<AttachSpec> {
        let mut all = self.optional.iter();
        all.find(|site| site.program == program).cloned()
    }

    /// Carry the admission-preflighted birth offset into the
    /// loader: prepare writes it verbatim instead of
    /// re-resolving.
    pub fn set_preflighted_offset(&mut self, offset: u64) {
        self.preflighted_offset = Some(offset);
    }

    /// Stage the built-in object bytes.
    pub fn setup_embedded(&mut self) {
        self.setup(object::LIFETIMES.to_vec());
    }

    /// Resolve the `task_struct.start_boottime` byte offset from live
    /// BTF: the carried preflight value when admission set
    /// one, else a live re-resolution.
    fn birth_offset(&self) -> Option<u64> {
        if let Some(offset) = self.preflighted_offset {
            return Some(offset);
        }
        let data = read_host_file(VMLINUX_BTF, "btf", MAX_KERNEL_BTF_BYTES).ok()?;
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
            return refused("object-lifetimes already open");
        }
        if self.elf.len() < 64 || self.elf[0..4] != [0x7f, b'E', b'L', b'F'] {
            return refused("object-lifetimes open/load unavailable");
        }
        let mut loader = EbpfLoader::new();
        let live_btf = Btf::from_sys_fs().ok();
        loader.btf(live_btf.as_ref());
        let mut bpf = match loader.load(&self.elf) {
            Ok(bpf) => bpf,
            Err(_) => return refused("object-lifetimes open/load unavailable"),
        };
        for (name, want_type, want_key, want_value, want_max) in EXPECTED_LT_MAPS {
            let geometry = live_geometry(&bpf, name);
            if geometry != Some((want_type, want_key, want_value, want_max)) {
                return refused("object-lifetimes map geometry");
            }
        }
        let Some(offset) = self.birth_offset() else {
            return refused("object-lifetimes offsets unavailable");
        };
        if !write_array_u64(&mut bpf, "mv_lt_offs", 0, offset)
            || read_array_u64(&bpf, "mv_lt_offs", 0) != Some(offset)
        {
            return refused("object-lifetimes offsets unavailable");
        }
        let consumer = match bpf.map("mv_lifetimes") {
            Some(map) => match open_consumer(map, "mv_lifetimes") {
                Ok(consumer) => consumer,
                Err(_) => return refused("object-lifetimes open/load unavailable"),
            },
            None => return refused("object-lifetimes open/load unavailable"),
        };
        let session = NativeSession {
            bpf,
            consumer,
            links: Vec::new(),
            names_refused: false,
            counts_refused: false,
            stack_limit: StackLimit::default(),
        };
        for index in 0..LIFETIMES_NATIVE_COUNTERS {
            match read_array_u64(&session.bpf, "mv_lt_counts", index as u32) {
                Some(0) => {}
                _ => return refused("object-lifetimes initial counters unavailable"),
            }
        }
        self.session = Some(session);
        self.control(control)
    }

    fn attach(&mut self) -> OpOut {
        let (name, refused_maps) = (
            self.optional("mv_lt_dec_name"),
            self.optional("mv_lt_map_refused"),
        );
        let Some(session) = self.session.as_mut() else {
            return refused("object-lifetimes not open");
        };
        if !session.links.is_empty() {
            return refused("object-lifetimes attach failed");
        }
        let live_btf = match Btf::from_sys_fs() {
            Ok(btf) => btf,
            Err(_) => return refused("object-lifetimes attach failed"),
        };
        for spec in self.sites.clone() {
            // The kernel runs the program attached last first: this one names
            // what the entry program after it retained. Refused, it costs the
            // names only.
            if spec.program == "mv_lt_dec_enter" {
                let link = name.as_ref().and_then(|name| {
                    let raw = session.bpf.program_mut(&name.program)?;
                    let typed = <&mut FEntry>::try_from(raw).ok()?;
                    typed.load(&name.target_a, &live_btf).ok()?;
                    let id = typed.attach().ok()?;
                    let program = name.program.clone();
                    Some(LifetimesLink::Enter { program, id })
                });
                session.names_refused = link.is_none();
                session.links.extend(link);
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
                return refused("object-lifetimes attach failed");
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
                    return refused("object-lifetimes attach failed");
                }
            }
        }
        if let Some(spec) = refused_maps {
            match attach_exit(&mut session.bpf, &spec, &live_btf) {
                Ok(link) => {
                    session.links.push(link);
                    session.counts_refused = true;
                }
                Err(why) => {
                    let part = &LIFETIMES_REFUSED;
                    self.missing.push((part, refused_by_kernel(&why)));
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
            return refused("object-lifetimes control unavailable");
        };
        if value.len() != CONTROL_LEN {
            return refused("object-lifetimes control unavailable");
        }
        let mut block = [0u8; CONTROL_LEN];
        block.copy_from_slice(value);
        if !write_array_bytes(&mut session.bpf, "mv_lt_control", 0, block) {
            return refused("object-lifetimes control write/readback failed");
        }
        match read_array_bytes::<CONTROL_LEN>(&session.bpf, "mv_lt_control", 0) {
            Some(actual) if actual == block => OpOut {
                ok: true,
                message: String::new(),
            },
            _ => refused("object-lifetimes control write/readback failed"),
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

    fn refused_maps(&self) -> Option<u64> {
        let session = self.session.as_ref().filter(|s| s.counts_refused)?;
        read_array_u64(&session.bpf, "mv_lt_refused", 0)
    }

    fn missing(&self) -> Vec<MissingPart> {
        self.missing.clone()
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
            refused("object-lifetimes detach failed")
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
            return refused("object-lifetimes close failed");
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
#[cfg(feature = "test-door")]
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
    /// Scripted number of refused requests.
    refused_maps: Option<u64>,
    /// Scripted reason why the kernel refuses the counter at the attach.
    refuses_counter: Option<String>,
    missing: Vec<MissingPart>,
}

#[cfg(feature = "test-door")]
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
            refused_maps: None,
            refuses_counter: None,
            missing: Vec::new(),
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
            refused_maps: None,
            refuses_counter: None,
            missing: Vec::new(),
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

    /// Script the requests for a buffer that the kernel refused.
    pub fn with_refused(mut self, requests: u64) -> Self {
        self.refused_maps = Some(requests);
        self
    }

    /// Script a kernel that refuses the program that counts them.
    pub fn without_refused(mut self, why: &str) -> Self {
        self.refuses_counter = Some(why.to_string());
        self
    }

    /// Rebase one scripted record onto the installed control.
    /// A scripted entry of zero is the unmatched-exit marker,
    /// not offset zero: it survives rebasing as unknown.
    fn rebase(&self, record: &Lifetime) -> Lifetime {
        let mut rebased = *record;
        if !self.relative {
            // A scripted 0 is the epoch that the program would write.
            if record.epoch == 0 {
                rebased.epoch = self.epoch;
            }
            return rebased;
        }
        rebased.epoch = self.epoch;
        if record.entry_ns != 0 {
            rebased.entry_ns = self.base_ns.saturating_add(record.entry_ns);
        }
        rebased.exit_ns = self.base_ns.saturating_add(record.exit_ns);
        rebased
    }
}

#[cfg(feature = "test-door")]
impl LifetimesKernel for FixtureLifetimes {
    fn prepare(&mut self, _control: &[u8]) -> OpOut {
        self.open = true;
        OpOut {
            ok: true,
            message: String::new(),
        }
    }

    fn attach(&mut self) -> OpOut {
        if let Some(why) = &self.refuses_counter {
            self.missing
                .push((&LIFETIMES_REFUSED, refused_by_kernel(why)));
        }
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

    fn refused_maps(&self) -> Option<u64> {
        self.refused_maps
    }

    fn missing(&self) -> Vec<MissingPart> {
        self.missing.clone()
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
    pub fn consume(&mut self, raw: &[u8], epoch: u64) -> Consumed {
        let ordinal = self.next_ordinal;
        // The program writes the epoch of its control block: another one is damage.
        let seen = decode_observation(raw, ordinal).filter(|obs| obs.epoch == epoch);
        match seen {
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

/// Build the `object-lifetimes` coverage row for one capture.
pub fn build_lifetimes_coverage(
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

/// Build an unavailable `object-lifetimes` coverage row: unwritten
/// facts stay visible as quarantined, never a silent skip.
pub fn build_unavailable_lifetimes_coverage(
    platform_cell: &str,
    window_start_ns: u64,
    window_end_ns: u64,
) -> CoverageSource {
    CoverageSource {
        source_id: LIFETIMES_SOURCE_ID.to_string(),
        capability: LIFETIMES_CAPABILITY.to_string(),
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
        // fixed twelve-map geometry: ringbuf at byte size; array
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
        assert_eq!(EXPECTED_LT_MAPS.len(), 12);
        assert_eq!(nonpercpu, 11321640);
        assert_eq!(percpu_per_cpu, 2336);
        let guard = crate::capture::budget::BudgetLoader::Lifetimes;
        assert_eq!(guard.declared_nonpercpu(), nonpercpu);
        assert_eq!(guard.declared_percpu(), percpu_per_cpu);
    }

    #[test]
    fn probe_counts_where_the_reader_reads() {
        // The probe has its own copy of the counter numbers, and most
        // of these counters stay zero in every live test.
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let probe = std::fs::read_to_string(root.join("crates/ebpf/src/bin/lifetimes.rs"))
            .expect("probe source reads");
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
        for (index, token) in [
            (0, "MV_LT_ENTRIES"),
            (1, "MV_LT_EXITS"),
            (2, "MV_LT_MATCHED"),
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
            (13, "MV_LT_NEXT_TOKEN"),
            (14, "MV_LT_QUARANTINED"),
        ] {
            let pin = format!("{token}: u32 = {index}");
            assert!(probe.contains(&pin), "probe pins {pin}");
        }
    }

    #[test]
    fn preflight_helpers_accept_embedded_reject_garbage() {
        // Passive-helper characterization: the passive
        // helpers accept the embedded object and reject
        // garbage on both legs (geometry parse, member
        // resolution). The item pin above proves the
        // admission refusal end to end.
        let elf = crate::platform::runtime::object::LIFETIMES;
        assert!(check_lifetimes_object_geometry(elf));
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
        capture.consume(&raw, sample_record().epoch);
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
    fn a_record_of_another_epoch_is_invalid() {
        let mut capture = LifetimesCapture::new();
        let (raw, epoch) = (encode_lifetime(&sample_record()), sample_record().epoch);
        assert_eq!(capture.consume(&raw, epoch), Consumed::Observation);
        assert_eq!(capture.consume(&raw, epoch + 1), Consumed::Invalid);
        assert!(capture.transport_loss);
    }

    #[test]
    fn a_record_that_ends_before_it_starts_is_lost() {
        let mut record = sample_record();
        (record.entry_ns, record.exit_ns) = (40, 40);
        assert!(normalize_lifetime(&record, 0).is_some());
        record.exit_ns = 39;
        assert!(normalize_lifetime(&record, 0).is_none());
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
            capture.consume(&encode_lifetime(&rewind), sample_record().epoch),
            Consumed::Observation
        );
        assert_eq!(
            capture.consume(&encode_lifetime(&collide), sample_record().epoch),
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
            capture.consume(&encode_lifetime(&sample_record()), sample_record().epoch),
            Consumed::Observation
        );
        assert_eq!(
            capture.consume(&[0u8; 10], sample_record().epoch),
            Consumed::Invalid
        );
        let marker = Lifetime {
            token: 0,
            generation: 0,
            transition: MV_LT_QUARANTINED,
            ..sample_record()
        };
        assert_eq!(
            capture.consume(&encode_lifetime(&marker), sample_record().epoch),
            Consumed::Marker
        );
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
        late.consume(&encode_lifetime(&marker), sample_record().epoch);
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
        let row = build_lifetimes_coverage("sev-snp", 100, 200, &clean, &close);
        assert_eq!(row.status, "available");
        assert_eq!(row.reason, "none");
        row.validate().expect("clean row validates");
        let mut lossy = LifetimesCapture::new();
        lossy.transport_loss = true;
        let row = build_lifetimes_coverage("sev-snp", 100, 200, &lossy, &close);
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
        let row = build_lifetimes_coverage("sev-snp", 100, 200, &clean, &close);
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
            let row = build_lifetimes_coverage("sev-snp", 100, 200, &clean, &failed);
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
        // the embedded object parses, carries the six
        // frozen programs and twelve frozen maps, and keeps
        // BTF for the verifier.
        let bytes = crate::platform::runtime::object::LIFETIMES;
        let object = aya_obj::Object::parse(bytes).expect("object parses");
        for program in [
            "mv_lt_dec_enter",
            "mv_lt_dec_exit",
            "mv_lt_enc_enter",
            "mv_lt_enc_exit",
            "mv_lt_dec_name",
            "mv_lt_map_refused",
        ] {
            assert!(object.programs.contains_key(program), "program {program}");
        }
        assert_eq!(object.programs.len(), 6);
        for (name, _, _, _, _) in EXPECTED_LT_MAPS {
            assert!(object.maps.contains_key(name), "map {name}");
        }
        assert_eq!(object.maps.len(), 12);
        assert!(object.btf.is_some(), "object keeps BTF");
    }
}
