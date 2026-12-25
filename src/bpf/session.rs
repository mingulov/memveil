// SPDX-License-Identifier: GPL-3.0-or-later
//! One channel object under Aya: open, load, attach, poll, maps, detach,
//! close.
//!
//! State machine per session: opened (ELF parsed and sanity-checked) then
//! loaded (kernel maps created, live geometry verified) then attached
//! (programs linked). `close` releases everything and is idempotent;
//! dropping a session releases it too.

use super::attach::{AttachKind, AttachSpec};
use super::kernel_types;
use super::link::{self, Link};
use super::maps::{MAPPING_ROOM, MAPPING_TABLE, MapGeometry, MapSpec, check_maps_loaded};
use super::offsets::{encode_copy_offsets, validate_copy_offsets};
use super::poll::{Frame, Stats, decode_frame, open_consumer};
use super::refusal::{KernelNo, program_for};
use aya::maps::{Array, Map, MapData, RingBuf};
use aya::programs::Program;
use aya::{Btf, Ebpf, EbpfLoader};
use memveil_ebpf_common::{
    CopyOffsets, MV_OFFSETS_TABLE_LEN, MV_SAMPLE_LEN, MV_SAMPLE_LIMIT, decode_offsets_table,
    mv_keep_limit,
};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Attempt ring map name.
const RING_ATTEMPT: &str = "mv_attempts";
/// Lifecycle ring map name.
const RING_LIFECYCLE: &str = "mv_lifecycle";
/// Copy ring map name.
const RING_COPY: &str = "mv_copies";

/// Counter map name.
const MAP_COUNTS: &str = "mv_counts";
/// Attempt offsets-table map name.
const MAP_OFFSETS: &str = "mv_offsets";
/// Copy field-table map name.
const MAP_COPY_OFFS: &str = "mv_copy_offs";
/// Start-gate map name.
const MAP_GATE: &str = "mv_gate";
/// Copy fallback map name.
const MAP_COPY_FB: &str = "mv_copy_fb";
/// The limit of `--one-of` and what it left out.
const MAP_SAMPLE: &str = "mv_sample";
/// The same of the mapping probes, and the mappings without an id.
const MAP_MAP_FB: &str = "mv_map_fb";

/// Counter map keys.
const COUNT_KEYS: u32 = 6;
/// Fallback armed slot: exactly 1 arms the exit.
const FB_ARMED_KEY: u32 = 3;

/// Sleep between two looks at an empty ring: a quiet guest is woken 40 times a
/// second, and the rings hold far more than comes in this time.
pub(crate) const POLL_STEP: Duration = Duration::from_millis(25);

/// One capture channel: the ELF plus its ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    /// Tracepoint object, channel 0.
    Attempt,
    /// Lifecycle tracing object, channel 1.
    Lifecycle,
    /// Copy tracing object, channel 2.
    Copy,
}

impl Channel {
    /// Channel for a ring name, if frozen.
    pub fn from_ring(ring: &str) -> Option<Channel> {
        match ring {
            RING_ATTEMPT => Some(Channel::Attempt),
            RING_LIFECYCLE => Some(Channel::Lifecycle),
            RING_COPY => Some(Channel::Copy),
            _ => None,
        }
    }

    /// Expected program-section counts `(prefix, count)` for the open-time
    /// sanity check: the wrong ELF for a channel is refused unprivileged,
    /// before any syscall.
    fn expected_sections(self) -> &'static [(&'static str, usize)] {
        match self {
            Channel::Attempt => &[("tracepoint/", 1)],
            Channel::Lifecycle => &[("fentry/", 3), ("fexit/", 2)],
            Channel::Copy => &[("fentry/", 3), ("fexit/", 1)],
        }
    }
}

impl std::fmt::Display for Channel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Channel::Attempt => f.write_str("attempt"),
            Channel::Lifecycle => f.write_str("lifecycle"),
            Channel::Copy => f.write_str("copy"),
        }
    }
}

/// Loader failure. Messages are self-describing and name the channel,
/// program, map, or hook at fault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionError {
    /// `open` refused the ELF or ring.
    Open(String),
    /// Call on a closed session.
    NotOpen(String),
    /// Call needing `load` first.
    NotLoaded(String),
    /// Geometry gate refusal.
    Geometry(String),
    /// The object is not as it should be.
    Load(String),
    /// Attach without a site, or twice; a failed detach.
    Attach(String),
    /// The kernel took a program or its hook not.
    Kernel(KernelNo),
    /// Map info/read/write failure (names the map).
    Map(String),
    /// Poll failure.
    Poll(String),
    /// Offsets resolution/install failure.
    Offsets(String),
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            SessionError::Open(message)
            | SessionError::NotOpen(message)
            | SessionError::NotLoaded(message)
            | SessionError::Geometry(message)
            | SessionError::Load(message)
            | SessionError::Attach(message)
            | SessionError::Map(message)
            | SessionError::Poll(message)
            | SessionError::Offsets(message) => message,
            SessionError::Kernel(no) => &no.message,
        };
        f.write_str(message)
    }
}

impl std::error::Error for SessionError {}

/// Programs this session loaded: program name to the (kind, target_a,
/// target_b) it was loaded for. Detach drops links but leaves programs
/// loaded, so re-attach must skip the load; the recorded target guards
/// against silently attaching a program loaded for another site.
type LoadedMap = HashMap<String, (AttachKind, String, String)>;

/// Record a fresh program load.
fn note_loaded(loaded: &mut LoadedMap, spec: &AttachSpec) {
    loaded.insert(
        spec.program.clone(),
        (spec.kind, spec.target_a.clone(), spec.target_b.clone()),
    );
}

/// Accept an already-loaded program only when this session loaded it for
/// the same site. A siteless tracepoint load (from verifier-only
/// loading, which takes no site) is claimed by any tracepoint
/// site: the loaded binary is site-independent and the attach
/// names its site explicitly, so no confusion is possible.
fn check_loaded(loaded: &LoadedMap, spec: &AttachSpec) -> Result<(), KernelNo> {
    match loaded.get(&spec.program) {
        Some((kind, target_a, target_b))
            if *kind == spec.kind && *target_a == spec.target_a && *target_b == spec.target_b =>
        {
            Ok(())
        }
        Some((AttachKind::Tracepoint, target_a, target_b))
            if spec.kind == AttachKind::Tracepoint
                && target_a.is_empty()
                && target_b.is_empty() =>
        {
            Ok(())
        }
        _ => Err(KernelNo::plain(format!(
            "{} is loaded for another hook",
            program_for(spec)
        ))),
    }
}

/// Read a little-endian `u16` out of `bytes` at `offset`. The end is
/// checked: a file-supplied offset near `usize::MAX` yields `None`,
/// never a debug panic.
fn le16(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    bytes
        .get(offset..end)
        .map(|window| u16::from_le_bytes([window[0], window[1]]))
}

/// Read a little-endian `u64` out of `bytes` at `offset`. The end is
/// checked: a file-supplied offset near `usize::MAX` yields `None`,
/// never a debug panic.
fn le64(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    bytes.get(offset..end).map(|window| {
        u64::from_le_bytes([
            window[0], window[1], window[2], window[3], window[4], window[5], window[6], window[7],
        ])
    })
}

/// One shared sysfs BTF read for CO-RE loads: the parsed BTF (when
/// the read succeeded), whether the ELF carries BTF relocations, and
/// the read's errno (when the read failed with one). Normal and
/// diagnostic loads derive from the same read: relocation-carrying
/// objects refuse without it, and the loader always receives this
/// same parsed BTF — never a second silent read that could observe a
/// different sysfs.
#[derive(Debug)]
pub(crate) struct CorePrecondition {
    /// Parsed sysfs BTF; `None` when the read failed.
    pub btf: Option<Btf>,
    /// True when the ELF carries BTF relocations.
    pub relocations: bool,
}

/// Read the CO-RE precondition once: probe the ELF for BTF
/// relocations, then read and parse sysfs BTF a single time.
/// Unparseable objects report no relocations; the loader itself
/// judges them (open already gated structure).
pub(crate) fn core_precondition(elf: &[u8]) -> CorePrecondition {
    let relocations = aya_obj::Object::parse(elf)
        .map(|object| object.has_btf_relocations())
        .unwrap_or(false);
    CorePrecondition {
        btf: kernel_types().ok(),
        relocations,
    }
}

/// Fail-closed CO-RE verdict over one precondition: refuse a
/// relocation-carrying object when sysfs BTF is unreadable, naming
/// BTF. Objects without relocations pass through.
fn check_core_btf(pre: &CorePrecondition) -> Result<(), SessionError> {
    if pre.relocations && pre.btf.is_none() {
        return Err(SessionError::Load(
            "the type data of the kernel cannot be read".to_owned(),
        ));
    }
    Ok(())
}

/// Declared map rows from one ELF, or `None` when the object does
/// not parse. `None` passes through to the loader, which parses
/// before creating anything, so a skipped pre-check can never
/// allocate.
pub(crate) fn declared_map_specs(elf: &[u8]) -> Option<Vec<MapSpec>> {
    let object = aya_obj::Object::parse(elf).ok()?;
    let mut specs = Vec::new();
    for (name, map) in object.maps.iter() {
        specs.push(MapSpec {
            name: name.clone(),
            map_type: map.map_type(),
            key_size: map.key_size(),
            value_size: map.value_size(),
            max_entries: map.max_entries(),
        });
    }
    Some(specs)
}

/// Open-time ELF sanity: 64-bit BPF object carrying the channel's program
/// sections. Manual header walk (no object parser on this side): any
/// truncation refuses.
fn check_elf(elf: &[u8], channel: Channel) -> Result<(), SessionError> {
    let open = |why: &str| SessionError::Open(format!("{channel} object: {why}"));
    if elf.get(..4) != Some(b"\x7fELF".as_slice()) {
        return Err(open("not an ELF object"));
    }
    if elf.get(4) != Some(&2) {
        return Err(open("not a 64-bit object"));
    }
    let machine = elf
        .get(18..20)
        .map(|window| u16::from_le_bytes([window[0], window[1]]));
    if machine != Some(247) {
        return Err(open("not a BPF object"));
    }
    let (Some(shoff), Some(shentsize), Some(shnum), Some(shstrndx)) = (
        le64(elf, 0x28),
        le16(elf, 0x3a),
        le16(elf, 0x3c),
        le16(elf, 0x3e),
    ) else {
        return Err(open("ELF header truncated"));
    };
    if shentsize < 64 || shstrndx >= shnum {
        return Err(open("ELF section table invalid"));
    }
    // Every section-table multiply, add, and u64-to-usize narrowing is
    // checked: `shoff` is file-supplied, and a value near u64::MAX must
    // refuse with `Open`, never panic in debug builds or wrap in release.
    // Stride by the file's own `shentsize` (a BPF object with extended
    // section headers must still walk correctly); the 64-byte header reads
    // below stay fixed since only the first 64 bytes are interpreted.
    let stride = u64::from(shentsize);
    let Some(shstr) = u64::from(shstrndx)
        .checked_mul(stride)
        .and_then(|offset| shoff.checked_add(offset))
        .and_then(|at| usize::try_from(at).ok())
    else {
        return Err(open("section-name table offset overflows"));
    };
    let name_field = |field: usize| {
        shstr
            .checked_add(field)
            .and_then(|at| le64(elf, at))
            .and_then(|value| usize::try_from(value).ok())
    };
    let (Some(str_off), Some(str_len)) = (name_field(24), name_field(32)) else {
        return Err(open("section-name table header truncated"));
    };
    let Some(strtab) = elf.get(str_off..str_off.saturating_add(str_len)) else {
        return Err(open("section-name table truncated"));
    };
    let mut counts = vec![0usize; channel.expected_sections().len()];
    for index in 0..shnum {
        let Some(header) = u64::from(index)
            .checked_mul(stride)
            .and_then(|offset| shoff.checked_add(offset))
            .and_then(|at| usize::try_from(at).ok())
        else {
            return Err(open("section header offset overflows"));
        };
        let (Some(name_off), Some(_)) = (
            header.checked_add(4).and_then(|end| {
                elf.get(header..end)
                    .map(|window| u32::from_le_bytes([window[0], window[1], window[2], window[3]]))
            }),
            header.checked_add(64).and_then(|end| elf.get(header..end)),
        ) else {
            return Err(open("section header truncated"));
        };
        let tail = strtab.get(name_off as usize..).unwrap_or_default();
        let end = tail.iter().position(|byte| *byte == 0).unwrap_or(0);
        let name = std::str::from_utf8(&tail[..end]).map_err(|_| open("bad section name"))?;
        for (slot, (prefix, _)) in channel.expected_sections().iter().enumerate() {
            if name.starts_with(prefix) {
                counts[slot] += 1;
            }
        }
    }
    for (got, (prefix, want)) in counts.iter().zip(channel.expected_sections().iter()) {
        if got != want {
            return Err(open(&format!(
                "ELF has {got} {prefix} sections, want {want}"
            )));
        }
    }
    Ok(())
}

/// Borrow the map data for the supported info/read/write map types.
/// The admitted variants mirror
/// [`super::maps::INFO_SUPPORTED_MAP_TYPES`]; a new frozen map type
/// needs both lists extended together.
fn array_data<'a>(map: &'a Map, name: &str) -> Result<&'a MapData, SessionError> {
    match map {
        Map::Array(data) | Map::RingBuf(data) | Map::HashMap(data) | Map::LruHashMap(data) => {
            Ok(data)
        }
        _ => Err(SessionError::Map(format!(
            "map `{}`: unsupported map type for info",
            name
        ))),
    }
}

/// Live geometry of one loaded map.
fn live_geometry(map: &Map, name: &str) -> Result<MapGeometry, SessionError> {
    let data = array_data(map, name)?;
    let info = data
        .info()
        .map_err(|error| SessionError::Map(format!("map `{}` info failed: {error}", name)))?;
    let map_type = info
        .map_type()
        .map_err(|error| SessionError::Map(format!("map `{}` info failed: {error}", name)))?;
    Ok(MapGeometry {
        map_type: map_type as u32,
        key_size: info.key_size(),
        value_size: info.value_size(),
        max_entries: info.max_entries(),
    })
}

/// One channel session: the ELF bytes plus, after load, the kernel object.
pub struct Session {
    elf: Vec<u8>,
    ring: String,
    channel: Channel,
    bpf: Option<Ebpf>,
    consumer: Option<RingBuf<MapData>>,
    links: Vec<Link>,
    loaded: LoadedMap,
    received: u64,
    delivered: u64,
    malformed: u64,
    closed: bool,
    mapping_room: u32,
    pin_dir: Option<std::path::PathBuf>,
}

/// Names of the identity maps the lifecycle and copy objects share.
pub const SHARED_IDENTITY_MAPS: [&str; 4] =
    ["mv_gen_table", "mv_gen_next", "mv_premap", "mv_unmapping"];

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("channel", &self.channel)
            .field("ring", &self.ring)
            .field("elf_len", &self.elf.len())
            .field("loaded", &self.is_loaded())
            .field("attached", &self.attached())
            .field("closed", &self.closed)
            .finish()
    }
}

impl Session {
    /// Open the channel ELF for its ring. The ring name selects the
    /// channel; the ELF must be a 64-bit BPF object carrying that
    /// channel's program sections. Unprivileged.
    pub fn open(elf: &[u8], ring: &str) -> Result<Self, SessionError> {
        let Some(channel) = Channel::from_ring(ring) else {
            return Err(SessionError::Open(format!("unknown ring `{ring}`")));
        };
        check_elf(elf, channel)?;
        Ok(Self {
            elf: elf.to_vec(),
            ring: ring.to_owned(),
            channel,
            bpf: None,
            consumer: None,
            links: Vec::new(),
            loaded: LoadedMap::new(),
            received: 0,
            delivered: 0,
            malformed: 0,
            closed: false,
            pin_dir: None,
            mapping_room: *MAPPING_ROOM.start(),
        })
    }

    /// Pin the shared identity maps under `dir` at load: the first object
    /// loaded creates them, the next one reuses them. `None` keeps every
    /// map private to this object.
    pub fn set_shared_pins(&mut self, dir: Option<std::path::PathBuf>) {
        self.pin_dir = dir;
    }

    /// How many open mappings the probes can remember; the same number for
    /// both objects that share the table.
    pub fn set_mapping_room(&mut self, mappings: u32) {
        self.mapping_room = mappings;
    }

    /// True once [`Session::load`] succeeded.
    pub fn is_loaded(&self) -> bool {
        self.bpf.is_some()
    }

    /// True while at least one program link is attached.
    pub fn attached(&self) -> bool {
        !self.links.is_empty()
    }

    /// Load the object: refuse renegade declared maps first (no
    /// allocation), create the kernel maps, then verify live map
    /// presence and geometry (ring capacity upper-bounded by the frozen
    /// size) plus program presence against the frozen channel spec. A
    /// gate failure unloads again, so a refused session is never left
    /// half-loaded. Privileged.
    pub fn load(&mut self) -> Result<(), SessionError> {
        if self.closed {
            return Err(SessionError::NotOpen("session not open".to_owned()));
        }
        if self.bpf.is_some() {
            return Err(SessionError::Load("session already loaded".to_owned()));
        }
        // Fail-closed CO-RE guard over one shared sysfs read: aya
        // skips BTF relocation silently when its own read fails, so
        // the loader receives this same parsed BTF instead of
        // reading again, and a relocation-carrying object refuses
        // here rather than loading unrelocated code.
        let pre = core_precondition(&self.elf);
        check_core_btf(&pre)?;
        // Declared-geometry gate: refuse renegade maps (notably
        // oversized rings) before the loader allocates them.
        if let Some(declared) = declared_map_specs(&self.elf) {
            check_maps_loaded(self.channel, &declared)?;
        }
        let mut loader = EbpfLoader::new();
        if let Some(types) = &pre.btf {
            loader.btf(types);
        }
        loader.map_max_entries(MAPPING_TABLE, self.mapping_room);
        if let Some(dir) = &self.pin_dir {
            for name in SHARED_IDENTITY_MAPS {
                loader.map_pin_path(name, dir.join(name));
            }
        }
        let bpf = loader
            .load(&self.elf)
            .map_err(|error| SessionError::Kernel(KernelNo::load("the maps and types", &error)))?;
        let mut actual_maps = Vec::new();
        for (name, map) in bpf.maps() {
            let geometry = live_geometry(map, name)?;
            actual_maps.push(MapSpec {
                name: name.to_owned(),
                map_type: geometry.map_type,
                key_size: geometry.key_size,
                value_size: geometry.value_size,
                max_entries: geometry.max_entries,
            });
        }
        if let Err(error) = check_maps_loaded(self.channel, &actual_maps) {
            drop(bpf);
            return Err(error);
        }
        if let Err(error) = self.check_live_programs(&bpf) {
            drop(bpf);
            return Err(error);
        }
        // Pin one owned ring consumer for the session's life; a
        // consumer built per poll remaps the ring every record and
        // stalls under flood. A consumer failure unloads again, like
        // the gates above, so a refused session is never left
        // half-loaded.
        let consumer = match bpf.map(&self.ring) {
            Some(map) => match open_consumer(map, &self.ring) {
                Ok(consumer) => consumer,
                Err(error) => {
                    drop(bpf);
                    return Err(error);
                }
            },
            None => {
                drop(bpf);
                return Err(SessionError::Load(format!("no map {}", self.ring)));
            }
        };
        self.bpf = Some(bpf);
        self.consumer = Some(consumer);
        Ok(())
    }

    /// Live program gate, gate two of two: every expected program
    /// present in its section kind, no unexpected programs. Gate one
    /// is `check_elf` at open: it pins exact `tracepoint/`/`fentry/`/
    /// `fexit/` section counts, and a sleepable program lives in
    /// `fentry.s/`/`fexit.s/`, which never matches a counted prefix,
    /// so swapping one in breaks the count there. What gate one
    /// cannot see (sections beyond the counts) this gate refuses by
    /// exact program set.
    fn check_live_programs(&self, bpf: &Ebpf) -> Result<(), SessionError> {
        use super::attach::expected_programs;
        let expected = expected_programs(self.channel);
        for want in &expected {
            let Some(got) = bpf.program(&want.name) else {
                return Err(SessionError::Geometry(format!("no program {}", want.name)));
            };
            let kind = match got {
                Program::TracePoint(_) => Some(AttachKind::Tracepoint),
                Program::FEntry(_) => Some(AttachKind::FEntry),
                Program::FExit(_) => Some(AttachKind::FExit),
                _ => None,
            };
            if kind != Some(want.kind) {
                return Err(SessionError::Geometry(format!(
                    "program {} is of another kind",
                    want.name
                )));
            }
        }
        for (name, _) in bpf.programs() {
            if !expected.iter().any(|want| want.name == name) {
                return Err(SessionError::Geometry(format!("unexpected program {name}")));
            }
        }
        Ok(())
    }

    /// Load every channel program without attaching: the verifier
    /// judges each program the way record's attach will. Refuses on
    /// a closed or unloaded session. Loaded programs stay loaded
    /// until close, like attach's; a later attach skips the load per
    /// site. Privileged.
    pub fn load_programs(&mut self, specs: &[AttachSpec]) -> Result<(), SessionError> {
        if self.closed {
            return Err(SessionError::NotOpen("session not open".to_owned()));
        }
        let Some(bpf) = self.bpf.as_mut() else {
            return Err(SessionError::NotLoaded("session not loaded".to_owned()));
        };
        let mut kernel_btf: Option<Btf> = None;
        for spec in specs {
            load_one(bpf, spec, &mut kernel_btf, &mut self.loaded).map_err(SessionError::Kernel)?;
        }
        Ok(())
    }

    /// Attach every site in one all-or-none transaction: a failed site
    /// detaches the sites this call attached, in reverse. Refuses empty
    /// site lists and double attach (detach first). Privileged.
    pub fn attach(&mut self, specs: &[AttachSpec]) -> Result<(), SessionError> {
        if self.closed {
            return Err(SessionError::NotOpen("session not open".to_owned()));
        }
        if specs.is_empty() {
            return Err(SessionError::Attach("no attach sites".to_owned()));
        }
        if !self.links.is_empty() {
            return Err(SessionError::Attach(
                "already attached; detach first".to_owned(),
            ));
        }
        let Some(bpf) = self.bpf.as_mut() else {
            return Err(SessionError::NotLoaded("session not loaded".to_owned()));
        };
        let mut btf: Option<Btf> = None;
        for spec in specs {
            match attach_one(bpf, spec, &mut btf, &mut self.loaded) {
                Ok(link) => self.links.push(link),
                Err(mut no) => {
                    for left in link::detach_all(bpf, &mut self.links) {
                        no.message.push_str("; ");
                        no.message.push_str(&left);
                    }
                    return Err(SessionError::Kernel(no));
                }
            }
        }
        Ok(())
    }

    /// Poll one decoded frame, waiting up to `timeout_ms` for ring data.
    /// Returns `None` on timeout. Decode failures count as malformed and
    /// are skipped so one poisoned record never hides later ones.
    pub fn poll(&mut self, timeout_ms: u32) -> Result<Option<Frame>, SessionError> {
        if self.closed {
            return Err(SessionError::NotOpen("session not open".to_owned()));
        }
        let Some(consumer) = self.consumer.as_mut() else {
            return Err(SessionError::NotLoaded("session not loaded".to_owned()));
        };
        let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
        loop {
            match consumer.next().map(|item| item.to_vec()) {
                Some(bytes) => {
                    self.received = self.received.wrapping_add(1);
                    match decode_frame(self.channel, &bytes) {
                        Ok(frame) => {
                            self.delivered = self.delivered.wrapping_add(1);
                            return Ok(Some(frame));
                        }
                        Err(_) => {
                            self.malformed = self.malformed.wrapping_add(1);
                        }
                    }
                }
                None => {
                    if Instant::now() >= deadline {
                        return Ok(None);
                    }
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    std::thread::sleep(remaining.min(POLL_STEP));
                }
            }
        }
    }

    /// Live geometry of one map.
    pub fn map_info(&self, name: &str) -> Result<MapGeometry, SessionError> {
        if self.closed {
            return Err(SessionError::NotOpen("session not open".to_owned()));
        }
        let Some(bpf) = self.bpf.as_ref() else {
            return Err(SessionError::NotLoaded("session not loaded".to_owned()));
        };
        let Some(map) = bpf.map(name) else {
            return Err(SessionError::Map(format!("map `{name}` not in object")));
        };
        live_geometry(map, name)
    }

    /// Read `len` bytes from key `key` of an array map. The length must
    /// equal the live value size exactly; short reads refuse.
    pub fn map_read(&self, name: &str, key: u32, len: usize) -> Result<Vec<u8>, SessionError> {
        if self.closed {
            return Err(SessionError::NotOpen("session not open".to_owned()));
        }
        let Some(bpf) = self.bpf.as_ref() else {
            return Err(SessionError::NotLoaded("session not loaded".to_owned()));
        };
        let Some(map) = bpf.map(name) else {
            return Err(SessionError::Map(format!("map `{name}` not in object")));
        };
        if !matches!(map, Map::Array(_)) {
            return Err(SessionError::Map(format!("map `{name}` is not readable")));
        }
        let geometry = live_geometry(map, name)?;
        if geometry.key_size != 4 {
            return Err(SessionError::Map(format!(
                "map `{name}` has key size {}, want 4",
                geometry.key_size
            )));
        }
        if geometry.value_size as usize != len {
            return Err(SessionError::Map(format!(
                "map `{name}` value size is {}, asked {len}",
                geometry.value_size
            )));
        }
        if key >= geometry.max_entries {
            return Err(SessionError::Map(format!(
                "map `{name}` key {key} out of range ({})",
                geometry.max_entries
            )));
        }
        let fail =
            |error| SessionError::Map(format!("map `{name}` key {key} read failed: {error}"));
        match len {
            8 => {
                let array = Array::<_, u64>::try_from(map).map_err(fail)?;
                array
                    .get(&key, 0)
                    .map(|value| value.to_le_bytes().to_vec())
                    .map_err(fail)
            }
            16 => {
                let array = Array::<_, [u8; 16]>::try_from(map).map_err(fail)?;
                array.get(&key, 0).map(|value| value.to_vec()).map_err(fail)
            }
            24 => {
                let array = Array::<_, [u8; 24]>::try_from(map).map_err(fail)?;
                array.get(&key, 0).map(|value| value.to_vec()).map_err(fail)
            }
            112 => {
                let array = Array::<_, [u8; 112]>::try_from(map).map_err(fail)?;
                array.get(&key, 0).map(|value| value.to_vec()).map_err(fail)
            }
            _ => Err(SessionError::Map(format!(
                "map `{name}` value size {len} unsupported"
            ))),
        }
    }

    /// Write `value` to key `key` of an array map. The length must equal
    /// the live value size exactly.
    pub fn map_write(&mut self, name: &str, key: u32, value: &[u8]) -> Result<(), SessionError> {
        if self.closed {
            return Err(SessionError::NotOpen("session not open".to_owned()));
        }
        let Some(bpf) = self.bpf.as_mut() else {
            return Err(SessionError::NotLoaded("session not loaded".to_owned()));
        };
        let Some(map) = bpf.map_mut(name) else {
            return Err(SessionError::Map(format!("map `{name}` not in object")));
        };
        if !matches!(map, Map::Array(_)) {
            return Err(SessionError::Map(format!("map `{name}` is not writable")));
        }
        let geometry = live_geometry(map, name)?;
        if geometry.key_size != 4 {
            return Err(SessionError::Map(format!(
                "map `{name}` has key size {}, want 4",
                geometry.key_size
            )));
        }
        if geometry.value_size as usize != value.len() {
            return Err(SessionError::Map(format!(
                "map `{name}` value size is {}, asked {}",
                geometry.value_size,
                value.len()
            )));
        }
        if key >= geometry.max_entries {
            return Err(SessionError::Map(format!(
                "map `{name}` key {key} out of range ({})",
                geometry.max_entries
            )));
        }
        let fail =
            |error| SessionError::Map(format!("map `{name}` key {key} write failed: {error}"));
        // Lengths were checked against the live value size above, so the
        // fixed-array conversions below cannot fail; the refusal stays as
        // defense in depth.
        let bad_len = || SessionError::Map(format!("map `{name}` key {key}: bad value length"));
        match value.len() {
            8 => {
                let mut array = Array::<_, u64>::try_from(map).map_err(fail)?;
                let word = u64::from_le_bytes(value.try_into().map_err(|_| bad_len())?);
                array.set(key, &word, 0).map_err(fail)
            }
            16 => {
                let mut array = Array::<_, [u8; 16]>::try_from(map).map_err(fail)?;
                let fixed: [u8; 16] = value.try_into().map_err(|_| bad_len())?;
                array.set(key, &fixed, 0).map_err(fail)
            }
            24 => {
                let mut array = Array::<_, [u8; 24]>::try_from(map).map_err(fail)?;
                let fixed: [u8; 24] = value.try_into().map_err(|_| bad_len())?;
                array.set(key, &fixed, 0).map_err(fail)
            }
            112 => {
                let mut array = Array::<_, [u8; 112]>::try_from(map).map_err(fail)?;
                let fixed: [u8; 112] = value.try_into().map_err(|_| bad_len())?;
                array.set(key, &fixed, 0).map_err(fail)
            }
            _ => Err(SessionError::Map(format!(
                "map `{name}` value size {} unsupported",
                value.len()
            ))),
        }
    }

    /// Host-side poll accounting.
    pub fn stats(&self) -> Stats {
        Stats {
            received: self.received,
            delivered: self.delivered,
            malformed: self.malformed,
        }
    }

    /// Install the 24-byte attempt offsets table: validate it the way the
    /// probe does, write key 0, then read it back and compare. A short or
    /// mismatched read-back refuses: the program must never run on a
    /// mis-installed table.
    pub fn install_offsets(
        &mut self,
        table: &[u8; MV_OFFSETS_TABLE_LEN],
    ) -> Result<(), SessionError> {
        decode_offsets_table(table)
            .map_err(|error| SessionError::Offsets(format!("bad offsets table: {error}")))?;
        self.map_write(MAP_OFFSETS, 0, table)?;
        let back = self.map_read(MAP_OFFSETS, 0, MV_OFFSETS_TABLE_LEN)?;
        if back.len() != MV_OFFSETS_TABLE_LEN {
            return Err(SessionError::Offsets("offsets verify short".to_owned()));
        }
        if back.as_slice() != table.as_slice() {
            return Err(SessionError::Offsets("offsets verify mismatch".to_owned()));
        }
        Ok(())
    }

    /// Install the 112-byte copy field table with the same write-plus-
    /// verify discipline as [`Session::install_offsets`].
    pub fn install_copy_offsets(&mut self, table: &CopyOffsets) -> Result<(), SessionError> {
        validate_copy_offsets(table)?;
        let bytes = encode_copy_offsets(table);
        self.map_write(MAP_COPY_OFFS, 0, &bytes)?;
        let back = self.map_read(MAP_COPY_OFFS, 0, bytes.len())?;
        if back.len() != bytes.len() {
            return Err(SessionError::Offsets(
                "copy offsets verify short".to_owned(),
            ));
        }
        if back.as_slice() != bytes.as_slice() {
            return Err(SessionError::Offsets(
                "copy offsets verify mismatch".to_owned(),
            ));
        }
        Ok(())
    }

    /// Only behind an open gate does this object record and count.
    pub fn set_gate(&mut self, open: bool) -> Result<(), SessionError> {
        self.map_write(MAP_GATE, 0, &u64::from(open).to_le_bytes())
    }

    /// Exactly 1 arms the program that records what the first one missed.
    pub fn set_copy_armed(&mut self, armed: bool) -> Result<(), SessionError> {
        self.map_write(MAP_COPY_FB, FB_ARMED_KEY, &u64::from(armed).to_le_bytes())
    }

    /// The same for the mapping probes.
    pub fn set_map_armed(&mut self, armed: bool) -> Result<(), SessionError> {
        self.map_write(MAP_MAP_FB, FB_ARMED_KEY, &u64::from(armed).to_le_bytes())
    }

    /// Read the six `mv_counts` counters in key order.
    pub fn read_counters(&self) -> Result<[u64; 6], SessionError> {
        let mut out = [0u64; 6];
        for (slot, key) in (0..COUNT_KEYS).enumerate() {
            let bytes = self.map_read(MAP_COUNTS, key, 8)?;
            if bytes.len() != 8 {
                return Err(SessionError::Map("short counter read".to_owned()));
            }
            // The length check above makes this conversion infallible.
            out[slot] = u64::from_le_bytes(bytes.try_into().expect("8 bytes"));
        }
        Ok(out)
    }

    /// Read the three copy fallback slots (deferred, recovered, flags).
    pub fn read_copy_fb(&self) -> Result<[u64; 3], SessionError> {
        self.read_slots(MAP_COPY_FB, [0, 1, 2])
    }

    /// The same of the mapping probes, then the mappings without an id
    /// because the table was full.
    pub fn read_map_fb(&self) -> Result<[u64; 4], SessionError> {
        self.read_slots(MAP_MAP_FB, [0, 1, 2, 4])
    }

    /// Keep 1 of `n` mappings from here on.
    pub fn set_one_of(&mut self, n: u64) -> Result<(), SessionError> {
        let limit = mv_keep_limit(n).to_le_bytes();
        self.map_write(MAP_SAMPLE, MV_SAMPLE_LIMIT, &limit)
    }

    /// What was left out for it, by slot; slot 0 is the limit.
    pub fn read_sample(&self) -> Result<[u64; MV_SAMPLE_LEN as usize], SessionError> {
        self.read_slots(MAP_SAMPLE, std::array::from_fn(|slot| slot as u32))
    }

    fn read_slots<const N: usize>(
        &self,
        map: &str,
        keys: [u32; N],
    ) -> Result<[u64; N], SessionError> {
        let mut out = [0u64; N];
        for (slot, key) in out.iter_mut().zip(keys) {
            let bytes = self.map_read(map, key, 8)?;
            let bytes = <[u8; 8]>::try_from(bytes)
                .map_err(|_| SessionError::Map("short fallback read".to_owned()))?;
            *slot = u64::from_le_bytes(bytes);
        }
        Ok(out)
    }

    /// Detach every link in reverse attach order, aggregating failures.
    /// Detaching a session with no links succeeds, so unconditional
    /// teardown stays clean.
    pub fn detach(&mut self) -> Result<(), SessionError> {
        if self.closed {
            return Err(SessionError::NotOpen("session not open".to_owned()));
        }
        let Some(bpf) = self.bpf.as_mut() else {
            return Ok(());
        };
        let errors = link::detach_all(bpf, &mut self.links);
        if errors.is_empty() {
            Ok(())
        } else {
            Err(SessionError::Attach(errors.join("; ")))
        }
    }

    /// Release everything. Idempotent: closing a never-loaded or already
    /// closed session succeeds.
    pub fn close(&mut self) -> Result<(), SessionError> {
        if self.closed {
            return Ok(());
        }
        let result = self.detach();
        self.bpf = None;
        self.consumer = None;
        self.closed = true;
        result
    }
}

/// Refuse a spec whose attach targets are unusable, before loading.
fn validate_spec_targets(spec: &AttachSpec) -> Result<(), KernelNo> {
    let pair = spec.kind == AttachKind::Tracepoint;
    if spec.target_a.is_empty() || spec.target_b.is_empty() == pair {
        let program = &spec.program;
        return Err(KernelNo::plain(format!("no usable hook for {program}")));
    }
    Ok(())
}

/// Load one program without its hook. One that an earlier call loaded for the
/// same hook stays as it is.
fn load_one(
    bpf: &mut Ebpf,
    spec: &AttachSpec,
    btf: &mut Option<Btf>,
    loaded: &mut LoadedMap,
) -> Result<(), KernelNo> {
    if !link::load(bpf, spec, btf)? {
        return check_loaded(loaded, spec);
    }
    note_loaded(loaded, spec);
    Ok(())
}

/// Load and attach one program.
fn attach_one(
    bpf: &mut Ebpf,
    spec: &AttachSpec,
    btf: &mut Option<Btf>,
    loaded: &mut LoadedMap,
) -> Result<Link, KernelNo> {
    validate_spec_targets(spec)?;
    load_one(bpf, spec, btf, loaded)?;
    link::attach(bpf, spec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpf::attach::attempt_specs;
    use crate::bpf::maps::{expected_maps, map_bytes, shared_identity_maps};

    /// Minimal 64-bit BPF ELF header with caller-chosen section-table
    /// fields; the body is zeros.
    fn elf_header(shoff: u64, shentsize: u16, shnum: u16, shstrndx: u16) -> Vec<u8> {
        let mut elf = vec![0u8; 64];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit.
        elf[18..20].copy_from_slice(&247u16.to_le_bytes()); // EM_BPF.
        elf[0x28..0x30].copy_from_slice(&shoff.to_le_bytes());
        elf[0x3a..0x3c].copy_from_slice(&shentsize.to_le_bytes());
        elf[0x3c..0x3e].copy_from_slice(&shnum.to_le_bytes());
        elf[0x3e..0x40].copy_from_slice(&shstrndx.to_le_bytes());
        elf
    }

    #[test]
    fn core_precondition_probes_relocations_once() {
        // The relocation probe reads the real fixtures: the C copy
        // object carries relocations, the attempt object does not,
        // and unparseable bytes report none (the loader judges
        // those itself).
        let dir = crate::platform::test_support::repo_root().join("tests/fixtures/elf");
        let cp = std::fs::read(dir.join("cp-ok.o")).expect("read cp-ok.o");
        let pre = core_precondition(&cp);
        assert!(pre.relocations, "cp-ok.o must carry relocations");
        let attempt = std::fs::read(dir.join("ok.o")).expect("read ok.o");
        let pre = core_precondition(&attempt);
        assert!(!pre.relocations, "ok.o must be relocation-free");
        let pre = core_precondition(b"not an elf");
        assert!(!pre.relocations, "garbage must report no relocations");
    }

    #[test]
    fn core_guard_refuses_relocations_without_btf() {
        // A relocation-carrying object refuses when sysfs BTF is
        // unreadable, naming BTF; readable BTF passes through to
        // the loader, as do relocation-free objects. The fixture
        // parse stays real; only the sysfs outcome is staged.
        let dir = crate::platform::test_support::repo_root().join("tests/fixtures/elf");
        let cp = std::fs::read(dir.join("cp-ok.o")).expect("read cp-ok.o");
        let mut pre = core_precondition(&cp);
        pre.btf = None;
        let error = check_core_btf(&pre).expect_err("must refuse without BTF");
        assert!(
            error.to_string().contains("type data"),
            "refusal must name it, got: {error}"
        );
        let pre = core_precondition(&cp);
        if pre.btf.is_some() {
            assert!(check_core_btf(&pre).is_ok());
        }
        let attempt = std::fs::read(dir.join("ok.o")).expect("read ok.o");
        let mut pre = core_precondition(&attempt);
        pre.btf = None;
        assert!(check_core_btf(&pre).is_ok());
    }

    #[test]
    fn poll_refuses_before_load_and_after_close() {
        // The pinned-consumer gate: an opened session refuses poll
        // until load pins the consumer, and a closed session refuses
        // as not-open. Unprivileged: no load, no ring, no waiting.
        let path = env!("DEP_MEMVEIL_EBPF_ATTEMPT_PATH");
        let bytes = std::fs::read(path).expect("read attempt ELF");
        let mut session = Session::open(&bytes, "mv_attempts").expect("open");
        let error = session.poll(0).expect_err("unloaded poll must refuse");
        assert!(
            matches!(error, SessionError::NotLoaded(_)),
            "want NotLoaded refusal, got: {error}"
        );
        session.close().expect("close");
        let error = session.poll(0).expect_err("closed poll must refuse");
        assert!(
            matches!(error, SessionError::NotOpen(_)),
            "want NotOpen refusal, got: {error}"
        );
    }

    #[test]
    fn load_programs_refuses_before_load_and_after_close() {
        // The load-without-attach gate: an opened session refuses
        // program loads until the maps exist, and a closed session
        // refuses as not-open. Unprivileged: no load, no verifier.
        let path = env!("DEP_MEMVEIL_EBPF_ATTEMPT_PATH");
        let bytes = std::fs::read(path).expect("read attempt ELF");
        let mut session = Session::open(&bytes, "mv_attempts").expect("open");
        let error = session
            .load_programs(&attempt_specs("", ""))
            .expect_err("unloaded program load must refuse");
        assert!(
            matches!(error, SessionError::NotLoaded(_)),
            "want NotLoaded refusal, got: {error}"
        );
        session.close().expect("close");
        let error = session
            .load_programs(&attempt_specs("", ""))
            .expect_err("closed program load must refuse");
        assert!(
            matches!(error, SessionError::NotOpen(_)),
            "want NotOpen refusal, got: {error}"
        );
    }

    #[test]
    fn malicious_shoff_refuses_without_panic() {
        // shstr index arithmetic overflows: shoff near u64::MAX plus a
        // nonzero shstrndx stride. Plain `+`/`*` panics here in debug.
        let elf = elf_header(u64::MAX - 32, 64, 2, 1);
        let error = Session::open(&elf, "mv_attempts").expect_err("overflowing shstr must refuse");
        assert!(
            matches!(error, SessionError::Open(_)),
            "want Open refusal, got: {error}"
        );
        // shstr base itself at u64::MAX: the +24/+32 field reads must
        // refuse, not panic in debug builds.
        let elf = elf_header(u64::MAX, 64, 1, 0);
        let error = Session::open(&elf, "mv_attempts").expect_err("max shoff must refuse");
        assert!(
            matches!(error, SessionError::Open(_)),
            "want Open refusal, got: {error}"
        );
        // A merely out-of-range (non-overflowing) table refuses the same way.
        let elf = elf_header(0x1000, 64, 1, 0);
        let error = Session::open(&elf, "mv_attempts").expect_err("past-EOF table must refuse");
        assert!(
            matches!(error, SessionError::Open(_)),
            "want Open refusal, got: {error}"
        );
    }

    fn with_ring(channel: Channel, ring: &str, size: u32) -> Vec<MapSpec> {
        let mut maps = expected_maps(channel);
        let row = maps
            .iter_mut()
            .find(|row| row.name == ring)
            .unwrap_or_else(|| panic!("no {ring} row for {channel}"));
        row.max_entries = size;
        maps
    }

    #[test]
    fn declared_gate_admits_frozen_and_smaller_rings() {
        // Frozen sets load, and smaller rings stay admitted (the
        // saturation `-test` objects carry 4096-byte rings).
        for channel in [Channel::Attempt, Channel::Lifecycle, Channel::Copy] {
            let maps = expected_maps(channel);
            check_maps_loaded(channel, &maps).expect("frozen set must pre-pass");
            let ring = match channel {
                Channel::Attempt => "mv_attempts",
                Channel::Lifecycle => "mv_lifecycle",
                Channel::Copy => "mv_copies",
            };
            let maps = with_ring(channel, ring, 4096);
            check_maps_loaded(channel, &maps).expect("test ring size must pre-pass");
        }
    }

    #[test]
    fn declared_gate_refuses_oversize_and_drift() {
        // A 2 GiB ring (the upfront parser's ceiling) refuses before
        // any allocation, as do non-pow2 oversize declarations,
        // drifted table geometry, and extra maps. Every refusal
        // names the map.
        let maps = with_ring(Channel::Attempt, "mv_attempts", 2_147_483_648);
        let error = check_maps_loaded(Channel::Attempt, &maps)
            .expect_err("2 GiB ring must be refused pre-load");
        assert!(error.to_string().contains("mv_attempts"));
        let maps = with_ring(Channel::Attempt, "mv_attempts", 8_388_609);
        let error = check_maps_loaded(Channel::Attempt, &maps)
            .expect_err("rounded oversize ring must be refused pre-load");
        assert!(error.to_string().contains("mv_attempts"));
        let mut maps = expected_maps(Channel::Attempt);
        let row = maps
            .iter_mut()
            .find(|row| row.name == "mv_offsets")
            .expect("offsets row");
        row.value_size = 25;
        let error = check_maps_loaded(Channel::Attempt, &maps)
            .expect_err("table drift must be refused pre-load");
        assert!(error.to_string().contains("mv_offsets"));
        let mut maps = expected_maps(Channel::Attempt);
        maps.push(MapSpec {
            name: "mv_extra".to_string(),
            map_type: 2,
            key_size: 4,
            value_size: 8,
            max_entries: 1,
        });
        let error = check_maps_loaded(Channel::Attempt, &maps)
            .expect_err("extra map must be refused pre-load");
        assert!(error.to_string().contains("mv_extra"));
    }

    #[test]
    fn declared_gate_refuses_half_the_shared_maps() {
        // One shared map missing, or with another geometry, never pre-passes.
        for channel in [Channel::Lifecycle, Channel::Copy] {
            let mut maps = expected_maps(channel);
            check_maps_loaded(channel, &maps).expect("frozen set");
            maps.retain(|m| m.name != "mv_unmapping");
            assert!(check_maps_loaded(channel, &maps).is_err());
            let mut maps = expected_maps(channel);
            maps.iter_mut()
                .find(|m| m.name == "mv_premap")
                .expect("premap")
                .max_entries = 1024;
            let err = check_maps_loaded(channel, &maps).expect_err("geometry");
            assert!(err.to_string().contains("mv_premap"), "{err}");
        }
    }

    #[test]
    fn shared_identity_maps_agree_across_objects() {
        // One pinned instance serves both objects: identical geometry.
        let lc = expected_maps(Channel::Lifecycle);
        let cp = expected_maps(Channel::Copy);
        for shared in crate::bpf::maps::shared_identity_maps() {
            assert!(lc.contains(&shared), "{}", shared.name);
            assert!(cp.contains(&shared), "{}", shared.name);
        }
        assert_eq!(
            map_bytes(&shared_identity_maps()),
            32768 * 24 + 8 + 4096 * 32 + 4096 * 24
        );
        let names: Vec<String> = crate::bpf::maps::shared_identity_maps()
            .into_iter()
            .map(|m| m.name)
            .collect();
        assert_eq!(names, SHARED_IDENTITY_MAPS);
    }

    #[test]
    fn declared_specs_match_frozen_objects() {
        // The linked objects declare exactly the frozen geometry:
        // every embedded channel pre-passes. A copy object that
        // lacks the offsets table does not.
        // Unprivileged: parse only, no syscalls but sysconf.
        for (channel, var) in [
            (Channel::Attempt, env!("DEP_MEMVEIL_EBPF_ATTEMPT_PATH")),
            (Channel::Lifecycle, env!("DEP_MEMVEIL_EBPF_LIFECYCLE_PATH")),
            (Channel::Copy, env!("DEP_MEMVEIL_EBPF_COPY_PATH")),
        ] {
            let elf = std::fs::read(var).expect("read embedded object");
            let declared = declared_map_specs(&elf).expect("embedded object must parse");
            check_maps_loaded(channel, &declared).expect("embedded object must pre-pass");
            // Exactly, the ring included: the recording and the memory
            // budget take the sizes from this list.
            let sorted = |mut rows: Vec<MapSpec>| {
                rows.sort_by(|a, b| a.name.cmp(&b.name));
                rows
            };
            assert_eq!(
                sorted(declared),
                sorted(expected_maps(channel)),
                "{channel}"
            );
        }
        let dir = crate::platform::test_support::repo_root().join("tests/fixtures/elf");
        let cp = std::fs::read(dir.join("cp-ok.o")).expect("read cp-ok.o");
        let declared = declared_map_specs(&cp).expect("cp-ok.o must parse");
        assert_eq!(declared.len(), 4);
        let error = check_maps_loaded(Channel::Copy, &declared)
            .expect_err("a copy object without its table must refuse");
        assert!(error.to_string().contains("mv_copy_offs"), "{error}");
        assert!(declared_map_specs(b"not an elf").is_none());
    }

    #[test]
    fn info_gate_admits_frozen_map_types() {
        // Live regression: the post-load geometry walk (`live_geometry`
        // via `array_data`) refused the LRU retired-proofs map the
        // frozen lifecycle object declares, failing the guest row
        // after a successful load. Every map type the frozen sets
        // and the linked objects declare must sit in the info
        // gate's allowlist, or the failure repeats live.
        // Unprivileged: parse only.
        use crate::bpf::maps::INFO_SUPPORTED_MAP_TYPES;
        let admitted = |map_type: u32| INFO_SUPPORTED_MAP_TYPES.contains(&map_type);
        for channel in [Channel::Attempt, Channel::Lifecycle, Channel::Copy] {
            for spec in expected_maps(channel) {
                assert!(
                    admitted(spec.map_type),
                    "{channel} frozen map {} has type {} outside the info gate",
                    spec.name,
                    spec.map_type
                );
            }
        }
        for (channel, var) in [
            (Channel::Attempt, env!("DEP_MEMVEIL_EBPF_ATTEMPT_PATH")),
            (Channel::Lifecycle, env!("DEP_MEMVEIL_EBPF_LIFECYCLE_PATH")),
            (Channel::Copy, env!("DEP_MEMVEIL_EBPF_COPY_PATH")),
        ] {
            let elf = std::fs::read(var).expect("read embedded object");
            let declared = declared_map_specs(&elf).expect("embedded object must parse");
            for spec in &declared {
                assert!(
                    admitted(spec.map_type),
                    "{channel} linked map {} has type {} outside the info gate",
                    spec.name,
                    spec.map_type
                );
            }
        }
    }

    #[test]
    fn check_loaded_claims_siteless_tracepoint() {
        // Same-site claims pass; a siteless tracepoint load (from
        // verifier-only loading) is claimed by any tracepoint
        // site. Sited mismatches and tracing mismatches refuse.
        let mut loaded = LoadedMap::new();
        let siteless = AttachSpec::new("mv_swiotlb_attempt", AttachKind::Tracepoint, "", "");
        note_loaded(&mut loaded, &siteless);
        let sited = AttachSpec::new("mv_swiotlb_attempt", AttachKind::Tracepoint, "s", "e");
        assert!(check_loaded(&loaded, &sited).is_ok());
        assert!(check_loaded(&loaded, &siteless).is_ok());
        let mut loaded = LoadedMap::new();
        note_loaded(&mut loaded, &sited);
        let other = AttachSpec::new("mv_swiotlb_attempt", AttachKind::Tracepoint, "s", "x");
        assert!(check_loaded(&loaded, &other).is_err());
        let mut loaded = LoadedMap::new();
        let entry = AttachSpec::new("mv_unmap", AttachKind::FEntry, "fn_a", "");
        note_loaded(&mut loaded, &entry);
        let other = AttachSpec::new("mv_unmap", AttachKind::FEntry, "fn_b", "");
        assert!(check_loaded(&loaded, &other).is_err());
        assert!(check_loaded(&loaded, &entry).is_ok());
    }

    #[test]
    fn a_hook_needs_its_targets() {
        for (kind, a, b, fits) in [
            (AttachKind::Tracepoint, "s", "e", true),
            (AttachKind::Tracepoint, "", "e", false),
            (AttachKind::Tracepoint, "s", "", false),
            (AttachKind::FEntry, "fn", "", true),
            (AttachKind::FEntry, "", "", false),
            (AttachKind::FEntry, "fn", "x", false),
        ] {
            let spec = AttachSpec::new("mv_unmap", kind, a, b);
            assert_eq!(validate_spec_targets(&spec).is_ok(), fits, "{spec:?}");
        }
    }
}
