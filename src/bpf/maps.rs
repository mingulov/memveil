// SPDX-License-Identifier: GPL-3.0-or-later
//! Map geometry: the frozen per-channel map sets and the two map gates.
//!
//! The gates run over loader-owned [`MapSpec`] rows. The ELF-time
//! [`check_maps`] pins shipped objects exactly (tests parse with
//! `aya-obj` and convert); the load-time [`check_maps_loaded`] runs
//! over live kernel `map_info` converted by the session and leaves
//! ring capacity to record admission (upper bound) plus the
//! collector gate (live size versus the admitted size).

use super::attach::{ProgramSpec, check_programs};
use super::session::{Channel, SessionError, refusal_name};

/// `BPF_MAP_TYPE_HASH` (`linux/bpf.h`).
pub const BPF_MAP_TYPE_HASH: u32 = 1;
/// `BPF_MAP_TYPE_ARRAY` (`linux/bpf.h`).
pub const BPF_MAP_TYPE_ARRAY: u32 = 2;
/// `BPF_MAP_TYPE_RINGBUF` (`linux/bpf.h`).
pub const BPF_MAP_TYPE_RINGBUF: u32 = 27;
/// `BPF_MAP_TYPE_LRU_HASH` (`linux/bpf.h`).
pub const BPF_MAP_TYPE_LRU_HASH: u32 = 9;

/// BPF map types the session info gate accepts. `array_data` in
/// `session.rs` admits exactly these variants; keep the two lists
/// in sync (a frozen map whose type leaves this list loads in the
/// kernel and then fails the post-load geometry walk live). The
/// offline regression test is the only consumer.
#[allow(dead_code)]
pub(crate) const INFO_SUPPORTED_MAP_TYPES: &[u32] = &[
    BPF_MAP_TYPE_ARRAY,
    BPF_MAP_TYPE_HASH,
    BPF_MAP_TYPE_LRU_HASH,
    BPF_MAP_TYPE_RINGBUF,
];

/// Live geometry of one map, as the kernel reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapGeometry {
    /// Map type (`BPF_MAP_TYPE_*`).
    pub map_type: u32,
    /// Key size in bytes.
    pub key_size: u32,
    /// Value size in bytes.
    pub value_size: u32,
    /// Entry count (ring capacity in bytes for ring buffers).
    pub max_entries: u32,
}

/// One named map geometry row for the gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MapSpec {
    /// Map name in the object.
    pub name: String,
    /// Map type (`BPF_MAP_TYPE_*`).
    pub map_type: u32,
    /// Key size in bytes.
    pub key_size: u32,
    /// Value size in bytes.
    pub value_size: u32,
    /// Entry count (ring capacity in bytes for ring buffers).
    pub max_entries: u32,
}

impl MapSpec {
    fn named(name: &str, map_type: u32, key_size: u32, value_size: u32, max_entries: u32) -> Self {
        Self {
            name: name.to_owned(),
            map_type,
            key_size,
            value_size,
            max_entries,
        }
    }
}

/// Frozen map set per channel. Copy reads its field offsets from the
/// host-resolved `mv_copy_offs` table map.
pub fn expected_maps(channel: Channel) -> Vec<MapSpec> {
    let counts = || MapSpec::named("mv_counts", BPF_MAP_TYPE_ARRAY, 4, 8, 6);
    let gate = || MapSpec::named("mv_gate", BPF_MAP_TYPE_ARRAY, 4, 8, 1);
    match channel {
        Channel::Attempt => vec![
            counts(),
            MapSpec::named("mv_attempts", BPF_MAP_TYPE_RINGBUF, 0, 0, 8_388_608),
            MapSpec::named("mv_offsets", BPF_MAP_TYPE_ARRAY, 4, 24, 1),
            gate(),
        ],
        Channel::Lifecycle => {
            let mut maps = vec![
                counts(),
                MapSpec::named("mv_lifecycle", BPF_MAP_TYPE_RINGBUF, 0, 0, 33_554_432),
                MapSpec::named("mv_gen_table", BPF_MAP_TYPE_HASH, 16, 8, 32768),
                MapSpec::named("mv_gen_next", BPF_MAP_TYPE_ARRAY, 4, 8, 1),
                MapSpec::named("mv_lc_pending", BPF_MAP_TYPE_HASH, 32, 32, 1024),
                MapSpec::named("mv_lc_retired", BPF_MAP_TYPE_LRU_HASH, 16, 8, 1024),
            ];
            maps.extend(shared_identity_maps().into_iter().skip(2));
            maps.push(gate());
            maps
        }
        Channel::Copy => {
            let mut maps = vec![
                counts(),
                MapSpec::named("mv_claims", BPF_MAP_TYPE_ARRAY, 4, 16, 4096),
                MapSpec::named("mv_copy_fb", BPF_MAP_TYPE_ARRAY, 4, 8, 4),
                MapSpec::named("mv_copies", BPF_MAP_TYPE_RINGBUF, 0, 0, 33_554_432),
                MapSpec::named("mv_copy_offs", BPF_MAP_TYPE_ARRAY, 4, 112, 1),
            ];
            maps.extend(shared_identity_maps());
            maps.push(gate());
            maps
        }
    }
}

/// Mapping-identity maps the lifecycle and copy objects share: the
/// loader pins one instance of each into both, so the copy probe finds the
/// generation the lifecycle probe assigned.
pub fn shared_identity_maps() -> Vec<MapSpec> {
    vec![
        MapSpec::named("mv_gen_table", BPF_MAP_TYPE_HASH, 16, 8, 32768),
        MapSpec::named("mv_gen_next", BPF_MAP_TYPE_ARRAY, 4, 8, 1),
        MapSpec::named("mv_premap", BPF_MAP_TYPE_LRU_HASH, 16, 16, 4096),
        MapSpec::named("mv_unmapping", BPF_MAP_TYPE_LRU_HASH, 16, 8, 4096),
    ]
}

/// Bytes of the shared identity maps, by the lower-bound rule the map
/// budget uses: a run loading both objects allocates them once.
pub fn shared_identity_bytes() -> i64 {
    let round8 = |n: u32| (i64::from(n) + 7) / 8 * 8;
    shared_identity_maps()
        .iter()
        .map(|m| {
            let entry = match m.map_type {
                BPF_MAP_TYPE_ARRAY => round8(m.value_size),
                _ => round8(m.key_size) + round8(m.value_size),
            };
            i64::from(m.max_entries) * entry
        })
        .sum()
}

/// Exact-set map gate: every expected map present with its exact geometry,
/// no unexpected maps. Ring rows compare type and capacity only: ring
/// buffers carry no key/value sizes. ELF-time only: [`check_maps_loaded`]
/// is the load-time gate.
pub fn check_maps(channel: Channel, actual: &[MapSpec]) -> Result<(), SessionError> {
    let expected = expected_maps(channel);
    for want in &expected {
        let Some(got) = actual.iter().find(|spec| spec.name == want.name) else {
            return Err(SessionError::Geometry(format!(
                "{channel} channel: missing map {}",
                refusal_name(&want.name)
            )));
        };
        let ring = want.map_type == BPF_MAP_TYPE_RINGBUF;
        let same = got.map_type == want.map_type
            && got.max_entries == want.max_entries
            && (ring || (got.key_size, got.value_size) == (want.key_size, want.value_size));
        if !same {
            return Err(SessionError::Geometry(format!(
                "{channel} channel: map {}: want type={} key={} value={} entries={}, got type={} key={} value={} entries={}",
                refusal_name(&want.name),
                want.map_type,
                want.key_size,
                want.value_size,
                want.max_entries,
                got.map_type,
                got.key_size,
                got.value_size,
                got.max_entries
            )));
        }
    }
    for got in actual {
        if !expected.iter().any(|want| want.name == got.name) {
            return Err(SessionError::Geometry(format!(
                "{channel} channel: unexpected map {}",
                refusal_name(&got.name)
            )));
        }
    }
    Ok(())
}

/// Load-time check against one expected set: every
/// expected map present, no unexpected maps, non-ring geometry exact,
/// ring type exact, ring capacity upper-bounded by the frozen size.
/// Returns the bare reason on refusal; callers prefix the channel.
fn check_loaded_against(expected: &[MapSpec], actual: &[MapSpec]) -> Result<(), String> {
    for want in expected {
        let Some(got) = actual.iter().find(|spec| spec.name == want.name) else {
            return Err(format!("missing map {}", refusal_name(&want.name)));
        };
        let ring = want.map_type == BPF_MAP_TYPE_RINGBUF;
        let same = if ring {
            got.map_type == want.map_type && got.max_entries <= want.max_entries
        } else {
            got.map_type == want.map_type
                && got.max_entries == want.max_entries
                && (got.key_size, got.value_size) == (want.key_size, want.value_size)
        };
        if !same {
            return Err(format!(
                "map {}: want type={} key={} value={} entries={}, got type={} key={} value={} entries={}",
                refusal_name(&want.name),
                want.map_type,
                want.key_size,
                want.value_size,
                want.max_entries,
                got.map_type,
                got.key_size,
                got.value_size,
                got.max_entries
            ));
        }
    }
    for got in actual {
        if !expected.iter().any(|want| want.name == got.name) {
            return Err(format!("unexpected map {}", refusal_name(&got.name)));
        }
    }
    Ok(())
}

/// True when an object declares the shared identity maps.
pub fn has_identity_maps(actual: &[MapSpec]) -> bool {
    shared_identity_maps()
        .iter()
        .all(|want| actual.iter().any(|got| got.name == want.name))
}

/// Load-time map gate: every expected map present, no unexpected maps,
/// non-ring geometry exact, ring type exact, ring capacity upper-bounded
/// by the frozen size.
///
/// Ring capacity is the one relaxation from [`check_maps`]: a smaller
/// ring is legitimate once admitted (the saturation `-test` objects
/// carry 4096-byte rings), and record admission (upper bound) plus the
/// collector gate (live size versus the admitted size) already own the
/// exact size, mirroring Mojo, which has no load-time exact gate. The
/// frozen size stays as the load-time ceiling: no admitted object
/// exceeds it, and a non-power-of-two declaration the loader rounds up
/// to pow2 (aya `adjust_to_page_size`, mirroring libbpf; the kernel
/// itself requires pow2) overshoots it and still refuses.
/// Everything else stays
/// fail-closed with the same refusal texts as [`check_maps`].
pub fn check_maps_loaded(channel: Channel, actual: &[MapSpec]) -> Result<(), SessionError> {
    let expected = expected_maps(channel);
    check_loaded_against(&expected, actual)
        .map_err(|reason| SessionError::Geometry(format!("{channel} channel: {reason}")))
}

/// Whole-object geometry gate: programs then maps.
pub fn check_channel_geometry(
    channel: Channel,
    programs: &[ProgramSpec],
    maps: &[MapSpec],
) -> Result<(), SessionError> {
    check_programs(channel, programs)?;
    check_maps(channel, maps)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_sets_pass() {
        for channel in [Channel::Attempt, Channel::Lifecycle, Channel::Copy] {
            let expected = expected_maps(channel);
            check_maps(channel, &expected).expect("frozen set must pass");
        }
    }

    fn tamper(channel: Channel, map: &str, f: impl FnOnce(&mut MapSpec)) -> Vec<MapSpec> {
        let mut maps = expected_maps(channel);
        let row = maps
            .iter_mut()
            .find(|row| row.name == map)
            .unwrap_or_else(|| panic!("no {map} row for {channel}"));
        f(row);
        maps
    }

    #[test]
    fn wrong_geometries_refused_naming_map() {
        let maps = tamper(Channel::Attempt, "mv_attempts", |row| row.max_entries += 1);
        let error = check_maps(Channel::Attempt, &maps).expect_err("ring size must be gated");
        assert!(error.to_string().contains("mv_attempts"));
        let maps = tamper(Channel::Attempt, "mv_offsets", |row| row.value_size = 25);
        let error = check_maps(Channel::Attempt, &maps).expect_err("table size must be gated");
        assert!(error.to_string().contains("mv_offsets"));
        let maps = tamper(Channel::Copy, "mv_copy_offs", |row| row.value_size = 113);
        let error = check_maps(Channel::Copy, &maps).expect_err("copy table must be gated");
        assert!(error.to_string().contains("mv_copy_offs"));
        let maps = tamper(Channel::Lifecycle, "mv_gen_table", |row| row.map_type = 2);
        let error = check_maps(Channel::Lifecycle, &maps).expect_err("map type must be gated");
        assert!(error.to_string().contains("mv_gen_table"));
    }

    #[test]
    fn missing_and_extra_refused() {
        let mut maps = expected_maps(Channel::Copy);
        maps.retain(|row| row.name != "mv_claims");
        let error = check_maps(Channel::Copy, &maps).expect_err("missing must be refused");
        assert!(error.to_string().contains("mv_claims"));
        let mut maps = expected_maps(Channel::Copy);
        maps.push(MapSpec::named("mv_extra", BPF_MAP_TYPE_ARRAY, 4, 8, 1));
        let error = check_maps(Channel::Copy, &maps).expect_err("extra must be refused");
        assert!(error.to_string().contains("mv_extra"));
    }

    /// Ring map name per channel.
    fn ring_name(channel: Channel) -> &'static str {
        match channel {
            Channel::Attempt => "mv_attempts",
            Channel::Lifecycle => "mv_lifecycle",
            Channel::Copy => "mv_copies",
        }
    }

    #[test]
    fn loaded_gate_admits_test_ring_size() {
        // Every saturation `-test` object carries a 4096-byte ring:
        // the load-time gate admits that shape while the ELF-time
        // gate still pins the frozen capacity.
        for channel in [Channel::Attempt, Channel::Lifecycle, Channel::Copy] {
            let ring = ring_name(channel);
            let maps = tamper(channel, ring, |row| row.max_entries = 4096);
            check_maps_loaded(channel, &maps).expect("test ring size must load");
            let error =
                check_maps(channel, &maps).expect_err("ELF-time gate must still pin capacity");
            assert!(error.to_string().contains(ring));
        }
    }

    #[test]
    fn loaded_gate_refuses_missing_map() {
        // Every map of every set: a copy object without its offsets table
        // or a lifecycle object without the shared maps never loads.
        for channel in [Channel::Attempt, Channel::Lifecycle, Channel::Copy] {
            for dropped in expected_maps(channel) {
                let mut maps = expected_maps(channel);
                maps.retain(|row| row.name != dropped.name);
                let error = check_maps_loaded(channel, &maps)
                    .expect_err("missing map must be refused at load");
                assert!(
                    error
                        .to_string()
                        .contains(&format!("missing map {}", dropped.name)),
                    "{error}"
                );
            }
        }
    }

    #[test]
    fn loaded_copy_gate_pins_table_geometry() {
        for (map, f) in [
            ("mv_claims", (|row| row.value_size = 8) as fn(&mut MapSpec)),
            ("mv_copy_fb", |row| row.max_entries = 5),
            ("mv_counts", |row| row.max_entries = 7),
            ("mv_copies", |row| row.map_type = BPF_MAP_TYPE_ARRAY),
            ("mv_copy_offs", |row| row.value_size = 113),
        ] {
            let maps = tamper(Channel::Copy, map, f);
            let error =
                check_maps_loaded(Channel::Copy, &maps).expect_err("drifted row must be refused");
            assert!(error.to_string().contains(map), "{error}");
        }
    }

    #[test]
    fn loaded_gate_refuses_oversize_ring() {
        // The frozen size is the load-time ceiling: a declared
        // 8388609 reads back 16777216 live (the loader rounds a
        // non-power-of-two ringbuf size up to pow2 instead of
        // refusing), and both the declared and the rounded size refuse.
        for size in [8_388_609u32, 16_777_216u32] {
            let maps = tamper(Channel::Attempt, "mv_attempts", |row| {
                row.max_entries = size
            });
            let error = check_maps_loaded(Channel::Attempt, &maps)
                .expect_err("oversize ring must be refused at load");
            assert!(error.to_string().contains("mv_attempts"));
        }
    }

    #[test]
    fn loaded_gate_keeps_other_geometry() {
        // Ring capacity is the one relaxation: table sizes, ring
        // type, and set membership stay exact at load.
        let maps = tamper(Channel::Attempt, "mv_offsets", |row| row.value_size = 25);
        let error = check_maps_loaded(Channel::Attempt, &maps)
            .expect_err("table size must be gated at load");
        assert!(error.to_string().contains("mv_offsets"));
        let maps = tamper(Channel::Attempt, "mv_attempts", |row| row.map_type = 2);
        let error = check_maps_loaded(Channel::Attempt, &maps)
            .expect_err("ring type must be gated at load");
        assert!(error.to_string().contains("mv_attempts"));
        let mut maps = expected_maps(Channel::Copy);
        maps.push(MapSpec::named("mv_extra", BPF_MAP_TYPE_ARRAY, 4, 8, 1));
        let error =
            check_maps_loaded(Channel::Copy, &maps).expect_err("extra map must be refused at load");
        assert!(error.to_string().contains("mv_extra"));
    }
}
