// SPDX-License-Identifier: GPL-3.0-or-later
//! Host-channel geometry: each embedded host-channel BPF object carries
//! exactly its frozen programs (2 GHCB + 5 TDX + 17 VMBus) with the exact
//! map geometries the loader checks at prepare time. Parse-only via
//! `aya-obj`; it never loads anything into the kernel, so these tests run
//! unprivileged.
//!
//! Program names pin three ways: the literal frozen lists below, the
//! `host_*_specs` attach lists the native loader consumes, and the ELF
//! program tables must all agree. Map geometries pin against the
//! `EXPECTED_HT_*` tables the loader's prepare gate consumes. The GHCB
//! helper allowlist pins by scanning every instruction of that object:
//! only allowlisted helper ids may appear.

use aya_obj::{Object, ProgramSection};
use memveil::bpf::attach::{host_ghcb_specs, host_tdx_specs, host_vmbus_specs};
use memveil::capture::host::{EXPECTED_HT_GHCB_MAPS, EXPECTED_HT_TDX_MAPS, EXPECTED_HT_VMBUS_MAPS};

/// ELF `e_machine` for BPF objects (`EM_BPF`).
const EM_BPF: u16 = 247;

/// Frozen GHCB programs in attach order: (rust name, section kind,
/// ELF section name).
const GHCB_PROGRAMS: [(&str, &str, &str); 2] = [
    ("mv_ht_ghcb_exit", "fexit", "fexit/sev_es_ghcb_hv_call"),
    ("mv_ht_ghcb_enter", "fentry", "fentry/sev_es_ghcb_hv_call"),
];

/// Frozen TDX programs in attach order.
const TDX_PROGRAMS: [(&str, &str, &str); 5] = [
    (
        "mv_ht_tdx_prepare_exit",
        "fexit",
        "fexit/tdx_enc_status_change_prepare",
    ),
    (
        "mv_ht_tdx_finish_exit",
        "fexit",
        "fexit/tdx_enc_status_change_finish",
    ),
    (
        "mv_ht_tdx_prepare_enter",
        "fentry",
        "fentry/tdx_enc_status_change_prepare",
    ),
    (
        "mv_ht_tdx_finish_enter",
        "fentry",
        "fentry/tdx_enc_status_change_finish",
    ),
    ("mv_ht_ve_exit", "fexit", "fexit/tdx_handle_virt_exception"),
];

/// Frozen VMBus events in aux order; program `mv_ht_<event>`,
/// section `tracepoint/hyperv/<event>`.
const VMBUS_EVENTS: [&str; 17] = [
    "vmbus_onoffer",
    "vmbus_onoffer_rescind",
    "vmbus_open",
    "vmbus_onopen_result",
    "vmbus_close_internal",
    "vmbus_release_relid",
    "vmbus_establish_gpadl_header",
    "vmbus_establish_gpadl_body",
    "vmbus_ongpadl_created",
    "vmbus_teardown_gpadl",
    "vmbus_ongpadl_torndown",
    "vmbus_negotiate_version",
    "vmbus_onversion_response",
    "vmbus_request_offers",
    "vmbus_send_modifychannel",
    "vmbus_onmodifychannel_response",
    "vmbus_send_tl_connect_request",
];

fn parse_object(path: &str, channel: &str) -> (Vec<u8>, Object) {
    let bytes = std::fs::read(path)
        .unwrap_or_else(|error| panic!("read {channel} ELF at {path:?}: {error}"));
    let object = Object::parse(&bytes).unwrap_or_else(|error| {
        panic!("aya-obj must parse the {channel} ELF at {path:?}: {error}")
    });
    (bytes, object)
}

fn check_machine_and_license(bytes: &[u8], channel: &str) {
    assert_eq!(
        bytes.get(..4),
        Some(b"\x7fELF".as_slice()),
        "{channel} ELF must start with the ELF magic"
    );
    let machine = bytes
        .get(18..20)
        .map(|window| u16::from_le_bytes([window[0], window[1]]));
    assert_eq!(
        machine,
        Some(EM_BPF),
        "{channel} ELF must be a BPF object (e_machine {EM_BPF})"
    );
    let license = b"GPL\0";
    assert!(
        bytes.windows(license.len()).any(|window| window == license),
        "{channel} ELF must declare the GPL license"
    );
}

/// Read one ELF section's bytes by exact name, fail-closed.
fn section_bytes<'a>(bytes: &'a [u8], want: &[u8]) -> Option<&'a [u8]> {
    let le16 = |at: usize| {
        bytes
            .get(at..at + 2)
            .map(|window| u16::from_le_bytes([window[0], window[1]]))
    };
    let le64 = |at: usize| {
        bytes.get(at..at + 8).map(|window| {
            u64::from_le_bytes([
                window[0], window[1], window[2], window[3], window[4], window[5], window[6],
                window[7],
            ])
        })
    };
    let (shoff, shentsize, shnum, shstrndx) = (
        le64(0x28)? as usize,
        le16(0x3a)? as usize,
        le16(0x3c)? as usize,
        le16(0x3e)? as usize,
    );
    if shentsize < 64 || shstrndx >= shnum {
        return None;
    }
    let shstr = shoff + shstrndx * 64;
    let (str_off, str_len) = (le64(shstr + 24)? as usize, le64(shstr + 32)? as usize);
    let strtab = bytes.get(str_off..str_off.saturating_add(str_len))?;
    for index in 0..shnum {
        let header = shoff + index * 64;
        let name_off = bytes
            .get(header..header + 4)
            .map(|window| u32::from_le_bytes([window[0], window[1], window[2], window[3]]))?
            as usize;
        let name = strtab.get(name_off..).and_then(|tail| {
            tail.iter()
                .position(|byte| *byte == 0)
                .map(|end| &tail[..end])
        });
        if name != Some(want) {
            continue;
        }
        let (off, len) = (le64(header + 24)? as usize, le64(header + 32)? as usize);
        return bytes.get(off..off.saturating_add(len));
    }
    None
}

fn check_marker(bytes: &[u8], channel: &str) {
    let section = section_bytes(bytes, b"memveil_channel")
        .unwrap_or_else(|| panic!("{channel} ELF must carry the memveil_channel section"));
    let mut want = b"memveil-channel:".to_vec();
    want.extend_from_slice(channel.as_bytes());
    want.push(0);
    assert_eq!(
        section,
        want.as_slice(),
        "{channel} ELF marker must name its own channel"
    );
}

fn check_programs(
    bytes: &[u8],
    object: &Object,
    channel: &str,
    frozen: &[(&str, &str, &str)],
    spec_programs: &[String],
) {
    let mut names: Vec<&str> = object.programs.keys().map(String::as_str).collect();
    names.sort_unstable();
    let mut want: Vec<&str> = frozen.iter().map(|row| row.0).collect();
    want.sort_unstable();
    assert_eq!(
        names, want,
        "{channel} object must carry exactly the frozen programs"
    );
    // The attach specs the loader consumes name the same programs.
    let mut spec_names: Vec<&str> = spec_programs.iter().map(String::as_str).collect();
    spec_names.sort_unstable();
    assert_eq!(
        spec_names, want,
        "{channel} attach specs must name the frozen programs"
    );
    for (name, kind, section) in frozen {
        let program = object
            .programs
            .get(*name)
            .unwrap_or_else(|| panic!("{channel} object must contain the {name} program"));
        let kind_ok = match *kind {
            "fentry" => matches!(program.section, ProgramSection::FEntry { .. }),
            "fexit" => matches!(program.section, ProgramSection::FExit { .. }),
            "tracepoint" => matches!(program.section, ProgramSection::TracePoint),
            _ => false,
        };
        assert!(
            kind_ok,
            "{channel} program {name} must live in a {kind} section, found {:?}",
            program.section
        );
        let section_bytes = section.as_bytes();
        assert!(
            bytes
                .windows(section_bytes.len())
                .any(|window| window == section_bytes),
            "{channel} ELF must contain the {section} section name"
        );
    }
}

fn check_maps(object: &Object, channel: &str, expected: &[(&str, u32, u32, u32, u32)]) {
    let mut names: Vec<&str> = object.maps.keys().map(String::as_str).collect();
    names.sort_unstable();
    let mut want: Vec<&str> = expected.iter().map(|row| row.0).collect();
    want.sort_unstable();
    assert_eq!(
        names, want,
        "{channel} object must carry exactly the frozen maps"
    );
    for (name, want_type, want_key, want_value, want_max) in expected {
        let map = object
            .maps
            .get(*name)
            .unwrap_or_else(|| panic!("{channel} object must contain the {name} map"));
        assert_eq!(map.map_type(), *want_type, "{channel} map {name} type");
        assert_eq!(map.key_size(), *want_key, "{channel} map {name} key size");
        assert_eq!(
            map.value_size(),
            *want_value,
            "{channel} map {name} value size"
        );
        assert_eq!(
            map.max_entries(),
            *want_max,
            "{channel} map {name} max entries"
        );
    }
}

#[test]
fn ghcb_programs_match_specs() {
    let (bytes, object) = parse_object(env!("DEP_MEMVEIL_EBPF_HOST_GHCB_PATH"), "host-ghcb");
    check_machine_and_license(&bytes, "host-ghcb");
    check_marker(&bytes, "host-ghcb");
    let specs: Vec<String> = host_ghcb_specs()
        .iter()
        .map(|spec| spec.program.clone())
        .collect();
    check_programs(&bytes, &object, "host-ghcb", &GHCB_PROGRAMS, &specs);
}

/// Every section name in one ELF image, fail-closed.
fn section_names(bytes: &[u8]) -> Option<Vec<Vec<u8>>> {
    let le = |at: usize, len: usize| {
        bytes.get(at..at + len).map(|window| {
            window
                .iter()
                .rev()
                .fold(0usize, |acc, byte| (acc << 8) | usize::from(*byte))
        })
    };
    let (shoff, shnum, shstrndx) = (le(0x28, 8)?, le(0x3c, 2)?, le(0x3e, 2)?);
    if le(0x3a, 2)? < 64 || shstrndx >= shnum {
        return None;
    }
    let shstr = shoff + shstrndx * 64;
    let (str_off, str_len) = (le(shstr + 24, 8)?, le(shstr + 32, 8)?);
    let strtab = bytes.get(str_off..str_off.saturating_add(str_len))?;
    let mut names = Vec::new();
    for index in 0..shnum {
        let tail = strtab.get(le(shoff + index * 64, 4)?..)?;
        names.push(tail[..tail.iter().position(|byte| *byte == 0)?].to_vec());
    }
    Some(names)
}

#[test]
fn every_object_names_each_section_once() {
    // Two sections with one name (a retained map makes its own
    // `maps` section) leave the loader one size for both, and the
    // kernel then refuses the object's BTF.
    for kind in [
        "attempt",
        "lifecycle",
        "copy",
        "journal",
        "direct-map",
        "lifetimes",
        "dma",
        "buffers",
        "host-ghcb",
        "host-tdx",
        "host-vmbus",
    ] {
        let bytes = memveil::platform::runtime::embedded_object(kind).expect("embedded object");
        let mut names = section_names(bytes).expect("section headers");
        let total = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), total, "{kind} object repeats a section name");
    }
}

#[test]
fn ghcb_map_geometry_matches_expected() {
    let (_, object) = parse_object(env!("DEP_MEMVEIL_EBPF_HOST_GHCB_PATH"), "host-ghcb");
    check_maps(&object, "host-ghcb", &EXPECTED_HT_GHCB_MAPS);
}

#[test]
fn tdx_programs_match_specs() {
    let (bytes, object) = parse_object(env!("DEP_MEMVEIL_EBPF_HOST_TDX_PATH"), "host-tdx");
    check_machine_and_license(&bytes, "host-tdx");
    check_marker(&bytes, "host-tdx");
    let specs: Vec<String> = host_tdx_specs()
        .iter()
        .map(|spec| spec.program.clone())
        .collect();
    check_programs(&bytes, &object, "host-tdx", &TDX_PROGRAMS, &specs);
}

#[test]
fn tdx_map_geometry_matches_expected() {
    let (_, object) = parse_object(env!("DEP_MEMVEIL_EBPF_HOST_TDX_PATH"), "host-tdx");
    check_maps(&object, "host-tdx", &EXPECTED_HT_TDX_MAPS);
}

#[test]
fn vmbus_programs_match_specs() {
    let (bytes, object) = parse_object(env!("DEP_MEMVEIL_EBPF_HOST_VMBUS_PATH"), "host-vmbus");
    check_machine_and_license(&bytes, "host-vmbus");
    check_marker(&bytes, "host-vmbus");
    let frozen: Vec<(String, String, String)> = VMBUS_EVENTS
        .iter()
        .map(|event| {
            (
                format!("mv_ht_{event}"),
                "tracepoint".to_string(),
                format!("tracepoint/hyperv/{event}"),
            )
        })
        .collect();
    let frozen_ref: Vec<(&str, &str, &str)> = frozen
        .iter()
        .map(|row| (row.0.as_str(), row.1.as_str(), row.2.as_str()))
        .collect();
    let specs: Vec<String> = host_vmbus_specs()
        .iter()
        .map(|spec| spec.program.clone())
        .collect();
    check_programs(&bytes, &object, "host-vmbus", &frozen_ref, &specs);
}

#[test]
fn vmbus_map_geometry_matches_expected() {
    let (_, object) = parse_object(env!("DEP_MEMVEIL_EBPF_HOST_VMBUS_PATH"), "host-vmbus");
    check_maps(&object, "host-vmbus", &EXPECTED_HT_VMBUS_MAPS);
}

/// GHCB helper allowlist as kernel helper ids: map
/// lookup/update/delete, ktime, smp id, ringbuf
/// reserve/submit/discard, the task address (35), the kernel
/// read of the task birth (113: the verifier refuses a
/// direct load at a run-time offset), plus the return-value
/// read below. Every other id, including the other
/// probe-read spellings, the argument read, and the argc
/// helper, is a review refusal.
const GHCB_ALLOWED_HELPERS: [i32; 11] = [1, 2, 3, 5, 8, 35, 113, 131, 132, 133, 184];

/// Banned ids pinned explicitly so a regression names its
/// own cause: probe reads other than the kernel read
/// (4, 45, 112, 114, 115), the argument
/// read (the entry reads no arguments), tail calls, stack
/// reads, spin locks, and the argc helper.
const GHCB_BANNED_HELPERS: [i32; 11] = [4, 12, 27, 45, 67, 93, 112, 114, 115, 183, 185];

/// Helper ids per GHCB program: functions attribute
/// to programs by section, and a function in no program
/// section (shared subprogram code) attributes to every
/// program, fail-closed.
fn ghcb_helpers_per_program(
    object: &Object,
) -> std::collections::BTreeMap<String, std::collections::BTreeSet<i32>> {
    // BPF_JMP | BPF_CALL with a zero source register calls a
    // helper by id; a nonzero source register calls a local
    // subprogram instead and carries no helper id.
    const CALL: u8 = 0x85;
    let mut per_program = std::collections::BTreeMap::new();
    for name in object.programs.keys() {
        per_program.insert(name.clone(), std::collections::BTreeSet::new());
    }
    for ((section_index, _address), function) in &object.functions {
        let mut owners: Vec<String> = object
            .programs
            .iter()
            .filter(|(_, program)| program.section_index == *section_index)
            .map(|(name, _)| name.clone())
            .collect();
        if owners.is_empty() {
            owners = per_program.keys().cloned().collect();
        }
        let mut helpers = std::collections::BTreeSet::new();
        for insn in &function.instructions {
            if insn.code == CALL && insn.src_reg() == 0 {
                helpers.insert(insn.imm);
            }
        }
        for owner in owners {
            per_program
                .get_mut(&owner)
                .expect("owner is a program")
                .extend(helpers.iter().copied());
        }
    }
    per_program
}

#[test]
fn ghcb_helper_allowlist_holds() {
    let (_, object) = parse_object(env!("DEP_MEMVEIL_EBPF_HOST_GHCB_PATH"), "host-ghcb");
    let per_program = ghcb_helpers_per_program(&object);
    assert_eq!(
        per_program.len(),
        2,
        "host-ghcb must scan exactly its two programs"
    );
    let mut seen = std::collections::BTreeSet::new();
    for helpers in per_program.values() {
        seen.extend(helpers.iter().copied());
    }
    for id in &seen {
        assert!(
            GHCB_ALLOWED_HELPERS.contains(id),
            "host-ghcb calls unlisted helper {id}; the allowlist is {GHCB_ALLOWED_HELPERS:?}"
        );
    }
    for banned in GHCB_BANNED_HELPERS {
        assert!(
            !seen.contains(&banned),
            "host-ghcb must never call banned helper {banned}"
        );
    }
    // The walk is not vacuous: every allowlisted helper the
    // bodies need appears (discard has no emission path).
    // Id 184 is the return-value read the native-result
    // mapping requires: the exit observes the return
    // through it and nothing else. Id 113 reads the task birth.
    for id in [1, 2, 3, 5, 8, 35, 113, 131, 132, 184] {
        assert!(
            seen.contains(&id),
            "host-ghcb must call allowlisted helper {id}; seen {seen:?}"
        );
    }
}

#[test]
fn ghcb_entry_never_reads_return() {
    // Exit-only erratum, enforced per program: the entry
    // never calls the return-value read (184), the
    // argument read (183), or argc (185); the exit
    // observes the return through 184.
    let (_, object) = parse_object(env!("DEP_MEMVEIL_EBPF_HOST_GHCB_PATH"), "host-ghcb");
    let per_program = ghcb_helpers_per_program(&object);
    let entry = per_program
        .get("mv_ht_ghcb_enter")
        .expect("entry program scanned");
    assert!(!entry.is_empty(), "entry scan must not be vacuous");
    for banned in [184, 183, 185] {
        assert!(
            !entry.contains(&banned),
            "entry must never call helper {banned}; entry calls {entry:?}"
        );
    }
    let exit = per_program
        .get("mv_ht_ghcb_exit")
        .expect("exit program scanned");
    assert!(!exit.is_empty(), "exit scan must not be vacuous");
    assert!(
        exit.contains(&184),
        "exit must observe the return through helper 184; exit calls {exit:?}"
    );
}

#[test]
fn birth_reads_take_the_task_address_as_a_number() {
    // Older verifiers (6.12) refuse an offset added to the typed task
    // pointer (158), so the start-time read uses the plain address (35).
    for kind in ["host-ghcb", "host-tdx", "lifetimes", "buffers"] {
        let bytes = memveil::platform::runtime::embedded_object(kind).expect("embedded object");
        let object = Object::parse(bytes).expect("object parses");
        let mut seen = std::collections::BTreeSet::new();
        for helpers in ghcb_helpers_per_program(&object).values() {
            seen.extend(helpers.iter().copied());
        }
        assert!(seen.contains(&35), "{kind} must read the task address");
        assert!(
            !seen.contains(&158),
            "{kind} must not use the typed task pointer"
        );
    }
}

/// Every ring submit in the host probes passes `BPF_RB_NO_WAKEUP`.
/// The reader polls on a timer, and on SEV-SNP and TDX a wakeup
/// IPI is itself a host call: it re-enters the probe while it runs,
/// and the kernel skips that nested call as a recursion miss.
#[test]
fn host_ring_submits_do_not_wake_the_reader() {
    // BPF_JMP | BPF_CALL, BPF_ALU64 | BPF_MOV | BPF_K, BPF_LD | BPF_IMM | BPF_DW.
    const CALL: u8 = 0x85;
    const MOV64_IMM: u8 = 0xb7;
    const LD_IMM64: u8 = 0x18;
    const RINGBUF_SUBMIT: i32 = 132;
    const BPF_RB_NO_WAKEUP: i32 = 1;
    for (path, kind) in [
        (env!("DEP_MEMVEIL_EBPF_HOST_GHCB_PATH"), "host-ghcb"),
        (env!("DEP_MEMVEIL_EBPF_HOST_TDX_PATH"), "host-tdx"),
        (env!("DEP_MEMVEIL_EBPF_HOST_VMBUS_PATH"), "host-vmbus"),
    ] {
        let (_, object) = parse_object(path, kind);
        let mut submits = 0;
        for function in object.functions.values() {
            let insns = &function.instructions;
            for (at, insn) in insns.iter().enumerate() {
                if insn.code != CALL || insn.src_reg() != 0 || insn.imm != RINGBUF_SUBMIT {
                    continue;
                }
                submits += 1;
                // The last write to r2 (LD, LDX, ALU, ALU64) sets the flags.
                let flags = insns[..at]
                    .iter()
                    .rev()
                    .find(|w| w.dst_reg() == 2 && matches!(w.code & 0x07, 0 | 1 | 4 | 7));
                let flags = flags.unwrap_or_else(|| panic!("{kind}: no flags before submit {at}"));
                assert!(
                    flags.code == MOV64_IMM && flags.imm == BPF_RB_NO_WAKEUP
                        || flags.code == LD_IMM64 && flags.imm == BPF_RB_NO_WAKEUP,
                    "{kind}: submit {at} flags are not BPF_RB_NO_WAKEUP (code {:#x} imm {})",
                    flags.code,
                    flags.imm
                );
            }
        }
        assert!(submits > 0, "{kind}: no ring submit found");
    }
}
