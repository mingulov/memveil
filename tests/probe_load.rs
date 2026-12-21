// SPDX-License-Identifier: GPL-3.0-or-later
//! Kernel verifier gate: every program of every embedded probe object
//! loads on the running kernel. Parse-only tests cannot see what the
//! verifier refuses, so this one hands each program to the kernel.
//!
//! Needs root and kernel BTF, so it is ignored by default; run it with
//! `--ignored` in a throwaway VM or CI runner. It prints one
//! `probe-load:` line per program. A program whose attach target is not
//! in this kernel's BTF is `absent`, not a failure: the product refuses
//! that hook by its live checks. A refused program whose target this
//! kernel declares with other arguments than every signature the product
//! knows is `differs`: the live checks refuse that hook too. Below the
//! program's 6.0 floor results are informational. Any other refusal
//! fails the test: the live checks would admit the hook, and then the
//! probe could not load.

use aya::programs::{FEntry, FExit, Iter, ProgramError, SocketFilter, TracePoint};
use aya::{Btf, EbpfLoader};
use aya_obj::{Object, ProgramSection};
use memveil::capture::host::frozen_sig_for;
use memveil::platform::btf::read_btf_func_sig;
use memveil::platform::evidence::{parse_kernel_triple, triple_ge};
use memveil::platform::live_hooks::SET_MEMORY_HOOKS;
use memveil::platform::profiles::{frozen_sig_matches, parse_profile_bytes};
use memveil::platform::runtime::embedded_object;
use std::collections::BTreeMap;

/// Every embedded object kind.
const KINDS: [&str; 11] = [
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
];

/// Section names by index, fail-closed.
fn section_names(bytes: &[u8]) -> Option<Vec<String>> {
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
        let end = tail.iter().position(|byte| *byte == 0)?;
        names.push(String::from_utf8(tail[..end].to_vec()).ok()?);
    }
    Some(names)
}

/// Attach target after the section prefix (`fentry/<fn>`, `iter/<name>`).
fn target(section: &str) -> &str {
    section.split_once('/').map_or("", |(_, rest)| rest)
}

/// Outcome of one program load.
enum Outcome {
    Loaded,
    Absent(String),
    Refused(String),
}

/// Last lines of the verifier log, or the error itself.
fn refusal_text(error: &ProgramError) -> String {
    match error {
        ProgramError::LoadError {
            io_error,
            verifier_log,
        } => {
            let log = verifier_log.to_string();
            // The error sits just above the trailing statistics.
            let lines: Vec<&str> = log
                .lines()
                .filter(|line| !line.is_empty())
                .take_while(|line| {
                    !line.starts_with("verification time") && !line.starts_with("processed ")
                })
                .collect();
            let tail = lines[lines.len().saturating_sub(3)..].join(" | ");
            format!("{io_error}: {tail}")
        }
        other => format!("{other}"),
    }
}

/// Every signature the product checks traced functions against: the
/// packaged profiles, the host hooks, and the conversion wrappers.
fn known_signatures() -> BTreeMap<String, Vec<String>> {
    let mut known: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut dirs = vec![std::path::PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/profiles"
    ))];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir)
            .expect("profiles directory")
            .flatten()
        {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
                continue;
            }
            let Ok(profile) = parse_profile_bytes(&std::fs::read(&path).expect("profile")) else {
                continue;
            };
            for hook in profile.hooks.iter().filter(|h| h.kind == "tracing") {
                let sigs = known.entry(hook.function.clone()).or_default();
                sigs.push(hook.signature.clone());
                sigs.extend(hook.signature_alt.iter().cloned());
            }
        }
    }
    for (function, signature) in SET_MEMORY_HOOKS {
        known
            .entry(function.to_string())
            .or_default()
            .push(signature.to_string());
    }
    for function in [
        "sev_es_ghcb_hv_call",
        "tdx_enc_status_change_prepare",
        "tdx_enc_status_change_finish",
        "tdx_handle_virt_exception",
    ] {
        let signature = frozen_sig_for(function).expect("host hook signature");
        known
            .entry(function.to_string())
            .or_default()
            .push(signature.to_string());
    }
    known
}

/// True when this kernel declares `function` with other arguments than
/// every known signature, so the live checks refuse it.
fn declared_differently(btf: &[u8], known: &BTreeMap<String, Vec<String>>, function: &str) -> bool {
    let Some(sigs) = known.get(function) else {
        return false;
    };
    let live = read_btf_func_sig(btf, function);
    live.ok
        && !sigs
            .iter()
            .any(|sig| frozen_sig_matches(&live, sig, function))
}

/// Classify a load result: a target missing from kernel BTF is absent.
fn outcome(result: Result<(), ProgramError>) -> Outcome {
    match result {
        Ok(()) => Outcome::Loaded,
        Err(ProgramError::Btf(error)) => Outcome::Absent(error.to_string()),
        Err(error) => Outcome::Refused(refusal_text(&error)),
    }
}

#[test]
#[ignore = "needs root and kernel BTF: run with --ignored in a VM or CI runner"]
fn every_probe_program_loads_on_this_kernel() {
    // SAFETY: geteuid takes no arguments and cannot fail.
    assert_eq!(unsafe { libc::geteuid() }, 0, "probe load needs root");
    let btf = Btf::from_sys_fs().expect("kernel BTF at /sys/kernel/btf/vmlinux");
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").expect("kernel release");
    let release = release.trim();
    println!("probe-load: kernel {release}");
    let raw_btf = std::fs::read("/sys/kernel/btf/vmlinux").expect("kernel BTF bytes");
    let known = known_signatures();
    // Below the program floor the product never loads any object.
    let floor = if triple_ge(&parse_kernel_triple(release), 6, 0) {
        ""
    } else {
        " (below the floor, informational)"
    };
    let mut refused = Vec::new();
    let (mut loaded, mut absent, mut differs, mut below) = (0usize, 0usize, 0usize, 0usize);
    for kind in KINDS {
        let bytes = embedded_object(kind).expect("embedded object");
        let object = Object::parse(bytes).expect("object parses");
        let sections = section_names(bytes).expect("section headers");
        let mut loader = EbpfLoader::new();
        loader.btf(Some(&btf));
        let mut bpf = match loader.load(bytes) {
            Ok(bpf) => bpf,
            Err(error) => {
                println!("probe-load: {kind} object refused{floor}: {error}");
                if floor.is_empty() {
                    refused.push(format!("{kind}: object: {error}"));
                } else {
                    below += 1;
                }
                continue;
            }
        };
        let mut names: Vec<&String> = object.programs.keys().collect();
        names.sort_unstable();
        assert!(!names.is_empty(), "{kind} object has no programs");
        for name in names {
            let program = &object.programs[name];
            let section = sections
                .get(program.section_index)
                .map(String::as_str)
                .unwrap_or("");
            let fn_name = target(section);
            let raw = bpf.program_mut(name).expect("program in loaded object");
            let result = match program.section {
                ProgramSection::FEntry { .. } => {
                    <&mut FEntry>::try_from(raw).map(|prog| prog.load(fn_name, &btf))
                }
                ProgramSection::FExit { .. } => {
                    <&mut FExit>::try_from(raw).map(|prog| prog.load(fn_name, &btf))
                }
                ProgramSection::Iter { .. } => {
                    <&mut Iter>::try_from(raw).map(|prog| prog.load(fn_name, &btf))
                }
                ProgramSection::TracePoint => {
                    <&mut TracePoint>::try_from(raw).map(|prog| prog.load())
                }
                ProgramSection::SocketFilter => {
                    <&mut SocketFilter>::try_from(raw).map(|prog| prog.load())
                }
                ref other => panic!("{kind} {name}: no load rule for section {other:?}"),
            }
            .unwrap_or_else(|error| panic!("{kind} {name}: wrong program type: {error}"));
            let line = format!("probe-load: {kind} {name} {section}");
            match outcome(result) {
                Outcome::Loaded if floor.is_empty() => {
                    loaded += 1;
                    println!("{line}: loaded");
                }
                Outcome::Absent(why) if floor.is_empty() => {
                    absent += 1;
                    println!("{line}: absent ({why})");
                }
                Outcome::Refused(why)
                    if floor.is_empty() && declared_differently(&raw_btf, &known, fn_name) =>
                {
                    differs += 1;
                    println!("{line}: differs (other arguments on this kernel): {why}");
                }
                Outcome::Refused(why) if floor.is_empty() => {
                    println!("{line}: refused: {why}");
                    refused.push(format!("{kind} {name}: {why}"));
                }
                Outcome::Loaded => {
                    below += 1;
                    println!("{line}: loaded{floor}");
                }
                Outcome::Absent(why) => {
                    below += 1;
                    println!("{line}: absent{floor} ({why})");
                }
                Outcome::Refused(why) => {
                    below += 1;
                    println!("{line}: refused{floor}: {why}");
                }
            }
        }
    }
    println!(
        "probe-load: total loaded {loaded} absent {absent} differs {differs} refused {} below-floor {below}",
        refused.len()
    );
    assert!(loaded > 0, "no program loaded on {release}");
    assert!(
        refused.is_empty(),
        "the kernel refused {} probe program(s):\n{}",
        refused.len(),
        refused.join("\n")
    );
}
