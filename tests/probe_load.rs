// SPDX-License-Identifier: GPL-3.0-or-later
//! Kernel verifier gate: every program of every embedded probe object
//! loads on the running kernel. Parse-only tests cannot see what the
//! verifier refuses, so this one hands each program to the kernel.
//!
//! Needs root and kernel BTF, so it is ignored by default; run it with
//! `--ignored` in a throwaway VM or CI runner. It prints one
//! `probe-load:` line per program. A program at the entry or exit of a
//! function is attached too; one that this kernel loads but cannot attach is
//! `detached`: the product then leaves its part out. A program of the virtio
//! queues whose function is in a loaded module goes there. Any other one whose attach target is not in this kernel's BTF is `absent`, not a
//! failure: the product refuses that hook by its live checks. A refused program whose target this
//! kernel declares with other arguments than every signature the product
//! knows is `differs`: the live checks refuse that hook too. Any other
//! refusal fails the test: the live checks would admit the hook, and
//! then the probe could not load. No kernel version is consulted.

use aya::programs::{FEntry, FExit, Iter, KProbe, ProgramError, SocketFilter, TracePoint};
use aya::{Btf, EbpfLoader};
use aya_obj::{Object, ProgramSection};
use memveil::bpf::attach::{AttachKind, AttachSpec};
use memveil::bpf::module::{self, ModulePrograms};
use memveil::platform::btf::BtfFunctions;
use memveil::platform::hooks::{ATTEMPT, COPY, DMA, LIFECYCLE, LIFETIMES, WRITEBACK};
use memveil::platform::live_types::frozen_sig_matches;
use memveil::platform::runtime::object;
use std::os::fd::AsRawFd;

/// Every embedded object kind.
const KINDS: [&str; 9] = [
    "attempt",
    "lifecycle",
    "copy",
    "direct-map",
    "lifetimes",
    "dma",
    "loss-check",
    "callers",
    "writeback",
];

/// The built-in object of one kind.
fn built_in(kind: &str) -> &'static [u8] {
    match kind {
        "attempt" => object::ATTEMPT,
        "lifecycle" => object::LIFECYCLE,
        "copy" => object::COPY,
        "direct-map" => object::DIRECT_MAP,
        "lifetimes" => object::LIFETIMES,
        "dma" => object::DMA,
        "loss-check" => object::LOSS_CHECK,
        "callers" => object::CALLERS,
        "writeback" => object::WRITEBACK,
        _ => panic!("unknown kind {kind}"),
    }
}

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

#[test]
fn every_object_names_each_section_once() {
    // Two sections with one name leave the loader one size for both, and the
    // kernel then refuses the object's BTF.
    for kind in KINDS {
        let mut names = section_names(built_in(kind)).expect("sections");
        let total = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), total, "{kind}: a section name twice");
    }
}

#[test]
fn birth_reads_take_the_task_address_as_a_number() {
    // Older verifiers (6.12) refuse an offset added to the typed task
    // pointer (158), so the start time is read from the plain address (35).
    const CALL: u8 = 0x85;
    let object = Object::parse(object::LIFETIMES).expect("parses");
    let helpers: Vec<i32> = object
        .functions
        .values()
        .flat_map(|function| &function.instructions)
        .filter(|insn| insn.code == CALL && insn.src_reg() == 0)
        .map(|insn| insn.imm)
        .collect();
    assert!(helpers.contains(&35), "{helpers:?}");
    assert!(!helpers.contains(&158), "{helpers:?}");
}

/// Attach target after the section prefix (`fentry/<fn>`, `iter/<name>`).
fn target(section: &str) -> &str {
    section.split_once('/').map_or("", |(_, rest)| rest)
}

/// Steps after which a program is too close to the million that the kernel
/// allows: the next compiler or kernel could need more.
const STEPS: u32 = 500_000;

/// Outcome of one program load.
enum Outcome {
    Loaded,
    Detached(String),
    Absent(String),
    Refused(String),
}

#[test]
fn the_table_names_every_program_of_its_objects() {
    for (kind, source) in [
        ("attempt", &ATTEMPT),
        ("lifecycle", &LIFECYCLE),
        ("copy", &COPY),
        ("lifetimes", &LIFETIMES),
        ("dma", &DMA),
        ("writeback", &WRITEBACK),
    ] {
        let bytes = built_in(kind);
        let sections = section_names(bytes).expect("sections");
        let mut built: Vec<(String, String)> = Object::parse(bytes)
            .expect("parses")
            .programs
            .iter()
            .map(|(name, program)| (name.clone(), sections[program.section_index].clone()))
            .collect();
        let mut table: Vec<(String, String)> = source
            .all_hooks()
            .map(|hook| {
                let section = match hook.kind {
                    AttachKind::Tracepoint => {
                        format!("tracepoint/{}", hook.first().name.replace(':', "/"))
                    }
                    AttachKind::FEntry => format!("fentry/{}", hook.first().name),
                    AttachKind::FExit => format!("fexit/{}", hook.first().name),
                };
                (hook.program.to_string(), section)
            })
            .collect();
        built.sort();
        table.sort();
        assert_eq!(table, built, "{kind}");
    }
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

/// True when this kernel declares `function` with other arguments than
/// every known signature, so the live checks refuse it.
fn declared_differently(btf: &[u8], function: &str) -> bool {
    let Some(hook) = [&ATTEMPT, &LIFECYCLE, &COPY, &LIFETIMES, &DMA]
        .into_iter()
        .flat_map(|source| source.all_hooks())
        .find(|hook| hook.targets.iter().any(|t| t.name == function))
    else {
        return false;
    };
    let live = BtfFunctions::new(btf.to_vec()).signature(function);
    live.ok
        && !hook
            .first()
            .signatures
            .iter()
            .any(|sig| frozen_sig_matches(&live, sig, function))
}

/// The site of a queue program in the loaded module that has its function.
fn module_site(symbols: &str, program: &str) -> Option<AttachSpec> {
    let mut hooks = DMA.parts.iter().filter(|part| part.in_module);
    let hook = hooks.find_map(|part| part.hooks.iter().find(|h| h.program == program))?;
    let mut site = hook.at(hook.first().name);
    let module = symbols.lines().find_map(|line| {
        let (symbol, module) = line.split_once("\t[")?;
        let name = symbol.rsplit(' ').next()?;
        (name == site.target_a).then(|| module.trim_end_matches(']'))
    })?;
    site.module = Some(module.to_string());
    Some(site)
}

/// Load and attach one program there; the steps of the verifier.
fn load_in_module(
    programs: &mut Option<ModulePrograms>,
    bpf: &aya::Ebpf,
    site: &AttachSpec,
) -> Result<u32, ProgramError> {
    let programs = programs
        .get_or_insert_with(|| ModulePrograms::new(built_in("dma"), bpf).expect("object prepares"));
    let program = programs.load(site)?;
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", program.as_raw_fd()));
    let info = info.expect("fdinfo of the program");
    let steps = info.lines().find_map(|l| l.strip_prefix("verified_insns:"));
    let _link = module::attach(&program)?;
    Ok(steps.map_or(0, |text| text.trim().parse().expect("a number")))
}

#[test]
fn a_queue_program_finds_its_module() {
    let symbols = "0 T virtqueue_kick_prepare\t[other]\n0 t virtqueue_kick\t[virtio_ring]\n";
    let site = module_site(symbols, "mv_dm_kick").expect("found");
    assert_eq!(site.module.as_deref(), Some("virtio_ring"));
    assert_eq!(module_site("0 T virtqueue_kick\n", "mv_dm_kick"), None);
    assert_eq!(module_site(symbols, "mv_dm_free"), None);
}

/// The call that attaches a program to a function.
const ATTACH: &str = "bpf_raw_tracepoint_open";

/// Classify a load result: a target missing from kernel BTF is absent.
fn outcome(result: Result<(), ProgramError>) -> Outcome {
    match result {
        Ok(()) => Outcome::Loaded,
        Err(ProgramError::Btf(error)) => Outcome::Absent(error.to_string()),
        Err(ProgramError::SyscallError(error)) if error.call == ATTACH => {
            Outcome::Detached(error.io_error.to_string())
        }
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
    let symbols = std::fs::read_to_string("/proc/kallsyms").expect("symbols");
    let mut refused = Vec::new();
    let (mut loaded, mut detached, mut absent, mut differs) = (0usize, 0usize, 0usize, 0usize);
    for kind in KINDS {
        let bytes = built_in(kind);
        let object = Object::parse(bytes).expect("object parses");
        let sections = section_names(bytes).expect("section headers");
        let mut loader = EbpfLoader::new();
        loader.btf(&btf);
        let mut bpf = match loader.load(bytes) {
            Ok(bpf) => bpf,
            Err(error) => {
                println!("probe-load: {kind} object refused: {error}");
                refused.push(format!("{kind}: object: {error}"));
                continue;
            }
        };
        let mut in_module = None;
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
                ProgramSection::FEntry { .. } => <&mut FEntry>::try_from(raw).map(|prog| {
                    prog.load(fn_name, &btf)?;
                    let link = prog.attach()?;
                    prog.detach(link)
                }),
                ProgramSection::FExit { .. } => <&mut FExit>::try_from(raw).map(|prog| {
                    prog.load(fn_name, &btf)?;
                    let link = prog.attach()?;
                    prog.detach(link)
                }),
                ProgramSection::Iter { .. } => {
                    <&mut Iter>::try_from(raw).map(|prog| prog.load(fn_name, &btf))
                }
                ProgramSection::KProbe => <&mut KProbe>::try_from(raw).map(|prog| prog.load()),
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
            let mut result = outcome(result);
            let info = bpf.program(name).and_then(|program| program.info().ok());
            let steps = info.and_then(|info| info.verified_instruction_count());
            let mut steps = steps.unwrap_or(0);
            let mut place = String::new();
            if matches!(result, Outcome::Absent(_))
                && let Some(site) = module_site(&symbols, name)
            {
                let done = load_in_module(&mut in_module, &bpf, &site);
                result = outcome(done.map(|count| steps = count));
                place = format!(", attached in {}", site.module.unwrap_or_default());
            }
            match result {
                Outcome::Loaded => {
                    loaded += 1;
                    println!("{line}: loaded, verifier steps {steps}{place}");
                    if steps > STEPS {
                        refused.push(format!("{kind} {name}: {steps} verifier steps"));
                    }
                }
                Outcome::Detached(why) => {
                    detached += 1;
                    println!("{line}: detached (this kernel cannot attach it): {why}");
                }
                Outcome::Absent(why) => {
                    absent += 1;
                    println!("{line}: absent ({why})");
                }
                Outcome::Refused(why) if declared_differently(&raw_btf, fn_name) => {
                    differs += 1;
                    println!("{line}: differs (other arguments on this kernel): {why}");
                }
                Outcome::Refused(why) => {
                    println!("{line}: refused: {why}");
                    refused.push(format!("{kind} {name}: {why}"));
                }
            }
        }
    }
    println!(
        "probe-load: total loaded {loaded} detached {detached} absent {absent} differs {differs} \
         refused {}",
        refused.len()
    );
    assert!(loaded > 0, "no program loaded on {release}");
    assert!(
        refused.is_empty(),
        "the kernel refused {} probe program(s), or nearly:\n{}",
        refused.len(),
        refused.join("\n")
    );
}

#[test]
#[ignore = "needs root: run with --ignored in a VM or CI runner"]
fn loss_check_decides_on_this_kernel() {
    // SAFETY: geteuid takes no arguments and cannot fail.
    assert_eq!(unsafe { libc::geteuid() }, 0, "loss check needs root");
    let check = memveil::capture::loss_check::check_live();
    println!("loss-check: {}", check.provenance());
    assert!(
        !matches!(check, memveil::capture::loss_check::LossCheck::Unknown(_)),
        "the attempt-loss check could not decide: {check:?}"
    );
}
