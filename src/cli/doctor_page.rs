// SPDX-License-Identifier: GPL-3.0-or-later
//! The page of `memveil doctor`: the answers first, and what they rest on below
//! `Details`. Plain words, ASCII, 78 columns except for paths and commands.

use crate::cli::doctor::{ANSWER, Answer, CALLERS, DISKS, DoctorReport2, IN_PART, TOTAL, WORKS};
use crate::model::exposure::SOURCE_WORDS;
use crate::model::guest::GuestType;
use crate::platform::evidence::{PreflightFacts, undefined_isolation};
use crate::render::shared::fold;
use crate::render::text::escape_text;

const WIDTH: usize = 78;
/// Where the words of `shared` and `record` begin.
const ANSWER_AT: usize = 9;
/// Where the reasons of the sources begin.
const REASON_AT: usize = 22;

/// A refusal of the recorder in plain words.
pub(crate) fn say_why(code: &str, reason: &str) -> String {
    match code {
        "tracefs-denied" => return "this user cannot read /sys/kernel/tracing".to_string(),
        "btf-denied" => return "this user cannot read the kernel's type data".to_string(),
        "no-bpf-privilege" if in_container(reason) => {
            return "root of a container cannot load programs into the kernel".to_string();
        }
        "no-bpf-privilege" => {
            return "this user cannot load programs into the kernel".to_string();
        }
        "guest-unknown" => {
            if let Some((_, found)) = reason.split_once(": guest tech ") {
                let what = "the type of this guest is not known";
                let detail = found.split_once(' ').map_or("", |(_, detail)| detail);
                let detail = detail.trim_matches(['(', ')']);
                return if detail.is_empty() {
                    what.to_string()
                } else {
                    format!("{what}: {detail}")
                };
            }
        }
        _ => {}
    }
    let mut said = reason.trim_start_matches("object-lifetimes hooks not usable: ");
    if said.starts_with("fentry:") || said.starts_with("fexit:") {
        said = said.split_once(": ").map_or(said, |(_, said)| said);
    }
    let function = said.strip_prefix("function ");
    if let Some((name, what)) = function.and_then(|rest| rest.split_once(' ')) {
        let more = ", nor any name of --hooks";
        let bare = what.strip_suffix(more).unwrap_or(what);
        if bare == "absent from this kernel" || bare == "not found" {
            let more = if bare == what { "" } else { more };
            return format!("{NO_FUNCTION}{name}{more}");
        } else if what.starts_with("present but not in BTF") {
            return format!("{NO_FUNCTION}{name} in its type data");
        } else if what.starts_with("not listed in ") {
            return format!("{NO_TRACE}{name}");
        }
    }
    // The path of its format is too long for a line.
    let format = said.strip_prefix("format unreadable: ");
    if let Some(path) = format.and_then(|rest| rest.strip_suffix("/format: absent")) {
        let name = path.rsplit('/').next().unwrap_or(path);
        return format!("this kernel lacks the tracepoint {name}");
    }
    // The types of the kernel are for the one who repairs this program.
    let said = said.split_once(LIVE_TYPES).map_or(said, |(said, _)| said);
    said.to_string()
}

/// Between a refusal and the declaration that this kernel has.
const LIVE_TYPES: &str = " (live: ";

/// The declarations that a refusal is about.
fn live_types(rep: &DoctorReport2) -> impl Iterator<Item = String> {
    let refused = rep.caps.iter().filter(|cap| !cap.runs());
    refused.filter_map(|cap| {
        let (before, live) = cap.reason.split_once(LIVE_TYPES)?;
        let hook = before.split_once(": ")?.0;
        let live = live.strip_suffix(')').unwrap_or(live);
        Some(format!("{}: {hook} is {live} here", cap.id))
    })
}

const NO_FUNCTION: &str = "this kernel has no ";
const NO_TRACE: &str = "this kernel cannot trace ";

/// The rights of this root end at its user namespace.
fn in_container(reason: &str) -> bool {
    reason.starts_with("non-init user namespace")
}

/// What to do about it; empty when nothing is known to help.
pub(crate) fn say_fix(code: &str, reason: &str, fix: &str) -> String {
    let why = say_why(code, reason);
    let words = match code {
        "no-bpf-privilege" if in_container(reason) => "run as root of the machine itself",
        "tracefs-denied" | "btf-denied" | "no-bpf-privilege" | "load-eperm" => "run as root",
        _ if why.starts_with(NO_FUNCTION) || why.starts_with(NO_TRACE) => "update the kernel",
        // Their advice only says that the source cannot run.
        "object-lifetimes-not-available" | "dma-paths-not-available" | "hook-ambiguous" => {
            OTHER_KERNEL
        }
        code if code.starts_with("layout-") || code.starts_with("signature-") => OTHER_KERNEL,
        _ => fix,
    };
    words.to_string()
}

const OTHER_KERNEL: &str = "try a newer MemVeil or another kernel";

/// A command stays on one line.
fn folded(line: &str, at: usize) -> String {
    let command = ["mount -t ", "sysctl ", "sudo ", "(cat "];
    if command.iter().any(|word| line.contains(word)) {
        return format!("{line}\n");
    }
    fold(line, at, WIDTH) + "\n"
}

fn part_words(part: &str) -> &str {
    match part {
        ANSWER => "whether the host can read all memory",
        TOTAL => "the total",
        CALLERS => "who shares",
        DISKS => "the disks",
        source => source,
    }
}

fn parts(list: &[String]) -> String {
    let words: Vec<&str> = list.iter().map(|part| part_words(part)).collect();
    words.join(", ")
}

/// The lines about one command.
fn answer_lines(name: &str, answer: &Answer, root: bool) -> String {
    let more = |text: &str| folded(&format!("{:ANSWER_AT$}{text}", ""), ANSWER_AT);
    let first = |text: String| folded(&format!("{name:ANSWER_AT$}{text}"), ANSWER_AT);
    let mut out = match answer.status {
        WORKS if !answer.answer.is_empty() => {
            let others = answer.parts.iter().filter(|part| *part != ANSWER);
            let others: Vec<String> = others.cloned().collect();
            let mut out = first(format!(
                "works here: one answer for all memory, {}",
                parts(&others)
            ));
            out += &more(&format!("the answer: {}", answer.answer));
            if !root {
                out += &more("as root also: the bounce pool, the ciphers of the disks");
            }
            out
        }
        WORKS => first(format!("works here: {}", parts(&answer.parts))),
        IN_PART => first(format!("works in part: {}", parts(&answer.parts))),
        _ => first(format!("does not work: {}", answer.why.join("; "))),
    };
    if answer.status == IN_PART {
        let missing = parts(&answer.missing);
        out += &more(&format!("missing: {missing}: {}", answer.why.join("; ")));
    }
    let mut said: Vec<&String> = Vec::new();
    for fix in answer.fix.iter().filter(|fix| !fix.is_empty()) {
        if !said.contains(&fix) {
            out += &more(&format!("what helps: {fix}"));
            said.push(fix);
        }
    }
    if !answer.with_io.is_empty() {
        out += &more(&format!(
            "with --capability io also: {}",
            parts(&answer.with_io)
        ));
    }
    out
}

/// Every source that cannot record; those with one reason stand together.
fn cannot_lines(rep: &DoctorReport2) -> String {
    let mut groups: Vec<(String, String, Vec<&str>)> = Vec::new();
    for cap in rep.caps.iter().filter(|cap| !cap.runs()) {
        let why = say_why(&cap.reason_code, &cap.reason);
        let fix = say_fix(&cap.reason_code, &cap.reason, &cap.remedy);
        match groups.iter_mut().find(|g| (&g.0, &g.1) == (&why, &fix)) {
            Some(group) => group.2.push(&cap.id),
            None => groups.push((why, fix, vec![&cap.id])),
        }
    }
    let mut out = String::new();
    for (why, fix, names) in groups {
        let names = names.join(", ");
        if names.len() + 3 < REASON_AT {
            out += &folded(&format!("  {names:0$}{why}", REASON_AT - 2), REASON_AT);
        } else {
            out += &folded(&format!("  {names}"), 2);
            out += &folded(&format!("{:REASON_AT$}{why}", ""), REASON_AT);
        }
        if !fix.is_empty() {
            out += &folded(&format!("{:REASON_AT$}{fix}", ""), REASON_AT);
        }
    }
    out
}

/// The type of the guest as the first line has it.
fn guest_name(rep: &DoctorReport2) -> String {
    let short = ["AMD SEV", "AMD SEV-ES", "AMD SEV-SNP", "Intel TDX"];
    if short.contains(&&*rep.platform) {
        return format!("{} guest", rep.platform);
    }
    rep.platform.clone()
}

/// Render one report as the page.
pub fn render_doctor_text2(rep: &DoctorReport2) -> String {
    let first = format!(
        "memveil {}, {}, Linux {} {}, {}",
        crate::PRODUCT_VERSION,
        rep.checked_at,
        rep.kernel.release,
        rep.kernel.arch,
        guest_name(rep)
    );
    let mut out = fold(&first, 0, WIDTH).replace('\n', "\n  ") + "\n\n";
    for (name, answer) in [("shared", &rep.shared), ("record", &rep.record)] {
        if let Some(answer) = answer {
            out += &answer_lines(name, answer, rep.euid == 0);
        }
    }
    let on: Vec<&str> = rep
        .caps
        .iter()
        .filter(|c| c.runs())
        .map(|c| &*c.id)
        .collect();
    if rep.shared.is_none() && !on.is_empty() {
        out += &folded(&format!("What can be recorded here: {}", on.join(", ")), 2);
    }
    let cannot = cannot_lines(rep);
    if !cannot.is_empty() {
        if !out.ends_with("\n\n") {
            out += "\n";
        }
        out += "What cannot be recorded here:\n";
        out += &cannot;
    } else {
        out += "\n";
    }
    if !rep.next.is_empty() {
        out += &format!("Next: {}\n", rep.next);
    }
    if !out.ends_with("\n\n") {
        out += "\n";
    }
    out += "Details\n";
    for line in details(rep) {
        out += &folded(&format!("  {line}"), 4);
    }
    let printed = |c: char| {
        if c == '\n' {
            c.to_string()
        } else {
            escape_text(&c.to_string())
        }
    };
    let out: String = out.chars().map(printed).collect();
    out.replace(|c: char| !c.is_ascii(), "?")
}

/// What the answers rest on.
fn details(rep: &DoctorReport2) -> Vec<String> {
    let mut out = Vec::new();
    if rep.mode == "load-check" {
        for entry in &rep.load {
            let object = &entry.object;
            out.push(match entry.state.as_str() {
                "loaded" => format!("The programs of {object} were loaded, and not started."),
                "failed" => format!("The programs of {object} did not load: {}", entry.detail),
                _ => format!("The programs of {object} were not loaded: {}", entry.detail),
            });
        }
    } else {
        out.push("Nothing was loaded into the kernel; --load-check tries that.".to_string());
    }
    let user = match rep.euid {
        0 => "root".to_string(),
        id => format!("user {id}, not root"),
    };
    out.push(format!("Run as: {user}"));
    if !rep.denied.is_empty() {
        out.push(format!(
            "Not readable for this user: {}",
            rep.denied.join(", ")
        ));
    }
    out.extend(guest_details(rep));
    let btf = match rep.btf.state.as_str() {
        "present" => format!("there, {} bytes", rep.btf.bytes),
        "absent" => "not there".to_string(),
        "not-visible" => "not visible here, the kernel has it".to_string(),
        "denied" => "not readable for this user".to_string(),
        state => state.to_string(),
    };
    out.push(format!("Type data of the kernel (BTF): {btf}"));
    out.push(format!("Kernel lockdown: {}", rep.lockdown.mode));
    if !rep.page_tables.is_empty() {
        out.push(format!("Page tables of the kernel: {}", rep.page_tables));
    }
    for check in rep.prechecks.iter().filter(|check| check.state == "fail") {
        let what = say_why(check.code, &check.reason);
        out.push(format!("Failed check: {what}"));
    }
    for cap in &rep.caps {
        let own = |line: &&String| {
            let lines = ["traversal ", "privilege: ", "memcg: ", "unprivileged-bpf: "];
            !lines.iter().any(|start| line.starts_with(start))
        };
        for line in cap.evidence.iter().filter(own) {
            out.push(format!("{}: {line}", cap.id));
        }
    }
    for source in SOURCE_WORDS {
        if rep
            .caps
            .iter()
            .any(|cap| cap.id == source.name && !cap.runs())
        {
            let (name, records, needs) = (source.name, source.records, source.needs);
            let so = if source.experimental {
                " (experimental)"
            } else {
                ""
            };
            out.push(format!("{name}{so} records {records}; it needs: {needs}"));
        }
    }
    out.extend(live_types(rep));
    let notes = rep
        .notes
        .iter()
        .filter(|note| !note.starts_with("preflight "));
    out.extend(notes.map(|note| format!("Note: {note}")));
    out.extend(preflight_words(&rep.preflight));
    out
}

/// What says which guest this is.
fn guest_details(rep: &DoctorReport2) -> Vec<String> {
    let mut out = Vec::new();
    let guest = &rep.guest;
    if !matches!(guest.tech, GuestType::None | GuestType::Unknown) {
        out.push("The kernel reports the type of the guest; it is not attested.".to_string());
    }
    let about_guest = guest.signals.iter().filter(|s| !s.starts_with("info:"));
    let signs: Vec<String> = about_guest.filter_map(|s| translate_signal(s)).collect();
    if !signs.is_empty() {
        out.push(format!("Signs of the guest type: {}", signs.join("; ")));
    }
    if !guest.conflict.is_empty() {
        out.push(format!("They contradict each other: {}", guest.conflict));
    }
    if guest.signals.iter().any(|s| s == "hyperv-isolation:vbs") {
        out.push("VBS isolation is not memory encryption.".to_string());
    }
    out
}

/// What decides about memory that leaves the guest in another way. Nothing is
/// said about what was not read.
fn preflight_words(pre: &PreflightFacts) -> Vec<String> {
    let mut out = Vec::new();
    let mut say = |what: &str, state: &str, words: &[(&str, &str)]| {
        if let Some((_, said)) = words.iter().find(|(known, _)| *known == state) {
            out.push(format!("{what}: {said}"));
        }
    };
    say(
        "Signatures of kernel modules",
        &pre.module_signature.state,
        &[("enforced", "required"), ("not_enforced", "not required")],
    );
    say(
        "Loading kernel modules",
        &pre.modules_disabled.state,
        &[("enabled", "allowed"), ("disabled", "switched off")],
    );
    say(
        "Loading another kernel (kexec)",
        &pre.kexec.state,
        &[("allowed", "allowed"), ("disabled", "switched off")],
    );
    say(
        "Hibernation",
        &pre.hibernation.runtime,
        &[("available", "possible"), ("unavailable", "not possible")],
    );
    let reserved = match pre.kdump.reservation.parse::<u64>() {
        Ok(bytes) if bytes > 0 => format!(", {} MiB reserved", bytes >> 20),
        _ => String::new(),
    };
    let (loaded, not) = (format!("loaded{reserved}"), format!("not loaded{reserved}"));
    say(
        "Kernel for a crash dump",
        &pre.kdump.image,
        &[("loaded", &loaded), ("not_loaded", &not)],
    );
    say(
        "Swap",
        &pre.swap.swap_presence,
        &[("none", "none"), ("present", "in use")],
    );
    for branch in &pre.swap.branches {
        let device = match branch.source.strip_prefix("dev:") {
            Some(device) => format!("Swap on {device}"),
            None => "Swap on another place".to_string(),
        };
        let words = [
            ("encrypted", "encrypted by the guest"),
            ("no_encryption_observed", "no encryption by the guest found"),
            ("memory_only", "only in memory"),
            ("unknown", "not known whether it is encrypted"),
        ];
        say(&device, &branch.verdict, &words);
    }
    out
}

/// Human words for one guest signal code, text mode only.
///
/// Returns `None` for unknown codes, which render raw. Dynamic tails
/// (`cpu-flags:ok:…`, `asserted:…`, `info:…` values) keep their values
/// inside the translation; the renderer sanitizes both fragments.
fn translate_signal(code: &str) -> Option<String> {
    let fixed: &[(&str, &str)] = &[
        ("sev-node:present", "SEV-SNP guest device present"),
        ("sev-node:absent", "SEV-SNP guest device absent"),
        ("sev-node:denied", "SEV-SNP guest device unreadable"),
        ("tdx-node:present", "TDX guest device present"),
        ("tdx-node:absent", "TDX guest device absent"),
        ("tdx-node:denied", "TDX guest device unreadable"),
        ("tsm:present", "TSM report interface present"),
        ("sev-vmpl:denied", "SEV VMPL level unreadable"),
        ("sev-vmpl:malformed", "SEV VMPL level malformed"),
        ("sev-device:present", "SEV-SNP platform device present"),
        ("sev-device:denied", "SEV-SNP platform device unreadable"),
        ("cpu-flags:denied", "CPU flags unreadable"),
        ("cpu-flags:absent", "CPU info absent"),
        ("cpu-flags:read-error", "CPU info read failed"),
        ("cpu-flags:ok:none", "no confidential-computing CPU flags"),
        (
            "cc-flags:without-node:sev_snp",
            "SEV-SNP CPU flag without guest node",
        ),
        (
            "cc-flags:without-node:tdx_guest",
            "TDX CPU flag without guest node",
        ),
        (
            "cc-flags:without-node:sev",
            "SEV CPU flag without guest node",
        ),
        (
            "guest-none:absent-nodes-inference",
            "ordinary guest inferred (no attestation devices)",
        ),
        (
            "guest-none:sev-not-excluded",
            "a guest with SEV or SEV-ES but no SNP can look the same",
        ),
        (
            "sev-status:none",
            "the kernel uses no AMD memory encryption",
        ),
        ("sev-status:sev", "the kernel runs under AMD SEV"),
        ("sev-status:sev-es", "the kernel runs under AMD SEV-ES"),
        ("sev-status:sev-snp", "the kernel runs under AMD SEV-SNP"),
        (
            "sev-status:vtom",
            "the kernel leaves memory encryption to a paravisor",
        ),
        ("vmbus-bus:present", "VMBus device present"),
        ("vmbus-bus:absent", "VMBus device absent"),
        ("vmbus-bus:denied", "VMBus device unreadable"),
        ("hypervisor-flag:present", "hypervisor CPU flag present"),
        ("hypervisor-flag:absent", "hypervisor CPU flag absent"),
        (
            "hypervisor-flag:unavailable",
            "hypervisor CPU flag unavailable",
        ),
        ("hyperv:guest-none", "ordinary Hyper-V guest (no isolation)"),
        ("info:btf:read-error", "kernel BTF read failed"),
        ("info:btf:denied", "kernel BTF unreadable"),
        ("info:btf:absent", "kernel BTF absent"),
        ("info:config-gz:present", "kernel config present"),
        ("info:config-gz:denied", "kernel config unreadable"),
        ("info:config-gz:absent", "kernel config absent"),
        ("info:os:read-error", "OS release read failed"),
        ("info:os:denied", "OS release unreadable"),
        ("info:os:absent", "OS release absent"),
        ("info:boot-config:present", "boot config present"),
        ("info:boot-config:denied", "boot config unreadable"),
        ("info:boot-config:absent", "boot config absent"),
        (
            "info:boot-config:skipped-unsafe-release",
            "boot config check skipped",
        ),
    ];
    for (known, human) in fixed {
        if *known == code {
            return Some(human.to_string());
        }
    }
    if let Some(rest) = code.strip_prefix("sev-vmpl:")
        && rest.len() == 1
        && rest.as_bytes()[0].is_ascii_digit()
    {
        return Some(format!("SEV VMPL level {rest}"));
    }
    if let Some(rest) = code.strip_prefix("cpu-flags:ok:") {
        return Some(format!("CPU flags: {}", rest.replace('+', ", ")));
    }
    if let Some(rest) = code.strip_prefix("asserted:") {
        return Some(format!("caller-asserted technology: {rest}"));
    }
    if let Some(rest) = code.strip_prefix("hyperv-isolation:") {
        let what = match rest.strip_prefix("unknown:") {
            Some(kind) => undefined_isolation(kind),
            None if rest == "none" => "no isolation".to_string(),
            None => format!("{rest} isolation"),
        };
        return Some(format!("hypervisor states {what}, not attested"));
    }
    if let Some(rest) = code.strip_prefix("hyperv-paravisor:") {
        return Some(format!("hypervisor states paravisor {rest}, not attested"));
    }
    if let Some(rest) = code.strip_prefix("asserted-hyperv:") {
        return Some(format!("caller-asserted Hyper-V topology: {rest}"));
    }
    if let Some(rest) = code.strip_prefix("info:btf:present:") {
        return Some(format!("kernel BTF present ({rest})"));
    }
    if let Some(rest) = code.strip_prefix("info:os:") {
        return Some(format!("OS {}", rest.replace(':', " ")));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{live_types, say_why};
    use crate::cli::doctor::{DoctorCap, DoctorReport2};
    #[test]
    fn known_signals_have_words() {
        let cases: &[(&str, &str)] = &[
            ("sev-node:absent", "SEV-SNP guest device absent"),
            ("tdx-node:present", "TDX guest device present"),
            ("tsm:present", "TSM report interface present"),
            ("sev-vmpl:2", "SEV VMPL level 2"),
            ("sev-device:present", "SEV-SNP platform device present"),
            ("sev-device:denied", "SEV-SNP platform device unreadable"),
            ("cpu-flags:ok:none", "no confidential-computing CPU flags"),
            ("cpu-flags:ok:sev+sev_snp", "CPU flags: sev, sev_snp"),
            (
                "cc-flags:without-node:tdx_guest",
                "TDX CPU flag without guest node",
            ),
            (
                "cc-flags:without-node:sev",
                "SEV CPU flag without guest node",
            ),
            (
                "guest-none:absent-nodes-inference",
                "ordinary guest inferred (no attestation devices)",
            ),
            (
                "guest-none:sev-not-excluded",
                "a guest with SEV or SEV-ES but no SNP can look the same",
            ),
            ("asserted:sev-snp", "caller-asserted technology: sev-snp"),
            ("vmbus-bus:present", "VMBus device present"),
            ("vmbus-bus:absent", "VMBus device absent"),
            ("vmbus-bus:denied", "VMBus device unreadable"),
            ("hypervisor-flag:present", "hypervisor CPU flag present"),
            ("hypervisor-flag:absent", "hypervisor CPU flag absent"),
            (
                "hypervisor-flag:unavailable",
                "hypervisor CPU flag unavailable",
            ),
            ("hyperv:guest-none", "ordinary Hyper-V guest (no isolation)"),
            (
                "asserted-hyperv:hyperv-snp-paravisor",
                "caller-asserted Hyper-V topology: hyperv-snp-paravisor",
            ),
            (
                "hyperv-isolation:none",
                "hypervisor states no isolation, not attested",
            ),
            (
                "hyperv-isolation:sev-snp",
                "hypervisor states sev-snp isolation, not attested",
            ),
            (
                "hyperv-isolation:unknown:9",
                "hypervisor states an unknown isolation type (9), not attested",
            ),
            (
                "hyperv-isolation:unknown:unread",
                "hypervisor states isolation but not its type, not attested",
            ),
            (
                "hyperv-isolation:unknown:0",
                "hypervisor states a paravisor but no isolation type, not attested",
            ),
            (
                "hyperv-paravisor:absent",
                "hypervisor states paravisor absent, not attested",
            ),
            ("info:btf:present:24B", "kernel BTF present (24B)"),
            ("info:os:ubuntu:24.04", "OS ubuntu 24.04"),
            ("info:boot-config:absent", "boot config absent"),
        ];
        for (code, human) in cases {
            assert_eq!(
                super::translate_signal(code).as_deref(),
                Some(*human),
                "{code}"
            );
        }
        assert_eq!(super::translate_signal("future:code"), None);
    }

    #[test]
    fn the_types_of_a_kernel_stand_in_the_details() {
        let live = "void (struct device *dev, size_t size)";
        let why = "this kernel's function takes other arguments";
        let cap = DoctorCap {
            id: "copy-actual".to_string(),
            status: "unavailable".to_string(),
            reason: format!("fentry:swiotlb_bounce: {why} (live: {live})"),
            reason_code: "signature-mismatch".to_string(),
            ..DoctorCap::default()
        };
        assert_eq!(say_why(&cap.reason_code, &cap.reason), why);
        let rep = DoctorReport2 {
            caps: vec![cap],
            ..DoctorReport2::default()
        };
        let want = format!("copy-actual: fentry:swiotlb_bounce is {live} here");
        assert_eq!(live_types(&rep).collect::<Vec<_>>(), [want]);
    }

    #[test]
    fn refusals_are_plain_words() {
        for (code, reason, why, fix) in [
            (
                "btf-hook-not-in-btf",
                "fentry:f: function f present but not in BTF (f)",
                "this kernel has no f in its type data",
                "update the kernel",
            ),
            (
                "dma-paths-not-available",
                "fexit:f: function f not listed in available_filter_functions",
                "this kernel cannot trace f",
                "update the kernel",
            ),
            (
                "layout-missing",
                "layout: a.b absent from kernel BTF",
                "layout: a.b absent from kernel BTF",
                super::OTHER_KERNEL,
            ),
            (
                "guest-unknown",
                "platform cell unknown for census: guest tech unknown (why not)",
                "the type of this guest is not known: why not",
                "advice",
            ),
            (
                "no-bpf-privilege",
                "x",
                "this user cannot load programs into the kernel",
                "run as root",
            ),
            ("ftrace-disabled", "it is off", "it is off", "advice"),
            (
                "",
                "format unreadable: /sys/kernel/tracing/events/writeback/writeback_single_inode/format: absent",
                "this kernel lacks the tracepoint writeback_single_inode",
                "advice",
            ),
        ] {
            assert_eq!(super::say_why(code, reason), why);
            assert_eq!(super::say_fix(code, reason, "advice"), fix, "{code}");
        }
    }
}
