// SPDX-License-Identifier: GPL-3.0-or-later
//! Conversion-journal admission: declared bindings rebound against
//! freshly observed runtime evidence.
//!
//! [`admit_journal`] is pure: a capability selection, the ordinary
//! attempts verdict, one discovered profile binding, and one
//! rebound evidence set decide attachment readiness or a typed
//! refusal. It performs no I/O, consults no registry, and honors
//! no override. Without a named profile the checks on the running
//! kernel decide: hook signatures, one symbol per hook, the packaged
//! object and an identified guest; no version and no kernel hash. With a
//! named profile, readiness needs a production
//! profile id AND an `admitted` status word AND an exact
//! per-leg evidence match AND, for production profiles (which
//! always declare a runtime technology), matching guest
//! evidence, so a profile edit alone never admits. The
//! provisional id never admits, whatever its status word
//! declares. A zero-style result means attachment readiness
//! only, never actual attachment or platform qualification.
//!
//! The refusal keeps one documented form: the bare frozen
//! diagnostic (the binding code, the runtime-technology
//! code, the peer-topology code, or the frozen
//! attempts/callers code for those gates) plus a fix line
//! naming the failed gate. No hashes, paths, or lengths leak
//! into either line.
//!
//! [`gather_journal_evidence`] rebinds the evidence half at
//! dispatch time from the live host: kernel release, machine,
//! page size, config hash, BTF hash, the staged object hash,
//! and both environment verdicts. Unobservable legs read
//! empty and refuse; nothing defaults, and source metadata
//! alone admits nothing.

use super::collector::EXIT_REFUSAL;
use super::journal_kernel::journal_attach_specs;
use crate::bpf::attach::AttachKind;
use crate::model::journal::{
    JOURNAL_ATTEMPTS_NOT_ADMITTED, JOURNAL_CALLERS_NOT_ADMITTED, JOURNAL_HOOKS_NOT_USABLE,
    JOURNAL_PEER_TOPOLOGY_NOT_BOUND, JOURNAL_PROFILE_NOT_ADMITTED,
    JOURNAL_RUNTIME_TECHNOLOGY_NOT_BOUND, JOURNAL_STATUS_ADMITTED, JournalSelection,
    journal_admission,
};
use crate::platform::artifact_files::join_root;
use crate::platform::evidence::{
    HypervInfo, detect_environment, guest_conflict_detail, topology_matches, unknown_guest_fix,
    unknown_guest_hint,
};
use crate::platform::hash::sha256_hex;
use crate::platform::journal_profile::{
    JOURNAL_CANDIDATE_ID, JOURNAL_LIVE_HOOKS, JOURNAL_LIVE_ID, JournalDiscoveryFailure,
    JournalProfileBinding, discover_journal_binding, live_journal_binding,
};
use crate::platform::live_hooks::check_live_hooks;
use crate::platform::narrow::{MAX_NARROW_BTF_BYTES, read_live_bytes, read_live_config};
use crate::platform::reader::open_evidence_reader;
use crate::platform::runtime::embedded_object;

/// Runtime evidence rebound at dispatch time.
///
/// Every leg is observed, never declared: empty strings and a
/// zero page size mean unobservable, and any unobservable leg
/// refuses. The release is recorded for the oracle and gates
/// nothing; the profile binds
/// no release string, so it never profile-matches. The guest
/// verdict binds the declared runtime technology; a conflict
/// or an empty verdict refuses whenever the profile declares
/// one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JournalRuntimeEvidence {
    /// Where the named profile came from and its digest; "" when none was named.
    pub document_source: String,
    /// Live kernel release (recorded, never a gate).
    pub release: String,
    /// Live machine architecture.
    pub architecture: String,
    /// Live page size, or 0 when the query fails.
    pub page_size: u64,
    /// Live config hash, or "" when unmeasurable.
    pub config_sha256: String,
    /// Live BTF hash, or "" when unmeasurable.
    pub btf_sha256: String,
    /// Staged object hash, or "" when no bytes staged.
    pub object_sha256: String,
    /// Observed guest technology, or "" when undetectable.
    pub guest_tech: String,
    /// Guest verdict contradiction as refusals show it, or "" when none.
    pub guest_conflict: String,
    /// What a refusal says about a guest of unknown type.
    pub guest_fix: String,
    /// Observed Hyper-V topology verdict.
    pub hyperv: HypervInfo,
    /// Hook checks on the running kernel; `None` when a profile was named.
    pub live_hooks: Option<Result<(), String>>,
}

/// Attachment readiness: which profile admitted, on what evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalReadiness {
    /// Admitted profile id.
    pub profile_id: String,
    /// Evidence class the admitted profile declares.
    pub evidence_class: String,
    /// The rebound evidence the decision matched.
    pub evidence: JournalRuntimeEvidence,
}

/// Typed refusal: exit code plus the documented code/fix pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalRefusal {
    /// Always the exit-3 refusal code.
    pub exit_code: i64,
    /// Bare frozen reason.
    pub reason: String,
    /// Operator guidance naming the failed gate.
    pub fix: String,
}

/// Admission decision: readiness or typed refusal.
// The ready arm carries the rebound evidence by value: dispatch
// is cold-path, so the size gap is not worth a box.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalDispatch {
    /// Attachment may proceed behind this readiness.
    Ready(JournalReadiness),
    /// The request refuses before native/output creation.
    Refused(JournalRefusal),
}

fn refused(reason: &str, fix: &str) -> JournalDispatch {
    JournalDispatch::Refused(JournalRefusal {
        exit_code: EXIT_REFUSAL,
        reason: reason.to_string(),
        fix: fix.to_string(),
    })
}

/// The binding a request selects: the named profile, else the built-in one.
pub fn select_journal_binding(
    profiles_dir: &str,
    selector: &str,
    has_selector: bool,
) -> Result<JournalProfileBinding, JournalDiscoveryFailure> {
    if has_selector {
        return discover_journal_binding(profiles_dir, selector);
    }
    Ok(live_journal_binding(
        embedded_object("journal")
            .map(sha256_hex)
            .unwrap_or_default(),
    ))
}

/// Fix line for a discovery failure.
pub fn fix_for_discovery(failure: JournalDiscoveryFailure) -> String {
    match failure {
        JournalDiscoveryFailure::Unavailable => {
            "candidate profile unavailable for this host".to_string()
        }
        JournalDiscoveryFailure::Invalid => "candidate profile is invalid".to_string(),
    }
}

/// Compare with the actual native catalogue, not just the object digest.
/// Declaration order has no bearing on the loader's separate attach order.
fn journal_inventory_matches(hooks: &[String]) -> bool {
    let native = journal_attach_specs();
    !native.is_empty()
        && hooks.len() == native.len()
        && native.iter().all(|spec| {
            let kind = match spec.kind {
                AttachKind::FEntry => "fentry",
                AttachKind::FExit => "fexit",
                AttachKind::Tracepoint => return false,
            };
            hooks
                .iter()
                .any(|hook| hook.split_once('/') == Some((kind, spec.target_a.as_str())))
        })
}

/// Pure admission: selection plus bindings plus rebound evidence.
///
/// Gate order is fixed: the journal channel decides fully (provisional id and status, then
/// source, config, BTF, object bindings, then the declared
/// runtime technology and peer topology, then the native hook inventory)
/// before the frozen model check decides the declared
/// attempts/callers gates. Every binding must be present on
/// both sides and equal; null bindings and unobservable
/// evidence refuse. The provisional id always refuses here,
/// whatever its status word declares; production bindings
/// must declare a runtime technology, and an undeclared one
/// refuses at the runtime leg instead of skipping it.
pub fn admit_journal(
    selection: JournalSelection,
    attempts_admitted: bool,
    binding: &JournalProfileBinding,
    evidence: &JournalRuntimeEvidence,
) -> JournalDispatch {
    if !selection.journal {
        return refused(
            "journal_not_requested",
            "request conversion-journal to use journal admission",
        );
    }
    let live = binding.profile_id == JOURNAL_LIVE_ID;
    // The provisional id never admits in shipping
    // dispatch, even when the document declares an admitted
    // status word: a profile edit alone (or a misplaced
    // document) cannot reach native startup. The code and
    // fix stay the status gate's own: the provisional
    // profile is not admitted for this host.
    if binding.profile_id == JOURNAL_CANDIDATE_ID || binding.status != JOURNAL_STATUS_ADMITTED {
        return refused(
            JOURNAL_PROFILE_NOT_ADMITTED,
            "profile is not admitted for this host",
        );
    }
    if binding.architecture.is_empty()
        || evidence.architecture.is_empty()
        || binding.architecture != evidence.architecture
    {
        return refused(
            JOURNAL_PROFILE_NOT_ADMITTED,
            "host architecture is not bound by the profile",
        );
    }
    if binding.page_size == 0 || evidence.page_size == 0 || binding.page_size != evidence.page_size
    {
        return refused(
            JOURNAL_PROFILE_NOT_ADMITTED,
            "host page size is not bound by the profile",
        );
    }
    if live {
        match &evidence.live_hooks {
            Some(Ok(())) => {}
            Some(Err(missing)) => return refused(JOURNAL_HOOKS_NOT_USABLE, missing),
            None => {
                return refused(
                    JOURNAL_HOOKS_NOT_USABLE,
                    "the hooks were not checked on this kernel",
                );
            }
        }
    } else if binding.config_sha256.is_empty()
        || evidence.config_sha256.is_empty()
        || binding.config_sha256 != evidence.config_sha256
    {
        return refused(
            JOURNAL_PROFILE_NOT_ADMITTED,
            "config binding mismatch: the profile does not bind this host",
        );
    }
    if !live
        && (binding.btf_sha256.is_empty()
            || evidence.btf_sha256.is_empty()
            || binding.btf_sha256 != evidence.btf_sha256)
    {
        return refused(
            JOURNAL_PROFILE_NOT_ADMITTED,
            "btf binding mismatch: the profile does not bind this host",
        );
    }
    if binding.object_sha256.is_empty()
        || evidence.object_sha256.is_empty()
        || binding.object_sha256 != evidence.object_sha256
    {
        return refused(
            JOURNAL_PROFILE_NOT_ADMITTED,
            "object binding mismatch: the profile does not bind this object",
        );
    }
    // Production bindings must declare a runtime
    // technology: an undeclared one refuses here instead of
    // skipping the leg, since runtime evidence cannot bind
    // without a declared technology.
    if binding.required_technology.is_empty() {
        return refused(
            JOURNAL_RUNTIME_TECHNOLOGY_NOT_BOUND,
            "no runtime technology is declared by the profile",
        );
    }
    if evidence.guest_tech != binding.required_technology || !evidence.guest_conflict.is_empty() {
        // The declared technology names the fix: the same
        // image booted without its runtime evidence refuses
        // here even when every binding leg matches.
        let fix = if live {
            let found = match evidence.guest_tech.as_str() {
                "" | "unknown" => format!("unknown; {}", evidence.guest_fix),
                tech => tech.to_string(),
            };
            format!("needs an identified SEV-SNP guest (found: {found})")
        } else {
            format!(
                "{} runtime evidence is not bound by the profile",
                binding.required_technology
            )
        };
        return refused(JOURNAL_RUNTIME_TECHNOLOGY_NOT_BOUND, &fix);
    }
    // The topology leg runs after runtime on every binding,
    // before the declared check: a standalone ("") binding
    // refuses Hyper-V-present and Hyper-V-unknown peers,
    // while a Hyper-V binding refuses anything but its exact
    // declared peer. Unknown peers refuse before allocation.
    if !topology_matches(&binding.required_topology, &evidence.hyperv) {
        return refused(
            JOURNAL_PEER_TOPOLOGY_NOT_BOUND,
            if !evidence.hyperv.conflict.is_empty() {
                &evidence.hyperv.conflict
            } else if live {
                "Hyper-V guests need a named journal profile"
            } else {
                "peer topology is not bound by the profile"
            },
        );
    }
    if !journal_inventory_matches(&binding.hooks) {
        return refused(
            JOURNAL_PROFILE_NOT_ADMITTED,
            "declared journal hook inventory does not match the native producer",
        );
    }
    // Declared gates come from the frozen model check, not a
    // second copy: the runtime legs above already proved the
    // journal side, so the model decides attempts/callers with
    // its codes and order, and this layer only adds the fix
    // line each code documents.
    let declared = journal_admission(
        selection,
        attempts_admitted,
        JOURNAL_STATUS_ADMITTED,
        binding.callers_admitted,
    );
    if declared.exit_code != 0 {
        // The model owns the codes; this layer only documents the
        // fix. The fallback arm is unreachable today (the journal
        // side already passed above) and stays as defense: a future
        // model code must still refuse, never dispatch.
        let fix = match declared.reason.as_str() {
            JOURNAL_ATTEMPTS_NOT_ADMITTED => "attempts are not admitted for this request",
            JOURNAL_CALLERS_NOT_ADMITTED => "journal caller labels are not admitted by the profile",
            _ => "journal admission refused by the declared check",
        };
        return refused(&declared.reason, fix);
    }
    JournalDispatch::Ready(JournalReadiness {
        profile_id: binding.profile_id.clone(),
        evidence_class: binding.evidence_class.clone(),
        evidence: evidence.clone(),
    })
}

/// Rebind the evidence half at dispatch time.
///
/// Release, config, BTF, and the guest verdict read under
/// `root` ("" for the live host); machine and page size are
/// host properties. The staged object bytes hash here;
/// `None` leaves the object leg empty. Every read failure
/// degrades to empty, which refuses. The hook checks run only
/// for the built-in binding.
pub fn gather_journal_evidence(
    root: &str,
    object_bytes: Option<&[u8]>,
    binding: &JournalProfileBinding,
) -> JournalRuntimeEvidence {
    let release = std::fs::read_to_string(join_root(root, "/proc/sys/kernel/osrelease"))
        .map(|text| text.trim().to_string())
        .unwrap_or_default();
    let architecture = std::env::consts::ARCH.to_string();
    // SAFETY: sysconf with a valid name; -1 means unknown.
    let pages = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_size = if pages > 0 {
        u64::try_from(pages).unwrap_or(0)
    } else {
        0
    };
    let config = read_live_config(root, &release);
    let config_sha256 = if config.src.is_empty() || config.value.state != "value" {
        String::new()
    } else {
        config.value.value.clone()
    };
    let btf = read_live_bytes(root, "/sys/kernel/btf/vmlinux", "btf", MAX_NARROW_BTF_BYTES);
    let btf_sha256 = if btf.state == "value" {
        btf.value.clone()
    } else {
        String::new()
    };
    let object_sha256 = object_bytes.map(sha256_hex).unwrap_or_default();
    let (guest_tech, guest_conflict, guest_fix, hyperv) = match open_evidence_reader(root) {
        Ok(reader) => {
            let env = detect_environment(&reader);
            let conflict = guest_conflict_detail(&env.guest);
            let fix = unknown_guest_fix(&env.guest, &env.hyperv);
            (env.guest.tech, conflict, fix, env.hyperv)
        }
        Err(_) => {
            let hyperv = HypervInfo::default();
            let fix = unknown_guest_hint("", &hyperv);
            (String::new(), String::new(), fix, hyperv)
        }
    };
    JournalRuntimeEvidence {
        document_source: binding.document_source.clone(),
        release,
        architecture,
        page_size,
        config_sha256,
        btf_sha256,
        object_sha256,
        guest_tech,
        guest_conflict,
        guest_fix,
        hyperv,
        live_hooks: (binding.profile_id == JOURNAL_LIVE_ID)
            .then(|| check_live_hooks(root, &JOURNAL_LIVE_HOOKS)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::journal::journal_admission as declared_admission;

    fn absent_hyperv() -> HypervInfo {
        HypervInfo {
            present: "absent".to_string(),
            isolation: "unknown".to_string(),
            paravisor: "unknown".to_string(),
            asserted: false,
            isolation_stated: false,
            conflict: String::new(),
        }
    }

    fn bound_pair() -> (JournalProfileBinding, JournalRuntimeEvidence) {
        // Admitted production bindings: the SNP id with the
        // admitted class, the declared `snp` technology, and
        // matching SNP runtime evidence. The provisional id
        // never admits (see below), so every Ready path pins
        // through this production shape.
        let binding = JournalProfileBinding {
            document_source: String::new(),
            profile_id: "linux-7.0.14-x86-journal-snp".to_string(),
            status: "admitted".to_string(),
            evidence_class: "admitted".to_string(),
            required_technology: "snp".to_string(),
            required_topology: String::new(),
            architecture: "x86_64".to_string(),
            page_size: 4096,
            callers_admitted: true,
            hooks: [
                "fentry/set_memory_decrypted",
                "fexit/set_memory_decrypted",
                "fentry/set_memory_encrypted",
                "fexit/set_memory_encrypted",
            ]
            .map(str::to_string)
            .to_vec(),
            config_sha256: "aa".to_string(),
            btf_sha256: "bb".to_string(),
            object_sha256: "cc".to_string(),
        };
        let evidence = JournalRuntimeEvidence {
            document_source: String::new(),
            release: "9.9.9-test".to_string(),
            architecture: "x86_64".to_string(),
            page_size: 4096,
            config_sha256: "aa".to_string(),
            btf_sha256: "bb".to_string(),
            object_sha256: "cc".to_string(),
            guest_tech: "snp".to_string(),
            guest_conflict: String::new(),
            guest_fix: String::new(),
            hyperv: absent_hyperv(),
            live_hooks: None,
        };
        (binding, evidence)
    }

    /// The built-in binding on a kernel no document has ever named.
    fn live_pair() -> (JournalProfileBinding, JournalRuntimeEvidence) {
        let binding = live_journal_binding("cc".to_string());
        let evidence = JournalRuntimeEvidence {
            document_source: String::new(),
            release: "5.14.0-687.el9.x86_64".to_string(),
            config_sha256: String::new(),
            btf_sha256: "any".to_string(),
            live_hooks: Some(Ok(())),
            ..bound_pair().1
        };
        (binding, evidence)
    }

    fn journal_alone() -> JournalSelection {
        JournalSelection {
            attempts: false,
            journal: true,
            callers: false,
        }
    }

    fn fix_of(dispatch: JournalDispatch) -> (String, String) {
        match dispatch {
            JournalDispatch::Refused(refusal) => (refusal.reason, refusal.fix),
            JournalDispatch::Ready(ready) => panic!("must refuse: {}", ready.profile_id),
        }
    }

    #[test]
    fn live_checks_alone_admit_an_unlisted_kernel() {
        let (binding, evidence) = live_pair();
        let callers = JournalSelection {
            attempts: false,
            journal: true,
            callers: true,
        };
        for selection in [journal_alone(), callers] {
            match admit_journal(selection, false, &binding, &evidence) {
                JournalDispatch::Ready(ready) => assert_eq!(ready.profile_id, JOURNAL_LIVE_ID),
                JournalDispatch::Refused(refusal) => panic!("{}", refusal.fix),
            }
        }
    }

    #[test]
    fn each_failed_live_check_refuses_by_name() {
        let (binding, good) = live_pair();
        let admit = |evidence: &JournalRuntimeEvidence| {
            fix_of(admit_journal(journal_alone(), false, &binding, evidence))
        };
        let mut evidence = good.clone();
        evidence.live_hooks = Some(Err("set_memory_decrypted: gone".to_string()));
        assert_eq!(
            admit(&evidence),
            (
                JOURNAL_HOOKS_NOT_USABLE.to_string(),
                "set_memory_decrypted: gone".to_string()
            )
        );
        evidence.live_hooks = None;
        assert_eq!(admit(&evidence).0, JOURNAL_HOOKS_NOT_USABLE);
        let mut evidence = good.clone();
        evidence.object_sha256 = "other".to_string();
        assert!(admit(&evidence).1.contains("object"));
        let mut evidence = good.clone();
        evidence.guest_tech = "ordinary".to_string();
        let (reason, fix) = admit(&evidence);
        assert_eq!(reason, JOURNAL_RUNTIME_TECHNOLOGY_NOT_BOUND);
        assert_eq!(fix, "needs an identified SEV-SNP guest (found: ordinary)");
        // Root cannot settle a contradiction: the refusal names it.
        let mut evidence = good.clone();
        evidence.guest_tech = "unknown".to_string();
        evidence.guest_conflict = "load the sev-guest module".to_string();
        evidence.guest_fix = evidence.guest_conflict.clone();
        assert_eq!(
            admit(&evidence).1,
            "needs an identified SEV-SNP guest (found: unknown; load the sev-guest module)"
        );
        let mut evidence = good;
        evidence.hyperv.present = "present".to_string();
        assert_eq!(admit(&evidence).0, JOURNAL_PEER_TOPOLOGY_NOT_BOUND);
        // A contradiction is the reason, not the profile.
        evidence.hyperv.conflict = "bus without flag".to_string();
        assert_eq!(admit(&evidence).1, "bus without flag");
    }

    #[test]
    fn an_unknown_guest_is_told_to_use_sudo_only_where_it_helps() {
        let (binding, good) = live_pair();
        let fix = |root: &str| {
            let found = gather_journal_evidence(root, None, &binding);
            assert!(["", "unknown"].contains(&&*found.guest_tech), "{root}");
            let evidence = JournalRuntimeEvidence {
                guest_tech: found.guest_tech,
                guest_conflict: found.guest_conflict,
                guest_fix: found.guest_fix,
                hyperv: found.hyperv,
                ..good.clone()
            };
            let got = fix_of(admit_journal(journal_alone(), false, &binding, &evidence));
            assert_eq!(got.0, JOURNAL_RUNTIME_TECHNOLOGY_NOT_BOUND);
            got.1
        };
        let flag = fix(&crate::platform::test_support::gate_fixture(
            "cc-sev-nonode",
        ));
        assert!(flag.contains("cpu flag sev"), "{flag}");
        assert!(!flag.contains("sudo"), "{flag}");
        let denied = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/capabilities/denied-guest-node"
        );
        for root in [denied, "/nonexistent"] {
            let fix = fix(root);
            assert!(fix.contains("run as root (sudo)"), "{root}: {fix}");
        }
    }

    #[test]
    fn gathered_conflict_asks_for_root_when_evidence_is_unreadable() {
        let (binding, _) = live_pair();
        let gather = |root: &str| gather_journal_evidence(root, None, &binding).guest_conflict;
        let denied = gather(&crate::platform::test_support::gate_fixture(
            "cc-vmpl-denied-nonode",
        ));
        assert!(denied.contains("sudo"), "{denied}");
        let readable = gather(&crate::platform::test_support::gate_fixture(
            "cc-vmpl-nonode",
        ));
        assert!(
            !readable.is_empty() && !readable.contains("sudo"),
            "{readable}"
        );
    }

    #[test]
    fn built_in_binding_matches_the_packaged_object() {
        let binding = select_journal_binding("/nonexistent", "", false).expect("built in");
        assert_eq!(binding.profile_id, JOURNAL_LIVE_ID);
        assert_eq!(binding.object_sha256.len(), 64);
        assert!(journal_inventory_matches(&binding.hooks));
        assert!(select_journal_binding("/nonexistent", JOURNAL_LIVE_ID, true).is_err());
    }

    fn snp_pair() -> (JournalProfileBinding, JournalRuntimeEvidence) {
        bound_pair()
    }

    fn provisional_pair() -> (JournalProfileBinding, JournalRuntimeEvidence) {
        // A provisional-id binding with the most favorable
        // declarations possible: admitted status word and
        // exactly rebound legs. Shipping dispatch still
        // refuses the provisional id itself.
        let binding = JournalProfileBinding {
            document_source: String::new(),
            profile_id: "linux-7.0.14-x86-journal-provisional".to_string(),
            status: "admitted".to_string(),
            evidence_class: "source_reviewed_provisional".to_string(),
            required_technology: String::new(),
            required_topology: String::new(),
            architecture: "x86_64".to_string(),
            page_size: 4096,
            callers_admitted: true,
            hooks: Vec::new(),
            config_sha256: "aa".to_string(),
            btf_sha256: "bb".to_string(),
            object_sha256: "cc".to_string(),
        };
        let evidence = JournalRuntimeEvidence {
            document_source: String::new(),
            release: "9.9.9-test".to_string(),
            architecture: "x86_64".to_string(),
            page_size: 4096,
            config_sha256: "aa".to_string(),
            btf_sha256: "bb".to_string(),
            object_sha256: "cc".to_string(),
            guest_tech: "ordinary".to_string(),
            guest_conflict: String::new(),
            guest_fix: String::new(),
            hyperv: absent_hyperv(),
            live_hooks: None,
        };
        (binding, evidence)
    }

    fn journal_only() -> JournalSelection {
        JournalSelection {
            attempts: false,
            journal: true,
            callers: false,
        }
    }

    #[test]
    fn exact_rebind_admits_with_evidence() {
        let (binding, evidence) = bound_pair();
        let dispatch = admit_journal(journal_only(), false, &binding, &evidence);
        match dispatch {
            JournalDispatch::Ready(ready) => {
                assert_eq!(ready.profile_id, binding.profile_id);
                assert_eq!(ready.evidence_class, binding.evidence_class);
                assert_eq!(ready.evidence, evidence);
            }
            JournalDispatch::Refused(refusal) => panic!("refused: {:?}", refusal),
        }
    }

    #[test]
    fn runtime_leg_binds_declared_technology() {
        // SNP pair with SNP evidence admits and carries the
        // admitted class into readiness.
        let (binding, evidence) = snp_pair();
        match admit_journal(journal_only(), false, &binding, &evidence) {
            JournalDispatch::Ready(ready) => {
                assert_eq!(ready.evidence_class, "admitted");
            }
            JournalDispatch::Refused(refusal) => panic!("refused: {:?}", refusal),
        }
        // The same bindings without SNP evidence refuse with
        // the frozen runtime code: ordinary, unknown, empty,
        // and conflicted verdicts alike.
        for (tech, conflict) in [
            ("ordinary", ""),
            ("tdx", ""),
            ("unknown", ""),
            ("", ""),
            ("snp", "sev-node:present vs tdx-node:present"),
        ] {
            let (binding, mut evidence) = snp_pair();
            evidence.guest_tech = tech.to_string();
            evidence.guest_conflict = conflict.to_string();
            match admit_journal(journal_only(), false, &binding, &evidence) {
                JournalDispatch::Refused(refusal) => {
                    assert_eq!(refusal.exit_code, EXIT_REFUSAL, "{tech}/{conflict}");
                    assert_eq!(
                        refusal.reason, JOURNAL_RUNTIME_TECHNOLOGY_NOT_BOUND,
                        "{tech}/{conflict}"
                    );
                    assert!(
                        refusal.fix.contains("runtime"),
                        "{tech}/{conflict}: {}",
                        refusal.fix
                    );
                }
                JournalDispatch::Ready(_) => {
                    panic!("{tech}/{conflict} admitted without SNP evidence")
                }
            }
        }
        // No declared technology on a production binding
        // refuses: production profiles must declare and bind
        // runtime evidence, never skip the leg.
        let (mut binding, evidence) = snp_pair();
        binding.required_technology.clear();
        match admit_journal(journal_only(), false, &binding, &evidence) {
            JournalDispatch::Refused(refusal) => {
                assert_eq!(refusal.exit_code, EXIT_REFUSAL);
                assert_eq!(
                    refusal.reason, JOURNAL_RUNTIME_TECHNOLOGY_NOT_BOUND,
                    "undeclared production technology must refuse at the runtime leg"
                );
                assert!(!refusal.fix.is_empty());
            }
            JournalDispatch::Ready(_) => panic!("undeclared production technology admitted"),
        }
    }

    #[test]
    fn provisional_profile_refuses_despite_admitted_status() {
        // The provisional id never admits in shipping
        // dispatch, even with an admitted status word and
        // exactly rebound legs: a profile edit alone (or a
        // misplaced document) cannot reach native startup.
        let (binding, evidence) = provisional_pair();
        match admit_journal(journal_only(), false, &binding, &evidence) {
            JournalDispatch::Refused(refusal) => {
                assert_eq!(refusal.exit_code, EXIT_REFUSAL);
                assert_eq!(refusal.reason, JOURNAL_PROFILE_NOT_ADMITTED);
                assert!(refusal.fix.contains("not admitted"), "{}", refusal.fix);
            }
            JournalDispatch::Ready(_) => panic!("provisional id admitted"),
        }
    }

    #[test]
    fn status_and_class_decide_independently() {
        // Binding status and evidence class are separate
        // axes on production bindings, independent of the
        // provisional gate: admitted status with the
        // provisional class still reaches readiness (the
        // class never gates), while the admitted class with
        // an unadmitted status still refuses (the class
        // never admits).
        let (mut binding, evidence) = snp_pair();
        binding.evidence_class = "source_reviewed_provisional".to_string();
        assert!(
            matches!(
                admit_journal(journal_only(), false, &binding, &evidence),
                JournalDispatch::Ready(_)
            ),
            "admitted production status with the provisional class must reach readiness"
        );
        let (mut binding, evidence) = snp_pair();
        binding.status = "unadmitted".to_string();
        match admit_journal(journal_only(), false, &binding, &evidence) {
            JournalDispatch::Refused(refusal) => {
                assert_eq!(refusal.reason, JOURNAL_PROFILE_NOT_ADMITTED);
            }
            JournalDispatch::Ready(_) => panic!("admitted class admitted an unadmitted status"),
        }
    }

    #[test]
    fn runtime_leg_runs_after_binding_legs() {
        // A binding mismatch still reports the binding code
        // (not the runtime code) even when the runtime leg
        // would also refuse: status and bindings precede
        // runtime in gate order.
        let (mut binding, evidence) = snp_pair();
        binding.object_sha256 = "zz".to_string();
        match admit_journal(journal_only(), false, &binding, &evidence) {
            JournalDispatch::Refused(refusal) => {
                assert_eq!(refusal.reason, JOURNAL_PROFILE_NOT_ADMITTED);
                assert!(refusal.fix.contains("object"), "{}", refusal.fix);
            }
            JournalDispatch::Ready(_) => panic!("object mismatch admitted"),
        }
        // Status precedes runtime the same way.
        let (mut binding, _) = snp_pair();
        binding.status = "unadmitted".to_string();
        let (_, mut evidence) = snp_pair();
        evidence.guest_tech = "ordinary".to_string();
        match admit_journal(journal_only(), false, &binding, &evidence) {
            JournalDispatch::Refused(refusal) => {
                assert_eq!(refusal.reason, JOURNAL_PROFILE_NOT_ADMITTED);
                assert!(refusal.fix.contains("not admitted"), "{}", refusal.fix);
            }
            JournalDispatch::Ready(_) => panic!("unadmitted status admitted"),
        }
    }

    #[test]
    fn topology_leg_refuses_unbound_peer() {
        // The topology leg runs after runtime on every
        // binding: a standalone ("") binding refuses
        // Hyper-V-present and Hyper-V-unknown evidence with
        // the topology code, and a Hyper-V binding refuses
        // mismatched or unknown peers the same way. A
        // matching Hyper-V binding admits.
        use crate::model::journal::JOURNAL_PEER_TOPOLOGY_NOT_BOUND;
        assert_eq!(
            JOURNAL_PEER_TOPOLOGY_NOT_BOUND,
            "journal_peer_topology_not_bound"
        );
        fn hyperv(present: &str, paravisor: &str) -> HypervInfo {
            HypervInfo {
                present: present.to_string(),
                isolation: "snp".to_string(),
                paravisor: paravisor.to_string(),
                asserted: true,
                isolation_stated: false,
                conflict: String::new(),
            }
        }
        let (mut binding, mut evidence) = bound_pair();
        evidence.hyperv = hyperv("present", "present");
        match admit_journal(journal_only(), false, &binding, &evidence) {
            JournalDispatch::Refused(refusal) => {
                assert_eq!(refusal.reason, JOURNAL_PEER_TOPOLOGY_NOT_BOUND);
                assert_eq!(refusal.fix, "peer topology is not bound by the profile");
            }
            JournalDispatch::Ready(_) => {
                panic!("standalone binding admitted Hyper-V-present evidence")
            }
        }
        evidence.hyperv = HypervInfo::default();
        match admit_journal(journal_only(), false, &binding, &evidence) {
            JournalDispatch::Refused(refusal) => {
                assert_eq!(refusal.reason, JOURNAL_PEER_TOPOLOGY_NOT_BOUND);
            }
            JournalDispatch::Ready(_) => {
                panic!("standalone binding admitted Hyper-V-unknown evidence")
            }
        }
        binding.required_topology = "hyperv-paravisor".to_string();
        evidence.hyperv = hyperv("present", "absent");
        match admit_journal(journal_only(), false, &binding, &evidence) {
            JournalDispatch::Refused(refusal) => {
                assert_eq!(refusal.reason, JOURNAL_PEER_TOPOLOGY_NOT_BOUND);
            }
            JournalDispatch::Ready(_) => panic!("paravisor binding admitted host topology"),
        }
        evidence.hyperv = hyperv("present", "present");
        match admit_journal(journal_only(), false, &binding, &evidence) {
            JournalDispatch::Ready(ready) => {
                assert_eq!(ready.profile_id, binding.profile_id);
            }
            JournalDispatch::Refused(refusal) => {
                panic!("matching paravisor binding refused: {}", refusal.reason)
            }
        }
    }

    #[test]
    fn release_alone_never_refuses() {
        // The binding and the live checks decide; a release string,
        // even an unparseable one, is never a gate.
        let (binding, _) = bound_pair();
        for release in [
            "5.15.0",
            "5.14.0-775.el9.x86_64",
            "6.8.0-147-generic",
            "6.10.14",
            "6.11.0",
            "7.0.0-43-generic",
            "",
            "bogus",
        ] {
            let evidence = JournalRuntimeEvidence {
                document_source: String::new(),
                release: release.to_string(),
                architecture: "x86_64".to_string(),
                page_size: 4096,
                config_sha256: "aa".to_string(),
                btf_sha256: "bb".to_string(),
                object_sha256: "cc".to_string(),
                guest_tech: "snp".to_string(),
                guest_conflict: String::new(),
                guest_fix: String::new(),
                hyperv: absent_hyperv(),
                live_hooks: None,
            };
            assert!(
                matches!(
                    admit_journal(journal_only(), false, &binding, &evidence),
                    JournalDispatch::Ready(_)
                ),
                "release {release:?} refused by its version"
            );
        }
    }

    #[test]
    fn every_binding_leg_refuses_alone() {
        let legs: Vec<(&str, &str)> = vec![
            ("architecture", "architecture"),
            ("page", "page"),
            ("config", "config"),
            ("btf", "btf"),
            ("object", "object"),
        ];
        for (leg, fix_word) in legs {
            let (mut binding, evidence) = bound_pair();
            match leg {
                "architecture" => binding.architecture = "aarch64".to_string(),
                "page" => binding.page_size = 8192,
                "config" => binding.config_sha256 = "zz".to_string(),
                "btf" => binding.btf_sha256 = "zz".to_string(),
                _ => binding.object_sha256 = "zz".to_string(),
            }
            let dispatch = admit_journal(journal_only(), false, &binding, &evidence);
            match dispatch {
                JournalDispatch::Refused(refusal) => {
                    assert_eq!(refusal.exit_code, EXIT_REFUSAL, "{leg}");
                    assert_eq!(refusal.reason, "journal_profile_not_admitted", "{leg}");
                    assert!(refusal.fix.contains(fix_word), "{leg}: {}", refusal.fix);
                }
                JournalDispatch::Ready(_) => panic!("{leg} mismatch admitted"),
            }
        }
    }

    #[test]
    fn null_bindings_and_empty_evidence_refuse() {
        let (binding, evidence) = bound_pair();
        for leg in ["architecture", "page", "config", "btf", "object"] {
            let mut bad_binding = binding.clone();
            match leg {
                "architecture" => bad_binding.architecture.clear(),
                "page" => bad_binding.page_size = 0,
                "config" => bad_binding.config_sha256.clear(),
                "btf" => bad_binding.btf_sha256.clear(),
                _ => bad_binding.object_sha256.clear(),
            }
            assert!(
                matches!(
                    admit_journal(journal_only(), false, &bad_binding, &evidence),
                    JournalDispatch::Refused(_)
                ),
                "{leg} null binding admitted"
            );
            let mut bad_evidence = evidence.clone();
            match leg {
                "architecture" => bad_evidence.architecture.clear(),
                "page" => bad_evidence.page_size = 0,
                "config" => bad_evidence.config_sha256.clear(),
                "btf" => bad_evidence.btf_sha256.clear(),
                _ => bad_evidence.object_sha256.clear(),
            }
            assert!(
                matches!(
                    admit_journal(journal_only(), false, &binding, &bad_evidence),
                    JournalDispatch::Refused(_)
                ),
                "{leg} empty evidence admitted"
            );
        }
    }

    #[test]
    fn journal_declared_hooks_must_match_native_inventory() {
        use crate::platform::journal_profile::parse_journal_binding;

        let snp =
            include_str!("../../profiles/journal-candidates/linux-7.0.14-x86-journal-snp.json");
        let tdx =
            include_str!("../../profiles/journal-candidates/linux-7.0.14-x86-journal-tdx.json");
        let check = |document: &str, guest: &str| {
            let binding = parse_journal_binding(document.as_bytes()).expect("profile discovery");
            // In-memory comparison only, not a live profile or a real environment.
            let (_, mut evidence) = bound_pair();
            evidence.config_sha256 = binding.config_sha256.clone();
            evidence.btf_sha256 = binding.btf_sha256.clone();
            evidence.object_sha256 = binding.object_sha256.clone();
            evidence.guest_tech = guest.to_string();
            admit_journal(journal_only(), false, &binding, &evidence)
        };
        let refused_hooks = |dispatch| match dispatch {
            JournalDispatch::Refused(refusal) => {
                assert_eq!(refusal.exit_code, EXIT_REFUSAL);
                assert_eq!(refusal.reason, JOURNAL_PROFILE_NOT_ADMITTED);
                assert!(refusal.fix.contains("hook inventory"), "{}", refusal.fix);
            }
            JournalDispatch::Ready(_) => panic!("incompatible hook inventory admitted"),
        };
        assert!(matches!(check(snp, "snp"), JournalDispatch::Ready(_)));
        let reordered = snp
            .replace("fentry/set_memory_decrypted", "temporary")
            .replace("fexit/set_memory_decrypted", "fentry/set_memory_decrypted")
            .replace("temporary", "fexit/set_memory_decrypted");
        assert!(matches!(
            check(&reordered, "snp"),
            JournalDispatch::Ready(_)
        ));
        refused_hooks(check(
            &snp.replace("fentry/set_memory_decrypted", "fexit/set_memory_decrypted"),
            "snp",
        ));
        refused_hooks(check(
            &snp.replace("    \"fentry/set_memory_decrypted\",\n", ""),
            "snp",
        ));
        // Both candidate files are still parseable; incompatible enrollment cannot
        // be treated as compatible merely because hypothetical bindings match.
        let bound_tdx = tdx
            .replace("\"config_sha256\": null", "\"config_sha256\": \"aa\"")
            .replace("\"btf_sha256\": null", "\"btf_sha256\": \"bb\"")
            .replace("\"object_sha256\": null", "\"object_sha256\": \"cc\"");
        refused_hooks(check(&bound_tdx, "tdx"));
    }

    #[test]
    fn status_word_alone_never_admits() {
        let (mut binding, evidence) = bound_pair();
        for status in ["unadmitted", "", "ADMITTED", "admitted "] {
            binding.status = status.to_string();
            match admit_journal(journal_only(), false, &binding, &evidence) {
                JournalDispatch::Refused(refusal) => {
                    assert_eq!(refusal.reason, "journal_profile_not_admitted");
                    assert!(refusal.fix.contains("not admitted"));
                }
                JournalDispatch::Ready(_) => panic!("status {status:?} admitted"),
            }
        }
    }

    #[test]
    fn attempts_and_callers_gates_match_model_order() {
        let (binding, evidence) = bound_pair();
        let mixed = JournalSelection {
            attempts: true,
            journal: true,
            callers: false,
        };
        assert!(matches!(
            admit_journal(mixed, false, &binding, &evidence),
            JournalDispatch::Refused(_)
        ));
        assert!(matches!(
            admit_journal(mixed, true, &binding, &evidence),
            JournalDispatch::Ready(_)
        ));
        let callers = JournalSelection {
            attempts: false,
            journal: true,
            callers: true,
        };
        assert!(matches!(
            admit_journal(callers, false, &binding, &evidence),
            JournalDispatch::Ready(_)
        ));
        let (mut no_labels, evidence) = bound_pair();
        no_labels.callers_admitted = false;
        match admit_journal(callers, false, &no_labels, &evidence) {
            JournalDispatch::Refused(refusal) => {
                assert_eq!(refusal.reason, "journal_callers_not_admitted");
            }
            JournalDispatch::Ready(_) => panic!("unlabelled callers admitted"),
        }
    }

    #[test]
    fn declared_gates_agree_with_model() {
        // The declared half (status/attempts/callers) decides
        // exactly like the frozen model check; evidence only
        // adds legs, never removes a declared refusal.
        let (binding, evidence) = bound_pair();
        for attempts in [false, true] {
            for journal in [false, true] {
                for callers in [false, true] {
                    for status in ["admitted", "unadmitted"] {
                        for attempts_ok in [false, true] {
                            let selection = JournalSelection {
                                attempts,
                                journal,
                                callers,
                            };
                            let declared = declared_admission(
                                selection,
                                attempts_ok,
                                status,
                                binding.callers_admitted,
                            );
                            let mut probe = binding.clone();
                            probe.status = status.to_string();
                            let dispatch = admit_journal(selection, attempts_ok, &probe, &evidence);
                            if !journal {
                                assert!(matches!(dispatch, JournalDispatch::Refused(_)));
                                continue;
                            }
                            match (&declared.exit_code, &dispatch) {
                                (0, JournalDispatch::Ready(_)) => {}
                                (3, JournalDispatch::Refused(refusal)) => {
                                    assert_eq!(refusal.reason, declared.reason);
                                }
                                _ => panic!("model/capture disagree: {declared:?} vs {dispatch:?}"),
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn unrequested_journal_refuses_typed() {
        let (binding, evidence) = bound_pair();
        let ordinary = JournalSelection {
            attempts: true,
            journal: false,
            callers: false,
        };
        match admit_journal(ordinary, true, &binding, &evidence) {
            JournalDispatch::Refused(refusal) => {
                assert_eq!(refusal.exit_code, EXIT_REFUSAL);
                assert_eq!(refusal.reason, "journal_not_requested");
            }
            JournalDispatch::Ready(_) => panic!("unrequested journal admitted"),
        }
    }

    #[test]
    fn discovery_fixes_name_the_gate() {
        assert!(fix_for_discovery(JournalDiscoveryFailure::Unavailable).contains("unavailable"));
        assert!(fix_for_discovery(JournalDiscoveryFailure::Invalid).contains("invalid"));
    }
}
