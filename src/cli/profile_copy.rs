// SPDX-License-Identifier: GPL-3.0-or-later
//! Checked native readers and directional-copy comparison for profiles.
use crate::analysis::profile_copy::{
    CopyReadout, CopyReplay, CopyWindow, DirectionalCopies, Phase,
};
use crate::analysis::region_cleanup_replay::{Replay, Verification};
use crate::analysis::region_compare::Side;
use crate::capture::reader::{default_limits, read_capture_with_digest_os};
use crate::cli::compare::DeclaredWork;
use crate::cli::profile::context::{ContextCheck, Labels};
use std::ffi::OsStr;
use std::fmt::Write;
use std::num::NonZeroU64;

#[path = "profile_region_compare.rs"]
mod region;

type Ratio = (u128, u64);
type RatioPair = (Ratio, Ratio);

pub(crate) struct CopySide {
    pub readout: CopyReadout,
    pub(crate) state: Side,
    pub session_digest: String,
    pub event_digest: String,
}

pub(crate) struct CopyPair {
    pub reference: CopySide,
    pub candidate: CopySide,
}

fn read_side(path: &str, labels: &mut Labels) -> Result<CopySide, &'static str> {
    let (mut reader, session_digest) =
        read_capture_with_digest_os(OsStr::new(path), default_limits())
            .map_err(|_| "invalid profile replay capture")?;
    let mut replay = CopyReplay::new(&reader.session);
    let mut state = reader.session.synthetic.then(Replay::default);
    while reader
        .has_more()
        .map_err(|_| "invalid profile replay capture")?
    {
        let event = reader
            .next_event()
            .map_err(|_| "invalid profile replay capture")?;
        replay.observe(&event);
        if let Some(state) = state.as_mut() {
            state.consume(&event);
        }
    }
    let event_digest = reader.session.integrity.events_sha256.clone();
    let verified = Verification {
        events: reader.integrity_verified,
        metadata: reader.commitment_verified,
        recovered: reader.partial || reader.checkpoint_prefix,
    };
    labels.check_capture(&reader.session);
    let readout = replay.finish(&reader.session, verified);
    let state = Side::finish(state, &reader.session, verified);
    Ok(CopySide {
        readout,
        state,
        session_digest,
        event_digest,
    })
}

impl CopyPair {
    pub(crate) fn read(
        reference: &str,
        candidate: &str,
        context: &mut ContextCheck,
    ) -> Result<Self, &'static str> {
        Ok(Self {
            reference: read_side(reference, &mut context.reference)?,
            candidate: read_side(candidate, &mut context.candidate)?,
        })
    }

    fn reason(&self, phase: Phase, work: &DeclaredWork, context_matches: bool) -> &'static str {
        if let Some(reason) = work.context.refusal() {
            return reason;
        }
        if !context_matches {
            return "workload-or-epoch-mismatch";
        }
        if let Err(reason) = self
            .reference
            .readout
            .compare_eligibility(&self.candidate.readout, phase)
        {
            return reason.code();
        }
        match (&work.reference_input_class, &work.candidate_input_class) {
            (Some(a), Some(b)) if a == b => "compatible",
            (Some(_), Some(_)) => "input-class-mismatch",
            _ => "input-class-not-declared",
        }
    }

    pub(crate) fn has_observations(&self) -> bool {
        [&self.reference.readout, &self.candidate.readout]
            .iter()
            .any(|side| side.source.is_some() || side.capture.retained.is_some())
    }

    pub(crate) fn phase_verdicts(
        &self,
        work: &DeclaredWork,
        context_matches: bool,
    ) -> [(&'static str, &'static str); 2] {
        [
            (
                "retained-copy-readiness",
                self.reason(Phase::ReadinessToCompletion, work, context_matches),
            ),
            (
                "retained-copy-post",
                self.reason(Phase::PostCompletion, work, context_matches),
            ),
        ]
    }

    pub(crate) fn regions_json(&self, work: &DeclaredWork, context_matches: bool) -> String {
        region::json(
            &self.reference.state,
            &self.candidate.state,
            work,
            context_matches,
        )
    }

    pub(crate) fn regions_text(&self, work: &DeclaredWork, context_matches: bool) -> String {
        region::text(
            &self.reference.state,
            &self.candidate.state,
            work,
            context_matches,
        )
    }

    pub(crate) fn json(&self, work: &DeclaredWork, context_matches: bool) -> String {
        format!(
            "{{\"scope\":\"guest-wide\",\"reference\":{},\"candidate\":{},\"readiness_comparison\":{},\"post_comparison\":{},\"limitations\":\"Retained CPU copies are not process-attributed, DMA success, payload content, or a safety verdict.\"}}",
            side_json(&self.reference.readout),
            side_json(&self.candidate.readout),
            self.phase_json(Phase::ReadinessToCompletion, work, context_matches),
            self.phase_json(Phase::PostCompletion, work, context_matches),
        )
    }

    fn normalized(
        &self,
        phase: Phase,
        work: &DeclaredWork,
        context_matches: bool,
    ) -> Result<RatioPair, &'static str> {
        let reason = self.reason(phase, work, context_matches);
        if reason != "compatible" {
            return Err(reason);
        }
        let (Some(a), Some(b)) = (
            work.reference_bytes.and_then(NonZeroU64::new),
            work.candidate_bytes.and_then(NonZeroU64::new),
        ) else {
            return Err("completed-bytes-not-declared");
        };
        let (Some(left), Some(right)) = (
            self.reference.readout.window(phase).retained,
            self.candidate.readout.window(phase).retained,
        ) else {
            return Err("copy-source-unavailable");
        };
        match (
            left.outbound_per_declared_mib(a),
            right.outbound_per_declared_mib(b),
        ) {
            (Some(a), Some(b)) => Ok((a, b)),
            _ => Err("copy-normalization-overflow"),
        }
    }

    fn phase_json(&self, phase: Phase, work: &DeclaredWork, context_matches: bool) -> String {
        let reason = self.reason(phase, work, context_matches);
        let (normalized, norm_reason) = match self.normalized(phase, work, context_matches) {
            Ok(((ln, ld), (rn, rd))) => (
                format!(
                    "{{\"unit\":\"original-to-bounce-bytes-per-declared-MiB\",\"provenance\":\"caller-asserted-denominator\",\"reference\":{{\"numerator\":\"{ln}\",\"denominator\":\"{ld}\"}},\"candidate\":{{\"numerator\":\"{rn}\",\"denominator\":\"{rd}\"}}}}"
                ),
                "available",
            ),
            Err(reason) => ("null".to_string(), reason),
        };
        let deltas = if reason == "compatible" {
            match (
                self.reference.readout.window(phase).retained,
                self.candidate.readout.window(phase).retained,
            ) {
                (Some(a), Some(b)) => format!(
                    "{{\"original_to_bounce_bytes\":\"{}\",\"bounce_to_original_bytes\":\"{}\"}}",
                    signed_difference(a.original_to_bounce_bytes, b.original_to_bounce_bytes),
                    signed_difference(a.bounce_to_original_bytes, b.bounce_to_original_bytes)
                ),
                _ => "null".to_string(),
            }
        } else {
            "null".to_string()
        };
        let next = match reason {
            reason if reason.starts_with("context-") => {
                "Check the declared experiment fields and any varied factor before comparing."
            }
            "compatible" => {
                "Repeat matched runs to assess variability; this is not a regression verdict."
            }
            "copy-source-unavailable" | "copy-capability-unbound" | "copy-source-mismatch" => {
                "Restore the same qualified copy source and profile on both captures."
            }
            "copy-coverage-incomplete" | "copy-window-unverified" => {
                "Restore full verified copy and terminal coverage before retrying."
            }
            "copy-workload-boundary-unavailable"
            | "copy-follow-up-incomplete"
            | "copy-completion-boundary-ambiguous"
            | "copy-window-mismatch" => {
                "Capture aligned workload boundaries and a common fully observed follow-up."
            }
            "input-class-not-declared" | "input-class-mismatch" | "workload-or-epoch-mismatch" => {
                "Check the declared workload, epoch and input class; labels do not prove identity."
            }
            _ => "Inspect the refusal and restore comparable observation coverage.",
        };
        format!(
            "{{\"reason\":\"{reason}\",\"next_step\":\"{next}\",\"delta_bytes\":{deltas},\"normalized\":{normalized},\"normalization_reason\":\"{norm_reason}\"}}"
        )
    }

    pub(crate) fn text(&self, work: &DeclaredWork, context_matches: bool) -> String {
        let mut out = String::from(
            "copy activity: guest-wide retained CPU copy records; not process attribution or DMA success\n",
        );
        for (name, side) in [
            ("reference", &self.reference.readout),
            ("candidate", &self.candidate.readout),
        ] {
            if let Some(width) = side.completion_uncertainty_ns {
                let _ = writeln!(out, "  {name} completion uncertainty: {width} ns");
            }
            if let Some(raw) = side.capture.retained {
                let _ = writeln!(
                    out,
                    "  {name}: original-to-bounce {} bytes ({} records), bounce-to-original {} bytes ({} records)",
                    raw.original_to_bounce_bytes,
                    raw.original_to_bounce_records,
                    raw.bounce_to_original_bytes,
                    raw.bounce_to_original_records
                );
            } else {
                let _ = writeln!(
                    out,
                    "  {name}: unavailable ({})",
                    side.capture
                        .refusal
                        .map_or("no-retained-copy", |r| r.code())
                );
            }
        }
        for (name, phase) in [
            ("readiness-to-completion", Phase::ReadinessToCompletion),
            ("post-completion", Phase::PostCompletion),
        ] {
            let _ = writeln!(
                out,
                "  {name}: {}",
                self.reason(phase, work, context_matches)
            );
            match self.normalized(phase, work, context_matches) {
                Ok(((ln, ld), (rn, rd))) => {
                    let _ = writeln!(
                        out,
                        "    original-to-bounce bytes per declared MiB: reference {ln}/{ld}, candidate {rn}/{rd} (exact rationals; caller-asserted denominator)"
                    );
                }
                Err(reason) => {
                    let _ = writeln!(out, "    normalization withheld: {reason}");
                }
            }
        }
        out
    }
}

fn signed_difference(reference: u128, candidate: u128) -> String {
    if candidate >= reference {
        (candidate - reference).to_string()
    } else {
        format!("-{}", reference - candidate)
    }
}

fn totals_json(raw: DirectionalCopies) -> String {
    format!(
        "{{\"original_to_bounce_records\":\"{}\",\"bounce_to_original_records\":\"{}\",\"original_to_bounce_bytes\":\"{}\",\"bounce_to_original_bytes\":\"{}\"}}",
        raw.original_to_bounce_records,
        raw.bounce_to_original_records,
        raw.original_to_bounce_bytes,
        raw.bounce_to_original_bytes
    )
}

fn window_json(w: &CopyWindow) -> String {
    let retained = w.retained.map_or_else(|| "null".to_string(), totals_json);
    let reason = w
        .refusal
        .map_or_else(|| "null".to_string(), |r| format!("\"{}\"", r.code()));
    let duration = w
        .bounds_ns
        .and_then(|(start, end)| end.checked_sub(start))
        .map_or_else(|| "null".to_string(), |n| format!("\"{n}\""));
    format!("{{\"retained\":{retained},\"reason\":{reason},\"duration_ns\":{duration}}}")
}

fn side_json(side: &CopyReadout) -> String {
    let source = match &side.source {
        Some(source) => {
            let quote = |value: &str| {
                let mut out = String::from("\"");
                crate::cli::compare::json_escape(value, &mut out);
                out.push('"');
                out
            };
            format!(
                "{{\"hook\":{},\"backend\":{},\"profile\":{}}}",
                quote(&source.hook),
                quote(&source.backend),
                quote(&source.profile)
            )
        }
        None => "null".to_string(),
    };
    let synthetic = side
        .synthetic
        .map_or_else(|| "null".to_string(), |v| v.to_string());
    let uncertainty = side
        .completion_uncertainty_ns
        .map_or_else(|| "null".to_owned(), |ns| format!(r#""{ns}""#));
    let ambiguous = side
        .boundary_ambiguous
        .map_or_else(|| "null".to_string(), totals_json);
    format!(
        "{{\"source\":{source},\"synthetic_committed\":{synthetic},\"capture\":{},\"readiness_to_completion\":{},\"post_completion\":{},\"completion_uncertainty_ns\":{uncertainty},\"boundary_ambiguous\":{ambiguous}}}",
        window_json(&side.capture),
        window_json(&side.readiness_to_completion),
        window_json(&side.post_completion)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::profile_copy::CopySource;

    #[test]
    fn post_only_compatible_scope_is_not_hidden_by_unavailable_readiness() {
        let side = || CopyReadout {
            post_completion: CopyWindow {
                retained: Some(DirectionalCopies::default()),
                bounds_ns: Some((1, 2)),
                refusal: None,
            },
            source: Some(CopySource {
                hook: "fentry:swiotlb_bounce".into(),
                backend: "synthetic".into(),
                profile: "test".into(),
            }),
            synthetic: Some(true),
            completion_uncertainty_ns: Some(0),
            ..CopyReadout::default()
        };
        let pair = CopyPair {
            reference: CopySide {
                readout: side(),
                state: Side::default(),
                session_digest: String::new(),
                event_digest: String::new(),
            },
            candidate: CopySide {
                readout: side(),
                state: Side::default(),
                session_digest: String::new(),
                event_digest: String::new(),
            },
        };
        let work = DeclaredWork {
            reference_bytes: Some(1),
            candidate_bytes: Some(1),
            reference_input_class: Some("fixture".into()),
            candidate_input_class: Some("fixture".into()),
            varied_factor: None,
            context: {
                let mut check = crate::cli::profile::context::ContextCheck::default();
                check.evaluate(true, true, None);
                check
            },
        };
        assert_eq!(
            pair.reason(Phase::ReadinessToCompletion, &work, true),
            "copy-window-mismatch"
        );
        assert_eq!(
            pair.reason(Phase::PostCompletion, &work, true),
            "compatible"
        );
        assert_eq!(
            pair.phase_verdicts(&work, true),
            [
                ("retained-copy-readiness", "copy-window-mismatch"),
                ("retained-copy-post", "compatible"),
            ]
        );
    }
}
