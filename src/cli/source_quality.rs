// SPDX-License-Identifier: GPL-3.0-or-later
//! Qualify explicitly requested channels of a committed source row. This is
//! not the whole-report verdict or a claim that observations took place.

use crate::model::exposure::{CHANNELS, CoverageSource, is_exposure_source, is_opaque_id};
use crate::model::session::Session;
use crate::render::escape_json as q;

pub(super) const FORMAT: &str = "source-quality";
pub(super) const FLAGS: &[&str] = &["--source", "--source-profile", "--require-channels"];

/// One exact source and its explicitly requested quality channels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceQualityRequest {
    source: String,
    profile: Option<String>,
    required: [bool; CHANNELS.len()],
}

#[derive(Default)]
pub(super) struct Arguments {
    source: Option<String>,
    profile: Option<String>,
    channels: Option<String>,
}

impl Arguments {
    pub(super) fn set(&mut self, flag: &str, value: &str) -> Result<(), String> {
        let slot = match flag {
            "--source" => &mut self.source,
            "--source-profile" => &mut self.profile,
            "--require-channels" => &mut self.channels,
            _ => unreachable!("caller selects an exact source-quality flag"),
        };
        if slot.is_some() {
            return Err(format!("{flag} may be specified only once"));
        }
        *slot = Some(value.to_string());
        Ok(())
    }

    pub(super) fn finish(self, format: &str) -> Result<Option<SourceQualityRequest>, String> {
        if format != FORMAT {
            if self.source.is_some() || self.profile.is_some() || self.channels.is_some() {
                return Err("source quality options require --format source-quality".into());
            }
            return Ok(None);
        }
        let source = self.source.ok_or("source-quality requires --source")?;
        if !is_exposure_source(&source) {
            return Err("--source must be a registered source id".into());
        }
        if self.profile.as_deref().is_some_and(|p| !is_opaque_id(p)) {
            return Err("--source-profile needs a valid profile id".into());
        }
        let channels = self
            .channels
            .ok_or("source-quality requires --require-channels")?;
        let mut required = [false; CHANNELS.len()];
        for name in channels.split(',') {
            let index = CHANNELS
                .iter()
                .position(|c| *c == name)
                .ok_or("--require-channels needs comma-separated detail,aggregate,identity,baseline,terminal names")?;
            if std::mem::replace(&mut required[index], true) {
                return Err("--require-channels must not repeat a channel".into());
            }
        }
        Ok(Some(SourceQualityRequest {
            source,
            profile: self.profile,
            required,
        }))
    }
}

fn meets_channel(row: &CoverageSource, index: usize) -> bool {
    row.quality[index].status == "complete_for_scope" && row.quality[index].loss == Some(0)
}

fn evaluate<'a>(
    request: &SourceQualityRequest,
    session: &'a Session,
    final_verified: bool,
) -> (Option<&'a CoverageSource>, &'static str) {
    if !final_verified {
        return (None, "capture-unverified");
    }
    let mut matching = session
        .exposure
        .sources
        .iter()
        .filter(|row| row.source_id == request.source);
    let Some(row) = matching.next() else {
        return (None, "source-not-recorded");
    };
    if matching.next().is_some() {
        return (None, "source-ambiguous");
    }
    let reason = if request
        .profile
        .as_ref()
        .is_some_and(|expected| *expected != row.profile_id)
    {
        "profile-mismatch"
    } else if row.status == "partial" {
        "source-partial"
    } else if row.status != "available" {
        "source-unavailable"
    } else if row.window_start_ns >= row.window_end_ns
        || row.window_start_ns < session.window_start_ns
        || row.window_end_ns > session.window_end_ns
    {
        "source-window-unproved"
    } else if request
        .required
        .iter()
        .enumerate()
        .any(|(i, required)| *required && !meets_channel(row, i))
    {
        "requested-channel-unproved"
    } else {
        "none"
    };
    (Some(row), reason)
}

fn scope_json(row: &CoverageSource) -> String {
    let quality = CHANNELS
        .iter()
        .zip(row.quality.iter())
        .map(|(name, c)| {
            let loss = c
                .loss
                .map_or_else(|| "null".to_string(), |v| format!("\"{v}\""));
            format!(
                "{}:{{\"status\":{},\"loss_count\":{loss}}}",
                q(name),
                q(&c.status)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        concat!(
            "{{\"source_id\":{},\"capability\":{},\"profile_id\":{},\"subject_id\":{},",
            "\"platform_cell\":{},\"phase\":{},\"address_namespace\":{},\"status\":{},\"reason\":{},",
            "\"start_ns\":\"{}\",\"end_ns\":\"{}\",\"quality\":{{{}}}}}"
        ),
        q(&row.source_id),
        q(&row.capability),
        q(&row.profile_id),
        q(&row.subject_id),
        q(&row.platform_cell),
        q(&row.phase),
        q(&row.address_namespace),
        q(&row.status),
        q(&row.reason),
        row.window_start_ns,
        row.window_end_ns,
        quality
    )
}

/// Render one independent opt-in JSON document, returning whether its requirements were met.
pub(super) fn render(
    request: &SourceQualityRequest,
    session: &Session,
    final_verified: bool,
) -> (String, bool) {
    let (row, reason) = evaluate(request, session, final_verified);
    let met = reason == "none";
    let verdict = if met { "requirements-met" } else { "withheld" };
    let required = CHANNELS
        .iter()
        .zip(request.required)
        .filter(|(_, chosen)| *chosen)
        .map(|(channel, _)| q(channel))
        .collect::<Vec<_>>()
        .join(",");
    let profile = request
        .profile
        .as_deref()
        .map_or_else(|| "null".to_string(), q);
    let scope = row.map_or_else(|| "null".to_string(), scope_json);
    // This is the recorded mode, not a platform measurement. Legacy
    // commitments authenticate neither the mode nor the synthetic bit.
    let provenance = if !final_verified {
        "unverified"
    } else if session.has_commitment && session.commitment.version == "4" {
        "committed-declaration"
    } else {
        "unbound-declaration"
    };
    (
        format!(
            concat!(
                "{{\"schema_version\":\"0.1.0\",\"kind\":\"source-quality\",",
                "\"capture_verified\":{},\"synthetic\":{},\"provenance\":{},",
                "\"source_id\":{},\"requested_profile_id\":{},",
                "\"required_channels\":[{}],\"verdict\":\"{}\",\"reason\":\"{}\",\"scope\":{}}}\n"
            ),
            final_verified,
            session.synthetic,
            q(provenance),
            q(&request.source),
            profile,
            required,
            verdict,
            reason,
            scope
        ),
        met,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::exposure::{AGGREGATE, DETAIL, TERMINAL, example_quality};

    fn request(channels: &str) -> SourceQualityRequest {
        let mut args = Arguments::default();
        args.set("--source", "heap-dmabuf-objects").unwrap();
        args.set("--source-profile", "ordinary-fixture").unwrap();
        args.set("--require-channels", channels).unwrap();
        args.finish(FORMAT).unwrap().unwrap()
    }

    fn capture() -> Session {
        let mut session = Session {
            window_start_ns: 10,
            window_end_ns: 90,
            ..Session::default()
        };
        let mut row = CoverageSource {
            source_id: "heap-dmabuf-objects".into(),
            capability: "shared-buffers".into(),
            profile_id: "ordinary-fixture".into(),
            subject_id: "guest-kernel-allocator".into(),
            address_namespace: "session_token".into(),
            phase: "observed".into(),
            status: "available".into(),
            reason: "none".into(),
            window_start_ns: 20,
            window_end_ns: 80,
            quality: example_quality(),
            ..CoverageSource::example()
        };
        row.quality[DETAIL].loss = None;
        session.exposure.sources.push(row);
        session
    }

    #[test]
    fn source_quality_requires_explicit_distinct_registered_channels() {
        let parse = |source, channels| {
            let mut args = Arguments::default();
            args.set("--source", source).unwrap();
            if let Some(channels) = channels {
                args.set("--require-channels", channels).unwrap();
            }
            args.finish(FORMAT)
        };
        assert!(parse("dma-virtio-paths", Some("identity,terminal")).is_ok());
        assert!(parse("not-a-catalog-source", Some("terminal")).is_err());
        for channels in [
            None,
            Some(""),
            Some("terminal,terminal"),
            Some("terminal,unknown"),
        ] {
            assert!(parse("dma-virtio-paths", channels).is_err());
        }
        let mut args = Arguments::default();
        args.set("--source", "dma-virtio-paths").unwrap();
        assert!(args.set("--source", "heap-dmabuf-objects").is_err());
    }

    #[test]
    fn source_quality_null_is_not_zero_and_required_channels_are_independent() {
        let mut session = capture();
        let request_main = request("aggregate,terminal");
        let (body, met) = render(&request_main, &session, true);
        assert!(
            met && body
                .contains("\"detail\":{\"status\":\"complete_for_scope\",\"loss_count\":null}")
        );
        assert_eq!(
            evaluate(&request("detail"), &session, true).1,
            "requested-channel-unproved"
        );
        for channel in [AGGREGATE, TERMINAL] {
            for loss in [None, Some(1)] {
                session.exposure.sources[0].quality[channel].loss = loss;
                assert_eq!(
                    evaluate(&request_main, &session, true).1,
                    "requested-channel-unproved"
                );
            }
            session.exposure.sources[0].quality[channel].loss = Some(0);
        }
    }

    #[test]
    fn source_quality_refuses_ambiguous_mismatched_and_unverified_rows() {
        let mut session = capture();
        let wanted = request("terminal");
        assert_eq!(
            evaluate(&wanted, &session, false),
            (None, "capture-unverified")
        );
        session.synthetic = true;
        let (body, met) = render(&wanted, &session, false);
        assert!(
            !met && body.contains("\"scope\":null") && body.contains("\"capture_verified\":false")
        );
        assert!(body.contains(r#""synthetic":true,"provenance":"unverified""#));
        let mut other = session.exposure.sources[0].clone();
        other.profile_id = "other-profile".into();
        session.exposure.sources.push(other);
        assert_eq!(
            evaluate(&wanted, &session, true),
            (None, "source-ambiguous")
        );
        session.exposure.sources.remove(0);
        assert_eq!(evaluate(&wanted, &session, true).1, "profile-mismatch");
        session.exposure.sources[0].source_id = "dma-virtio-paths".into();
        assert_eq!(
            evaluate(&wanted, &session, true),
            (None, "source-not-recorded")
        );
    }

    #[test]
    fn source_quality_refuses_outside_or_empty_window_and_partial_source() {
        let mut session = capture();
        let wanted = request("terminal");
        session.exposure.sources[0].window_end_ns = 91;
        assert_eq!(
            evaluate(&wanted, &session, true).1,
            "source-window-unproved"
        );
        session.exposure.sources[0].window_end_ns = 20;
        assert_eq!(
            evaluate(&wanted, &session, true).1,
            "source-window-unproved"
        );
        session.exposure.sources[0].window_end_ns = 80;
        session.exposure.sources[0].status = "partial".into();
        let (body, met) = render(&wanted, &session, true);
        assert!(
            !met && body.contains("\"reason\":\"source-partial\"")
                && body.contains("\"status\":\"partial\"")
        );
        assert!(body.contains(r#""synthetic":false,"provenance":"unbound-declaration""#));
        session.exposure.sources[0].status = "unavailable".into();
        assert_eq!(evaluate(&wanted, &session, true).1, "source-unavailable");
    }
}
