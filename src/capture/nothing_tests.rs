// SPDX-License-Identifier: GPL-3.0-or-later
//! What the recorder says about a source that gave nothing.

use super::{Collector, CollectorConfig, Nothing};
use crate::model::exposure::CoverageSource;
use crate::model::session::{RecordedSource, Session};

const ATTEMPTS: &str = "attempt-trace";
const LIFECYCLE: &str = "mapping-lifecycle";
const DMA: &str = "dma-paths";

/// Each source ran, and nothing was lost.
fn quiet() -> Session {
    let ran = |name: &str| RecordedSource {
        name: name.to_string(),
        requested: true,
        ran: true,
    };
    let mut session = Session {
        sources: [ATTEMPTS, LIFECYCLE, DMA, "census"].map(ran).to_vec(),
        ..Session::default()
    };
    session.q_detail.status = "complete_for_scope".to_string();
    session.q_detail.has_loss_count = true;
    session
}

fn said(collector: &Collector, session: &Session) -> Vec<(String, Nothing)> {
    let empty = collector.gave_nothing(session).into_iter();
    empty.map(|empty| (empty.source, empty.why)).collect()
}

fn all(why: Nothing) -> Vec<(String, Nothing)> {
    [ATTEMPTS, LIFECYCLE, DMA]
        .map(|name| (name.to_string(), why))
        .to_vec()
}

#[test]
fn a_source_saw_nothing_only_when_nothing_can_be_missing() {
    let mut collector = Collector::new(CollectorConfig::default());
    assert_eq!(said(&collector, &quiet()), all(Nothing::Seen));
    // A loss, and a loss that nobody knows.
    let mut lossy = quiet();
    lossy.q_detail.loss_count = 1;
    let mut open = quiet();
    open.q_detail.status = "partial".to_string();
    for session in [&lossy, &open] {
        assert_eq!(said(&collector, session), all(Nothing::Stored));
    }
    // Lost DMA records are not in that count.
    collector.dma_data.transport_loss = true;
    let mut want = all(Nothing::Seen);
    want[2].1 = Nothing::Stored;
    assert_eq!(said(&collector, &quiet()), want);
}

#[test]
fn a_source_that_stored_something_is_not_named() {
    let mut collector = Collector::new(CollectorConfig::default());
    collector.stored.attempts = 1;
    // A queue that was used, without a map or an unmap.
    collector.stored.dma_facts = 1;
    let want = [(LIFECYCLE.to_string(), Nothing::Seen)];
    assert_eq!(said(&collector, &quiet()), want);
    // The maps of DMA calls are not those of the bounce buffers.
    collector.stored.maps = 2;
    collector.stored.dma = 2;
    assert_eq!(said(&collector, &quiet()), want);
    collector.stored.maps = 3;
    assert_eq!(said(&collector, &quiet()), []);
}

#[test]
fn a_filter_and_a_refusal_have_their_own_words() {
    let mut collector = Collector::new(CollectorConfig::default());
    collector.cfg.has_device_filter = true;
    // Another line names the devices that there were.
    assert_eq!(said(&collector, &quiet()), all(Nothing::OfTheDevice)[1..]);
    collector.filter_matched = true;
    assert_eq!(said(&collector, &quiet()), all(Nothing::OfTheDevice));
    let mut denied = quiet();
    denied.exposure.sources.push(CoverageSource {
        source_id: "census.traversal".to_string(),
        reason: "access-denied".to_string(),
        ..CoverageSource::example()
    });
    let mut want = all(Nothing::OfTheDevice);
    want.push(("census".to_string(), Nothing::Denied));
    assert_eq!(said(&collector, &denied), want);
}
