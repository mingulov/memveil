// SPDX-License-Identifier: GPL-3.0-or-later
//! The block stack reading as facts and one count sample of the
//! `egress-controls` source. Mount paths are never carried.

use crate::analysis::exposure_context::{NATIVE_OBSERVED, SOURCE_ID};
use crate::model::exposure::{
    BLOCK_SCANNER, BaselineSample, ChannelQuality, ExposureFact, Quality, WINDOW_CLOCK_DOMAIN,
};
use crate::platform::block_stack::{BlockStack, Consumer, Protection};

/// Count sample beside the resample counts.
pub const SAMPLE_ID: &str = "block-stack-count";

/// One reading and when it was taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockReading {
    pub ts_ns: u64,
    pub stack: BlockStack,
}

fn quality(complete: bool) -> Quality {
    let (status, loss) = if complete {
        ("complete_for_scope", Some(0))
    } else {
        ("partial", None)
    };
    std::array::from_fn(|_| ChannelQuality {
        status: status.to_string(),
        loss,
    })
}

/// `block-<role>-<state>-<fstype>-<device>`; only the device may hold `-`.
fn kind(consumer: &Consumer) -> String {
    let state = match &consumer.protection {
        Protection::Crypt => "crypt".to_string(),
        Protection::Unknown(why) => format!("unknown_{why}"),
        Protection::Plain | Protection::Skipped => "plain".to_string(),
    };
    format!(
        "block-{}-{state}-{}-{}",
        consumer.role, consumer.fstype, consumer.device
    )
}

impl BlockReading {
    pub fn facts(&self) -> Vec<ExposureFact> {
        let fact = |(n, consumer): (usize, &Consumer)| ExposureFact {
            evidence_id: format!("block-stack-{n}"),
            source_id: SOURCE_ID.to_string(),
            epoch: 0,
            operation_id: "block-stack-open".to_string(),
            kind: kind(consumer),
            direction: "none".to_string(),
            generation: 0,
            offset: 0,
            length_bytes: 0,
            native_result: Some(NATIVE_OBSERVED),
            caller_class: BLOCK_SCANNER.to_string(),
            peer_class: "none-observed".to_string(),
            clock_domain: WINDOW_CLOCK_DOMAIN.to_string(),
            observed_start: self.ts_ns,
            observed_end: self.ts_ns,
            observed_uncertainty: 0,
            semantics: "state".to_string(),
            quality: quality(true),
            ..ExposureFact::default()
        };
        self.stack.consumers.iter().enumerate().map(fact).collect()
    }

    pub fn sample(&self) -> BaselineSample {
        let stack = &self.stack;
        let listed = stack.consumers.len() as u64;
        let counts = [
            ("block-plain", stack.count(|p| *p == Protection::Plain)),
            ("block-crypt", stack.count(|p| *p == Protection::Crypt)),
            (
                "block-unknown",
                stack.count(|p| matches!(p, Protection::Unknown(_))),
            ),
            ("block-file-backed", stack.file_backed),
            ("block-not-listed", stack.not_listed),
            ("block-tables-unread", stack.tables_unread),
        ];
        BaselineSample {
            sample_id: SAMPLE_ID.to_string(),
            source_id: SOURCE_ID.to_string(),
            start_time: self.ts_ns,
            end_time: self.ts_ns,
            scope: "guest-view".to_string(),
            counts: counts.map(|(k, n)| (k.to_string(), n)).to_vec(),
            units: "count".to_string(),
            visited: listed + stack.not_listed,
            returned: listed,
            bounded: stack.not_listed > 0,
            atomicity: "interval".to_string(),
            quality: quality(stack.tables_unread == 0 && stack.not_listed == 0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(consumers: Vec<Consumer>) -> BlockReading {
        BlockReading {
            ts_ns: 7,
            stack: BlockStack {
                consumers,
                ..BlockStack::default()
            },
        }
    }

    #[test]
    fn facts_and_counts_agree_and_validate() {
        let one = |device: &str, protection| Consumer {
            role: "data",
            fstype: "fuse.ntfs".to_string(),
            device: device.to_string(),
            protection,
        };
        let mut got = reading(vec![
            one("dm-3", Protection::Crypt),
            one("sda1", Protection::Plain),
            one(
                "none",
                Protection::Unknown("backing_unresolved".to_string()),
            ),
        ]);
        let facts = got.facts();
        for fact in &facts {
            fact.validate().expect("valid fact");
        }
        let kinds: Vec<&str> = facts.iter().map(|f| f.kind.as_str()).collect();
        assert_eq!(
            kinds,
            [
                "block-data-crypt-fuse.ntfs-dm-3",
                "block-data-plain-fuse.ntfs-sda1",
                "block-data-unknown_backing_unresolved-fuse.ntfs-none",
            ]
        );
        let sample = got.sample();
        sample.validate().expect("valid sample");
        assert_eq!(sample.returned, 3);
        assert_eq!(sample.quality[0].status, "complete_for_scope");
        assert!(sample.counts[..3].iter().all(|(_, n)| *n == 1));
        got.stack.tables_unread = 1;
        assert_eq!(got.sample().quality[0].status, "partial");
    }
}
