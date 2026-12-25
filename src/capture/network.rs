// SPDX-License-Identifier: GPL-3.0-or-later
//! Bytes that the network devices of this guest received and sent, as the
//! kernel counts them. All of them pass the host. Names of interfaces are
//! only compared, never stored.

use std::collections::BTreeMap;

use crate::model::exposure::BaselineSample;
use crate::platform::reader::{EvidenceReader, exists_f_ok, list_preflight_dir, read_evidence};

use super::block_facts::quality;
use super::exposure_context_scan::SOURCE_ID;

/// Count sample beside the resample counts.
pub const SAMPLE_ID: &str = "network-bytes";
pub const RECEIVED: &str = "network-received-bytes";
pub const SENT: &str = "network-sent-bytes";
/// Devices whose bytes are in the sums.
pub const DEVICES: &str = "network-devices";
/// Devices that came, went or could not be read.
pub const NOT_COMPARED: &str = "network-devices-not-compared";
/// Devices in the sums whose counters started again, so that these are too low.
pub const STARTED_AGAIN: &str = "network-devices-started-again";

const INTERFACES: &str = "/sys/class/net";
const MAX_INTERFACES: usize = 4096;

/// The number of a device, and the bytes that it received and sent since it
/// exists; `None` was not read.
type Bytes = Option<(u64, [u64; 2])>;

/// All network devices with a driver at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    pub ts_ns: u64,
    devices: BTreeMap<String, Bytes>,
}

/// `None` when the devices could not be listed.
pub fn read(reader: &EvidenceReader, ts_ns: u64) -> Option<Reading> {
    let names = list_preflight_dir(reader, INTERFACES, MAX_INTERFACES).ok()?;
    let is_there =
        |name: &str, link: &str| exists_f_ok(reader, &format!("{INTERFACES}/{name}/{link}"));
    let number = |name: &str, file: &str| {
        let path = format!("{INTERFACES}/{name}/{file}");
        let text = read_evidence(reader, &path, 64).ok()?;
        std::str::from_utf8(&text).ok()?.trim().parse::<u64>().ok()
    };
    let devices = names
        .into_iter()
        // Bridges, tunnels and the ends of containers have no device.
        .filter(|name| is_there(name, "device"))
        // The device above it has the same bytes, as on Azure.
        .filter(|name| !is_there(name, "master/device"))
        .map(|name| {
            let file = |file| number(&name, file);
            let both = file("statistics/rx_bytes").zip(file("statistics/tx_bytes"));
            let read = file("ifindex").zip(both.map(|(received, sent)| [received, sent]));
            (name, read)
        })
        .collect();
    Some(Reading { ts_ns, devices })
}

/// What the devices moved between two readings.
pub fn sample(open: &Reading, close: &Reading) -> BaselineSample {
    let (mut sums, mut devices, mut again) = ([0u64; 2], 0, 0);
    for (name, now) in &close.devices {
        let before = open.devices.get(name).copied().flatten();
        let same = before.zip(*now).filter(|(before, now)| before.0 == now.0);
        if let Some(((_, before), (_, now))) = same {
            // A driver sets them back to 0, for example with new buffers: what
            // they count since then did pass.
            let moved = [0, 1].map(|i| now[i].checked_sub(before[i]));
            sums = [0, 1].map(|i| sums[i].saturating_add(moved[i].unwrap_or(now[i])));
            devices += 1;
            again += u64::from(moved.contains(&None));
        }
    }
    let gone = open
        .devices
        .keys()
        .filter(|name| !close.devices.contains_key(*name));
    let all = close.devices.len() as u64 + gone.count() as u64;
    BaselineSample {
        sample_id: SAMPLE_ID.to_string(),
        source_id: SOURCE_ID.to_string(),
        start_ns: open.ts_ns,
        end_ns: close.ts_ns.max(open.ts_ns),
        counts: [
            (RECEIVED, sums[0]),
            (SENT, sums[1]),
            (DEVICES, devices),
            (NOT_COMPARED, all - devices),
            (STARTED_AGAIN, again),
        ]
        .map(|(name, n)| (name.to_string(), n))
        .to_vec(),
        units: "count".to_string(),
        visited: all,
        returned: devices,
        bounded: false,
        quality: quality(all == devices && again == 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{reader::open_evidence_reader, test_support::TestDir};
    use std::fs;

    fn guest() -> TestDir {
        let dir = TestDir::create("memveil-network").expect("a directory");
        fs::write(
            dir.path().join("meta.txt"),
            "arch=x86_64\nrelease=7.0.0\neuid=0\n",
        )
        .expect("meta");
        dir
    }

    fn device(dir: &TestDir, name: &str, links: &[&str], bytes: [&str; 2]) {
        let at = dir.path().join("sys/class/net").join(name);
        for link in links.iter().chain([&"statistics"]) {
            fs::create_dir_all(at.join(link)).expect("a directory");
        }
        fs::write(at.join("ifindex"), "2\n").expect("a number");
        for (counter, text) in ["rx_bytes", "tx_bytes"].iter().zip(bytes) {
            fs::write(at.join("statistics").join(counter), text).expect("a counter");
        }
    }

    fn at(dir: &TestDir, ts_ns: u64) -> Option<Reading> {
        read(
            &open_evidence_reader(dir.as_str()).expect("a reader"),
            ts_ns,
        )
    }

    /// Received, sent, devices, not compared, started again.
    fn counts(open: &Reading, close: &Reading) -> [u64; 5] {
        let sample = sample(open, close);
        let counts: Vec<u64> = sample.counts.iter().map(|(_, n)| *n).collect();
        assert_eq!(sample.visited - sample.returned, counts[3]);
        let whole = sample.quality[0].status == "complete_for_scope";
        assert_eq!(whole, counts[3..] == [0, 0]);
        counts.try_into().expect("five")
    }

    #[test]
    fn only_devices_with_a_driver_are_counted_and_once() {
        let dir = guest();
        assert_eq!(at(&dir, 1), None, "no list");
        device(&dir, "eth0", &["device"], ["1000\n", "50\n"]);
        device(&dir, "eth1", &["device"], ["7\n", "0\n"]);
        // Its bytes are in those of the device above it.
        device(
            &dir,
            "enP1s1",
            &["device", "master/device"],
            ["900\n", "40\n"],
        );
        // A member of a bond, which has no device itself.
        device(&dir, "eth2", &["device", "master"], ["5\n", "5\n"]);
        for name in ["lo", "docker0", "veth1"] {
            device(&dir, name, &[], ["1\n", "1\n"]);
        }
        let open = at(&dir, 1).expect("a list");
        assert_eq!(counts(&open, &open), [0, 0, 3, 0, 0]);
        device(&dir, "eth0", &["device"], ["1500\n", "60\n"]);
        device(&dir, "eth2", &["device"], ["6\n", "8\n"]);
        device(&dir, "lo", &[], ["100\n", "100\n"]);
        let close = at(&dir, 9).expect("a list");
        assert_eq!(counts(&open, &close), [501, 13, 3, 0, 0]);
        let sample = sample(&open, &close);
        assert_eq!((sample.start_ns, sample.end_ns), (1, 9));
        assert!(!format!("{sample:?}").contains("eth"), "no name is stored");
    }

    #[test]
    fn a_device_that_cannot_be_compared_is_said() {
        let dir = guest();
        device(&dir, "stays", &["device"], ["10", "10"]);
        device(&dir, "again", &["device"], ["10", "10"]);
        device(&dir, "goes", &["device"], ["10", "10"]);
        device(&dir, "other", &["device"], ["10", "10"]);
        device(&dir, "broken", &["device"], ["10", "-1"]);
        let open = at(&dir, 1).expect("a list");
        fs::remove_dir_all(dir.path().join("sys/class/net/goes")).expect("removed");
        device(&dir, "stays", &["device"], ["30", "11"]);
        // Received less than before: its counter was set back.
        device(&dir, "again", &["device"], ["9", "20"]);
        device(&dir, "comes", &["device"], ["99", "99"]);
        // Another one with the old name.
        device(&dir, "other", &["device"], ["99", "99"]);
        fs::write(dir.path().join("sys/class/net/other/ifindex"), "3\n").expect("a number");
        let close = at(&dir, 2).expect("a list");
        assert_eq!(counts(&open, &close), [29, 11, 2, 4, 1]);
    }
}
