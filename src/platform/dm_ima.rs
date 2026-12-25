// SPDX-License-Identifier: GPL-3.0-or-later
//! How many tables of device-mapper the kernel measured. The lines of its list
//! have names of devices: they are counted here and none is kept.

use super::reader::{EvidenceError, EvidenceReader, LineSink, stream_evidence_lines};
use std::hash::{DefaultHasher, Hash, Hasher};

const LIST: &str = "/sys/kernel/security/ima/ascii_runtime_measurements";
/// A list grows by some hundred bytes for each measured file.
const LIST_CAP: usize = 64 << 20;
/// Name and UUID of a device, each byte escaped, and the numbers after them.
const HEAD_MAX: usize = 1024;

/// What the list says at one time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Measured {
    /// Stands for the first line: another one means that lines were taken away.
    pub first: Option<u64>,
    pub loads: u64,
}

impl LineSink for Measured {
    fn feed(&mut self, line: Vec<u8>) -> String {
        self.first.get_or_insert_with(|| {
            let mut hash = DefaultHasher::new();
            line.hash(&mut hash);
            hash.finish()
        });
        // PCR, digest of the entry, template, digest of the data, event, data in
        // hex. A PCR of one digit has a space before it.
        let mut words = line.trim_ascii_start().split(|b| *b == b' ').skip(2);
        if words.next() != Some(b"ima-buf") {
            return String::new();
        }
        let (event, data) = (words.nth(1), words.next());
        let (Some(event), Some(data)) = (event, data) else {
            return String::new();
        };
        let text = unhex(data);
        let load = event == b"dm_table_load" && text.starts_with(b"dm_version=");
        self.loads += u64::from(load && starts_a_table(&text));
        String::new()
    }
}

/// The begin of the data as text.
fn unhex(data: &[u8]) -> Vec<u8> {
    let digit = |b: u8| (b as char).to_digit(16);
    let pairs = data.as_chunks::<2>().0.iter().take(HEAD_MAX);
    let byte = |[high, low]: &[u8; 2]| Some((digit(*high)? * 16 + digit(*low)?) as u8);
    pairs.map_while(byte).collect()
}

/// A long table has several lines, and only the first one has target 0. It
/// comes after the version and the device; a `;` in a name has a `\\` before it.
fn starts_a_table(text: &[u8]) -> bool {
    let (mut parts, mut at) = (0, 0);
    while parts < 2 {
        match text.get(at) {
            None => return false,
            Some(b'\\') => at += 1,
            Some(b';') => parts += 1,
            Some(_) => {}
        }
        at += 1;
    }
    text.get(at..)
        .is_some_and(|rest| rest.starts_with(b"target_index=0,"))
}

pub fn read(reader: &EvidenceReader) -> Result<Measured, EvidenceError> {
    let mut found = Measured::default();
    stream_evidence_lines(reader, LIST, LIST_CAP, &mut found)?;
    Ok(found)
}

/// Loads between two readings. `None` when there is none: nothing in the list
/// says whether the kernel measures them. Also when lines were taken away.
pub fn between(start: Measured, end: Measured) -> Option<u64> {
    let whole = start.first.is_none() || start.first == end.first;
    let loads = end.loads.checked_sub(start.loads)?;
    (whole && loads > 0).then_some(loads)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::reader::open_evidence_reader;
    use crate::platform::test_support::TestDir;

    fn line(event: &str, text: &str) -> String {
        let hex: String = text.bytes().map(|b| format!("{b:02x}")).collect();
        format!(
            "10 {} ima-buf sha256:{} {event} {hex}\n",
            "a".repeat(40),
            "b".repeat(64)
        )
    }

    fn load(name: &str, target: u32) -> String {
        let device = format!("name={name},uuid=,major=253,minor=0,minor_count=1,num_targets=9");
        let target =
            format!("target_index={target},target_begin=0,target_len=2,target_name=linear");
        line(
            "dm_table_load",
            &format!("dm_version=4.50.0;{device};{target};"),
        )
    }

    fn count(text: &str) -> Measured {
        let mut found = Measured::default();
        for line in text.lines() {
            assert_eq!(found.feed(line.as_bytes().to_vec()), "");
        }
        found
    }

    #[test]
    fn a_table_is_counted_once_however_many_lines_it_has() {
        let file = format!(
            "10 {} ima-ng sha256:00 /usr/bin/dm_table_load\n",
            "a".repeat(40)
        );
        let resume = line("dm_device_resume", "dm_version=4.50.0;name=x,uuid=;");
        let other = line("dm_table_load", "of somebody else");
        let loads = |text: &str| count(text).loads;
        for none in [&file, &other, &resume] {
            assert_eq!(loads(none), 0, "{none}");
        }
        let long = load("one", 0) + &load("one", 5) + &load("one", 10);
        assert_eq!(loads(&(file + &long + &resume + &load("two", 0))), 2);
        // The kernel gives the PCR two places.
        assert_eq!(loads(&load("one", 0).replacen("10 ", " 8 ", 1)), 1);
        // The kernel puts a backslash before these characters of a name.
        for (name, target, want) in [
            (r"a\;target_index\=0\,b", 3, 0),
            (r"a\;b\\", 0, 1),
            (&r"\;".repeat(127), 0, 1),
        ] {
            assert_eq!(loads(&load(name, target)), want, "{name}");
        }
        for cut in [
            "10",
            "10 a ima-buf",
            "10 a ima-buf sha256:0 dm_table_load",
            "10 a ima-buf b dm_table_load 6",
        ] {
            assert_eq!(loads(cut), 0, "{cut}");
        }
    }

    #[test]
    fn only_loads_that_came_after_the_same_lines_give_a_number() {
        let all: Vec<String> = ["a", "b", "c", "d", "e"].map(|name| load(name, 0)).into();
        let of = |from: usize, to: usize| count(&all[from..to].concat());
        assert_eq!(between(of(0, 3), of(0, 5)), Some(2));
        // None seen: the list does not say whether they are measured at all.
        assert_eq!(between(of(0, 3), of(0, 3)), None);
        assert_eq!(between(of(0, 0), of(0, 0)), None);
        // The first line of this guest.
        assert_eq!(between(of(0, 0), of(0, 1)), Some(1));
        // The kernel lets root take lines away from the front.
        assert_eq!(between(of(0, 3), of(1, 2)), None);
        assert_eq!(between(of(0, 1), of(2, 5)), None);
        assert_eq!(between(of(0, 1), of(0, 0)), None);
    }

    #[test]
    fn a_list_that_cannot_be_read_is_not_an_empty_one() {
        let dir = TestDir::create("memveil-dm-ima").expect("mkdtemp");
        let meta = |more: &str| {
            let text = format!("arch=x86_64\nrelease=7.0.0\neuid=0\n{more}");
            std::fs::write(dir.path().join("meta.txt"), text).expect("meta");
            open_evidence_reader(dir.as_str()).expect("opens")
        };
        assert!(read(&meta("")).is_err());
        let list = dir.path().join(&LIST[1..]);
        std::fs::create_dir_all(list.parent().expect("parent")).expect("directory");
        std::fs::write(&list, load("one", 0)).expect("list");
        assert_eq!(read(&meta("")).map(|m| m.loads).ok(), Some(1));
        assert!(read(&meta(&format!("denied={LIST}\n"))).is_err());
        let long = std::fs::File::options()
            .write(true)
            .open(&list)
            .expect("list");
        long.set_len(LIST_CAP as u64 + 1).expect("a long list");
        assert!(read(&meta("")).is_err());
    }
}
