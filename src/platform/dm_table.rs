// SPDX-License-Identifier: GPL-3.0-or-later
//! What the live table of a device-mapper device does with its data.
//!
//! The status query with the measurement flag names the cipher and
//! never the key. The table query can carry the key and is never sent.

use super::reader::{EvidenceReader, bytes_to_text, read_evidence};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::sync::atomic::{Ordering, compiler_fence};

/// What one device-mapper device does with the blocks it passes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    /// Every target is dm-crypt with a real cipher.
    Encrypts,
    /// dm-crypt that writes plain text, at least in part.
    NullCipher,
    /// At least one target is not dm-crypt.
    PassesThrough,
    /// The table or a cipher could not be read.
    Unread,
}

/// Where the live tables come from.
pub trait TableSource {
    /// The layer behind a `major:minor` device number.
    fn layer(&self, device_number: &str) -> Layer;
}

/// The `cipher_string` field; its value may hold commas in parentheses.
fn cipher(status: &str) -> Option<&str> {
    const FIELD: &str = "cipher_string=";
    let at = match status.strip_prefix(FIELD) {
        Some(value) => value,
        None => status.split_once(",cipher_string=")?.1,
    };
    let mut depth = 0i32;
    let end = at.find(|c| {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        c == ';' || (c == ',' && depth == 0)
    });
    Some(&at[..end.unwrap_or(at.len())]).filter(|name| !name.is_empty())
}

/// Judge a whole table: target type and status text of each target.
pub fn classify(targets: &[(String, String)]) -> Layer {
    if targets.iter().any(|(target, _)| target != "crypt") {
        return Layer::PassesThrough;
    }
    let ciphers: Vec<_> = targets.iter().map(|(_, status)| cipher(status)).collect();
    if ciphers.iter().flatten().any(|c| c.contains("cipher_null")) {
        Layer::NullCipher
    } else if ciphers.is_empty() || ciphers.contains(&None) {
        Layer::Unread
    } else {
        Layer::Encrypts
    }
}

const HEADER: usize = 312;
const TARGET: usize = 40;
/// `_IOWR(0xfd, 12, struct dm_ioctl)`, the status query.
const DM_TABLE_STATUS: u32 = 3 << 30 | (HEADER as u32) << 16 | 0xfd << 8 | 12;
const DM_BUFFER_FULL_FLAG: u32 = 1 << 8;
/// Names the cipher and leaves out the key; older kernels ignore it.
const DM_IMA_MEASUREMENT_FLAG: u32 = 1 << 19;
/// First size and the size of the only retry.
const REPLY_SIZES: [usize; 2] = [16 << 10, 1 << 20];

/// A reply buffer that never outlives its use with its contents.
struct Reply(Vec<u8>);

impl Reply {
    fn clear(&mut self) {
        for byte in &mut self.0 {
            // SAFETY: `byte` is a valid, aligned, exclusive reference.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl Drop for Reply {
    fn drop(&mut self) {
        self.clear();
    }
}

/// The kernel's 64-bit form of a `major:minor` number.
fn encoded(device_number: &str) -> Option<u64> {
    let (major, minor) = device_number.split_once(':')?;
    let (major, minor): (u64, u64) = (major.parse().ok()?, minor.parse().ok()?);
    if major >= 1 << 12 || minor >= 1 << 20 {
        return None;
    }
    Some((minor & 0xff) | major << 8 | (minor & !0xff) << 12)
}

/// A request by device number; name and uuid stay empty.
fn request(device: u64, size: usize) -> Option<Reply> {
    let mut raw = vec![0; size];
    let mut put = |at: usize, value: u32| raw[at..at + 4].copy_from_slice(&value.to_ne_bytes());
    put(0, 4);
    put(12, u32::try_from(size).ok()?);
    put(16, HEADER as u32);
    put(28, DM_IMA_MEASUREMENT_FLAG);
    raw[40..48].copy_from_slice(&device.to_ne_bytes());
    Some(Reply(raw))
}

fn word(raw: &[u8], at: usize) -> Option<u32> {
    let bytes = raw.get(at..at.checked_add(4)?)?;
    Some(u32::from_ne_bytes(bytes.try_into().ok()?))
}

/// Text up to its NUL, or none when it is cut or not plain.
fn text(raw: &[u8]) -> Option<&str> {
    let end = raw.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&raw[..end]).ok()
}

/// Type and cipher of each target; nothing else leaves the reply.
fn targets(raw: &[u8]) -> Option<Vec<(String, String)>> {
    let start = word(raw, 16)? as usize;
    let count = word(raw, 20)?;
    let end = (word(raw, 12)? as usize).min(raw.len());
    let raw = &raw[..end];
    let mut at = start;
    let mut out = Vec::new();
    for _ in 0..count {
        let spec = raw.get(at..at.checked_add(TARGET)?)?;
        let status = text(raw.get(at + TARGET..)?)?;
        let status = cipher(status).map_or_else(String::new, |c| format!("cipher_string={c}"));
        out.push((text(&spec[24..])?.to_string(), status));
        let next = start.checked_add(word(spec, 20)? as usize)?;
        // Always forward, so a bad reply cannot loop.
        if next <= at && out.len() < count as usize {
            return None;
        }
        at = next;
    }
    Some(out)
}

/// The tables of the running kernel. Needs root.
struct Kernel;

impl Kernel {
    fn ask(device_number: &str) -> Option<Layer> {
        let device = encoded(device_number)?;
        let control = File::open("/dev/mapper/control").ok()?;
        for size in REPLY_SIZES {
            let mut reply = request(device, size)?;
            // SAFETY: the buffer is as long as its header says, and the
            // kernel writes no further.
            let done = unsafe {
                libc::ioctl(
                    control.as_raw_fd(),
                    DM_TABLE_STATUS as _,
                    reply.0.as_mut_ptr(),
                )
            };
            if done != 0 {
                return None;
            }
            if word(&reply.0, 28)? & DM_BUFFER_FULL_FLAG == 0 {
                return Some(classify(&targets(&reply.0)?));
            }
        }
        None
    }
}

impl TableSource for Kernel {
    fn layer(&self, device_number: &str) -> Layer {
        Self::ask(device_number).unwrap_or(Layer::Unread)
    }
}

/// The tables of a recorded evidence tree: one line per target in
/// `/dm-tables`, as `major:minor type status`.
struct Recorded<'a>(&'a EvidenceReader);

impl TableSource for Recorded<'_> {
    fn layer(&self, device_number: &str) -> Layer {
        let Ok(raw) = read_evidence(self.0, "/dm-tables", 1 << 16) else {
            return Layer::Unread;
        };
        let rows = bytes_to_text(&raw);
        let of = |line: &str| {
            let mut slots = line.splitn(3, ' ');
            (slots.next()? == device_number).then_some(())?;
            let target = slots.next()?.to_string();
            Some((target, slots.next().unwrap_or_default().to_string()))
        };
        classify(&rows.lines().filter_map(of).collect::<Vec<_>>())
    }
}

/// The tables that belong to this evidence: live or recorded.
pub fn tables(reader: &EvidenceReader) -> Box<dyn TableSource + '_> {
    if reader.root.is_empty() {
        Box::new(Kernel)
    } else {
        Box::new(Recorded(reader))
    }
}

/// A made-up source; what it does not name is unread.
#[cfg(test)]
impl TableSource for std::collections::BTreeMap<String, Layer> {
    fn layer(&self, device_number: &str) -> Layer {
        self.get(device_number).copied().unwrap_or(Layer::Unread)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AES: &str = "target_name=crypt,target_version=1.29.0,allow_discards=n,same_cpu_crypt=n,high_priority=n,submit_from_crypt_cpus=n,no_read_workqueue=n,no_write_workqueue=n,iv_large_sectors=n,sector_size=4096,cipher_string=aes-xts-plain64,key_size=64,key_parts=1,key_extra_size=0,key_mac_size=0;";
    const LINEAR: &str = "target_name=linear,target_version=1.5.0,device_name=252:1,start=0;";

    fn table(rows: &[(&str, &str)]) -> Vec<(String, String)> {
        let own = |(target, status): &(&str, &str)| (target.to_string(), status.to_string());
        rows.iter().map(own).collect()
    }

    fn crypt(cipher: &str) -> String {
        AES.replace("aes-xts-plain64", cipher)
    }

    #[test]
    fn aes_encrypts() {
        assert_eq!(classify(&table(&[("crypt", AES)])), Layer::Encrypts);
        let sealed = "target_name=crypt,target_version=1.29.0,integrity_tag_size=32,cipher_auth=aead,sector_size=4096,cipher_string=capi:authenc(hmac(sha256),xts(aes))-plain64,key_size=96,key_parts=1,key_extra_size=0,key_mac_size=32;";
        assert_eq!(classify(&table(&[("crypt", sealed)])), Layer::Encrypts);
        assert_eq!(
            cipher(sealed),
            Some("capi:authenc(hmac(sha256),xts(aes))-plain64")
        );
    }

    #[test]
    fn null_cipher_does_not_encrypt() {
        for name in [
            "cipher_null-ecb",
            "capi:ecb(cipher_null)",
            "capi:authenc(hmac(sha256),ecb(cipher_null))-plain64",
        ] {
            let null = crypt(name);
            assert_eq!(classify(&table(&[("crypt", &null)])), Layer::NullCipher);
            // One such target is enough, beside a real or an unread one.
            for other in [AES, ""] {
                let both = table(&[("crypt", other), ("crypt", &null)]);
                assert_eq!(classify(&both), Layer::NullCipher, "{name}");
            }
        }
    }

    #[test]
    fn linear_target_under_a_crypt_uuid_does_not_encrypt() {
        let alone = table(&[("linear", LINEAR)]);
        assert_eq!(classify(&alone), Layer::PassesThrough);
        let both = table(&[("crypt", AES), ("linear", LINEAR)]);
        assert_eq!(classify(&both), Layer::PassesThrough);
    }

    #[test]
    fn an_empty_status_is_unread() {
        assert_eq!(classify(&[]), Layer::Unread);
        for status in ["", "target_name=crypt,key_size=64;", &crypt("")] {
            assert_eq!(classify(&table(&[("crypt", status)])), Layer::Unread);
            let both = table(&[("crypt", AES), ("crypt", status)]);
            assert_eq!(classify(&both), Layer::Unread, "{status}");
        }
    }

    #[test]
    fn the_request_never_asks_for_the_table_form() {
        assert_eq!(DM_TABLE_STATUS, 0xc138_fd0c);
        let device = encoded("252:259").expect("device number");
        assert_eq!(device, 252 << 8 | 3 | 0x100 << 12);
        let raw = &request(device, 16 << 10).expect("request").0;
        let mut want = vec![0u8; 16 << 10];
        for (at, value) in [(0, 4u32), (12, 16 << 10), (16, 312), (28, 1 << 19)] {
            want[at..at + 4].copy_from_slice(&value.to_ne_bytes());
        }
        want[40..48].copy_from_slice(&device.to_ne_bytes());
        assert_eq!(raw, &want);
        // Bit 4 would ask for the table, which can carry the key.
        assert_eq!(word(raw, 28).expect("flags") & (1 << 4), 0);
        for bad in ["", "252", "a:0", "252:-1", "4096:0", "252:1048576"] {
            assert_eq!(encoded(bad), None, "{bad}");
        }
    }

    /// A reply as the kernel lays it out.
    fn reply(rows: &[(&str, &str)]) -> Vec<u8> {
        let mut raw = request(0, 4096).expect("request").0.clone();
        raw[20..24].copy_from_slice(&(rows.len() as u32).to_ne_bytes());
        raw[48..55].copy_from_slice(b"mapping");
        let mut at = HEADER;
        for (target, status) in rows {
            raw[at + 24..at + 24 + target.len()].copy_from_slice(target.as_bytes());
            let from = at + TARGET;
            raw[from..from + status.len()].copy_from_slice(status.as_bytes());
            let next = (from + status.len() + 1).next_multiple_of(8);
            raw[at + 20..at + 24].copy_from_slice(&((next - HEADER) as u32).to_ne_bytes());
            at = next;
        }
        raw
    }

    #[test]
    fn a_reply_gives_types_and_ciphers_only() {
        let raw = reply(&[("crypt", AES), ("linear", LINEAR), ("crypt", "")]);
        let want = table(&[
            ("crypt", "cipher_string=aes-xts-plain64"),
            ("linear", ""),
            ("crypt", ""),
        ]);
        assert_eq!(targets(&raw), Some(want));
        assert_eq!(targets(&reply(&[])), Some(Vec::new()));
    }

    #[test]
    fn a_bad_reply_is_no_answer() {
        let good = reply(&[("crypt", AES), ("crypt", AES)]);
        let with = |at: usize, value: u32| {
            let mut raw = good.clone();
            raw[at..at + 4].copy_from_slice(&value.to_ne_bytes());
            targets(&raw)
        };
        // Loops, runs past the end, starts past the end, too many targets.
        assert_eq!(with(HEADER + 20, 0), None);
        assert_eq!(with(HEADER + 20, u32::MAX), None);
        assert_eq!(with(16, 5000), None);
        assert_eq!(with(20, u32::MAX), None);
        assert_eq!(targets(&good[..HEADER + TARGET + 20]), None);
        assert_eq!(targets(&[]), None);
    }

    #[test]
    fn the_reply_can_be_cleared() {
        let mut reply = Reply(b"mapping name".to_vec());
        reply.clear();
        assert!(reply.0.iter().all(|&b| b == 0));
    }
}
