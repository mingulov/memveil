// SPDX-License-Identifier: GPL-3.0-or-later
//! What identifies the running kernel: its config, type data, image and
//! build id, read under a root (`/` live, a fixture tree in tests).

use super::gzip::gunzip_member;
use super::hash::{bytes_to_hex, sha256_hex};
use super::reader::{
    EVIDENCE_DENIED, EVIDENCE_OK, EvidenceReader, bytes_to_text, file_state, read_evidence,
    read_host_file,
};

/// Kernel-config read cap: 8 MiB.
pub const MAX_CONFIG_BYTES: usize = 8_388_608;
/// Boot-image read cap: 256 MiB.
pub const MAX_IMAGE_BYTES: usize = 268_435_456;
/// Kernel-notes read cap: 1 MiB.
pub const MAX_NOTES_BYTES: usize = 1_048_576;

/// One live identity read: value hex, or uncheckable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LiveValue {
    /// `value` or `uncheckable`.
    pub state: String,
    /// The hex value; empty unless `value`.
    pub value: String,
    /// Uncheckable detail; empty when valued.
    pub detail: String,
}

/// Live kernel-config read plus the source that served it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigLive {
    /// The hashed value.
    pub value: LiveValue,
    /// `gz`, `file`, or "" when no source read.
    pub src: String,
}

impl ConfigLive {
    fn new() -> Self {
        Self {
            value: LiveValue::default(),
            src: String::new(),
        }
    }
}

/// Live values for every grammar key (rings set by record).
/// One kernel config text read: text, denied, none, unreadable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigText {
    /// `text`, `denied`, `none`, or `unreadable`.
    pub state: String,
    /// `gz` or `file`.
    pub src: String,
    /// The decoded text; empty unless `text`.
    pub text: String,
}

impl ConfigText {
    fn new() -> Self {
        Self {
            state: "none".to_string(),
            src: String::new(),
            text: String::new(),
        }
    }
}

fn join(root: &str, path: &str) -> String {
    if root == "/" || root.is_empty() {
        return path.to_string();
    }
    format!("{root}{path}")
}

fn uncheckable(detail: String) -> LiveValue {
    LiveValue {
        state: "uncheckable".to_string(),
        value: String::new(),
        detail,
    }
}

fn valued(hex: String) -> LiveValue {
    LiveValue {
        state: "value".to_string(),
        value: hex,
        detail: String::new(),
    }
}

/// First available config source, hashed (bytes, gunzipped).
///
/// /boot/config-<release> stands in only when /proc/config.gz
/// cannot be read. A damaged one refuses: it is the running
/// kernel's own statement, and a file on disk is weaker.
pub fn read_live_config(root: &str, release: &str) -> ConfigLive {
    let mut out = ConfigLive::new();
    let gz_path = join(root, "/proc/config.gz");
    if let Ok(gz) = read_host_file(&gz_path, "config", MAX_CONFIG_BYTES) {
        out.src = "gz".to_string();
        if gz.len() >= 2 && gz[0] == 0x1F && gz[1] == 0x8B {
            let inflated = gunzip_member(&gz);
            if !inflated.ok {
                out.value = uncheckable(inflated.message);
                return out;
            }
            out.value = valued(sha256_hex(&inflated.data));
            return out;
        }
        out.value = valued(sha256_hex(&gz));
        return out;
    }
    let file_path = join(root, &format!("/boot/config-{release}"));
    if let Ok(raw) = read_host_file(&file_path, "config", MAX_CONFIG_BYTES) {
        out.src = "file".to_string();
        out.value = valued(sha256_hex(&raw));
        return out;
    }
    out.src = String::new();
    out.value = uncheckable("no config source".to_string());
    out
}

/// First available config source, decoded to text.
///
/// Mirrors read_live_config source order (/proc/config.gz
/// then /boot/config-<release>) but stays denied-aware:
/// denied evidence is never read through, and a denied
/// source with no readable fallback reports denied.
pub fn read_live_config_text(reader: &EvidenceReader, release: &str) -> ConfigText {
    let mut out = ConfigText::new();
    let gz_path = "/proc/config.gz".to_string();
    let boot_path = format!("/boot/config-{release}");
    let gz_st = file_state(reader, &gz_path);
    let boot_st = file_state(reader, &boot_path);
    if gz_st == EVIDENCE_OK
        && let Ok(gz) = read_evidence(reader, &gz_path, MAX_CONFIG_BYTES)
    {
        out.src = "gz".to_string();
        let is_gz = gz.len() >= 2 && gz[0] == 0x1F && gz[1] == 0x8B;
        if is_gz {
            let inflated = gunzip_member(&gz);
            if !inflated.ok {
                out.state = "unreadable".to_string();
                return out;
            }
            out.text = bytes_to_text(&inflated.data);
            out.state = "text".to_string();
            return out;
        }
        out.text = bytes_to_text(&gz);
        out.state = "text".to_string();
        return out;
    }
    if boot_st == EVIDENCE_OK {
        match read_evidence(reader, &boot_path, MAX_CONFIG_BYTES) {
            Ok(raw) => {
                out.src = "file".to_string();
                out.text = bytes_to_text(&raw);
                out.state = "text".to_string();
                return out;
            }
            Err(_) => {
                out.src = "file".to_string();
                out.state = "unreadable".to_string();
                return out;
            }
        }
    }
    if gz_st == EVIDENCE_DENIED || boot_st == EVIDENCE_DENIED {
        out.state = "denied".to_string();
        if gz_st == EVIDENCE_DENIED {
            out.src = "gz".to_string();
        } else {
            out.src = "file".to_string();
        }
        return out;
    }
    out.state = "none".to_string();
    out
}

/// Hash one raw identity file (btf, format, image).
pub fn read_live_bytes(root: &str, path: &str, what: &str, cap: usize) -> LiveValue {
    match read_host_file(&join(root, path), what, cap) {
        Ok(raw) => valued(sha256_hex(&raw)),
        Err(_) => uncheckable(format!("{what} unreadable")),
    }
}

fn notes_u32(data: &[u8], at: i64) -> i64 {
    let at = at as usize;
    i64::from(data[at])
        | (i64::from(data[at + 1]) << 8)
        | (i64::from(data[at + 2]) << 16)
        | (i64::from(data[at + 3]) << 24)
}

/// First NT_GNU_BUILD_ID (type 3, name GNU) as 40 hex.
///
/// Malformed notes, a GNU note with a non-20-byte
/// descriptor, or no GNU note all report uncheckable.
pub fn parse_notes_bid(data: &[u8]) -> LiveValue {
    let total = data.len() as i64;
    let mut pos: i64 = 0;
    while pos + 12 <= total {
        let namesz = notes_u32(data, pos);
        let descsz = notes_u32(data, pos + 4);
        let ntype = notes_u32(data, pos + 8);
        pos += 12;
        if namesz < 0 || descsz < 0 {
            return uncheckable("notes unparseable".to_string());
        }
        let name_end = pos + ((namesz + 3) / 4) * 4;
        if name_end > total {
            return uncheckable("notes unparseable".to_string());
        }
        let is_gnu = ntype == 3
            && namesz == 4
            && data[pos as usize] == 0x47
            && data[(pos + 1) as usize] == 0x4E
            && data[(pos + 2) as usize] == 0x55
            && data[(pos + 3) as usize] == 0;
        pos = name_end;
        let desc_end = pos + ((descsz + 3) / 4) * 4;
        if desc_end > total {
            return uncheckable("notes unparseable".to_string());
        }
        if is_gnu {
            if descsz != 20 {
                return uncheckable("build-id malformed".to_string());
            }
            let mut desc: Vec<u8> = Vec::new();
            for i in 0..20 {
                desc.push(data[(pos + i) as usize]);
            }
            return valued(bytes_to_hex(&desc));
        }
        pos = desc_end;
    }
    uncheckable("no build-id note".to_string())
}

/// Running kernel GNU build-id from /sys/kernel/notes.
pub fn read_live_bid(root: &str) -> LiveValue {
    match read_host_file(&join(root, "/sys/kernel/notes"), "notes", MAX_NOTES_BYTES) {
        Ok(raw) => parse_notes_bid(&raw),
        Err(_) => uncheckable("notes unreadable".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::btf::MAX_KERNEL_BTF_BYTES;
    use crate::platform::reader::open_evidence_reader;
    use crate::platform::test_support::{gate_fixture, repo_root};

    const REL: &str = "7.0.0-test";
    const CONFIG: &str = "a5af36b05630b51bb596bc68f955ab97bb8802e857cd2fc1de05c0628e398fbb";
    const BTF: &str = "785b0751fc2c53dc14a4ce3d800e69ef9ce1009eb327ccf458afe09c242c26c9";
    const IMAGE: &str = "11a663ae36f0cdbecf94b8b7319503bbd0fffc2c3ba02c01cf81600d423dd251";
    const BID: &str = "0102030405060708090a0b0c0d0e0f1011121314";

    fn identity_root(name: &str) -> String {
        repo_root()
            .join("tests/fixtures/kernel-identity")
            .join(name)
            .to_str()
            .expect("fixture path must be UTF-8")
            .to_string()
    }

    #[test]
    fn each_identity_is_read() {
        let root = identity_root("ok");
        let config = read_live_config(&root, REL);
        assert_eq!(
            (config.src.as_str(), config.value.state.as_str()),
            ("gz", "value")
        );
        assert_eq!(config.value.value, CONFIG);
        let hash = |path: &str| read_live_bytes(&root, path, "file", MAX_KERNEL_BTF_BYTES).value;
        assert_eq!(hash("/sys/kernel/btf/vmlinux"), BTF);
        assert_eq!(hash(&format!("/boot/vmlinuz-{REL}")), IMAGE);
        assert_eq!(read_live_bid(&root).value, BID);
    }

    #[test]
    fn live_nogz_root() {
        let root = identity_root("nogz");
        let cfg = read_live_config(&root, REL);
        assert_eq!(cfg.src, "file");
        assert_eq!(cfg.value.state, "value");
        assert_eq!(cfg.value.value, CONFIG);
    }

    #[test]
    fn damaged_gz_does_not_fall_back_to_boot() {
        let root = std::env::temp_dir().join(format!("memveil-config-{}", std::process::id()));
        std::fs::create_dir_all(root.join("proc")).unwrap();
        std::fs::create_dir_all(root.join("boot")).unwrap();
        std::fs::write(root.join(format!("boot/config-{REL}")), "CONFIG_X=y\n").unwrap();
        std::fs::write(root.join("proc/config.gz"), [0x1F, 0x8B, 8, 0]).unwrap();
        std::fs::write(
            root.join("meta.txt"),
            format!("arch=x86_64\nrelease={REL}\neuid=0\n"),
        )
        .unwrap();
        let path = root.to_str().unwrap();
        let cfg = read_live_config(path, REL);
        assert_eq!(
            (cfg.src.as_str(), cfg.value.state.as_str()),
            ("gz", "uncheckable")
        );
        let reader = open_evidence_reader(path).unwrap();
        let text = read_live_config_text(&reader, REL);
        assert_eq!(
            (text.src.as_str(), text.state.as_str()),
            ("gz", "unreadable")
        );
        // Not readable as a file at all: the boot file stands in.
        std::fs::remove_file(root.join("proc/config.gz")).unwrap();
        std::fs::create_dir(root.join("proc/config.gz")).unwrap();
        assert_eq!(read_live_config(path, REL).src, "file");
        assert_eq!(read_live_config_text(&reader, REL).src, "file");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn live_none_root() {
        let root = identity_root("none");
        let cfg = read_live_config(&root, REL);
        assert_eq!(cfg.src, "");
        assert_eq!(cfg.value.state, "uncheckable");
        let btf = read_live_bytes(&root, "/sys/kernel/btf/vmlinux", "btf", 67_108_864);
        assert_eq!(btf.state, "uncheckable");
        assert_eq!(read_live_bid(&root).state, "uncheckable");
    }

    fn append_u32(blob: &mut Vec<u8>, v: u32) {
        blob.extend_from_slice(&v.to_le_bytes());
    }

    #[test]
    fn notes_vectors() {
        let mut blob = Vec::new();
        append_u32(&mut blob, 4);
        append_u32(&mut blob, 20);
        append_u32(&mut blob, 3);
        blob.extend_from_slice(b"GNU\0");
        for i in 1..21u8 {
            blob.push(i);
        }
        let v = parse_notes_bid(&blob);
        assert_eq!(v.state, "value");
        assert_eq!(v.value, BID);
        let cut = &blob[..blob.len() - 5];
        assert_eq!(parse_notes_bid(cut).state, "uncheckable");
        let e = parse_notes_bid(&[]);
        assert_eq!(e.state, "uncheckable");
        assert_eq!(e.detail, "no build-id note");
    }

    #[test]
    fn notes_decoy_and_malformed() {
        // A type-3 Xen note must not satisfy the GNU check.
        let mut blob = Vec::new();
        append_u32(&mut blob, 4);
        append_u32(&mut blob, 8);
        append_u32(&mut blob, 3);
        blob.extend_from_slice(b"Xen\0");
        blob.extend_from_slice(&[1u8; 8]);
        let v = parse_notes_bid(&blob);
        assert_eq!(v.state, "uncheckable");
        assert_eq!(v.detail, "no build-id note");
        // A GNU note with a short descriptor is malformed.
        let mut bad = Vec::new();
        append_u32(&mut bad, 4);
        append_u32(&mut bad, 8);
        append_u32(&mut bad, 3);
        bad.extend_from_slice(b"GNU\0");
        bad.extend_from_slice(&[2u8; 8]);
        let w = parse_notes_bid(&bad);
        assert_eq!(w.state, "uncheckable");
        assert_eq!(w.detail, "build-id malformed");
    }

    #[test]
    fn config_text_gate_base() {
        let reader = open_evidence_reader(&gate_fixture("base")).expect("fixture opens");
        let release = reader.release.clone();
        let cfg = read_live_config_text(&reader, &release);
        assert_eq!(cfg.state, "text");
        assert_eq!(cfg.src, "gz");
        assert!(cfg.text.contains("CONFIG_"));
    }

    #[test]
    fn config_text_denied_stays_denied() {
        let reader = open_evidence_reader(&gate_fixture("denied-all")).expect("fixture opens");
        let release = reader.release.clone();
        let cfg = read_live_config_text(&reader, &release);
        assert_eq!(cfg.state, "denied");
    }
}
