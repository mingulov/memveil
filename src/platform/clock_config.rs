// SPDX-License-Identifier: GPL-3.0-or-later
//! Positive evidence for a running kernel built without time namespaces.
//! No /boot files, overrides, extracted records, or external executables.
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

const CONFIG_GZIP_MAX: usize = 1024 * 1024;
const CONFIG_TEXT_MAX: usize = 4 * 1024 * 1024;

fn built_in_no_timens(raw: &[u8]) -> bool {
    let desired = [
        ("CONFIG_IKCONFIG", "CONFIG_IKCONFIG=y"),
        ("CONFIG_IKCONFIG_PROC", "CONFIG_IKCONFIG_PROC=y"),
        ("CONFIG_PROC_FS", "CONFIG_PROC_FS=y"),
        ("CONFIG_TIME_NS", "# CONFIG_TIME_NS is not set"),
    ];
    let Ok(s) = std::str::from_utf8(raw) else {
        return false;
    };
    if s.as_bytes().contains(&0) {
        return false;
    }
    let mut matched = [false; 4];
    for line in s.lines() {
        let trimmed = line.trim();
        let body = trimmed.strip_prefix("# ").unwrap_or(trimmed);
        let key = body
            .split(|c: char| c == '=' || c.is_ascii_whitespace())
            .next()
            .unwrap_or("");
        for (i, (k, expect)) in desired.iter().enumerate() {
            if key != *k {
                continue;
            }
            if matched[i] || line != *expect {
                return false;
            }
            matched[i] = true;
        }
    }
    matched.iter().all(|v| *v)
}

// Kbuild embeds gzip -n. Deliberately refuse optional header forms, trailing
// input/members, invalid lengths or CRC; unknown is not a disabled option.
fn compressed_proof(gz: &[u8]) -> bool {
    use miniz_oxide::inflate::{
        TINFLStatus,
        core::{
            DecompressorOxide, decompress, inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
        },
    };
    if !(18..=CONFIG_GZIP_MAX).contains(&gz.len()) || gz[..4] != [31, 139, 8, 0] {
        return false;
    }
    let tail = &gz[gz.len() - 8..];
    let crc = u32::from_le_bytes(tail[0..4].try_into().unwrap());
    let size = u32::from_le_bytes(tail[4..8].try_into().unwrap()) as usize;
    if !(1..=CONFIG_TEXT_MAX).contains(&size) {
        return false;
    }
    let payload = &gz[10..gz.len() - 8];
    let mut out = vec![0; size + 1];
    let (status, used, written) = decompress(
        &mut DecompressorOxide::new(),
        payload,
        &mut out,
        0,
        TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
    );
    status == TINFLStatus::Done
        && used == payload.len()
        && written == size
        && crc32fast::hash(&out[..written]) == crc
        && built_in_no_timens(&out[..written])
}

pub(super) fn live_kernel_without_timens() -> Option<()> {
    // Pin the actual procfs root, not just a path or a proc-looking file.
    let root = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/proc")
        .ok()?;
    if root.metadata().ok()?.ino() != 1 {
        return None;
    }
    // SAFETY: fstatfs writes into the supplied statfs for this owned live FD.
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: root remains open throughout this call.
    if unsafe { libc::fstatfs(root.as_raw_fd(), &mut fs) } != 0
        || fs.f_type != libc::PROC_SUPER_MAGIC as _
    {
        return None;
    }
    // The known root-owned procfs entry may not be reached via a symlink,
    // a bind mount, or any other mount crossing. Never inspect a boot file.
    // SAFETY: zero is a valid initialized open_how.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_XDEV | libc::RESOLVE_NO_SYMLINKS;
    // SAFETY: literal terminated name and initialized open_how have valid
    // addresses and lifetime, and the kernel returns a new owned fd.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            c"config.gz".as_ptr(),
            &how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: only this File owns the fresh successful openat2 result.
    let f = unsafe { File::from_raw_fd(fd as i32) };
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut gz = Vec::new();
    f.take((CONFIG_GZIP_MAX + 1) as u64)
        .read_to_end(&mut gz)
        .ok()?;
    compressed_proof(&gz).then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const GOOD:&[u8]=b"CONFIG_IKCONFIG=y\nCONFIG_IKCONFIG_PROC=y\nCONFIG_PROC_FS=y\n# CONFIG_TIME_NS is not set\n";
    fn gz(raw: &[u8]) -> Vec<u8> {
        let mut b = vec![31, 139, 8, 0, 0, 0, 0, 0, 0, 3];
        b.extend(miniz_oxide::deflate::compress_to_vec(raw, 6));
        b.extend(crc32fast::hash(raw).to_le_bytes());
        b.extend((raw.len() as u32).to_le_bytes());
        b
    }
    #[test]
    fn exact_complete_built_in_evidence_only() {
        assert!(compressed_proof(&gz(GOOD)));
        let good = std::str::from_utf8(GOOD).unwrap();
        for bad in [
            good.replace("CONFIG_IKCONFIG=y", "CONFIG_IKCONFIG=m"),
            good.replace("# CONFIG_TIME_NS is not set", "CONFIG_TIME_NS=y"),
            good.replace("CONFIG_PROC_FS=y", ""),
            format!("{good}CONFIG_TIME_NS=y\n"),
            format!("{good}# CONFIG_TIME_NS is not set\n"),
            good.replace("CONFIG_IKCONFIG_PROC=y", " CONFIG_IKCONFIG_PROC=y"),
            good.replace("CONFIG_TIME_NS", "CONFIG_TIME_NS_EXTRA"),
        ] {
            assert!(!compressed_proof(&gz(bad.as_bytes())));
        }
    }
    #[test]
    fn truncated_extra_member_oversize_and_bad_crc_refuse() {
        let ok = gz(GOOD);
        let n = ok.len();
        let mut crc = ok.clone();
        crc[n - 8] ^= 1;
        let mut len = ok.clone();
        len[n - 4..].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut member = ok.clone();
        member.extend(&ok);
        let mut extra = ok.clone();
        extra.insert(n - 8, 0);
        for b in [&ok[..9], &ok[..n - 1], &crc, &len, &member, &extra] {
            assert!(!compressed_proof(b));
        }
    }
}
