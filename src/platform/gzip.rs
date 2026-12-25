// SPDX-License-Identifier: GPL-3.0-or-later
//! Single-member gzip: inflation, and a writer.
//!
//! `/proc/config.gz` is gzip-framed deflate; the config
//! binding hashes the INFLATED bytes. The program is static,
//! so the inflater is linked in: a host library could not be
//! opened. Framing is strict-parsed (magic, method, flags,
//! name/comment terminators, header CRC when present, stream
//! CRC32, ISIZE), and the stream must fill the whole member.

use miniz_oxide::deflate::core::{
    CompressorOxide, TDEFLFlush, TDEFLStatus, compress_to_output, create_comp_flags_from_zip_params,
};
use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::DecompressorOxide;
use miniz_oxide::inflate::core::decompress;
use miniz_oxide::inflate::core::inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
use std::io::{self, Write};

const MAX_GUNZIP_BYTES: u32 = 16_777_216;

/// One inflation outcome (`data` valid only when `ok`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GunzipOut {
    /// True when the member inflated and verified.
    pub ok: bool,
    /// The inflated bytes; empty unless `ok`.
    pub data: Vec<u8>,
    /// Failure detail; empty on success.
    pub message: String,
}

fn u16le(data: &[u8], at: usize) -> usize {
    usize::from(data[at]) | (usize::from(data[at + 1]) << 8)
}

fn u32le(data: &[u8], at: usize) -> u32 {
    u32::from(data[at])
        | (u32::from(data[at + 1]) << 8)
        | (u32::from(data[at + 2]) << 16)
        | (u32::from(data[at + 3]) << 24)
}

fn fail(message: &str) -> GunzipOut {
    GunzipOut {
        ok: false,
        data: Vec::new(),
        message: message.to_string(),
    }
}

/// Inflate the one gzip member of `data`.
pub fn gunzip_member(data: &[u8]) -> GunzipOut {
    let total = data.len();
    if total < 18 {
        return fail("gzip too short");
    }
    if total > u32::MAX as usize {
        return fail("gzip input too big");
    }
    if data[0] != 0x1F || data[1] != 0x8B {
        return fail("gzip bad magic");
    }
    if data[2] != 8 {
        return fail("gzip not deflate");
    }
    let flg = data[3];
    if flg & 0xE0 != 0 {
        return fail("gzip reserved flags");
    }
    let mut pos = 10;
    if flg & 0x04 != 0 {
        if pos + 2 > total {
            return fail("gzip truncated extra");
        }
        pos += 2 + u16le(data, pos);
        if pos > total {
            return fail("gzip truncated extra");
        }
    }
    if flg & 0x08 != 0 {
        loop {
            if pos >= total {
                return fail("gzip unterminated name");
            }
            if data[pos] == 0 {
                break;
            }
            pos += 1;
        }
        pos += 1;
    }
    if flg & 0x10 != 0 {
        loop {
            if pos >= total {
                return fail("gzip unterminated comment");
            }
            if data[pos] == 0 {
                break;
            }
            pos += 1;
        }
        pos += 1;
    }
    let header_end = pos;
    if flg & 0x02 != 0 {
        if pos + 2 > total {
            return fail("gzip truncated header crc");
        }
        pos += 2;
    }
    if pos + 8 > total {
        return fail("gzip truncated stream");
    }
    let want_crc = u32le(data, total - 8);
    let isize = u32le(data, total - 4);
    if isize > MAX_GUNZIP_BYTES {
        return fail("gzip output too big");
    }
    if flg & 0x02 != 0 {
        let header_crc = crc32fast::hash(&data[..header_end]);
        if (header_crc & 0xFFFF) as usize != u16le(data, header_end) {
            return fail("gzip header crc mismatch");
        }
    }
    let payload = &data[pos..total - 8];
    let size = isize as usize;
    // One spare byte, so a longer stream shows as a length mismatch.
    let mut out = vec![0u8; size + 1];
    let (status, used, written) = decompress(
        &mut DecompressorOxide::new(),
        payload,
        &mut out,
        0,
        TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
    );
    if written > size || (status == TINFLStatus::Done && written != size) {
        return fail("gzip length mismatch");
    }
    if status != TINFLStatus::Done {
        return fail("gzip damaged stream");
    }
    if used != payload.len() {
        return fail("gzip data after the stream");
    }
    out.truncate(size);
    if crc32fast::hash(&out) != want_crc {
        return fail("gzip crc mismatch");
    }
    GunzipOut {
        ok: true,
        data: out,
        message: String::new(),
    }
}

/// Writes one gzip member without a name or a time.
pub(crate) struct GzipWriter<W: Write> {
    to: W,
    deflate: Box<CompressorOxide>,
    crc: crc32fast::Hasher,
    /// Bytes that came in; the format keeps the low half.
    size: u32,
}

impl<W: Write> GzipWriter<W> {
    pub(crate) fn new(mut to: W) -> io::Result<Self> {
        // Deflate, no flags, no time, no word about the level, Unix.
        to.write_all(&[0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3])?;
        let raw = create_comp_flags_from_zip_params(6, 0, 0);
        Ok(Self {
            to,
            deflate: Box::new(CompressorOxide::new(raw)),
            crc: crc32fast::Hasher::new(),
            size: 0,
        })
    }

    fn feed(&mut self, bytes: &[u8], flush: TDEFLFlush) -> io::Result<()> {
        let mut result = Ok(());
        let to = &mut self.to;
        let (status, _) = compress_to_output(&mut self.deflate, bytes, flush, |out| {
            result = to.write_all(out);
            result.is_ok()
        });
        result?;
        match status {
            TDEFLStatus::Okay | TDEFLStatus::Done => Ok(()),
            _ => Err(io::Error::other("cannot compress")),
        }
    }

    /// Write the end; gives back what was written to.
    pub(crate) fn finish(mut self) -> io::Result<W> {
        self.feed(&[], TDEFLFlush::Finish)?;
        self.to.write_all(&self.crc.finalize().to_le_bytes())?;
        self.to.write_all(&self.size.to_le_bytes())?;
        Ok(self.to)
    }
}

impl<W: Write> Write for GzipWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.feed(bytes, TDEFLFlush::None)?;
        self.crc.update(bytes);
        self.size = self.size.wrapping_add(bytes.len() as u32);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.to.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::{GzipWriter, gunzip_member};
    use std::io::Write;

    #[test]
    fn what_is_written_is_read_again() {
        let mut long = Vec::new();
        for n in 0..200_000_u32 {
            long.extend_from_slice(&n.wrapping_mul(2_654_435_761).to_le_bytes());
        }
        for (data, chunk) in [(&b""[..], 1), (b"a", 1), (&long, 65_536), (&long, 7_001)] {
            let mut gzip = GzipWriter::new(Vec::new()).unwrap();
            for part in data.chunks(chunk) {
                gzip.write_all(part).unwrap();
            }
            let out = gunzip_member(&gzip.finish().unwrap());
            assert!(out.ok, "{}", out.message);
            assert!(out.data == data);
        }
    }

    #[test]
    fn a_failed_write_is_an_error() {
        let mut room = [0_u8; 12];
        let mut gzip = GzipWriter::new(&mut room[..]).unwrap();
        let done = gzip.write_all(b"text");
        assert!(done.and_then(|()| gzip.finish().map(|_| ())).is_err());
    }
    use crate::platform::hash::sha256_hex;

    /// CPython-gzip blob inflating to 51 bytes (sha c7fae0d6...).
    fn basic_blob() -> Vec<u8> {
        vec![
            31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 115, 246, 247, 115, 243, 116, 143, 15, 14, 119, 12,
            176, 205, 227, 114, 134, 240, 60, 189, 161, 140, 128, 32, 127, 103, 219, 74, 46, 101,
            133, 146, 212, 226, 18, 133, 228, 252, 188, 180, 204, 116, 46, 0, 45, 1, 240, 222, 51,
            0, 0, 0,
        ]
    }

    #[test]
    fn basic_roundtrip() {
        let blob = basic_blob();
        let out = gunzip_member(&blob);
        assert!(out.ok, "unexpected failure: {}", out.message);
        assert_eq!(out.data.len(), 51);
        assert_eq!(
            sha256_hex(&out.data),
            "c7fae0d6bf4358c883803ebea802a2e6\
             b5b7eea48b795daa9ce4e24d4b294748"
        );
    }

    #[test]
    fn empty_member() {
        let blob = vec![
            31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let out = gunzip_member(&blob);
        assert!(out.ok, "unexpected failure: {}", out.message);
        assert_eq!(out.data.len(), 0);
    }

    #[test]
    fn fname_member() {
        let blob = vec![
            31, 139, 8, 8, 116, 250, 196, 106, 2, 255, 99, 111, 110, 102, 105, 103, 0, 115, 246,
            247, 115, 243, 116, 143, 15, 14, 119, 12, 176, 205, 227, 114, 134, 240, 60, 189, 161,
            140, 128, 32, 127, 103, 219, 74, 46, 101, 133, 146, 212, 226, 18, 133, 228, 252, 188,
            180, 204, 116, 46, 0, 45, 1, 240, 222, 51, 0, 0, 0,
        ];
        let out = gunzip_member(&blob);
        assert!(out.ok, "unexpected failure: {}", out.message);
        assert_eq!(out.data.len(), 51);
        assert_eq!(
            sha256_hex(&out.data),
            "c7fae0d6bf4358c883803ebea802a2e6\
             b5b7eea48b795daa9ce4e24d4b294748"
        );
    }

    #[test]
    fn bad_magic() {
        let blob = vec![0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0];
        let out = gunzip_member(&blob);
        assert!(!out.ok);
    }

    #[test]
    fn truncated() {
        let blob = basic_blob();
        let cut = &blob[..blob.len() - 8];
        let out = gunzip_member(cut);
        assert!(!out.ok);
    }

    #[test]
    fn corrupt() {
        let mut blob = basic_blob();
        blob[12] ^= 0xFF;
        let out = gunzip_member(&blob);
        assert!(!out.ok);
    }

    #[test]
    fn huge_isize_refused() {
        let mut blob = basic_blob();
        let n = blob.len();
        blob[n - 4] = 0;
        blob[n - 3] = 0;
        blob[n - 2] = 16;
        blob[n - 1] = 1;
        let out = gunzip_member(&blob);
        assert!(!out.ok);
        assert_eq!(out.message, "gzip output too big");
    }

    /// The basic blob with a header CRC.
    fn header_crc_blob(crc: u16) -> Vec<u8> {
        let mut blob = basic_blob();
        blob[3] = 0x02;
        blob.splice(10..10, crc.to_le_bytes());
        blob
    }

    #[test]
    fn header_crc_is_checked() {
        let mut header = basic_blob()[..10].to_vec();
        header[3] = 0x02;
        let crc = (crc32fast::hash(&header) & 0xFFFF) as u16;
        let out = gunzip_member(&header_crc_blob(crc));
        assert!(out.ok, "unexpected failure: {}", out.message);
        assert_eq!(out.data.len(), 51);
        let out = gunzip_member(&header_crc_blob(crc ^ 1));
        assert_eq!(out.message, "gzip header crc mismatch");
    }

    #[test]
    fn wrong_checksum_and_length_refuse() {
        let n = basic_blob().len();
        for (at, message) in [
            (n - 8, "gzip crc mismatch"),
            (n - 4, "gzip length mismatch"),
        ] {
            for delta in [1u8, 255] {
                let mut blob = basic_blob();
                blob[at] = blob[at].wrapping_add(delta);
                let out = gunzip_member(&blob);
                assert!(!out.ok);
                assert_eq!(out.message, message, "byte {at} {delta}");
            }
        }
    }

    #[test]
    fn data_after_the_stream_refuses() {
        let mut blob = basic_blob();
        let at = blob.len() - 8;
        blob.insert(at, 0);
        let out = gunzip_member(&blob);
        assert_eq!(out.message, "gzip data after the stream");
    }
}
