//! Offline Authenticode **integrity** check (no certificate-chain trust evaluation).
//!
//! Recomputes the PE image digest exactly as Authenticode does (whole file except the
//! `CheckSum` field, the Security `DATA_DIRECTORY[4]` entry and the certificate table itself)
//! and checks whether that SHA-1 / SHA-256 digest is the one embedded in the signature blob.
//!
//! Any file infector (Floxif/FloodFix/Pioneer patches the entry point, `.text`, the relocation
//! directory and appends an overlay) breaks this digest, so:
//! - `Intact`   => bytes are exactly what the publisher signed (e.g. a genuine `.exe.dat` backup),
//! - `Tampered` => the file was modified after signing.

use alloc::vec;

use crate::sha1::Sha1;
use crate::sha256::Sha256;
use crate::ReadAt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureStatus {
    /// No embedded Authenticode certificate table.
    Unsigned,
    /// Embedded signature digest matches the recomputed image digest.
    Intact,
    /// File is signed, but its bytes no longer match the signed digest.
    Tampered,
    /// Signed but could not be verified (too large / malformed / unsupported hash).
    Unverifiable,
}

/// Minimal PE facts needed by the Authenticode check and infection heuristics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeSigLayout {
    pub checksum_off: u64,
    pub certdir_entry_off: u64,
    pub cert_off: u64,
    pub cert_len: u64,
}

/// Parses the PE headers and returns the Authenticode-relevant offsets (`None` if not a PE).
/// `cert_len == 0` means the file is unsigned.
pub fn parse_sig_layout<R: ReadAt + ?Sized>(reader: &R) -> Option<PeSigLayout> {
    let size = reader.size();
    if size < 256 {
        return None;
    }
    let mut dos = [0u8; 64];
    reader.read_exact_at(0, &mut dos).ok()?;
    if &dos[0..2] != b"MZ" {
        return None;
    }
    let pe = u32::from_le_bytes(dos[60..64].try_into().ok()?) as u64;
    if pe > 1024 * 1024 || pe + 24 + 2 > size {
        return None;
    }
    let mut hdr = [0u8; 26];
    reader.read_exact_at(pe, &mut hdr).ok()?;
    if &hdr[0..4] != b"PE\0\0" {
        return None;
    }
    let opt = pe + 24;
    let magic = u16::from_le_bytes([hdr[24], hdr[25]]);
    let (dd_base, nrva_off) = match magic {
        0x010B => (opt + 96, opt + 92),
        0x020B => (opt + 112, opt + 108),
        _ => return None,
    };
    let mut nrva = [0u8; 4];
    reader.read_exact_at(nrva_off, &mut nrva).ok()?;
    let checksum_off = opt + 64;
    let certdir_entry_off = dd_base + 4 * 8;
    if u32::from_le_bytes(nrva) < 5 || certdir_entry_off + 8 > size {
        return Some(PeSigLayout {
            checksum_off,
            certdir_entry_off,
            cert_off: 0,
            cert_len: 0,
        });
    }
    let mut dd = [0u8; 8];
    reader.read_exact_at(certdir_entry_off, &mut dd).ok()?;
    let cert_off = u32::from_le_bytes(dd[0..4].try_into().ok()?) as u64;
    let cert_len = u32::from_le_bytes(dd[4..8].try_into().ok()?) as u64;
    let valid = cert_len >= 8 && cert_off > certdir_entry_off + 8 && cert_off + cert_len <= size;
    Some(PeSigLayout {
        checksum_off,
        certdir_entry_off,
        cert_off: if valid { cert_off } else { 0 },
        cert_len: if valid { cert_len } else { 0 },
    })
}

/// Verifies Authenticode integrity of a PE, reading at most `max_bytes` of file data.
pub fn check_authenticode<R: ReadAt + ?Sized>(reader: &R, max_bytes: u64) -> SignatureStatus {
    let Some(lay) = parse_sig_layout(reader) else {
        return SignatureStatus::Unsigned;
    };
    if lay.cert_len == 0 {
        return SignatureStatus::Unsigned;
    }
    let size = reader.size();
    if size > max_bytes || lay.cert_len > 1024 * 1024 {
        return SignatureStatus::Unverifiable;
    }

    let mut cert = vec![0u8; lay.cert_len as usize];
    if reader.read_exact_at(lay.cert_off, &mut cert).is_err() {
        return SignatureStatus::Unverifiable;
    }

    let mut h1 = Sha1::new();
    let mut h256 = Sha256::new();
    // Hashed ranges: [0,checksum) [checksum+4, certdir) [certdir+8, cert_off) [cert_end, EOF)
    let ranges = [
        (0, lay.checksum_off),
        (lay.checksum_off + 4, lay.certdir_entry_off),
        (lay.certdir_entry_off + 8, lay.cert_off),
        (lay.cert_off + lay.cert_len, size),
    ];
    let mut buf = vec![0u8; 256 * 1024];
    for (start, end) in ranges {
        let mut pos = start;
        while pos < end {
            let n = ((end - pos) as usize).min(buf.len());
            if reader.read_exact_at(pos, &mut buf[..n]).is_err() {
                return SignatureStatus::Unverifiable;
            }
            h1.update(&buf[..n]);
            h256.update(&buf[..n]);
            pos += n as u64;
        }
    }
    let d1 = h1.finalize();
    let d256 = h256.finalize();

    if contains_octet_string(&cert, &d1) || contains_octet_string(&cert, &d256) {
        SignatureStatus::Intact
    } else if find_digest_algorithm(&cert) {
        SignatureStatus::Tampered
    } else {
        SignatureStatus::Unverifiable
    }
}

/// Looks for a DER `OCTET STRING` (`0x04 <len>`) holding exactly `digest`.
fn contains_octet_string(blob: &[u8], digest: &[u8]) -> bool {
    let n = digest.len();
    if blob.len() < n + 2 {
        return false;
    }
    blob.windows(n + 2)
        .any(|w| w[0] == 0x04 && w[1] as usize == n && &w[2..] == digest)
}

/// True if the PKCS#7 blob declares SHA-1 or SHA-256 as SpcIndirectData digest algorithm.
fn find_digest_algorithm(blob: &[u8]) -> bool {
    const SHA1_OID: &[u8] = &[0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A];
    const SHA256_OID: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    ];
    let has = |needle: &[u8]| blob.windows(needle.len()).any(|w| w == needle);
    has(SHA1_OID) || has(SHA256_OID)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SliceReader;

    /// Builds a tiny PE32 with a fake certificate table that embeds the correct SHA-1 digest.
    fn signed_pe() -> alloc::vec::Vec<u8> {
        let mut pe = vec![0u8; 0x400];
        pe[0..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x014Cu16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&224u16.to_le_bytes());
        let opt = 0x98;
        pe[opt..opt + 2].copy_from_slice(&0x010Bu16.to_le_bytes());
        pe[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
        for (i, b) in pe[0x200..0x400].iter_mut().enumerate() {
            *b = i as u8;
        }
        let cert_off = pe.len() as u32;
        let cert_len = 64u32;
        let dd4 = opt + 96 + 32;
        pe[dd4..dd4 + 4].copy_from_slice(&cert_off.to_le_bytes());
        pe[dd4 + 4..dd4 + 8].copy_from_slice(&cert_len.to_le_bytes());
        // digest over [0,chk) [chk+4,dd4) [dd4+8,cert_off)
        let chk = opt + 64;
        let mut h = Sha1::new();
        h.update(&pe[..chk]);
        h.update(&pe[chk + 4..dd4]);
        h.update(&pe[dd4 + 8..]);
        let d = h.finalize();
        let mut cert = vec![0u8; 64];
        cert[8..15].copy_from_slice(&[0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A]);
        cert[20] = 0x04;
        cert[21] = 20;
        cert[22..42].copy_from_slice(&d);
        pe.extend_from_slice(&cert);
        pe
    }

    #[test]
    fn detects_intact_tampered_and_unsigned() {
        let pe = signed_pe();
        assert_eq!(check_authenticode(&SliceReader(&pe), 1 << 30), SignatureStatus::Intact);

        // Changing the CheckSum field must NOT break the digest (excluded by spec)
        let mut ck = pe.clone();
        ck[0x98 + 64] ^= 0xFF;
        assert_eq!(check_authenticode(&SliceReader(&ck), 1 << 30), SignatureStatus::Intact);

        // Patching code bytes (file infector) => Tampered
        let mut bad = pe.clone();
        bad[0x210] = 0xE9;
        assert_eq!(check_authenticode(&SliceReader(&bad), 1 << 30), SignatureStatus::Tampered);

        // Appending data after the certificate table => Tampered
        let mut app = pe.clone();
        app.extend_from_slice(b"FLOXIF-OVERLAY");
        assert_eq!(check_authenticode(&SliceReader(&app), 1 << 30), SignatureStatus::Tampered);

        let mut uns = pe.clone();
        let dd4 = 0x98 + 96 + 32;
        uns[dd4..dd4 + 8].fill(0);
        assert_eq!(check_authenticode(&SliceReader(&uns), 1 << 30), SignatureStatus::Unsigned);
    }
}
