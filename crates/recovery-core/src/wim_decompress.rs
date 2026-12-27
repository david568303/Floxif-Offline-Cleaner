//! Pure-Rust `#![no_std]` WIM chunk decompressors (XPRESS Huffman and LZX).
//!
//! Microsoft WIM files (`install.wim`) split every compressed file or metadata stream
//! into independent chunks (default 32 KiB) preceded by a chunk-offset table.
//! This module implements:
//! - WIM chunk-table parsing (32-bit offsets for `< 4 GiB`, 64-bit for `>= 4 GiB`)
//! - Raw passthrough for incompressible chunks (`compressed_len == uncompressed_len`)
//! - WIM XPRESS Huffman decompression (MS-XCA)
//! - WIM LZX decompression (15-bit / 32 KiB window, Verbatim / Aligned / Uncompressed blocks,
//!   and WIM's fixed `12_000_000` Intel `E8` reverse call translation)

use alloc::vec;
use alloc::vec::Vec;

use crate::wim::WimCompression;
use crate::{ReadAt, RecoveryError};

/// Fixed virtual file size used by WIM's LZX Intel E8 call translation filter.
const WIM_LZX_E8_FILESIZE: i32 = 12_000_000;

/// Decompresses a chunked WIM resource from `reader` at `offset` with `compressed_size`
/// into `original_size` uncompressed bytes.
pub fn decompress_wim_resource<R: ReadAt + ?Sized>(
    reader: &R,
    offset: u64,
    compressed_size: u64,
    original_size: u64,
    chunk_size: u32,
    compression: WimCompression,
) -> Result<Vec<u8>, RecoveryError> {
    if original_size == 0 {
        return Ok(Vec::new());
    }
    let chunk_sz = if chunk_size == 0 {
        32768u64
    } else {
        chunk_size as u64
    };
    let out_total = usize::try_from(original_size)
        .map_err(|_| RecoveryError::InvalidWim("Resource original_size overflows usize"))?;

    let num_chunks = ((original_size + chunk_sz - 1) / chunk_sz) as usize;
    let entry_size: usize = if original_size < (1u64 << 32) { 4 } else { 8 };
    let table_bytes = num_chunks.saturating_sub(1).saturating_mul(entry_size);
    if (table_bytes as u64) > compressed_size {
        return Err(RecoveryError::InvalidWim(
            "WIM chunk offset table larger than compressed resource",
        ));
    }

    // Read chunk offset table
    let mut table_raw = vec![0u8; table_bytes];
    if table_bytes > 0 {
        reader.read_exact_at(offset, &mut table_raw)?;
    }

    let data_base = offset + table_bytes as u64;
    let data_total = compressed_size - table_bytes as u64;

    let mut chunk_ends: Vec<u64> = Vec::with_capacity(num_chunks);
    for i in 0..num_chunks.saturating_sub(1) {
        let pos = i * entry_size;
        let val = if entry_size == 4 {
            u32::from_le_bytes(table_raw[pos..pos + 4].try_into().unwrap()) as u64
        } else {
            u64::from_le_bytes(table_raw[pos..pos + 8].try_into().unwrap())
        };
        chunk_ends.push(val);
    }
    chunk_ends.push(data_total);

    let mut out = vec![0u8; out_total];
    let mut prev_end = 0u64;
    let mut out_pos = 0usize;

    for (chunk_idx, &chunk_end) in chunk_ends.iter().enumerate() {
        if chunk_end < prev_end || chunk_end > data_total {
            return Err(RecoveryError::InvalidWim("Corrupt WIM chunk offset table"));
        }
        let comp_len = (chunk_end - prev_end) as usize;
        let expected_uncomp = if chunk_idx + 1 == num_chunks {
            out_total - out_pos
        } else {
            chunk_sz as usize
        };

        let mut comp_buf = vec![0u8; comp_len];
        if comp_len > 0 {
            reader.read_exact_at(data_base + prev_end, &mut comp_buf)?;
        }

        let dst = &mut out[out_pos..out_pos + expected_uncomp];
        if comp_len == expected_uncomp {
            // WIM stores incompressible chunks raw without a compression header.
            dst.copy_from_slice(&comp_buf);
        } else {
            match compression {
                WimCompression::None => {
                    return Err(RecoveryError::InvalidWim(
                        "Compressed chunk flagged on uncompressed WIM",
                    ));
                }
                WimCompression::Xpress => decompress_xpress_chunk(&comp_buf, dst)?,
                WimCompression::Lzx => decompress_lzx_chunk(&comp_buf, dst)?,
                WimCompression::Lzms => {
                    return Err(RecoveryError::UnsupportedCompression(
                        "LZMS solid ESD decompression is not yet supported (use standard install.wim)",
                    ));
                }
                WimCompression::Unknown(_) => {
                    return Err(RecoveryError::UnsupportedCompression(
                        "Unknown WIM compression method",
                    ));
                }
            }
        }

        prev_end = chunk_end;
        out_pos += expected_uncomp;
    }

    Ok(out)
}

// ============================================================================
// Canonical Huffman Decoder (MSB-first, up to 16-bit codes)
// ============================================================================

const MAX_HUFF_BITS: usize = 16;

struct HuffmanTable {
    max_bits: u8,
    counts: [u16; MAX_HUFF_BITS + 1],
    first_code: [u32; MAX_HUFF_BITS + 1],
    first_sym: [u16; MAX_HUFF_BITS + 1],
    symbols: Vec<u16>,
}

impl HuffmanTable {
    fn build(lengths: &[u8], max_bits_allowed: u8) -> Result<Self, RecoveryError> {
        let mut counts = [0u16; MAX_HUFF_BITS + 1];
        let mut max_bits = 0u8;
        let mut total_syms = 0usize;

        for &len in lengths {
            if len > max_bits_allowed || (len as usize) > MAX_HUFF_BITS {
                return Err(RecoveryError::InvalidWim("Huffman code length out of range"));
            }
            if len > 0 {
                counts[len as usize] += 1;
                if len > max_bits {
                    max_bits = len;
                }
                total_syms += 1;
            }
        }

        let mut first_code = [0u32; MAX_HUFF_BITS + 1];
        let mut first_sym = [0u16; MAX_HUFF_BITS + 1];
        let mut code = 0u32;
        let mut sym_idx = 0u16;

        for bits in 1..=(max_bits as usize) {
            first_code[bits] = code;
            first_sym[bits] = sym_idx;
            code = code
                .checked_add(counts[bits] as u32)
                .ok_or(RecoveryError::InvalidWim("Huffman code overflow"))?;
            if code > (1u32 << bits) {
                return Err(RecoveryError::InvalidWim("Oversubscribed Huffman tree"));
            }
            code <<= 1;
            sym_idx = sym_idx.wrapping_add(counts[bits]);
        }

        let mut next_slot = first_sym;
        let mut symbols = vec![0u16; total_syms];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let slot = next_slot[len as usize] as usize;
                symbols[slot] = sym as u16;
                next_slot[len as usize] += 1;
            }
        }

        Ok(Self {
            max_bits,
            counts,
            first_code,
            first_sym,
            symbols,
        })
    }

    #[inline]
    fn decode(&self, bs: &mut BitStream16<'_>) -> Result<u16, RecoveryError> {
        if self.max_bits == 0 {
            return Err(RecoveryError::InvalidWim("Decode on empty Huffman tree"));
        }
        let mut code = 0u32;
        for bits in 1..=(self.max_bits as usize) {
            code = (code << 1) | bs.read_bits(1)?;
            let count = self.counts[bits] as u32;
            if count > 0 {
                let fc = self.first_code[bits];
                if code >= fc && code < fc + count {
                    let idx = (self.first_sym[bits] as u32 + (code - fc)) as usize;
                    return Ok(self.symbols[idx]);
                }
            }
        }
        Err(RecoveryError::InvalidWim("Invalid Huffman symbol in stream"))
    }
}

// ============================================================================
// 16-bit LE MSB-first Bitstream (shared by WIM XPRESS and WIM LZX)
// ============================================================================

struct BitStream16<'a> {
    data: &'a [u8],
    pos: usize,
    bitbuf: u64,
    bits_left: u32,
}

impl<'a> BitStream16<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bitbuf: 0,
            bits_left: 0,
        }
    }

    #[inline]
    fn ensure_bits(&mut self, n: u32) {
        while self.bits_left < n {
            let word = if self.pos + 2 <= self.data.len() {
                let w = u16::from_le_bytes([self.data[self.pos], self.data[self.pos + 1]]) as u64;
                self.pos += 2;
                w
            } else if self.pos < self.data.len() {
                let w = self.data[self.pos] as u64;
                self.pos += 1;
                w
            } else {
                0u64
            };
            self.bitbuf |= word << (48 - self.bits_left);
            self.bits_left += 16;
        }
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Result<u32, RecoveryError> {
        if n == 0 {
            return Ok(0);
        }
        if n > 32 {
            return Err(RecoveryError::InvalidWim("Requested >32 bits from stream"));
        }
        self.ensure_bits(n);
        let val = (self.bitbuf >> (64 - n)) as u32;
        self.bitbuf <<= n;
        self.bits_left -= n;
        Ok(val)
    }

    /// Reads an unaligned raw byte directly from the underlying input stream (used by XPRESS).
    #[inline]
    fn read_raw_u8(&mut self) -> Result<u8, RecoveryError> {
        if self.pos >= self.data.len() {
            return Err(RecoveryError::UnexpectedEof);
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    /// Reads an unaligned raw `u16` LE directly from the underlying input stream (used by XPRESS).
    #[inline]
    fn read_raw_u16(&mut self) -> Result<u16, RecoveryError> {
        if self.pos + 2 > self.data.len() {
            return Err(RecoveryError::UnexpectedEof);
        }
        let v = u16::from_le_bytes([self.data[self.pos], self.data[self.pos + 1]]);
        self.pos += 2;
        Ok(v)
    }

    /// Reads an unaligned raw `u32` LE directly from the underlying input stream (used by XPRESS).
    #[inline]
    fn read_raw_u32(&mut self) -> Result<u32, RecoveryError> {
        if self.pos + 4 > self.data.len() {
            return Err(RecoveryError::UnexpectedEof);
        }
        let v = u32::from_le_bytes(self.data[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }

    /// Rewinds unused full 16-bit words back into `pos` and drops remaining partial bits
    /// (used when entering an LZX Uncompressed block).
    fn align_to_16bit_for_raw(&mut self) {
        // In LZX, if bits_left == 0, an extra 16-bit pad word is still skipped on exact alignment.
        let mut drop = self.bits_left % 16;
        if drop == 0 {
            drop = 16;
            self.ensure_bits(16);
        }
        self.bitbuf <<= drop;
        self.bits_left -= drop;

        // Push back any buffered full 16-bit words so raw byte reads see them immediately.
        let full_words = (self.bits_left / 16) as usize;
        let rewind_bytes = full_words * 2;
        self.pos = self.pos.saturating_sub(rewind_bytes);
        self.bitbuf = 0;
        self.bits_left = 0;
    }
}

// ============================================================================
// WIM XPRESS Huffman Decompressor (MS-XCA)
// ============================================================================

/// Decompresses a single WIM XPRESS Huffman chunk into `out`.
pub fn decompress_xpress_chunk(input: &[u8], out: &mut [u8]) -> Result<(), RecoveryError> {
    if input.len() < 256 {
        return Err(RecoveryError::InvalidWim(
            "XPRESS chunk shorter than 256-byte Huffman table",
        ));
    }

    let mut lengths = [0u8; 512];
    for i in 0..256 {
        lengths[i * 2] = input[i] & 0x0F;
        lengths[i * 2 + 1] = input[i] >> 4;
    }

    let table = HuffmanTable::build(&lengths, 15)?;
    let mut bs = BitStream16::new(&input[256..]);
    // XPRESS preloads 32 bits (two 16-bit LE words) into the shift register before any raw reads.
    bs.ensure_bits(32);

    let mut out_pos = 0usize;
    while out_pos < out.len() {
        let sym = table.decode(&mut bs)?;
        if sym < 256 {
            out[out_pos] = sym as u8;
            out_pos += 1;
        } else {
            let m = (sym - 256) as u32;
            let offset_bits = (m >> 4) & 0x0F;
            let mut match_len = (m & 0x0F) as usize;

            if match_len == 15 {
                let extra8 = bs.read_raw_u8()? as usize;
                if extra8 == 255 {
                    let extra16 = bs.read_raw_u16()? as usize;
                    if extra16 == 0 {
                        match_len = bs.read_raw_u32()? as usize;
                    } else {
                        match_len = extra16;
                    }
                } else {
                    match_len = extra8 + 15;
                }
            }
            match_len += 3;

            let offset = (1usize << offset_bits) + (bs.read_bits(offset_bits)? as usize);
            if offset == 0 || offset > out_pos || out_pos + match_len > out.len() {
                return Err(RecoveryError::InvalidWim(
                    "XPRESS match offset or length out of bounds",
                ));
            }

            let mut src = out_pos - offset;
            for _ in 0..match_len {
                out[out_pos] = out[src];
                out_pos += 1;
                src += 1;
            }
        }
    }

    Ok(())
}

// ============================================================================
// WIM LZX Decompressor (32 KiB / 15-bit sliding window)
// ============================================================================

const LZX_NUM_CHARS: usize = 256;
const LZX_NUM_POS_SLOTS: usize = 30; // 15-bit window (32 KiB)
const LZX_MAIN_TREE_SIZE: usize = LZX_NUM_CHARS + LZX_NUM_POS_SLOTS * 8; // 496
const LZX_LEN_TREE_SIZE: usize = 249;
const LZX_ALIGNED_SIZE: usize = 8;
const LZX_PRETREE_SIZE: usize = 20;

const LZX_EXTRA_BITS: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

const LZX_POS_BASE: [u32; 30] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576,
];

/// Decompresses a single WIM LZX chunk (up to 32 KiB) into `out` and applies WIM's reverse E8 filter.
pub fn decompress_lzx_chunk(input: &[u8], out: &mut [u8]) -> Result<(), RecoveryError> {
    if out.len() > 32768 {
        return Err(RecoveryError::InvalidWim(
            "WIM LZX chunk exceeds 32 KiB window",
        ));
    }

    let mut bs = BitStream16::new(input);
    let mut main_lens = [0u8; LZX_MAIN_TREE_SIZE];
    let mut len_lens = [0u8; LZX_LEN_TREE_SIZE];

    let mut r0: u32 = 1;
    let mut r1: u32 = 1;
    let mut r2: u32 = 1;

    let mut out_pos = 0usize;

    while out_pos < out.len() {
        let block_type = bs.read_bits(3)?;
        let is_default_size = bs.read_bits(1)?;
        let block_size = if is_default_size == 1 {
            32768usize
        } else {
            bs.read_bits(16)? as usize
        };

        let block_end = out_pos
            .checked_add(block_size)
            .ok_or(RecoveryError::InvalidWim("LZX block size overflow"))?;
        if block_end > out.len() {
            // Final WIM LZX block may declare 32768 on a short final chunk; clamp to out.len()
            // only if default_size was set, otherwise reject corrupt block sizes.
            if is_default_size != 1 {
                return Err(RecoveryError::InvalidWim("LZX block exceeds chunk size"));
            }
        }
        let target_end = block_end.min(out.len());

        match block_type {
            1 | 2 => {
                // 1 = Verbatim, 2 = Aligned Offset
                let aligned_tree = if block_type == 2 {
                    let mut aligned_lens = [0u8; LZX_ALIGNED_SIZE];
                    for slot in &mut aligned_lens {
                        *slot = bs.read_bits(3)? as u8;
                    }
                    Some(HuffmanTable::build(&aligned_lens, 7)?)
                } else {
                    None
                };

                // Read main tree lengths in two parts (literals 0..256, matches 256..496)
                lzx_read_lengths(&mut bs, &mut main_lens[0..256])?;
                lzx_read_lengths(&mut bs, &mut main_lens[256..LZX_MAIN_TREE_SIZE])?;
                let main_tree = HuffmanTable::build(&main_lens, 16)?;

                // Read length tree lengths (0..249)
                lzx_read_lengths(&mut bs, &mut len_lens)?;
                let len_tree = HuffmanTable::build(&len_lens, 16)?;

                while out_pos < target_end {
                    let sym = main_tree.decode(&mut bs)? as usize;
                    if sym < LZX_NUM_CHARS {
                        out[out_pos] = sym as u8;
                        out_pos += 1;
                    } else {
                        let match_sym = sym - LZX_NUM_CHARS;
                        let pos_slot = match_sym >> 3;
                        let mut match_len = match_sym & 7;
                        if match_len == 7 {
                            match_len += len_tree.decode(&mut bs)? as usize;
                        }
                        match_len += 2;

                        if pos_slot >= LZX_NUM_POS_SLOTS {
                            return Err(RecoveryError::InvalidWim("LZX position slot out of range"));
                        }

                        let match_offset: u32 = match pos_slot {
                            0 => r0,
                            1 => {
                                core::mem::swap(&mut r0, &mut r1);
                                r0
                            }
                            2 => {
                                core::mem::swap(&mut r0, &mut r2);
                                r0
                            }
                            _ => {
                                let extra = LZX_EXTRA_BITS[pos_slot] as u32;
                                let formatted_offset = if let Some(ref atree) = aligned_tree {
                                    if extra >= 3 {
                                        let verbatim = bs.read_bits(extra - 3)? << 3;
                                        let aligned = atree.decode(&mut bs)? as u32;
                                        LZX_POS_BASE[pos_slot] + verbatim + aligned
                                    } else {
                                        LZX_POS_BASE[pos_slot] + bs.read_bits(extra)?
                                    }
                                } else {
                                    LZX_POS_BASE[pos_slot] + bs.read_bits(extra)?
                                };
                                let real_offset = formatted_offset
                                    .checked_sub(2)
                                    .ok_or(RecoveryError::InvalidWim("Invalid LZX match offset"))?;
                                r2 = r1;
                                r1 = r0;
                                r0 = real_offset;
                                real_offset
                            }
                        };

                        let off = match_offset as usize;
                        if off == 0 || off > out_pos || out_pos + match_len > target_end {
                            return Err(RecoveryError::InvalidWim(
                                "LZX match offset or length out of bounds",
                            ));
                        }
                        let mut src = out_pos - off;
                        for _ in 0..match_len {
                            out[out_pos] = out[src];
                            out_pos += 1;
                            src += 1;
                        }
                    }
                }
            }
            3 => {
                // Uncompressed block
                bs.align_to_16bit_for_raw();
                r0 = bs.read_raw_u32()?;
                r1 = bs.read_raw_u32()?;
                r2 = bs.read_raw_u32()?;

                let raw_len = target_end - out_pos;
                if bs.pos + raw_len > bs.data.len() {
                    return Err(RecoveryError::UnexpectedEof);
                }
                out[out_pos..target_end].copy_from_slice(&bs.data[bs.pos..bs.pos + raw_len]);
                bs.pos += raw_len;
                out_pos = target_end;

                if (raw_len & 1) != 0 && bs.pos < bs.data.len() {
                    bs.pos += 1; // Odd-length uncompressed block padding byte
                }
            }
            _ => {
                return Err(RecoveryError::InvalidWim("Invalid LZX block type"));
            }
        }
    }

    // WIM LZX unconditionally applies Intel E8 call translation with fixed filesize 12,000,000.
    lzx_undo_e8_translation(out, WIM_LZX_E8_FILESIZE);
    Ok(())
}

fn lzx_read_lengths(bs: &mut BitStream16<'_>, lens: &mut [u8]) -> Result<(), RecoveryError> {
    let mut pre_lens = [0u8; LZX_PRETREE_SIZE];
    for p in &mut pre_lens {
        *p = bs.read_bits(4)? as u8;
    }
    let pretree = HuffmanTable::build(&pre_lens, 15)?;

    let mut i = 0usize;
    while i < lens.len() {
        let sym = pretree.decode(bs)?;
        match sym {
            0..=16 => {
                let mut v = (lens[i] as i32) - (sym as i32);
                if v < 0 {
                    v += 17;
                }
                lens[i] = v as u8;
                i += 1;
            }
            17 => {
                let run = 4 + (bs.read_bits(4)? as usize);
                let end = (i + run).min(lens.len());
                lens[i..end].fill(0);
                i = end;
            }
            18 => {
                let run = 20 + (bs.read_bits(5)? as usize);
                let end = (i + run).min(lens.len());
                lens[i..end].fill(0);
                i = end;
            }
            19 => {
                let run = 4 + (bs.read_bits(1)? as usize);
                let sym2 = pretree.decode(bs)?;
                if sym2 > 16 {
                    return Err(RecoveryError::InvalidWim("Invalid LZX pretree repeat symbol"));
                }
                let mut v = (lens[i] as i32) - (sym2 as i32);
                if v < 0 {
                    v += 17;
                }
                let end = (i + run).min(lens.len());
                lens[i..end].fill(v as u8);
                i = end;
            }
            _ => return Err(RecoveryError::InvalidWim("Invalid LZX pretree symbol")),
        }
    }
    Ok(())
}

/// Reverses WIM LZX's Intel x86 `0xE8` CALL address translation in-place.
/// Respects the LZX boundary rule: never modifies bytes within the last 6 bytes of the chunk.
fn lzx_undo_e8_translation(buf: &mut [u8], filesize: i32) {
    if buf.len() <= 10 {
        return;
    }
    let limit = buf.len() - 10;
    let mut i = 0usize;
    while i < limit {
        if buf[i] == 0xE8 {
            let cur_pos = i as i32;
            let abs_val = i32::from_le_bytes(buf[i + 1..i + 5].try_into().unwrap());
            if abs_val >= -cur_pos && abs_val < filesize {
                let rel_val = if abs_val >= 0 {
                    abs_val - cur_pos
                } else {
                    abs_val + filesize
                };
                buf[i + 1..i + 5].copy_from_slice(&rel_val.to_le_bytes());
            }
            i += 5;
        } else {
            i += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SliceReader;

    #[test]
    fn xpress_huffman_decompresses_literals_and_match() {
        // Construct a valid XPRESS Huffman chunk with 3 symbols:
        // 'A' (65) -> code len 1 -> bit '0'
        // 'B' (66) -> code len 2 -> bits '10'
        // Match (sym 256: offset_bits=0 => offset=1, len_field=0 => match_len=3) -> len 2 -> bits '11'
        // Output target: "ABBBB" (5 bytes):
        //   'A' (0), 'B' (10), Match(off=1, len=3) (11) -> bits: 0_10_11_00000000000 = 0x5800
        let mut chunk = vec![0u8; 256 + 4];
        // Symbol 65 = byte 32 high nibble (2*32+1 = 65)
        chunk[32] = 0x10;
        // Symbol 66 = byte 33 low nibble (2*33 = 66)
        chunk[33] = 0x02;
        // Symbol 256 = byte 128 low nibble (2*128 = 256)
        chunk[128] = 0x02;

        // First 16-bit LE word: 0x5800 (MSB-first bits: 0101_1000_0000_0000)
        chunk[256..258].copy_from_slice(&0x5800u16.to_le_bytes());
        chunk[258..260].copy_from_slice(&0x0000u16.to_le_bytes());

        let mut out = [0u8; 5];
        decompress_xpress_chunk(&chunk, &mut out).expect("xpress decompress");
        assert_eq!(&out, b"ABBBB");
    }

    #[test]
    fn lzx_uncompressed_block_and_e8_reverse_translation() {
        // Build an LZX uncompressed block (type 3, is_default=0, size=16):
        // Header bits (20 bits): type=011, is_default=0, size=0000_0000_0001_0000 (16).
        // Word 0 (bits 0..16):  0110_0000_0000_0001 = 0x6001
        // Word 1 (bits 16..32): 0000_0000_0000_0000 = 0x0000 (align drops remaining 12 bits)
        // Followed by R0=1, R1=1, R2=1 (12 bytes) + 16 payload bytes containing an E8 translated call.
        let mut payload = [0x90u8; 16];
        // Original x86 CALL at index 2 with relative target +100 -> forward E8 sets abs = 100 + 2 = 102
        payload[2] = 0xE8;
        payload[3..7].copy_from_slice(&102i32.to_le_bytes());

        let mut chunk = Vec::new();
        chunk.extend_from_slice(&0x6001u16.to_le_bytes());
        chunk.extend_from_slice(&0x0000u16.to_le_bytes());
        chunk.extend_from_slice(&1u32.to_le_bytes()); // R0
        chunk.extend_from_slice(&1u32.to_le_bytes()); // R1
        chunk.extend_from_slice(&1u32.to_le_bytes()); // R2
        chunk.extend_from_slice(&payload);

        let mut out = [0u8; 16];
        decompress_lzx_chunk(&chunk, &mut out).expect("lzx uncompressed");
        assert_eq!(out[2], 0xE8);
        assert_eq!(i32::from_le_bytes(out[3..7].try_into().unwrap()), 100);
    }

    #[test]
    fn chunk_table_handles_raw_passthrough_chunks() {
        // 2 chunks of 8 bytes each (total 16 bytes), both stored raw (comp_len == uncomp_len).
        let mut res = Vec::new();
        // Chunk table has (2 - 1) = 1 u32 entry = 8 (offset of chunk 1)
        res.extend_from_slice(&8u32.to_le_bytes());
        res.extend_from_slice(b"WIN_EFI!");
        res.extend_from_slice(b"RESTORE!");

        let reader = SliceReader(&res);
        let decoded = decompress_wim_resource(
            &reader,
            0,
            res.len() as u64,
            16,
            8,
            WimCompression::Lzx,
        )
        .expect("chunk table passthrough");
        assert_eq!(&decoded, b"WIN_EFI!RESTORE!");
    }
}
