// SPDX-FileCopyrightText: 2026 amivuln contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! bzip2 decompression on several threads.
//!
//! The blocks of a bzip2 file do not depend on each other. Each starts with a
//! 48-bit mark at any bit offset, so each can be cut out, given a header and
//! an end of its own and read by the usual decoder, which checks its CRC.
//!
//! A mark can also appear by chance inside a block. The two halves then fail
//! to decode, and the caller reads the file again in one piece.

use std::io::{self, Read};
use std::sync::mpsc::{Receiver, sync_channel};
use std::thread::Scope;

/// Threads used at most; the reader of the output is the limit past this.
pub(crate) const MAX_THREADS: usize = 8;
/// A block of 900 kB of repeated bytes expands to about 45 MB.
const MAX_BLOCK_BYTES: u64 = 48 * 1024 * 1024;
const BLOCK_MARK: u64 = 0x3141_5926_5359;
const END_MARK: u64 = 0x1772_4538_5090;
const MARK_BITS: usize = 48;

/// The bit ranges of the blocks, `None` when the file is not cut as expected:
/// the blocks must start right after the header and the last mark must be the
/// end of a stream.
pub(crate) fn blocks(data: &[u8]) -> Option<Vec<(usize, usize)>> {
    if !data.starts_with(b"BZh") {
        return None;
    }
    let mask = (1_u64 << MARK_BITS) - 1;
    let mut window = 0_u64;
    let mut marks = Vec::new();
    for (at, byte) in data.iter().enumerate() {
        for bit in 0..8 {
            window = ((window << 1) | u64::from((byte >> (7 - bit)) & 1)) & mask;
            if window == BLOCK_MARK || window == END_MARK {
                let start = (at * 8 + bit + 1).checked_sub(MARK_BITS)?;
                marks.push((start, window == BLOCK_MARK));
            }
        }
    }
    if marks.first() != Some(&(32, true)) || marks.last().is_none_or(|m| m.1) {
        return None;
    }
    Some(
        marks
            .windows(2)
            .filter_map(|pair| match pair {
                [(start, true), (end, _)] => Some((*start, *end)),
                _ => None,
            })
            .collect(),
    )
}

/// Bits written most significant first.
#[derive(Default)]
struct Bits {
    out: Vec<u8>,
    pending: u64,
    held: u32,
}

impl Bits {
    fn push(&mut self, value: u64, count: u32) {
        self.pending = (self.pending << count) | (value & ((1_u64 << count) - 1));
        self.held += count;
        while self.held >= 8 {
            self.held -= 8;
            // The low byte of what is left above the bits still held.
            self.out.push((self.pending >> self.held).to_le_bytes()[0]);
        }
    }
}

/// The `count` bits (at most 32) at a bit offset.
fn bits_at(data: &[u8], at: usize, count: u32) -> Option<u64> {
    let first = at / 8;
    let skip = u32::try_from(at % 8).ok()?;
    let mut window = 0_u64;
    for i in 0..5 {
        window = (window << 8) | u64::from(data.get(first + i).copied().unwrap_or(0));
    }
    Some((window >> (40 - skip - count)) & ((1_u64 << count) - 1))
}

/// One block as a whole bzip2 stream.
fn alone(data: &[u8], (start, end): (usize, usize)) -> Option<Vec<u8>> {
    let mut bits = Bits {
        out: Vec::with_capacity((end - start) / 8 + 16),
        ..Bits::default()
    };
    // `9` is the largest block size, so it reads a block of any.
    for byte in *b"BZh9" {
        bits.push(u64::from(byte), 8);
    }
    let mut at = start;
    while at < end {
        let count = u32::try_from((end - at).min(32)).ok()?;
        bits.push(bits_at(data, at, count)?, count);
        at += count as usize;
    }
    // The CRC of a stream of one block is the block's, which follows its mark.
    let crc = bits_at(data, start + MARK_BITS, 32)?;
    bits.push(END_MARK >> 24, 24);
    bits.push(END_MARK, 24);
    bits.push(crc, 32);
    bits.push(0, 7);
    Some(bits.out)
}

fn decode(data: &[u8], range: (usize, usize)) -> io::Result<Vec<u8>> {
    let stream = alone(data, range).ok_or_else(|| io::Error::other("bzip2 block out of range"))?;
    let mut out = Vec::new();
    bzip2_rs::DecoderReader::new(stream.as_slice())
        .take(MAX_BLOCK_BYTES + 1)
        .read_to_end(&mut out)?;
    if out.len() as u64 > MAX_BLOCK_BYTES {
        return Err(io::Error::other("bzip2 block expands too much"));
    }
    Ok(out)
}

/// The decompressed bytes, in order, as the threads of a scope produce them.
pub(crate) struct Parallel {
    /// Block `i` comes from thread `i % threads`.
    from: Vec<Receiver<io::Result<Vec<u8>>>>,
    next: usize,
    total: usize,
    block: io::Cursor<Vec<u8>>,
}

impl Parallel {
    /// Starts `threads` threads on the blocks. Each holds at most two blocks
    /// that were not read yet.
    pub(crate) fn start<'scope, 'env>(
        scope: &'scope Scope<'scope, 'env>,
        data: &'env [u8],
        blocks: &'env [(usize, usize)],
        threads: usize,
    ) -> Self {
        let from = (0..threads)
            .map(|first| {
                let (send, receive) = sync_channel(1);
                scope.spawn(move || {
                    for range in blocks.iter().skip(first).step_by(threads) {
                        // The reader is gone: nothing left to do.
                        if send.send(decode(data, *range)).is_err() {
                            break;
                        }
                    }
                });
                receive
            })
            .collect();
        Self {
            from,
            next: 0,
            total: blocks.len(),
            block: io::Cursor::default(),
        }
    }
}

impl Read for Parallel {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let read = self.block.read(buf)?;
            if read > 0 || buf.is_empty() || self.next == self.total {
                return Ok(read);
            }
            let block = self
                .from
                .get(self.next % self.from.len())
                .and_then(|r| r.recv().ok())
                .ok_or_else(|| io::Error::other("a bzip2 thread stopped"))??;
            self.block = io::Cursor::new(block);
            self.next += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `text()` compressed with 100 kB blocks (`bzip2 -1`).
    const BLOCKS: &[u8] = include_bytes!("../../../tests/fixtures/bzip2/lines.bz2");

    fn text() -> Vec<u8> {
        (0..40_000)
            .flat_map(|i| format!("line {i}\n").into_bytes())
            .collect()
    }

    fn read_all(data: &[u8], threads: usize) -> io::Result<Vec<u8>> {
        let blocks = blocks(data).ok_or_else(|| io::Error::other("not cut"))?;
        std::thread::scope(|scope| {
            let mut out = Vec::new();
            Parallel::start(scope, data, &blocks, threads).read_to_end(&mut out)?;
            Ok(out)
        })
    }

    #[test]
    fn the_blocks_come_out_in_order() {
        assert!(blocks(BLOCKS).unwrap().len() > 3);
        for threads in [1, 3, 8] {
            assert_eq!(read_all(BLOCKS, threads).unwrap(), text(), "{threads}");
        }
        let twice = [BLOCKS, BLOCKS].concat();
        assert_eq!(read_all(&twice, 4).unwrap(), [text(), text()].concat());
    }

    #[test]
    fn damage_is_an_error_and_never_other_bytes() {
        assert!(blocks(b"not bzip2").is_none());
        // Cut short: no end mark.
        assert!(blocks(&BLOCKS[..BLOCKS.len() / 2]).is_none());
        let mut broken = BLOCKS.to_vec();
        let middle = broken.len() / 2;
        broken[middle] ^= 0xff;
        assert!(read_all(&broken, 4).is_err());
    }
}
