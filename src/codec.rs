// SPDX-License-Identifier: GPL-3.0-or-later
use crate::strong::{self, BZIP, PPM10, PPM16, PPM6};
use anyhow::{bail, ensure, Result};
use std::io::{Cursor, Read, Write};

// Leave room for record framing and authentication in a 1 MiB database page allocation.
pub const BLOCK: usize = 1024 * 1024 - 256;
const LIMIT: usize = BLOCK + 65536;
const DELTA: u8 = 1;
const DEFLATE: u8 = 2;
const BROTLI: u8 = 3;
pub const PERIOD: u8 = 4;
pub const PCM16: u8 = 5;
pub const LZMA2: u8 = 6;
const DICT: u32 = 1 << 20;
// Stable format IDs. Each pipeline runs from left to right.
const CHAINS: &[&[u8]] = &[
    &[],
    &[BZIP],
    &[PPM6],
    &[PPM10],
    &[PPM16],
    &[PCM16, BZIP],
    &[LZMA2],
    &[DELTA, LZMA2],
    &[PCM16, LZMA2],
    &[PCM16],
    &[PCM16, BROTLI],
    &[PCM16, DEFLATE],
    &[PERIOD],
    &[DELTA, PERIOD],
    &[PERIOD, BROTLI],
    &[PERIOD, DEFLATE],
    &[DELTA],
    &[DEFLATE],
    &[BROTLI],
    &[DELTA, DEFLATE],
    &[DELTA, BROTLI],
    &[DEFLATE, BROTLI],
    &[BROTLI, DEFLATE],
    &[DELTA, DEFLATE, BROTLI],
    &[DELTA, BROTLI, DEFLATE],
];

// A prefix-function scan finds the shortest repeating seed, including
// a final partial repeat. The original size plus that seed is reversible.
fn period(src: &[u8]) -> Vec<u8> {
    let mut prefix = vec![0u32; src.len()];
    for i in 1..src.len() {
        let mut j = prefix[i - 1] as usize;
        while j > 0 && src[i] != src[j] {
            j = prefix[j - 1] as usize;
        }
        if src[i] == src[j] {
            j += 1
        }
        prefix[i] = j as u32;
    }
    let seed = src.len() - prefix.last().copied().unwrap_or(0) as usize;
    let mut out = (src.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(&src[..seed]);
    out
}
// Split the high and low bytes of successive 16-bit differences into
// separate planes. An odd tail byte passes through unchanged.
fn pcm16(src: &[u8], inverse: bool) -> Vec<u8> {
    let words = src.len() / 2;
    let mut prev = 0u16;
    let mut dst = src.to_vec();
    for i in 0..words {
        if inverse {
            let d = u16::from_le_bytes([src[i], src[words + i]]);
            prev = prev.wrapping_add(d);
            dst[2 * i..2 * i + 2].copy_from_slice(&prev.to_le_bytes());
        } else {
            let now = u16::from_le_bytes([src[2 * i], src[2 * i + 1]]);
            let [lo, hi] = now.wrapping_sub(prev).to_le_bytes();
            dst[i] = lo;
            dst[words + i] = hi;
            prev = now;
        }
    }
    dst
}
fn forward(id: u8, src: &[u8]) -> Result<Vec<u8>> {
    Ok(match id {
        BZIP..=PPM16 => strong::encode(id, src)?,
        PCM16 => pcm16(src, false),
        LZMA2 => {
            let mut opts = lzma_rust2::Lzma2Options::with_preset(9);
            opts.lzma_options.dict_size = (src.len() as u32).clamp(4096, DICT);
            let mut writer = lzma_rust2::Lzma2Writer::new(Vec::new(), opts);
            writer.write_all(src)?;
            writer.finish()?
        }
        PERIOD => period(src),
        DELTA => src
            .iter()
            .scan(0u8, |prev, &x| {
                let d = x.wrapping_sub(*prev);
                *prev = x;
                Some(d)
            })
            .collect(),
        DEFLATE => {
            let mut w = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
            w.write_all(src)?;
            w.finish()?
        }
        BROTLI => {
            let mut out = Vec::new();
            brotli::CompressorReader::new(Cursor::new(src), 32768, 11, 22).read_to_end(&mut out)?;
            out
        }
        _ => bail!("unknown codec"),
    })
}
fn search(
    prefix: &mut Vec<u8>,
    src: &[u8],
    best: &mut Vec<u8>,
    sizes: &mut Vec<(Vec<u8>, usize)>,
    max_codec: u8,
) -> Result<()> {
    for id in [
        DELTA, DEFLATE, BROTLI, PERIOD, PCM16, LZMA2, BZIP, PPM6, PPM10, PPM16,
    ] {
        if id > max_codec {
            continue;
        }
        prefix.push(id);
        if CHAINS.contains(&prefix.as_slice()) {
            let next = forward(id, src)?;
            sizes.push((prefix.clone(), 1 + prefix.len() + next.len()));
            if next.len() <= LIMIT {
                if 1 + prefix.len() + next.len() < best.len() {
                    best.clear();
                    best.push(prefix.len() as u8);
                    best.extend_from_slice(prefix);
                    best.extend_from_slice(&next);
                }
                search(prefix, &next, best, sizes, max_codec)?;
            }
        }
        prefix.pop();
    }
    Ok(())
}
pub fn encode(src: &[u8]) -> Result<(Vec<u8>, Vec<(Vec<u8>, usize)>)> {
    encode_for(src, PPM16)
}
pub fn encode_for(src: &[u8], max_codec: u8) -> Result<(Vec<u8>, Vec<(Vec<u8>, usize)>)> {
    let mut best = vec![0];
    best.extend_from_slice(src);
    let mut sizes = vec![(vec![], best.len())];
    search(&mut vec![], src, &mut best, &mut sizes, max_codec)?;
    Ok((best, sizes))
}
pub fn name(chain: &[u8]) -> String {
    if chain.is_empty() {
        return "stored".into();
    }
    chain
        .iter()
        .map(|id| match *id {
            BZIP => "bzip2",
            PPM6 => "ppmd6",
            PPM10 => "ppmd10",
            PPM16 => "ppmd16",
            LZMA2 => "lzma2",
            PCM16 => "pcm16",
            PERIOD => "period",
            DELTA => "delta",
            DEFLATE => "deflate",
            BROTLI => "brotli",
            _ => "unknown",
        })
        .collect::<Vec<_>>()
        .join("+")
}
pub fn decode(src: &[u8]) -> Result<Vec<u8>> {
    ensure!(!src.is_empty(), "empty record");
    let end = 1 + usize::from(src[0]);
    ensure!(end <= src.len(), "invalid pipeline");
    let chain = &src[1..end];
    ensure!(CHAINS.contains(&chain), "unsupported pipeline");
    let mut data = src[end..].to_vec();
    for &id in chain.iter().rev() {
        if id == PCM16 {
            data = pcm16(&data, true);
            continue;
        }
        if id == PERIOD {
            ensure!(data.len() >= 4, "truncated period header");
            let size = u32::from_le_bytes(data[..4].try_into()?) as usize;
            let seed = &data[4..];
            ensure!(
                size <= LIMIT && seed.len() <= size && (!seed.is_empty() || size == 0),
                "invalid repeat length"
            );
            data = seed.iter().copied().cycle().take(size).collect();
            continue;
        }
        if id == DELTA {
            let mut prev = 0u8;
            for x in &mut data {
                prev = prev.wrapping_add(*x);
                *x = prev;
            }
            continue;
        }
        let reader: Box<dyn Read> = match id {
            BZIP..=PPM16 => strong::reader(id, &data)?,
            LZMA2 => Box::new(lzma_rust2::Lzma2Reader::new(data.as_slice(), DICT, None)),
            DEFLATE => Box::new(flate2::read::DeflateDecoder::new(data.as_slice())),
            BROTLI => Box::new(brotli::Decompressor::new(data.as_slice(), 32768)),
            _ => bail!("unknown codec"),
        };
        let mut out = Vec::new();
        reader.take((LIMIT + 1) as u64).read_to_end(&mut out)?;
        ensure!(out.len() <= LIMIT, "decoded stage exceeds format limit");
        data = out;
    }
    ensure!(data.len() <= BLOCK, "oversized chunk");
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_pipeline_reverses_partial_periods_and_literals() {
        for src in [&b"abcabcab"[..], &b"unrelated literals"[..], &b""[..]] {
            for chain in CHAINS {
                let mut data = src.to_vec();
                for &id in *chain {
                    data = forward(id, &data).unwrap();
                }
                let mut record = vec![chain.len() as u8];
                record.extend_from_slice(chain);
                record.extend(data);
                assert_eq!(decode(&record).unwrap(), src);
            }
        }
    }
    #[test]
    fn period_bounds() {
        assert!(decode(&[1, PERIOD, 255, 255, 255, 255, 65]).is_err());
    }
}
