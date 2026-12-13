// SPDX-License-Identifier: GPL-3.0-or-later
//! One-hop differences against an independently decodable archive-local block.
use crate::codec::BLOCK;
use anyhow::{ensure, Result};
use std::io::{Read, Write};

pub type Signature = [u64; 4];
// Sample both ends so an insertion near one end can still find the base.
pub fn signature(bytes: &[u8]) -> Signature {
    let n = bytes.len();
    let step = (1usize << (n.ilog2() - 3)).min(n / 4);
    std::array::from_fn(|i| {
        let at = [step, step * 2, n - step - 32, n - step * 2 - 32][i];
        u64::from_le_bytes(
            blake3::hash(&bytes[at..at + 32]).as_bytes()[..8]
                .try_into()
                .unwrap(),
        )
    })
}
pub fn encode(base: &[u8], target: &[u8]) -> Result<Vec<u8>> {
    let prefix = base.iter().zip(target).take_while(|(a, b)| a == b).count();
    let suffix = base[prefix..]
        .iter()
        .rev()
        .zip(target[prefix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let mut splice = vec![0];
    splice.extend_from_slice(&(prefix as u32).to_le_bytes());
    splice.extend_from_slice(&(suffix as u32).to_le_bytes());
    splice.extend_from_slice(&target[prefix..target.len() - suffix]);
    if splice.len() <= 16 {
        return Ok(splice);
    }
    let mut best = splice;
    if base.len() == target.len() {
        let xor: Vec<_> = base.iter().zip(target).map(|(a, b)| a ^ b).collect();
        let mut w = flate2::write::DeflateEncoder::new(vec![1], flate2::Compression::best());
        w.write_all(&xor)?;
        let compressed = w.finish()?;
        if compressed.len() < best.len() {
            best = compressed;
        }
    }
    let copied = copy_runs(base, target);
    if copied.len() < best.len() {
        best = copied;
    }
    Ok(best)
}
// Index aligned seeds in the base and search at every byte in the target.
// A byte comparison verifies a candidate before a copy instruction is emitted.
fn copy_runs(base: &[u8], target: &[u8]) -> Vec<u8> {
    const SEED: usize = 32;
    let key = |s: &[u8]| u64::from_le_bytes(s[..8].try_into().unwrap());
    let mut seeds = std::collections::HashMap::new();
    for (i, word) in base.chunks_exact(SEED).enumerate() {
        seeds.entry(key(word)).or_insert(i * SEED);
    }
    let mut out = vec![2];
    let mut i = 0;
    let mut literal = 0;
    let emit = |out: &mut Vec<u8>, bytes: &[u8]| {
        if !bytes.is_empty() {
            out.push(0);
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(bytes);
        }
    };
    while i + SEED <= target.len() {
        if let Some(&j) = seeds.get(&key(&target[i..])) {
            if base[j..j + SEED] == target[i..i + SEED] {
                let n = SEED
                    + base[j + SEED..]
                        .iter()
                        .zip(&target[i + SEED..])
                        .take_while(|(a, b)| a == b)
                        .count();
                emit(&mut out, &target[literal..i]);
                out.push(1);
                out.extend_from_slice(&(n as u32).to_le_bytes());
                out.extend_from_slice(&(j as u32).to_le_bytes());
                i += n;
                literal = i;
                continue;
            }
        }
        i += 1;
    }
    emit(&mut out, &target[literal..]);
    out
}
pub fn decode(base: &[u8], delta: &[u8]) -> Result<Vec<u8>> {
    match delta.split_first() {
        Some((&0, rest)) if rest.len() >= 8 => {
            let p = u32::from_le_bytes(rest[..4].try_into()?) as usize;
            let s = u32::from_le_bytes(rest[4..8].try_into()?) as usize;
            ensure!(
                p <= base.len() && s <= base.len() - p && p + s + rest.len() - 8 <= BLOCK,
                "invalid delta lengths"
            );
            let mut out = base[..p].to_vec();
            out.extend_from_slice(&rest[8..]);
            out.extend_from_slice(&base[base.len() - s..]);
            Ok(out)
        }
        Some((&1, rest)) => {
            let mut out = Vec::new();
            flate2::read::DeflateDecoder::new(rest)
                .take(base.len() as u64 + 1)
                .read_to_end(&mut out)?;
            ensure!(out.len() == base.len(), "invalid XOR delta length");
            for (x, b) in out.iter_mut().zip(base) {
                *x ^= b
            }
            Ok(out)
        }
        Some((&2, mut ops)) => {
            let mut out = Vec::new();
            while !ops.is_empty() {
                ensure!(ops.len() >= 5, "short delta instruction");
                let op = ops[0];
                let n = u32::from_le_bytes(ops[1..5].try_into()?) as usize;
                ops = &ops[5..];
                ensure!(
                    n > 0 && n <= BLOCK - out.len(),
                    "invalid instruction length"
                );
                match op {
                    0 => {
                        ensure!(n <= ops.len(), "short literal");
                        out.extend_from_slice(&ops[..n]);
                        ops = &ops[n..];
                    }
                    1 => {
                        ensure!(ops.len() >= 4, "short copy");
                        let at = u32::from_le_bytes(ops[..4].try_into()?) as usize;
                        ensure!(
                            at <= base.len() && n <= base.len() - at,
                            "copy outside base"
                        );
                        out.extend_from_slice(&base[at..at + n]);
                        ops = &ops[4..];
                    }
                    _ => anyhow::bail!("unknown copy instruction"),
                }
            }
            Ok(out)
        }
        _ => anyhow::bail!("invalid delta record"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn copy_operations_survive_shifted_and_rearranged_ranges() {
        let mut b = vec![0; 65536];
        getrandom::getrandom(&mut b).unwrap();
        let mut t = b[32768..].to_vec();
        t.extend_from_slice(b"new");
        t.extend_from_slice(&b[100..30000]);
        let encoded = encode(&b, &t).unwrap();
        assert_eq!(encoded[0], 2);
        assert!(encoded.len() < 256);
        assert_eq!(decode(&b, &encoded).unwrap(), t);
    }
    #[test]
    fn refuse_truncated_literal_and_out_of_bounds_copy() {
        assert!(decode(b"base", &[2, 0, 9, 0, 0, 0, 99]).is_err());
        assert!(decode(b"base", &[2, 1, 1, 0, 0, 0, 255, 255, 255, 255]).is_err());
    }
}
