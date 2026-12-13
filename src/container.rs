// SPDX-License-Identifier: GPL-3.0-or-later
//! Two fixed key slots precede the transactional data store. Key rotations never
//! append password envelopes to the database's copy-on-write page history.
use anyhow::{ensure, Context, Result};
use redb::{backends::FileBackend, StorageBackend};
use std::{
    io,
    sync::atomic::{AtomicU64, Ordering},
};

const PAGE: usize = 4096;
const START: u64 = (2 * PAGE) as u64;
const V3: &[u8; 8] = b"FOLDAR03";
const V5: &[u8; 8] = b"QUICKA05";
const V4: &[u8; 8] = b"FOLDAR04";
const RESERVED: u64 = 216; // signature, 137-byte key slot, alignment, 64-byte pointer
const FIRST: u64 = PAGE as u64 - RESERVED;

#[derive(Debug)]
pub struct Body {
    file: FileBackend,
    packed: bool,
    pub(crate) v4: bool,
    pub(crate) v5: bool,
    logical: AtomicU64,
}
impl Body {
    pub fn open(file: FileBackend) -> Result<Self> {
        let len = file.len()?;
        let matches = |magic: &[u8]| -> Result<bool> {
            Ok((len >= 8 && file.read(0, 8)? == magic)
                || (len >= PAGE as u64 + 8 && file.read(PAGE as u64, 8)? == magic))
        };
        let v5 = len == 0 || matches(V5)?;
        let v4 = v5 || matches(V4)?;
        let packed = v4 || matches(V3)?;
        let logical = if packed && len > 0 {
            ensure!(
                len >= PAGE as u64 + RESERVED,
                "truncated interleaved header"
            );
            len - 2 * RESERVED
        } else {
            0
        };
        Ok(Self {
            file,
            packed,
            v4,
            v5,
            logical: AtomicU64::new(logical),
        })
    }
    pub fn packed(&self) -> bool {
        self.packed
    }
    pub fn initialize(&self) -> Result<()> {
        ensure!(self.packed && self.file.len()? == 0, "archive is not empty");
        self.file.set_len(PAGE as u64 + RESERVED)?;
        for off in [0, PAGE as u64] {
            self.file.write(off, V5)?;
        }
        Ok(())
    }
    fn key_at(&self, index: usize) -> u64 {
        (index * PAGE) as u64 + if self.packed { 8 } else { 0 }
    }
    fn key_size(&self) -> usize {
        if self.packed {
            137
        } else {
            PAGE
        }
    }
    pub fn read_pointer(&self, slot: u64) -> Result<Vec<u8>> {
        if self.packed {
            Ok(self.file.read(slot * PAGE as u64 + 152, 64)?)
        } else {
            Ok(self.read(if slot == 0 { 8 } else { 4096 }, 64)?)
        }
    }
    pub fn write_pointer(&self, slot: u64, p: &[u8; 64]) -> Result<()> {
        if self.packed {
            self.file.write(slot * PAGE as u64 + 152, p)?;
        } else {
            self.write(if slot == 0 { 8 } else { 4096 }, p)?;
        }
        Ok(())
    }
    fn offset(&self, n: u64) -> io::Result<u64> {
        let overhead = if !self.packed {
            START
        } else if n < FIRST {
            RESERVED
        } else {
            2 * RESERVED
        };
        n.checked_add(overhead)
            .ok_or_else(|| io::Error::other("archive offset overflow"))
    }
    // A logical I/O can cross the second copy of the control records.
    fn first_part(&self, at: u64, len: usize) -> usize {
        if self.packed && at < FIRST {
            len.min((FIRST - at) as usize)
        } else {
            len
        }
    }
    pub fn write_slot(&self, index: usize, generation: u64, envelope: &[u8]) -> Result<()> {
        ensure!(envelope.len() == 97, "invalid envelope size");
        let mut slot = vec![0; self.key_size()];
        slot[..8].copy_from_slice(&generation.to_le_bytes());
        slot[8..105].copy_from_slice(envelope);
        let sum = blake3::hash(&slot[..105]);
        slot[105..137].copy_from_slice(sum.as_bytes());
        self.file.write(self.key_at(index), &slot)?;
        self.file.sync_data(false)?;
        Ok(())
    }
    pub fn clear_slot(&self, index: usize) -> Result<()> {
        self.file
            .write(self.key_at(index), &vec![0; self.key_size()])?;
        self.file.sync_data(false)?;
        Ok(())
    }
    pub fn active(&self) -> Result<(usize, u64, Vec<u8>, bool)> {
        ensure!(self.len()? > 0, "truncated archive");
        let mut valid = Vec::new();
        let mut dirty = [false; 2];
        for (index, flag) in dirty.iter_mut().enumerate() {
            let slot = self.file.read(self.key_at(index), self.key_size())?;
            *flag = slot.iter().any(|b| *b != 0);
            if slot[8..17] == *b"FoldArc/1"
                && blake3::hash(&slot[..105]).as_bytes() == &slot[105..137]
            {
                valid.push((
                    u64::from_le_bytes(slot[..8].try_into()?),
                    index,
                    slot[8..105].to_vec(),
                ));
            }
        }
        let (generation, index, env) = valid
            .into_iter()
            .max_by_key(|r| r.0)
            .context("invalid QuickArchive key slots")?;
        Ok((index, generation, env, dirty[1 - index]))
    }
}
impl StorageBackend for Body {
    fn len(&self) -> io::Result<u64> {
        if self.packed {
            return Ok(self.logical.load(Ordering::Relaxed));
        }
        self.file
            .len()?
            .checked_sub(START)
            .ok_or_else(|| io::Error::other("truncated archive"))
    }
    fn read(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let n = self.first_part(offset, len);
        let mut bytes = self.file.read(self.offset(offset)?, n)?;
        if n < len {
            bytes.extend(self.file.read(self.offset(FIRST)?, len - n)?);
        }
        Ok(bytes)
    }
    fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| io::Error::other("archive offset overflow"))?;
        let n = self.first_part(offset, data.len());
        self.file.write(self.offset(offset)?, &data[..n])?;
        if n < data.len() {
            self.file.write(self.offset(FIRST)?, &data[n..])?;
        }
        if self.packed {
            self.logical.fetch_max(end, Ordering::Relaxed);
        }
        Ok(())
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        if self.packed {
            self.file.set_len(
                len.checked_add(2 * RESERVED)
                    .ok_or_else(|| io::Error::other("archive length overflow"))?
                    .max(PAGE as u64 + RESERVED),
            )?;
            // The second control record sets a physical floor. Clear any
            // discarded append or catalog still inside the unused first span.
            if len < FIRST {
                self.file.write(
                    self.offset(len)?,
                    &[0; FIRST as usize][..(FIRST - len) as usize],
                )?;
            }
            self.logical.store(len, Ordering::Relaxed);
            Ok(())
        } else {
            self.file.set_len(self.offset(len)?)
        }
    }
    fn sync_data(&self, eventual: bool) -> io::Result<()> {
        self.file.sync_data(eventual)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cross_sector_io_preserves_both_controls() {
        let f = tempfile::tempfile().unwrap();
        let body = Body::open(FileBackend::new(f.try_clone().unwrap()).unwrap()).unwrap();
        body.initialize().unwrap();
        for slot in 0..2 {
            body.write_pointer(slot, &[slot as u8 + 1; 64]).unwrap();
        }
        let bytes: Vec<u8> = (0..7900).map(|i| (i % 251) as u8).collect();
        body.write(0, &bytes).unwrap();
        for i in [FIRST - 1, FIRST, FIRST + 1] {
            assert_eq!(body.read(i, 7).unwrap(), bytes[i as usize..i as usize + 7]);
        }
        assert_eq!(body.read(0, bytes.len()).unwrap(), bytes);
        body.set_len(77).unwrap();
        assert_eq!(f.metadata().unwrap().len(), PAGE as u64 + RESERVED);
        assert_eq!(body.read(0, 77).unwrap(), bytes[..77]);
        for slot in 0..2 {
            assert_eq!(body.read_pointer(slot).unwrap(), vec![slot as u8 + 1; 64]);
        }
    }
}
