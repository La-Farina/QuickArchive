// SPDX-License-Identifier: GPL-3.0-or-later
//! Dense ciphertext records followed by a compressed, authenticated catalog.
//! Offsets are relative to the body, which follows the password slots.
use crate::{
    codec,
    container::Body,
    crypto::{self, Keys},
    store::{self, Archive, Entry, Kind},
};
use crate::{delta, strong};
use anyhow::{ensure, Context, Result};
use bincode::Options;
#[path = "compact_index.rs"]
mod compact_index;
type Bases = BTreeMap<Id, Id>;
type Signatures = BTreeMap<Id, delta::Signature>;
type Candidates = BTreeMap<(usize, u64), Vec<Id>>;
use redb::StorageBackend;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    os::unix::ffi::OsStrExt,
    path::Path,
};

const MAGIC: &[u8; 8] = b"FOLDPK02";
fn catalog_aad(body: &Body) -> &'static [u8] {
    if body.v5 {
        b"QUICKPK05"
    } else if body.v4 {
        b"FOLDPK04"
    } else if body.packed() {
        b"FOLDPK03"
    } else {
        MAGIC
    }
}
fn data_start(body: &Body) -> u64 {
    if body.packed() {
        0
    } else {
        4160
    }
}
type Id = [u8; 32];
type TinyBlocks = BTreeMap<Id, Vec<u8>>;
const TINY_MAX: usize = 1024;
fn text_limit(body: &Body) -> usize {
    if body.v5 {
        256 * 1024
    } else {
        16 * 1024
    }
}
const TINY_POOL: usize = 4 * 1024 * 1024;
#[derive(Clone, Copy, Serialize, Deserialize)]
struct Span {
    at: u64,
    len: u64,
}
impl Span {
    fn end(self) -> Result<u64> {
        self.at.checked_add(self.len).context("offset overflow")
    }
}
#[derive(Serialize, Deserialize)]
struct Member {
    entry: Entry,
    runs: Vec<(Id, u64)>,
}
#[derive(Default, Serialize, Deserialize)]
struct Index {
    files: BTreeMap<Vec<u8>, Member>,
    blocks: BTreeMap<Id, Vec<Span>>,
}

pub fn is_dense(body: &Body) -> Result<bool> {
    Ok(body.packed() || (body.len()? >= 8 && body.read(0, 8)? == MAGIC))
}
pub struct Dense<'a> {
    body: &'a Body,
    keys: &'a Keys,
    index: Index,
    tiny: TinyBlocks,
    bases: Bases,
    signatures: Signatures,
    candidates: Candidates,
    tiny_bytes: usize,
    original_end: u64,
    generation: u64,
    pending: Vec<(Id, u64)>,
}

impl<'a> Dense<'a> {
    pub fn open(body: &'a Body, keys: &'a Keys, new: bool) -> Result<Self> {
        if new {
            body.set_len(data_start(body))?;
            if !body.packed() {
                body.write(0, MAGIC)?;
            }
            return Ok(Self {
                body,
                keys,
                index: Index::default(),
                tiny: TinyBlocks::new(),
                bases: Bases::new(),
                signatures: Signatures::new(),
                candidates: Candidates::new(),
                tiny_bytes: 0,
                original_end: data_start(body),
                generation: 0,
                pending: vec![],
            });
        }
        let mut pointers = vec![];
        for slot in 0..2 {
            let p = body.read_pointer(slot)?;
            if keys.id(9, &[&p[..24]]) != p[24..56] {
                continue;
            }
            let num = |n: usize| u64::from_le_bytes(p[n..n + 8].try_into().unwrap());
            pointers.push((
                num(0),
                Span {
                    at: num(8),
                    len: num(16),
                },
            ));
        }
        let (generation, s) = pointers
            .into_iter()
            .max_by_key(|r| r.0)
            .context("invalid compact archive pointers")?;
        let end = s.end()?;
        ensure!(
            s.at >= data_start(body) && end <= body.len()?,
            "truncated compact archive"
        );
        let plain = crypto::open(
            &keys.meta,
            catalog_aad(body),
            &body.read(s.at, s.len.try_into()?)?,
        )?;
        ensure!(plain.len() >= 8, "short catalog");
        let size = u64::from_le_bytes(plain[..8].try_into()?);
        let mut bytes = Vec::new();
        let reader: Box<dyn Read> = if !body.packed() {
            Box::new(flate2::read::DeflateDecoder::new(&plain[8..]))
        } else {
            let (&codec, payload) = plain[8..].split_first().context("missing catalog codec")?;
            match codec {
                0 => Box::new(payload),
                1 => Box::new(flate2::read::DeflateDecoder::new(payload)),
                2 => Box::new(brotli::Decompressor::new(payload, 32768)),
                id if body.v5 && strong::STAGES.contains(&id) => strong::reader(id, payload)?,
                _ => anyhow::bail!("unknown catalog codec"),
            }
        };
        reader
            .take(size.checked_add(1).context("catalog size overflow")?)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 == size, "catalog length mismatch");
        let (index, tiny, bases, signatures) = if body.v4 {
            compact_index::decode(&bytes, keys)?
        } else {
            let (index, tiny) = if body.packed() {
                bincode::DefaultOptions::new()
                    .with_limit(size)
                    .deserialize(&bytes)?
            } else {
                (bincode::deserialize(&bytes)?, TinyBlocks::new())
            };
            (index, tiny, Bases::new(), Signatures::new())
        };
        let mut candidates = Candidates::new();
        for (id, sig) in &signatures {
            Self::remember(&mut candidates, *id, *sig);
        }
        let tiny_bytes = tiny.values().try_fold(0usize, |sum, b| {
            sum.checked_add(b.len())
                .context("tiny pool length overflow")
        })?;
        ensure!(tiny_bytes <= TINY_POOL, "oversized tiny block pool");
        let st = Self {
            body,
            keys,
            index,
            tiny,
            tiny_bytes,
            bases,
            signatures,
            candidates,
            original_end: end,
            generation,
            pending: vec![],
        };
        st.validate(s.at)?;
        if body.len()? > end {
            body.set_len(end)?;
        } // discard a torn, unpublished append
        Ok(st)
    }
    fn validate(&self, index_start: u64) -> Result<()> {
        for (id, b) in &self.tiny {
            ensure!(
                !b.is_empty()
                    && b.len()
                        <= if self.body.v4 {
                            text_limit(self.body)
                        } else {
                            TINY_MAX
                        }
                    && !self.index.blocks.contains_key(id)
                    && self.keys.id(1, &[b]) == *id,
                "invalid inline chunk"
            );
        }
        for (id, base) in &self.bases {
            ensure!(
                self.index.blocks.contains_key(id)
                    && self.index.blocks.contains_key(base)
                    && !self.bases.contains_key(base),
                "invalid delta dependency"
            );
        }
        for id in self.signatures.keys() {
            ensure!(
                self.index.blocks.contains_key(id) && !self.bases.contains_key(id),
                "invalid base signature"
            );
        }
        let mut spans = Vec::new();
        for extents in self.index.blocks.values() {
            let mut length = 0u64;
            for s in extents {
                ensure!(
                    s.len > 0 && s.at >= data_start(self.body) && s.end()? <= index_start,
                    "invalid payload extent"
                );
                length = length.checked_add(s.len).context("payload size overflow")?;
                spans.push(*s);
            }
            ensure!(
                (41..=(codec::BLOCK + 41) as u64).contains(&length),
                "invalid stored block length"
            );
        }
        spans.sort_unstable_by_key(|s| s.at);
        for pair in spans.windows(2) {
            ensure!(pair[0].end()? <= pair[1].at, "overlapping payloads")
        }
        for (path, m) in &self.index.files {
            store::check_path(m.entry.path())?;
            ensure!(path == &m.entry.path, "member identity mismatch");
            let mut blocks = 0u64;
            for (id, n) in &m.runs {
                ensure!(
                    *n > 0 && (self.index.blocks.contains_key(id) || self.tiny.contains_key(id)),
                    "invalid block reference"
                );
                blocks = blocks.checked_add(*n).context("block count overflow")?;
            }
            ensure!(
                blocks == m.entry.size.div_ceil(codec::BLOCK as u64),
                "invalid member length"
            );
        }
        Ok(())
    }
    pub fn abort(&self) -> Result<()> {
        if self.body.len()? > self.original_end {
            self.body.set_len(self.original_end)?;
        }
        Ok(())
    }
    fn unpack(&self, id: &Id) -> Result<Vec<u8>> {
        if let Some(b) = self.tiny.get(id) {
            return Ok(b.clone());
        }
        let record = self.record(id)?;
        let bytes = if let Some(base) = self.bases.get(id) {
            let base_bytes = codec::decode(&self.record(base)?)?;
            ensure!(
                self.keys.id(1, &[&base_bytes]) == *base,
                "base checksum mismatch"
            );
            delta::decode(&base_bytes, &record)?
        } else {
            codec::decode(&record)?
        };
        ensure!(
            self.keys.id(1, &[&bytes]) == *id,
            "payload checksum mismatch"
        );
        Ok(bytes)
    }
    fn record(&self, id: &Id) -> Result<Vec<u8>> {
        let mut record = Vec::new();
        for s in self.index.blocks.get(id).context("missing payload")? {
            record.extend(self.body.read(s.at, s.len.try_into()?)?);
        }
        crypto::open(&self.keys.data, id, &record)
    }
    fn remember(map: &mut Candidates, id: Id, signature: delta::Signature) {
        for (i, x) in signature.into_iter().enumerate() {
            let v = map.entry((i, x)).or_default();
            if v.len() == 3 {
                v.remove(0);
            }
            v.push(id);
        }
    }
    fn choose_record(&mut self, id: Id, bytes: &[u8], mut best: Vec<u8>) -> Result<Vec<u8>> {
        if !self.body.v4 || bytes.len() < 16384 || best.len() < 256 {
            return Ok(best);
        }
        let sig = delta::signature(bytes);
        let mut scores = BTreeMap::new();
        for (i, x) in sig.iter().enumerate() {
            if let Some(ids) = self.candidates.get(&(i, *x)) {
                for base in ids {
                    *scores.entry(*base).or_insert(0u8) += 1;
                }
            }
        }
        let mut ranked: Vec<_> = scores.into_iter().collect();
        ranked.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        let mut winner = None;
        for (base, _) in ranked.into_iter().take(2) {
            let original = self.unpack(&base)?;
            let trial = delta::encode(&original, bytes)?;
            // Reserve enough bytes for catalog references and framing.
            if trial.len() + 96 < best.len() {
                ensure!(
                    delta::decode(&original, &trial)? == bytes,
                    "delta round-trip failure"
                );
                winner = Some(base);
                best = trial;
            }
        }
        if let Some(base) = winner {
            self.bases.insert(id, base);
        } else {
            self.signatures.insert(id, sig);
            Self::remember(&mut self.candidates, id, sig);
        }
        Ok(best)
    }
    fn persist_record(&mut self, id: Id, encoded: &[u8]) -> Result<()> {
        let record = crypto::seal(&self.keys.data, &id, encoded)?;
        let at = self.body.len()?;
        self.body.write(at, &record)?;
        self.index.blocks.insert(
            id,
            vec![Span {
                at,
                len: record.len() as u64,
            }],
        );
        Ok(())
    }
    // When the user removes a base member, promote a surviving revision.
    // Append replacements before publishing so the old catalog stays usable.
    fn release_removed_bases(&mut self, live: &BTreeSet<Id>) -> Result<()> {
        let mut groups: BTreeMap<Id, Vec<Id>> = BTreeMap::new();
        for (&id, &base) in &self.bases {
            if live.contains(&id) && !live.contains(&base) {
                groups.entry(base).or_default().push(id);
            }
        }
        for (base, ids) in groups {
            let original = self.unpack(&base)?;
            let mut promoted: Option<(Id, Vec<u8>)> = None;
            for id in ids {
                let bytes = delta::decode(&original, &self.record(&id)?)?;
                ensure!(
                    self.keys.id(1, &[&bytes]) == id,
                    "revision checksum mismatch"
                );
                let mut encoded = self.encode_block(&bytes)?;
                self.bases.remove(&id);
                if let Some((new, reference)) = &promoted {
                    let trial = delta::encode(reference, &bytes)?;
                    if trial.len() + 96 < encoded.len() {
                        ensure!(
                            delta::decode(reference, &trial)? == bytes,
                            "delta round-trip failure"
                        );
                        encoded = trial;
                        self.bases.insert(id, *new);
                    }
                }
                if !self.bases.contains_key(&id) {
                    if bytes.len() >= 16384 {
                        let sig = delta::signature(&bytes);
                        self.signatures.insert(id, sig);
                        Self::remember(&mut self.candidates, id, sig);
                    }
                    if promoted.is_none() {
                        promoted = Some((id, bytes));
                    }
                }
                self.persist_record(id, &encoded)?;
            }
        }
        Ok(())
    }
    fn encode_block(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let (encoded, _) = if self.body.v5 {
            codec::encode(bytes)?
        } else if self.body.packed() {
            codec::encode_for(bytes, codec::LZMA2)?
        } else {
            codec::encode_for(bytes, codec::PCM16)?
        };
        ensure!(
            codec::decode(&encoded)? == bytes,
            "codec round-trip failure"
        );
        Ok(encoded)
    }
    fn catalog(&self) -> Result<Vec<u8>> {
        let raw = if self.body.v4 {
            compact_index::encode(self)?
        } else if self.body.packed() {
            bincode::DefaultOptions::new().serialize(&(&self.index, &self.tiny))?
        } else {
            bincode::serialize(&self.index)?
        };
        let mut frame = (raw.len() as u64).to_le_bytes().to_vec();
        let mut w = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
        w.write_all(&raw)?;
        let deflate = w.finish()?;
        if self.body.packed() {
            let mut br = Vec::new();
            brotli::CompressorReader::new(raw.as_slice(), 32768, 9, 20).read_to_end(&mut br)?;
            let (mut id, mut best) = [(0, raw.as_slice()), (1, &deflate), (2, &br)]
                .into_iter()
                .min_by_key(|(_, data)| data.len())
                .map(|(id, data)| (id, data.to_vec()))
                .unwrap();
            if self.body.v5 {
                let mut high = Vec::new();
                brotli::CompressorReader::new(raw.as_slice(), 32768, 11, 22)
                    .read_to_end(&mut high)?;
                if high.len() < best.len() {
                    id = 2;
                    best = high;
                }
                for stage in strong::STAGES {
                    let trial = strong::encode(stage, &raw)?;
                    if trial.len() < best.len() {
                        id = stage;
                        best = trial;
                    }
                }
            }
            frame.push(id);
            frame.extend_from_slice(&best);
        } else {
            frame.extend_from_slice(&deflate)
        }
        crypto::seal(&self.keys.meta, catalog_aad(self.body), &frame)
    }
    // Publish only after all referenced records and the catalog are on disk.
    fn publish(&mut self, at: u64, bytes: &[u8]) -> Result<()> {
        self.body.write(at, bytes)?;
        self.body.sync_data(false)?;
        let generation = self
            .generation
            .checked_add(1)
            .context("generation overflow")?;
        let mut p = [0u8; 64];
        p[..8].copy_from_slice(&generation.to_le_bytes());
        p[8..16].copy_from_slice(&at.to_le_bytes());
        p[16..24].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
        let tag = self.keys.id(9, &[&p[..24]]);
        p[24..56].copy_from_slice(&tag);
        self.body.write_pointer(generation % 2, &p)?;
        self.body.sync_data(false)?;
        self.generation = generation;
        Ok(())
    }
    pub fn commit(&mut self) -> Result<()> {
        self.commit_with_checkpoint(|| Ok(()))
    }
    fn commit_with_checkpoint(&mut self, mut checkpoint: impl FnMut() -> Result<()>) -> Result<()> {
        let mut live: BTreeSet<_> = self
            .index
            .files
            .values()
            .flat_map(|m| m.runs.iter().map(|(id, _)| *id))
            .collect();
        self.release_removed_bases(&live)?;
        self.bases.retain(|id, _| live.contains(id));
        live.extend(self.bases.values().copied());
        self.signatures.retain(|id, _| live.contains(id));
        self.candidates.retain(|_, ids| {
            ids.retain(|id| live.contains(id));
            !ids.is_empty()
        });
        self.tiny.retain(|id, _| live.contains(id));
        self.tiny_bytes = self.tiny.values().map(Vec::len).sum();
        self.index.blocks.retain(|id, _| live.contains(id));
        let end = self.body.len()?;
        let catalog = self.catalog()?;
        self.publish(end, &catalog)?;
        checkpoint()?;
        let packed_end = self
            .index
            .blocks
            .values()
            .flatten()
            .try_fold(data_start(self.body), |n, s| {
                n.checked_add(s.len).context("archive size overflow")
            })?;
        if packed_end == end {
            return Ok(());
        }
        // Below packed_end, the complement of live extents is safe to overwrite.
        // Copy only the outlying ciphertext into those holes. No codec or key changes.
        let mut occupied: Vec<_> = self
            .index
            .blocks
            .values()
            .flatten()
            .filter(|s| s.at < packed_end)
            .copied()
            .collect();
        occupied.sort_unstable_by_key(|s| s.at);
        let mut holes = Vec::new();
        let mut pos = data_start(self.body);
        for s in occupied {
            if pos < s.at {
                holes.push(Span {
                    at: pos,
                    len: s.at - pos,
                });
            }
            pos = s.end()?.min(packed_end);
        }
        if pos < packed_end {
            holes.push(Span {
                at: pos,
                len: packed_end - pos,
            });
        }
        let mut hole = 0;
        for extents in self.index.blocks.values_mut() {
            if extents
                .iter()
                .all(|s| s.end().is_ok_and(|e| e <= packed_end))
            {
                continue;
            }
            let mut next = Vec::new();
            for s in extents.iter().copied() {
                let end = s.end()?;
                if s.at < packed_end {
                    next.push(Span {
                        at: s.at,
                        len: end.min(packed_end) - s.at,
                    });
                }
                let mut src = s.at.max(packed_end);
                while src < end {
                    let free = holes.get_mut(hole).context("invalid compaction layout")?;
                    let n = free.len.min(end - src);
                    let buf = self.body.read(src, n.try_into()?)?;
                    self.body.write(free.at, &buf)?;
                    next.push(Span {
                        at: free.at,
                        len: n,
                    });
                    src += n;
                    free.at += n;
                    free.len -= n;
                    if free.len == 0 {
                        hole += 1
                    }
                }
            }
            *extents = next;
        }
        ensure!(hole == holes.len(), "incomplete compaction");
        let final_catalog = self.catalog()?;
        let final_end = packed_end
            .checked_add(final_catalog.len() as u64)
            .context("archive size overflow")?;
        // Checkpoint the relocated records outside the final catalog's destination.
        // A crash during either pointer flip leaves a complete recoverable layout.
        self.publish(self.body.len()?.max(final_end), &final_catalog)?;
        checkpoint()?;
        self.publish(packed_end, &final_catalog)?;
        checkpoint()?;
        self.body.set_len(final_end)?;
        self.body.sync_data(false)?;
        Ok(())
    }
}

impl Archive for Dense<'_> {
    fn contains(&self, p: &Path) -> Result<bool> {
        Ok(self.index.files.contains_key(p.as_os_str().as_bytes()))
    }
    fn check_parent(&self, p: &Path) -> Result<()> {
        store::check_path(p)?;
        if let Some(parent) = p.parent().filter(|p| !p.as_os_str().is_empty()) {
            ensure!(
                self.index
                    .files
                    .get(parent.as_os_str().as_bytes())
                    .is_some_and(|m| m.entry.kind == Kind::Directory),
                "member parent is missing or is not a directory"
            );
        }
        Ok(())
    }
    fn scan(&self, mut visit: impl FnMut(Entry) -> Result<()>) -> Result<()> {
        for m in self.index.files.values() {
            visit(m.entry.clone())?;
        }
        Ok(())
    }
    fn visit_chunks(&self, e: &Entry, mut visit: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        if e.kind != Kind::File {
            return Ok(());
        }
        let mut rem = e.size;
        let mut hash = blake3::Hasher::new();
        for (id, count) in &self
            .index
            .files
            .get(&e.path)
            .context("missing member")?
            .runs
        {
            let bytes = self.unpack(id)?;
            for _ in 0..*count {
                ensure!(
                    bytes.len() as u64 == rem.min(codec::BLOCK as u64),
                    "invalid file length"
                );
                visit(&bytes)?;
                hash.update(&bytes);
                rem -= bytes.len() as u64;
            }
        }
        ensure!(
            rem == 0 && *hash.finalize().as_bytes() == e.content_hash,
            "file checksum mismatch"
        );
        Ok(())
    }
    fn remove(&mut self, p: &Path) -> Result<()> {
        store::check_path(p)?;
        ensure!(self.contains(p)?, "member {:?} not found", p);
        self.index
            .files
            .retain(|_, m| !m.entry.path().starts_with(p));
        Ok(())
    }
    fn ingest_block(&mut self, _: &Path, _: u64, bytes: &[u8]) -> Result<()> {
        let id = self.keys.id(1, &[bytes]);
        if let Some(old) = self.tiny.get(&id) {
            ensure!(old == bytes, "chunk identity collision");
        } else if self.index.blocks.contains_key(&id) {
            ensure!(self.unpack(&id)? == bytes, "chunk identity collision");
        } else {
            if self.body.packed()
                && (bytes.len() <= TINY_MAX
                    || (self.body.v4
                        && bytes.len() <= text_limit(self.body)
                        && std::str::from_utf8(bytes).is_ok()
                        && !bytes.contains(&0)))
                && self.tiny_bytes + bytes.len() <= TINY_POOL
            {
                self.tiny.insert(id, bytes.to_vec());
                self.tiny_bytes += bytes.len();
            } else {
                let encoded = self.encode_block(bytes)?;
                let encoded = self.choose_record(id, bytes, encoded)?;
                self.persist_record(id, &encoded)?;
            }
        }
        if let Some((prev, n)) = self.pending.last_mut() {
            if prev == &id {
                *n += 1;
                return Ok(());
            }
        }
        self.pending.push((id, 1));
        Ok(())
    }
    fn ingest_entry(&mut self, e: Entry) -> Result<()> {
        let runs = std::mem::take(&mut self.pending);
        self.index
            .files
            .insert(e.path.clone(), Member { entry: e, runs });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use redb::backends::FileBackend;

    #[test]
    fn reopen_after_each_compaction_checkpoint() {
        for stop in 1..=3 {
            let tmp = tempfile::tempfile().unwrap();
            let body = Body::open(FileBackend::new(tmp).unwrap()).unwrap();
            body.initialize().unwrap();
            let keys = Keys::new(&crypto::Key::new([42; 32]));
            let mut archive = Dense::open(&body, &keys, true).unwrap();
            let dir = tempfile::tempdir().unwrap();
            for name in ["drop", "keep"] {
                let path = dir.path().join(name);
                std::fs::write(&path, name.repeat(1093)).unwrap();
                archive.add(&path, Path::new(name), true, (0, 0)).unwrap();
            }
            archive.commit().unwrap();
            archive.remove(Path::new("drop")).unwrap();
            let mut phase = 0;
            assert!(archive
                .commit_with_checkpoint(|| {
                    phase += 1;
                    ensure!(phase != stop, "simulated interruption");
                    Ok(())
                })
                .is_err());
            drop(archive);
            let mut recovered = Dense::open(&body, &keys, false).unwrap();
            assert!(!recovered.contains(Path::new("drop")).unwrap());
            let mut bytes = Vec::new();
            recovered
                .scan(|e| recovered.stream(&e, &mut bytes))
                .unwrap();
            assert_eq!(bytes, b"keep".repeat(1093));
            recovered.commit().unwrap();
        }
    }

    #[test]
    fn legacy_conversion_preserves_metadata_and_existing_destination() {
        let dir = tempfile::tempdir().unwrap();
        let db = redb::Database::create(dir.path().join("old-db")).unwrap();
        let tx = db.begin_write().unwrap();
        let key = crypto::Key::new([27; 32]);
        let keys = Keys::new(&key);
        let mut old = store::Store::new(&tx, &keys, true).unwrap();
        let src = dir.path().join("source");
        std::fs::write(&src, b"stored file contents").unwrap();
        old.add(&src, Path::new("source"), false, (0, 0)).unwrap();
        old.finish().unwrap();
        let output = dir.path().join("new.fold");
        let envelope = crypto::wrap(&key, b"example").unwrap();
        crate::convert(&old, &output, &envelope, &key).unwrap();
        assert!(crate::convert(&old, &output, &envelope, &key).is_err());
        let body = Body::open(
            FileBackend::new(
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(output)
                    .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let new = Dense::open(&body, &keys, false).unwrap();
        old.scan(|entry| {
            let recovered = &new.index.files[&entry.path].entry;
            assert_eq!(bincode::serialize(&entry)?, bincode::serialize(recovered)?);
            let mut bytes = Vec::new();
            new.stream(recovered, &mut bytes)?;
            assert_eq!(bytes, b"stored file contents");
            Ok(())
        })
        .unwrap();
    }
}
