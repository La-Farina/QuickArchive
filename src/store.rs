// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{
    codec,
    crypto::{self, Keys},
};
use anyhow::{bail, ensure, Context, Result};
use redb::{ReadableTable, Table, TableDefinition, WriteTransaction};
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsStr,
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path},
};
pub type Def = TableDefinition<'static, &'static [u8], &'static [u8]>;
pub const HEADER: Def = TableDefinition::new("header");
const ENTRIES: Def = TableDefinition::new("entries");
const BLOCKS: Def = TableDefinition::new("blocks");
const LINKS: Def = TableDefinition::new("file_blocks");
const GARBAGE: Def = TableDefinition::new("garbage");
const COUNTS: Def = TableDefinition::new("references");
type T<'a> = Table<'a, &'static [u8], &'static [u8]>;
pub fn get(t: &T, k: &[u8]) -> Result<Vec<u8>> {
    Ok(t.get(k)?
        .context("missing archive record")?
        .value()
        .to_vec())
}
fn put(t: &mut T, k: &[u8], v: &[u8]) -> Result<()> {
    t.insert(k, v)?;
    Ok(())
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Attr {
    pub mode: u32,
    pub at: (i64, i64),
    pub mt: (i64, i64),
    pub user: Vec<(Vec<u8>, Vec<u8>)>,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
pub enum Kind {
    File,
    Directory,
    Symlink(Vec<u8>),
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Entry {
    pub path: Vec<u8>,
    pub kind: Kind,
    pub size: u64,
    pub content_hash: [u8; 32],
    pub attr: Option<Attr>,
}
impl Entry {
    pub fn path(&self) -> &Path {
        Path::new(OsStr::from_bytes(&self.path))
    }
}
pub fn check_path(p: &Path) -> Result<()> {
    ensure!(
        !p.as_os_str().is_empty()
            && p.components().all(|c| matches!(c, Component::Normal(_)))
            && p.as_os_str()
                .as_bytes()
                .split(|b| *b == b'/')
                .all(|s| !s.is_empty() && s != b"." && s != b".." && !s.contains(&0)),
        "invalid member path {:?}",
        p
    );
    Ok(())
}
pub struct Store<'a> {
    keys: &'a Keys,
    entries: T<'a>,
    blocks: T<'a>,
    links: T<'a>,
    counts: T<'a>,
    garbage: T<'a>,
    head: T<'a>,
    digest: [u8; 32],
}
impl<'a> Store<'a> {
    pub fn new(tx: &'a WriteTransaction, keys: &'a Keys, init: bool) -> Result<Self> {
        let head = tx.open_table(HEADER)?;
        let digest = if init {
            [0; 32]
        } else {
            crypto::open(&keys.meta, b"catalog", &get(&head, b"catalog")?)?
                .as_slice()
                .try_into()?
        };
        Ok(Self {
            keys,
            entries: tx.open_table(ENTRIES)?,
            blocks: tx.open_table(BLOCKS)?,
            links: tx.open_table(LINKS)?,
            counts: tx.open_table(COUNTS)?,
            garbage: tx.open_table(GARBAGE)?,
            head,
            digest,
        })
    }
    fn mix(&mut self, id: &[u8], data: &[u8]) {
        let hash = self.keys.id(4, &[id, data]);
        for (a, b) in self.digest.iter_mut().zip(hash) {
            *a ^= b
        }
    }
    pub fn finish(&mut self) -> Result<()> {
        // Keep orphaned chunks until replacement inputs have had a chance to reuse them.
        while let Some((id, _)) = self.garbage.pop_first()? {
            self.blocks.remove(id.value())?;
            self.counts.remove(id.value())?;
        }
        put(
            &mut self.head,
            b"catalog",
            &crypto::seal(&self.keys.meta, b"catalog", &self.digest)?,
        )
    }
    fn parse(&self, id: &[u8], v: &[u8]) -> Result<Entry> {
        let bytes = crypto::open(&self.keys.meta, id, v)?;
        let e: Entry = bincode::deserialize(&bytes)?;
        check_path(e.path())?;
        ensure!(
            self.keys.id(0, &[&e.path]) == id,
            "member identity mismatch"
        );
        Ok(e)
    }
    pub fn scan(&self, mut visit: impl FnMut(Entry) -> Result<()>) -> Result<()> {
        let mut digest = [0; 32];
        for row in self.entries.iter()? {
            let (k, v) = row?;
            let h = self.keys.id(4, &[k.value(), v.value()]);
            for (a, b) in digest.iter_mut().zip(h) {
                *a ^= b
            }
            visit(self.parse(k.value(), v.value())?)?;
        }
        ensure!(self.digest == digest, "catalog integrity failure");
        Ok(())
    }
    fn count(&self, id: &[u8]) -> Result<u64> {
        Ok(u64::from_le_bytes(
            crypto::open(
                &self.keys.meta,
                &self.keys.id(3, &[id]),
                &get(&self.counts, id)?,
            )?
            .as_slice()
            .try_into()?,
        ))
    }
    fn set_count(&mut self, id: &[u8], n: u64) -> Result<()> {
        put(
            &mut self.counts,
            id,
            &crypto::seal(&self.keys.meta, &self.keys.id(3, &[id]), &n.to_le_bytes())?,
        )
    }
    fn link_id(&self, id: &[u8], n: u64) -> [u8; 32] {
        self.keys.id(2, &[id, &n.to_le_bytes()])
    }
    fn resolved(&self, link: &[u8]) -> Result<Vec<u8>> {
        crypto::open(&self.keys.meta, link, &get(&self.links, link)?)
    }
    fn unpack(&self, id: &[u8]) -> Result<Vec<u8>> {
        let data = codec::decode(&crypto::open(&self.keys.data, id, &get(&self.blocks, id)?)?)?;
        ensure!(self.keys.id(1, &[&data]) == id, "chunk hash mismatch");
        Ok(data)
    }
    fn add_block(&mut self, data: &[u8], link: &[u8]) -> Result<()> {
        let id = self.keys.id(1, &[data]);
        let n = if self.blocks.get(id.as_slice())?.is_some() {
            ensure!(self.unpack(&id)? == data, "chunk identity collision");
            let old = self.count(&id)?;
            if old == 0 {
                self.garbage.remove(id.as_slice())?;
            }
            old.checked_add(1).context("reference overflow")?
        } else {
            let (encoded, _) = codec::encode_for(data, codec::PERIOD)?;
            ensure!(codec::decode(&encoded)? == data, "codec round-trip failure");
            put(
                &mut self.blocks,
                &id,
                &crypto::seal(&self.keys.data, &id, &encoded)?,
            )?;
            1
        };
        self.set_count(&id, n)?;
        put(
            &mut self.links,
            link,
            &crypto::seal(&self.keys.meta, link, &id)?,
        )
    }
    pub fn visit_chunks(
        &self,
        e: &Entry,
        mut visit: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        if e.kind != Kind::File {
            return Ok(());
        }
        let id = self.keys.id(0, &[&e.path]);
        let mut rem = e.size;
        let mut hash = blake3::Hasher::new();
        for n in 0..rem.div_ceil(codec::BLOCK as u64) {
            let data = self.unpack(&self.resolved(&self.link_id(&id, n))?)?;
            ensure!(
                data.len() as u64 == rem.min(codec::BLOCK as u64),
                "invalid file length"
            );
            hash.update(&data);
            visit(&data)?;
            rem -= data.len() as u64;
        }
        ensure!(
            hash.finalize().as_bytes() == &e.content_hash,
            "file checksum mismatch"
        );
        Ok(())
    }
    pub fn remove(&mut self, p: &Path) -> Result<()> {
        check_path(p)?;
        let mut victims = vec![];
        self.scan(|e| {
            if e.path().starts_with(p) {
                victims.push(e)
            }
            Ok(())
        })?;
        ensure!(!victims.is_empty(), "member {:?} not found", p);
        for e in victims {
            let id = self.keys.id(0, &[&e.path]);
            for n in 0..e.size.div_ceil(codec::BLOCK as u64) {
                let link = self.link_id(&id, n);
                let block = self.resolved(&link)?;
                let count = self
                    .count(&block)?
                    .checked_sub(1)
                    .context("invalid chunk reference count")?;
                self.links.remove(link.as_slice())?;
                if count == 0 {
                    put(&mut self.garbage, &block, &[])?;
                }
                self.set_count(&block, count)?;
            }
            let bytes = get(&self.entries, &id)?;
            self.mix(&id, &bytes);
            self.entries.remove(id.as_slice())?;
        }
        Ok(())
    }
    pub fn check_parent(&self, p: &Path) -> Result<()> {
        check_path(p)?;
        if let Some(parent) = p.parent().filter(|s| !s.as_os_str().is_empty()) {
            let id = self.keys.id(0, &[parent.as_os_str().as_bytes()]);
            let data =
                get(&self.entries, &id).context("parent directory is missing from archive")?;
            ensure!(
                self.parse(&id, &data)?.kind == Kind::Directory,
                "member parent is not a directory"
            );
        }
        Ok(())
    }
}

pub trait Archive {
    fn scan(&self, visit: impl FnMut(Entry) -> Result<()>) -> Result<()>;
    fn visit_chunks(&self, e: &Entry, visit: impl FnMut(&[u8]) -> Result<()>) -> Result<()>;
    fn stream(&self, e: &Entry, mut dest: impl Write) -> Result<()> {
        self.visit_chunks(e, |bytes| Ok(dest.write_all(bytes)?))
    }
    fn remove(&mut self, p: &Path) -> Result<()>;
    fn check_parent(&self, p: &Path) -> Result<()>;
    fn contains(&self, p: &Path) -> Result<bool>;
    fn ingest_entry(&mut self, e: Entry) -> Result<()>;
    fn ingest_block(&mut self, p: &Path, n: u64, data: &[u8]) -> Result<()>;
    fn add(&mut self, src: &Path, p: &Path, strip: bool, archive: (u64, u64)) -> Result<()> {
        check_path(p)?;
        let m = fs::symlink_metadata(src).with_context(|| format!("reading {:?}", src))?;
        ensure!(
            (m.dev(), m.ino()) != archive,
            "archive encountered inside input tree"
        );
        let path = p.as_os_str().as_bytes().to_vec();

        ensure!(!self.contains(p)?, "member {:?} already exists", p);
        let attr = if strip {
            None
        } else {
            let mut user = vec![];
            match xattr::list(src) {
                Ok(names) => {
                    for name in names.filter(|s| s.as_bytes().starts_with(b"user.")) {
                        let value =
                            xattr::get(src, &name)?.context("attribute changed during read")?;
                        user.push((name.as_bytes().to_vec(), value));
                    }
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOTSUP) => (),
                Err(e) => return Err(e.into()),
            }
            Some(Attr {
                mode: m.mode() & 0o7777,
                at: (m.atime(), m.atime_nsec()),
                mt: (m.mtime(), m.mtime_nsec()),
                user,
            })
        };
        let mut size = 0u64;
        let mut hash = blake3::Hasher::new();
        let kind = if m.is_dir() {
            Kind::Directory
        } else if m.file_type().is_symlink() {
            Kind::Symlink(fs::read_link(src)?.as_os_str().as_bytes().to_vec())
        } else if m.is_file() {
            let mut f = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(src)?;
            let same = |other: &fs::Metadata| {
                (
                    other.dev(),
                    other.ino(),
                    other.len(),
                    other.ctime(),
                    other.ctime_nsec(),
                ) == (m.dev(), m.ino(), m.len(), m.ctime(), m.ctime_nsec())
            };
            ensure!(same(&f.metadata()?), "input changed before read");
            let mut buf = vec![0; codec::BLOCK];
            while size < m.len() {
                let len = (m.len() - size).min(codec::BLOCK as u64) as usize;
                f.read_exact(&mut buf[..len])?;
                hash.update(&buf[..len]);
                self.ingest_block(p, size / codec::BLOCK as u64, &buf[..len])?;
                size += len as u64;
            }
            ensure!(same(&f.metadata()?), "input changed while archiving");
            Kind::File
        } else {
            bail!("unsupported special file {:?}", src)
        };
        let entry = Entry {
            path,
            kind,
            size,
            attr,
            content_hash: *hash.finalize().as_bytes(),
        };
        let directory = entry.kind == Kind::Directory;
        self.ingest_entry(entry)?;
        if directory {
            for child in fs::read_dir(src)? {
                let child = child?;
                self.add(&child.path(), &p.join(child.file_name()), strip, archive)?;
            }
            let after = fs::symlink_metadata(src)?;
            ensure!(
                (m.ino(), m.dev(), m.ctime(), m.ctime_nsec())
                    == (after.ino(), after.dev(), after.ctime(), after.ctime_nsec()),
                "directory changed during read"
            );
        }
        Ok(())
    }
}

impl Archive for Store<'_> {
    fn scan(&self, visit: impl FnMut(Entry) -> Result<()>) -> Result<()> {
        Store::scan(self, visit)
    }
    fn visit_chunks(&self, e: &Entry, visit: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        Store::visit_chunks(self, e, visit)
    }
    fn remove(&mut self, p: &Path) -> Result<()> {
        Store::remove(self, p)
    }
    fn check_parent(&self, p: &Path) -> Result<()> {
        Store::check_parent(self, p)
    }
    fn contains(&self, p: &Path) -> Result<bool> {
        Ok(self
            .entries
            .get(self.keys.id(0, &[p.as_os_str().as_bytes()]).as_slice())?
            .is_some())
    }
    fn ingest_block(&mut self, p: &Path, n: u64, data: &[u8]) -> Result<()> {
        let id = self.keys.id(0, &[p.as_os_str().as_bytes()]);
        self.add_block(data, &self.link_id(&id, n))
    }
    fn ingest_entry(&mut self, e: Entry) -> Result<()> {
        let id = self.keys.id(0, &[&e.path]);
        let bytes = crypto::seal(&self.keys.meta, &id, &bincode::serialize(&e)?)?;
        put(&mut self.entries, &id, &bytes)?;
        self.mix(&id, &bytes);
        Ok(())
    }
}
