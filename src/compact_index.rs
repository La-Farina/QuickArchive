// SPDX-License-Identifier: GPL-3.0-or-later
//! Serialized only inside the v4 authenticated catalog. Run references are local
//! ordinals. Tiny payload identities and file hashes can be derived on opening.
use super::*;
use crate::{delta::Signature, store::Attr};

#[derive(Serialize, Deserialize)]
enum Block {
    Inline(Vec<u8>),
    External(Id, Vec<Span>, Option<Id>, Option<Signature>),
}
#[derive(Serialize, Deserialize)]
struct FileRow {
    path: Vec<u8>,
    kind: Kind,
    attr: Option<Attr>,
    size: u64,
    hash: Option<Id>,
    runs: Vec<(usize, u64)>,
}
#[derive(Serialize, Deserialize)]
struct Catalog {
    blocks: Vec<Block>,
    files: Vec<FileRow>,
}
pub(super) fn encode(st: &Dense) -> Result<Vec<u8>> {
    let mut ord = BTreeMap::new();
    let mut blocks = Vec::new();
    let mut files = Vec::new();
    // Emit inline bytes in pathname order, keeping related text together.
    for m in st.index.files.values() {
        let mut runs = Vec::new();
        for (id, count) in &m.runs {
            let i = *ord.entry(*id).or_insert_with(|| {
                let b = if let Some(bytes) = st.tiny.get(id) {
                    Block::Inline(bytes.clone())
                } else {
                    external(st, id)
                };
                blocks.push(b);
                blocks.len() - 1
            });
            runs.push((i, *count));
        }
        let derived =
            m.runs.is_empty() || matches!(m.runs.as_slice(),[(id,1)] if st.tiny.contains_key(id));
        let e = &m.entry;
        files.push(FileRow {
            path: e.path.clone(),
            kind: e.kind.clone(),
            attr: e.attr.clone(),
            size: e.size,
            hash: (!derived).then_some(e.content_hash),
            runs,
        });
    }
    for id in st.index.blocks.keys() {
        if !ord.contains_key(id) {
            blocks.push(external(st, id));
        }
    }
    Ok(bincode::DefaultOptions::new().serialize(&Catalog { blocks, files })?)
}
fn external(st: &Dense, id: &Id) -> Block {
    Block::External(
        *id,
        st.index.blocks[id].clone(),
        st.bases.get(id).copied(),
        st.signatures.get(id).copied(),
    )
}
pub(super) fn decode(raw: &[u8], keys: &Keys) -> Result<(Index, TinyBlocks, Bases, Signatures)> {
    let c: Catalog = bincode::DefaultOptions::new()
        .with_limit(raw.len() as u64)
        .deserialize(raw)?;
    let mut ids = Vec::new();
    let mut index = Index::default();
    let mut tiny = TinyBlocks::new();
    let mut bases = Bases::new();
    let mut sig = Signatures::new();
    for b in c.blocks {
        let id = match b {
            Block::Inline(bytes) => {
                let id = keys.id(1, &[&bytes]);
                ensure!(tiny.insert(id, bytes).is_none(), "duplicate inline record");
                id
            }
            Block::External(id, spans, base, signature) => {
                ensure!(
                    index.blocks.insert(id, spans).is_none(),
                    "duplicate payload"
                );
                if let Some(base) = base {
                    bases.insert(id, base);
                }
                if let Some(signature) = signature {
                    sig.insert(id, signature);
                }
                id
            }
        };
        ids.push(id);
    }
    for f in c.files {
        let runs: Vec<_> = f
            .runs
            .into_iter()
            .map(|(i, n)| Ok((*ids.get(i).context("invalid chunk ordinal")?, n)))
            .collect::<Result<_>>()?;
        let hash = match f.hash {
            Some(x) => x,
            None => {
                let bytes = match runs.as_slice() {
                    [] => &[][..],
                    [(id, 1)] => tiny.get(id).context("missing inline payload")?.as_slice(),
                    _ => anyhow::bail!("missing file hash"),
                };
                *blake3::hash(bytes).as_bytes()
            }
        };
        let e = Entry {
            path: f.path,
            kind: f.kind,
            attr: f.attr,
            size: f.size,
            content_hash: hash,
        };
        ensure!(
            index
                .files
                .insert(e.path.clone(), Member { entry: e, runs })
                .is_none(),
            "duplicate member"
        );
    }
    Ok((index, tiny, bases, sig))
}
