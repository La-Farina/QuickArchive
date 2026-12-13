// SPDX-License-Identifier: GPL-3.0-or-later
mod codec;
mod delta;
mod dense;
use store::Archive;
mod container;
mod crypto;
mod extract;
mod store;
mod strong;
use anyhow::{bail, ensure, Context, Result};
use redb::Database;
use std::{
    env,
    ffi::OsString,
    fs::{self, File},
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::Path,
};
use zeroize::Zeroizing;
const HELP: &str = r#"QuickArchive 0.1.6 | encrypted, single-file Linux archiver
  quickarchive create ARCHIVE [--strip-metadata] [--] SOURCE...
  quickarchive add ARCHIVE [--strip-metadata] [--at MEMBER] [--] SOURCE...
  quickarchive replace ARCHIVE [--strip-metadata] [--] MEMBER SOURCE
  quickarchive remove ARCHIVE MEMBER
  quickarchive delete ARCHIVE
  quickarchive list ARCHIVE
  quickarchive extract ARCHIVE NEW_DIRECTORY [MEMBER]
  quickarchive stats ARCHIVE
  quickarchive verify ARCHIVE
  quickarchive passwd ARCHIVE
  quickarchive tighten ARCHIVE NEW_ARCHIVE
  quickarchive bench FILE

New archive names get a .qa suffix automatically. Open existing archives by their exact path.
Input roots are stored by basename. Replace accepts an existing member path.
Symlinks are stored as links. Extract preserves archive-relative paths.
For mixed metadata, use a separate add or replace call for the stripped inputs.
Passwords are read from the terminal, or a one-line file named by
QUICKARCHIVE_PASSWORD_FILE (also QUICKARCHIVE_NEW_PASSWORD_FILE for passwd).
"#;
fn password(new: bool, confirm: bool) -> Result<Zeroizing<Vec<u8>>> {
    let var = if new {
        "QUICKARCHIVE_NEW_PASSWORD_FILE"
    } else {
        "QUICKARCHIVE_PASSWORD_FILE"
    };
    let legacy = if new {
        "FOLDARC_NEW_PASSWORD_FILE"
    } else {
        "FOLDARC_PASSWORD_FILE"
    };
    let bytes = if let Some(file) = env::var_os(var).or_else(|| env::var_os(legacy)) {
        let mut v = Zeroizing::new(Vec::new());
        File::open(file)?.take(8194).read_to_end(&mut v)?;
        if v.last() == Some(&b'\n') {
            v.pop();
            if v.last() == Some(&b'\r') {
                v.pop();
            }
        }
        ensure!(!v.contains(&b'\n'), "password file must contain one line");
        v
    } else {
        let p = Zeroizing::new(rpassword::prompt_password(if new {
            "New password: "
        } else {
            "Archive password: "
        })?);
        if confirm {
            let again = Zeroizing::new(rpassword::prompt_password("Confirm password: ")?);
            ensure!(p == again, "passwords differ")
        }
        Zeroizing::new(p.as_bytes().to_vec())
    };
    ensure!(
        !bytes.is_empty() && bytes.len() <= 8192,
        "password must be 1..8192 bytes"
    );
    Ok(bytes)
}
fn bench(path: &Path) -> Result<()> {
    use std::collections::BTreeMap;
    let mut f = File::open(path)?;
    let mut buf = vec![0; codec::BLOCK];
    let mut total = 0u64;
    let mut best = 0u64;
    let mut sizes = BTreeMap::new();
    loop {
        let mut n = 0;
        while n < buf.len() {
            let k = f.read(&mut buf[n..])?;
            if k == 0 {
                break;
            }
            n += k
        }
        if n == 0 {
            break;
        }
        let (encoded, rows) = codec::encode(&buf[..n])?;
        ensure!(codec::decode(&encoded)? == buf[..n], "round-trip failed");
        total += n as u64;
        best += encoded.len() as u64;
        for (chain, len) in rows {
            *sizes.entry(codec::name(&chain)).or_insert(0u64) += len as u64;
        }
    }
    println!("input bytes: {total}");
    for (name, n) in sizes {
        println!("{name:28} {n}")
    }
    println!("per-chunk smallest: {best} bytes (before encryption and index)");
    Ok(())
}
fn stats(st: &impl Archive, archive_bytes: u64) -> Result<()> {
    let mut total = 0u128;
    st.scan(|e| {
        if e.kind == store::Kind::File {
            total += u128::from(e.size);
        }
        Ok(())
    })?;
    println!("Original file bytes: {total}\nComplete archive bytes: {archive_bytes}");
    if total == 0 {
        println!("Space saved: undefined (empty input)");
    } else {
        println!(
            "Space saved: {:.2}%",
            100.0 * (1.0 - archive_bytes as f64 / total as f64)
        );
    }
    Ok(())
}
fn operate(
    st: &mut impl Archive,
    cmd: &str,
    rest: &[OsString],
    target: Option<&Path>,
    strip: bool,
    archive_identity: (u64, u64),
) -> Result<()> {
    match cmd {
        "create" | "add" => {
            for source in rest {
                let src = Path::new(source);
                let name = src
                    .file_name()
                    .context("specify a named file or directory as source")?;
                let member = target.unwrap_or(Path::new(name));
                st.check_parent(member)?;
                st.add(src, member, strip, archive_identity)?;
            }
        }
        "remove" => st.remove(Path::new(&rest[0]))?,
        "replace" => {
            let p = Path::new(&rest[0]);
            st.remove(p)?;
            st.add(Path::new(&rest[1]), p, strip, archive_identity)?;
        }
        "extract" => {
            let member = rest.get(1).map(Path::new);
            if let Some(p) = member {
                store::check_path(p)?
            }
            extract::extract(st, Path::new(&rest[0]), member)?;
        }
        "verify" => {
            let mut files = 0u64;
            st.scan(|e| {
                st.stream(&e, io::sink())?;
                files += 1;
                Ok(())
            })?;
            println!("Verified {files} entries");
        }
        "list" => st.scan(|e| {
            let kind = match e.kind {
                store::Kind::File => "file",
                store::Kind::Directory => "dir",
                store::Kind::Symlink(_) => "link",
            };
            println!("{kind}\t{}\t{:?}", e.size, e.path());
            Ok(())
        })?,
        _ => bail!("unsupported command"),
    }
    Ok(())
}
fn convert(src: &impl Archive, dest: &Path, envelope: &[u8], key: &crypto::Key) -> Result<()> {
    ensure!(!dest.try_exists()?, "output {:?} already exists", dest);
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let tmp = tempfile::NamedTempFile::new_in(parent)?;
    let body = container::Body::open(redb::backends::FileBackend::new(tmp.reopen()?)?)?;
    body.initialize()?;
    body.write_slot(0, 1, envelope)?;
    let keys = crypto::Keys::new(key);
    let mut dst = dense::Dense::open(&body, &keys, true)?;
    src.scan(|e| {
        let mut n = 0;
        src.visit_chunks(&e, |bytes| {
            dst.ingest_block(e.path(), n, bytes)?;
            n += 1;
            Ok(())
        })?;
        dst.ingest_entry(e)
    })?;
    dst.commit()?;
    drop(dst);
    let checked = dense::Dense::open(&body, &keys, false)?;
    checked.scan(|e| checked.stream(&e, io::sink()))?;
    tmp.persist_noclobber(dest).map_err(|e| e.error)?;
    File::open(parent)?.sync_all()?;
    println!(
        "Verified compact archive {:?} ({} bytes)",
        dest,
        fs::metadata(dest)?.len()
    );
    Ok(())
}
fn run() -> Result<()> {
    let mut args: Vec<OsString> = env::args_os().skip(1).collect();
    let output = match args.first().and_then(|s| s.to_str()) {
        Some("create") => args.get_mut(1),
        Some("tighten") => args.get_mut(2),
        _ => None,
    };
    if let Some(name) = output {
        let path = Path::new(name);
        ensure!(path.file_name().is_some(), "expected an archive filename");
        if path.extension() != Some(std::ffi::OsStr::new("qa")) {
            name.push(".qa");
        }
    }
    let cmd = args.first().and_then(|s| s.to_str()).unwrap_or("help");
    if matches!(cmd, "--help" | "-h" | "help") {
        print!("{HELP}");
        return Ok(());
    }
    if cmd == "--version" {
        println!("QuickArchive 0.1.6");
        return Ok(());
    }
    let path = Path::new(args.get(1).context("missing archive or input path")?);
    let mut rest = &args[2..];
    let write = matches!(cmd, "create" | "add" | "replace");
    let strip = write && rest.first().is_some_and(|s| s == "--strip-metadata");
    if strip {
        rest = &rest[1..]
    }
    let target = if cmd == "add" && rest.first().is_some_and(|s| s == "--at") {
        let p = Path::new(rest.get(1).context("--at requires a member path")?);
        rest = &rest[2..];
        Some(p)
    } else {
        None
    };
    if write && rest.first().is_some_and(|s| s == "--") {
        rest = &rest[1..]
    }
    let valid = match cmd {
        "bench" | "list" | "stats" | "verify" | "passwd" | "delete" => rest.is_empty(),
        "create" | "add" => !rest.is_empty() && (target.is_none() || rest.len() == 1),
        "replace" => rest.len() == 2,
        "remove" | "tighten" => rest.len() == 1,
        "extract" => (1..=2).contains(&rest.len()),
        _ => false,
    };
    ensure!(
        valid,
        "unknown command or incorrect arguments. Run quickarchive --help"
    );
    if cmd == "bench" {
        return bench(path);
    }
    let creating = cmd == "create";
    if creating {
        match fs::symlink_metadata(path) {
            Ok(_) => bail!("archive {:?} already exists", path),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e).with_context(|| format!("checking archive {:?}", path)),
        }
    } else {
        let m = fs::metadata(path).with_context(|| format!("opening archive {:?}", path))?;
        ensure!(m.is_file(), "archive {:?} must be a regular file", path);
    }
    let inputs = match cmd {
        "create" | "add" => rest,
        "replace" => &rest[1..],
        _ => &[],
    };
    for source in inputs {
        fs::symlink_metadata(source).with_context(|| format!("reading input {:?}", source))?;
    }
    let parent = path
        .parent()
        .filter(|s| !s.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let tmp = if creating {
        Some(tempfile::NamedTempFile::new_in(parent)?)
    } else {
        None
    };
    let file = if let Some(t) = &tmp {
        t.reopen()?
    } else {
        fs::OpenOptions::new().read(true).write(true).open(path)?
    };
    let m = file.metadata()?;
    let body = container::Body::open(redb::backends::FileBackend::new(file)?)?;
    let mut conversion = None;
    let master = if creating {
        let pass = password(false, true)?;
        let key = crypto::Key::new(crypto::random()?);
        body.initialize()?;
        body.write_slot(0, 1, &crypto::wrap(&key, &pass)?)?;
        key
    } else {
        let (active, generation, envelope, dirty) = body.active()?;
        let pass = password(false, false)?;
        let key = crypto::unwrap(&envelope, &pass)?;
        if cmd == "tighten" {
            let new = crypto::Key::new(crypto::random()?);
            conversion = Some((crypto::wrap(&new, &pass)?, new));
        }
        if cmd == "delete" {
            let current = fs::symlink_metadata(path)?;
            ensure!(
                current.is_file() && (current.dev(), current.ino()) == (m.dev(), m.ino()),
                "archive path changed or is a symlink: {:?}",
                path
            );
            fs::remove_file(path).with_context(|| format!("deleting archive {:?}", path))?;
            File::open(parent)?
                .sync_all()
                .context("archive deleted, syncing directory failed")?;
            println!("Deleted archive {:?}", path);
            return Ok(());
        }
        if dirty {
            body.clear_slot(1 - active)?;
        }
        if cmd == "passwd" {
            let p = password(true, true)?;
            body.write_slot(
                1 - active,
                generation
                    .checked_add(1)
                    .context("password generation overflow")?,
                &crypto::wrap(&key, &p)?,
            )?;
            body.clear_slot(active)?;
            return Ok(());
        }
        key
    };
    let keys = crypto::Keys::new(&master);
    if creating || dense::is_dense(&body)? {
        let mut st = dense::Dense::open(&body, &keys, creating)?;
        if cmd == "stats" {
            return stats(&st, m.len());
        }
        if let Some((envelope, key)) = conversion {
            return convert(&st, Path::new(&rest[0]), &envelope, &key);
        }
        let result = operate(&mut st, cmd, rest, target, strip, (m.dev(), m.ino()));
        if let Err(e) = result {
            st.abort()?;
            return Err(e);
        }
        if write || cmd == "remove" {
            st.commit()?;
        }
    } else {
        let mut db = Database::builder()
            .set_cache_size(32 * 1024 * 1024)
            .create_with_backend(body)?;
        let tx = db.begin_write()?;

        let mut st = store::Store::new(&tx, &keys, creating)?;
        if cmd == "stats" {
            return stats(&st, m.len());
        }
        if let Some((envelope, key)) = conversion {
            return convert(&st, Path::new(&rest[0]), &envelope, &key);
        }
        operate(&mut st, cmd, rest, target, strip, (m.dev(), m.ino()))?;
        if write || cmd == "remove" {
            st.finish()?;
            drop(st);
            tx.commit()?;
            db.compact()
                .context("automatic compaction after commit failed")?;
        } else {
            drop(st);
            tx.abort()?;
        }
        drop(db);
    }
    if let Some(tmp) = tmp {
        tmp.persist_noclobber(path).map_err(|e| e.error)?;
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("quickarchive: {e:#}");
        std::process::exit(1)
    }
}
