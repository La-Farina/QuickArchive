// SPDX-License-Identifier: GPL-3.0-or-later
use crate::store::{Archive, Attr, Entry, Kind};
use anyhow::{ensure, Context, Result};
use filetime::FileTime;
use std::{
    ffi::{CString, OsStr},
    fs::{self, OpenOptions},
    os::unix::{
        ffi::OsStrExt,
        fs::{symlink, OpenOptionsExt, PermissionsExt},
    },
    path::Path,
};

fn restore(path: &Path, attr: &Attr, link: bool) -> Result<()> {
    for (name, value) in &attr.user {
        ensure!(name.starts_with(b"user."), "invalid attribute namespace");
        xattr::set(path, OsStr::from_bytes(name), value)?;
    }
    let time = |(s, ns): (i64, i64)| -> Result<FileTime> {
        ensure!((0..1_000_000_000).contains(&ns), "invalid timestamp");
        Ok(FileTime::from_unix_time(s, ns as u32))
    };
    if link {
        filetime::set_symlink_file_times(path, time(attr.at)?, time(attr.mt)?)?;
    } else {
        fs::set_permissions(path, fs::Permissions::from_mode(attr.mode & 0o1777))?;
        filetime::set_file_times(path, time(attr.at)?, time(attr.mt)?)?;
    }
    Ok(())
}
pub fn extract(store: &impl Archive, dest: &Path, member: Option<&Path>) -> Result<()> {
    ensure!(
        fs::symlink_metadata(dest).is_err(),
        "destination already exists"
    );
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let tmp = tempfile::Builder::new()
        .prefix(".quickarchive-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    let mut dirs = vec![];
    let mut links = vec![];
    let mut found = false;
    store.scan(|e: Entry| {
        if member.is_some_and(|p| !e.path().starts_with(p)) {
            return Ok(());
        }
        found = true;
        let path = tmp.path().join(e.path());
        fs::create_dir_all(path.parent().context("missing parent")?)?;
        match &e.kind {
            Kind::Directory => {
                fs::create_dir_all(&path)?;
                if let Some(a) = e.attr {
                    dirs.push((path, a));
                }
            }
            Kind::Symlink(target) => {
                links.push((path, target.clone(), e.attr));
            }
            Kind::File => {
                let mut f = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&path)?;
                store.stream(&e, &mut f)?;
                if let Some(a) = e.attr {
                    restore(&path, &a, false)?;
                }
            }
        }
        Ok(())
    })?;
    ensure!(found || member.is_none(), "member not found");
    for (path, target, attr) in links {
        symlink(OsStr::from_bytes(&target), &path)?;
        if let Some(a) = attr {
            restore(&path, &a, true)?
        }
    }
    dirs.sort_by_key(|(p, _)| std::cmp::Reverse(p.components().count()));
    for (p, a) in dirs {
        restore(&p, &a, false)?
    }
    let src = CString::new(tmp.path().as_os_str().as_bytes())?;
    let dst = CString::new(dest.as_os_str().as_bytes())?;
    // Publish only into a new name, even if another process creates it during extraction.
    let rc = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            src.as_ptr(),
            libc::AT_FDCWD,
            dst.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let _ = tmp.keep();
    Ok(())
}
