// SPDX-License-Identifier: GPL-3.0-or-later
use std::{
    ffi::OsString,
    fs,
    os::unix::{
        ffi::OsStringExt,
        fs::{symlink, PermissionsExt},
    },
    process::{Command, Output},
};
use tempfile::{tempdir, TempDir};
struct Sandbox(TempDir);
impl Sandbox {
    fn new() -> Self {
        let s = Self(tempdir().unwrap());
        s.write("pw", b"old example");
        s.write("newpw", b"next example");
        s
    }
    fn path(&self, p: &str) -> std::path::PathBuf {
        self.0.path().join(p)
    }
    fn write(&self, p: &str, data: &[u8]) {
        fs::write(self.path(p), data).unwrap()
    }
    fn run(&self, args: &[&str], pw: &str, success: bool) -> Output {
        let o = Command::new(env!("CARGO_BIN_EXE_quickarchive"))
            .current_dir(self.0.path())
            .args(args)
            .env("QUICKARCHIVE_PASSWORD_FILE", self.path(pw))
            .env("QUICKARCHIVE_NEW_PASSWORD_FILE", self.path("newpw"))
            .output()
            .unwrap();
        assert_eq!(
            o.status.success(),
            success,
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        o
    }
    fn ok(&self, args: &[&str]) {
        self.run(args, "pw", true);
    }
}
#[test]
fn editable_archive_round_trip() {
    let s = Sandbox::new();
    fs::create_dir_all(s.path("tree/empty")).unwrap();
    let bytes = (0..1_070_000).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    s.write("tree/data", &bytes);
    s.write("tree/copy", &bytes);
    let odd = OsString::from_vec(vec![0xff, b'x']);
    fs::write(s.path("tree").join(&odd), b"").unwrap();
    symlink("data", s.path("tree/link")).unwrap();
    fs::set_permissions(s.path("tree/data"), fs::Permissions::from_mode(0o751)).unwrap();
    let stamp = filetime::FileTime::from_unix_time(1_600_000_000, 123456789);
    filetime::set_file_mtime(s.path("tree/data"), stamp).unwrap();
    s.ok(&["create", "a.qa", "tree"]);
    s.ok(&["verify", "a.qa"]);
    s.ok(&["extract", "a.qa", "out"]);
    assert_eq!(fs::read(s.path("out/tree/data")).unwrap(), bytes);
    assert!(s.path("out/tree/empty").is_dir());
    assert!(s.path("out/tree").join(odd).is_file());
    assert_eq!(
        fs::read_link(s.path("out/tree/link")).unwrap().to_str(),
        Some("data")
    );
    let m = fs::metadata(s.path("out/tree/data")).unwrap();
    assert_eq!(m.permissions().mode() & 0o777, 0o751);
    assert_eq!(filetime::FileTime::from_last_modification_time(&m), stamp);
    s.write("spare", b"replacement");
    s.ok(&["add", "a.qa", "--at", "tree/added", "spare"]);
    s.run(
        &["add", "a.qa", "--at", "tree/link/escape", "spare"],
        "pw",
        false,
    );
    s.run(&["replace", "a.qa", "tree/data", "missing"], "pw", false);
    s.run(&["add", "a.qa", "spare", "missing"], "pw", false);
    s.ok(&["add", "a.qa", "--strip-metadata", "spare"]);
    s.ok(&["replace", "a.qa", "tree/data", "spare"]);
    s.ok(&["remove", "a.qa", "tree/link"]);
    s.ok(&["extract", "a.qa", "one", "tree/copy"]);
    assert_eq!(fs::read(s.path("one/tree/copy")).unwrap(), bytes);
    let before = fs::read(s.path("a.qa")).unwrap();
    s.ok(&["passwd", "a.qa"]);
    let after = fs::read(s.path("a.qa")).unwrap();
    assert_eq!(before.len(), after.len());
    for r in [0..8, 145..4104, 4241..before.len()] {
        assert_eq!(before[r.clone()], after[r]);
    }
    assert!(after[8..145].iter().all(|b| *b == 0));
    s.run(&["verify", "a.qa"], "pw", false);
    s.run(&["verify", "a.qa"], "newpw", true);
    s.run(&["extract", "a.qa", "again", "tree/data"], "newpw", true);
    assert_eq!(fs::read(s.path("again/tree/data")).unwrap(), b"replacement");
    s.run(&["extract", "a.qa", "again"], "newpw", false);
}
#[test]
fn dedup_compaction_and_tamper_detection() {
    let s = Sandbox::new();
    let mut bytes = vec![0; 1_050_000];
    getrandom::getrandom(&mut bytes).unwrap();
    s.write("first", &bytes);
    s.write("duplicate", &bytes);
    s.ok(&["create", "a.qa", "first", "duplicate"]);
    let size = || fs::metadata(s.path("a.qa")).unwrap().len();
    assert!(size() < bytes.len() as u64 + 16000);
    s.ok(&["remove", "a.qa", "first"]);
    s.ok(&["extract", "a.qa", "remaining"]);
    assert_eq!(fs::read(s.path("remaining/duplicate")).unwrap(), bytes);
    let before = size();
    s.ok(&["remove", "a.qa", "duplicate"]);
    assert!(size() + 1000000 < before);
    s.write("small", b"tamper test");
    s.ok(&["add", "a.qa", "small"]);
    let mut image = fs::read(s.path("a.qa")).unwrap();
    // Two key pages, the dense directory pointers, then the first payload.
    image[216 + 24] ^= 1;
    s.write("a.qa", &image);
    s.run(&["verify", "a.qa"], "pw", false);
    s.run(&["extract", "a.qa", "damaged"], "pw", false);
    assert!(!s.path("damaged").exists());
}

#[test]
fn delete_whole_archive_and_diagnose_missing_inputs() {
    let s = Sandbox::new();
    let err = s.run(
        &["create", "backup.qa", "project/"],
        "missing-password-file",
        false,
    );
    assert!(String::from_utf8_lossy(&err.stderr).contains("reading input \"project/\""));
    assert!(!s.path("backup.qa").exists());
    let err = s.run(&["delete", "backup.qa"], "missing-password-file", false);
    assert!(String::from_utf8_lossy(&err.stderr).contains("opening archive \"backup.qa\""));
    s.write("notes", b"keep original");
    s.ok(&["create", "backup.qa", "notes"]);
    s.run(&["delete", "backup.qa"], "newpw", false);
    symlink("backup.qa", s.path("alias.qa")).unwrap();
    s.run(&["delete", "alias.qa"], "pw", false);
    s.ok(&["verify", "backup.qa"]);
    s.ok(&["delete", "backup.qa"]);
    assert!(!s.path("backup.qa").exists());
    assert_eq!(fs::read(s.path("notes")).unwrap(), b"keep original");
}

#[test]
fn compact_after_middle_deletions_and_failed_edits() {
    let s = Sandbox::new();
    for (name, len) in [("a", 7100), ("b", 30900), ("c", 12900), ("d", 66000)] {
        let mut bytes = vec![0; len];
        getrandom::getrandom(&mut bytes).unwrap();
        s.write(name, &bytes);
    }
    s.ok(&["create", "dense.qa", "a", "b", "c", "d"]);
    s.ok(&["remove", "dense.qa", "b"]);
    s.ok(&["remove", "dense.qa", "a"]);
    s.ok(&["add", "dense.qa", "b"]);
    s.ok(&["replace", "dense.qa", "c", "a"]);
    let before = fs::read(s.path("dense.qa")).unwrap();
    s.run(&["add", "dense.qa", "a", "d"], "pw", false);
    assert_eq!(before, fs::read(s.path("dense.qa")).unwrap());
    s.ok(&["extract", "dense.qa", "final"]);
    for (name, original) in [("b", "b"), ("c", "a"), ("d", "d")] {
        assert_eq!(
            fs::read(s.path(&format!("final/{name}"))).unwrap(),
            fs::read(s.path(original)).unwrap()
        );
    }
    s.ok(&["tighten", "dense.qa", "copy.qa"]);
    s.ok(&["verify", "copy.qa"]);
}

#[test]
fn shared_tiny_files_remain_individually_editable() {
    let s = Sandbox::new();
    s.write("first", b"same text");
    s.write("second", b"same text");
    s.write("replacement", b"changed");
    s.ok(&["create", "small.qa", "first", "second"]);
    s.ok(&["replace", "small.qa", "first", "replacement"]);
    s.ok(&["extract", "small.qa", "separate", "second"]);
    assert_eq!(fs::read(s.path("separate/second")).unwrap(), b"same text");
    s.ok(&["remove", "small.qa", "second"]);
    s.ok(&["extract", "small.qa", "remaining"]);
    assert_eq!(fs::read(s.path("remaining/first")).unwrap(), b"changed");
    assert!(!s.path("remaining/second").exists());
}

#[test]
fn similar_revisions_survive_base_removal() {
    let s = Sandbox::new();
    let mut original = vec![0; 96000];
    getrandom::getrandom(&mut original).unwrap();
    s.write("base", &original);
    s.ok(&["create", "v.qa", "base"]);
    let mut sparse = original.clone();
    for i in (0..sparse.len()).step_by(7919) {
        sparse[i] ^= 7
    }
    s.write("sparse", &sparse);
    let mut inserted = original.clone();
    inserted.splice(61000..61000, b"insert".iter().copied());
    s.write("inserted", &inserted);
    s.ok(&["add", "v.qa", "sparse", "inserted"]);
    assert!(fs::metadata(s.path("v.qa")).unwrap().len() < 125000);
    s.ok(&["remove", "v.qa", "base"]);
    s.ok(&["extract", "v.qa", "out"]);
    assert_eq!(fs::read(s.path("out/sparse")).unwrap(), sparse);
    assert_eq!(fs::read(s.path("out/inserted")).unwrap(), inserted);
    assert!(fs::metadata(s.path("v.qa")).unwrap().len() < 125000);
    s.ok(&["remove", "v.qa", "inserted"]);
    s.ok(&["remove", "v.qa", "sparse"]);
    assert_eq!(fs::metadata(s.path("v.qa")).unwrap().len(), 4312);
    s.ok(&["stats", "v.qa"]);
}

#[test]
fn archive_names_and_legacy_extension() {
    let s = Sandbox::new();
    s.write("notes", b"existing archive");
    s.ok(&["create", "backup", "notes"]);
    assert!(s.path("backup.qa").is_file());
    assert!(!s.path("backup").exists());
    fs::rename(s.path("backup.qa"), s.path("previous.fold")).unwrap();
    s.ok(&["tighten", "previous.fold", "new"]);
    s.ok(&["verify", "new.qa"]);
    s.ok(&["extract", "previous.fold", "restored"]);
    assert_eq!(
        fs::read(s.path("restored/notes")).unwrap(),
        b"existing archive"
    );
}

#[test]
fn edit_text_across_the_solid_group_limit() {
    let s = Sandbox::new();
    let joined = "word lines of sample source\n".repeat(12000);
    let at_limit = &joined.as_bytes()[..256 * 1024];
    let over = &joined.as_bytes()[..256 * 1024 + 1];
    s.write("inside", at_limit);
    s.write("outside", over);
    s.ok(&["create", "text.qa", "inside", "outside"]);
    s.ok(&["extract", "text.qa", "original"]);
    assert_eq!(fs::read(s.path("original/inside")).unwrap(), at_limit);
    assert_eq!(fs::read(s.path("original/outside")).unwrap(), over);
    s.ok(&["replace", "text.qa", "outside", "inside"]);
    s.ok(&["remove", "text.qa", "inside"]);
    s.ok(&["extract", "text.qa", "edited"]);
    assert_eq!(fs::read(s.path("edited/outside")).unwrap(), at_limit);
}
