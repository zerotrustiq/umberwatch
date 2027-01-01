use std::path::Path;

use core_lib::apps::InstallKind;
use core_lib::{Coverage, SourceKind};

use super::changes::{SIG, check_at};
use super::{Check, entropy, walk};
use crate::discover::Install;

fn random(n: usize) -> Vec<u8> {
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

fn tree(root: &Path) {
    std::fs::create_dir_all(root.join("resources")).unwrap();
    std::fs::write(root.join("resources/payload.bin"), random(64 << 10)).unwrap();
    let mut zip = b"PK\x03\x04".to_vec();
    zip.extend(random(64 << 10));
    std::fs::write(root.join("resources/bundle.zip"), zip).unwrap();
    std::fs::write(root.join("app.js"), "console.log(1)\n".repeat(400)).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(root.join("resources"), root.join("resources/loop")).unwrap();
}

fn install(root: &Path) -> Install {
    Install {
        kind: InstallKind::Dir,
        root: root.to_path_buf(),
        exe: None,
        msix: None,
        appimage: None,
    }
}

fn run(root: &Path, base: &Path, version: &str, taken: &str) -> Check {
    let mut c = Check {
        findings: Vec::new(),
        coverage: Coverage::empty(SourceKind::Install),
        notes: Vec::new(),
    };
    let platform = core_lib::platform::current();
    check_at(
        &install(root),
        Some(version),
        "app",
        &platform,
        base,
        Some(Vec::new()),
        taken,
        &mut c,
    );
    c
}

#[test]
fn walk_flags_random_bytes_only_and_records_links() {
    let t = tempfile::tempdir().unwrap();
    tree(t.path());
    let w = walk::walk(t.path());
    let get = |p: &str| w.files.iter().find(|f| f.path == p).unwrap();
    assert!(
        get("resources/payload.bin").entropy_hint,
        "{}",
        entropy::LABEL
    );
    assert!(!get("resources/bundle.zip").entropy_hint);
    assert!(!get("app.js").entropy_hint);
    assert!(get("app.js").sha256.is_some());
    #[cfg(unix)]
    assert!(get("resources/loop").link.is_some());
}

#[cfg(unix)]
#[test]
fn unreadable_file_is_counted() {
    use std::os::unix::fs::PermissionsExt;
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("secret");
    std::fs::write(&p, b"x").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&p).is_ok() {
        return; // running as root: every file is readable
    }
    let w = walk::walk(t.path());
    assert_eq!(w.counts.get("files unreadable"), Some(&1));
    assert!(
        w.files[0]
            .note
            .as_deref()
            .unwrap()
            .starts_with("not hashed")
    );
}

#[test]
fn baseline_no_change_change_damaged_and_upgrade() {
    let t = tempfile::tempdir().unwrap();
    let (root, base) = (t.path().join("app"), t.path().join("base"));
    tree(&root);

    let c = run(&root, &base, "1.0", "20270101T000000Z");
    assert_eq!(c.notes, ["Baseline saved, changes show from the next scan"]);

    let c = run(&root, &base, "1.0", "20270101T000001Z");
    assert_eq!(
        c.notes,
        [
            "Install: no changes since 2027-01-01",
            "Hosts in code: none added or removed since 2027-01-01"
        ]
    );
    assert!(c.findings.is_empty());

    std::fs::write(root.join("app.js"), "changed").unwrap();
    std::fs::write(root.join("new.bin"), random(8192)).unwrap();
    let c = run(&root, &base, "1.0", "20270101T000002Z");
    let f = &c.findings[0];
    assert_eq!(f.signature.0, SIG);
    let field = |n: &str| {
        f.fields
            .iter()
            .find(|x| x.name == n)
            .map(|x| x.value.0.clone())
    };
    assert_eq!(field("changed files").as_deref(), Some("1"));
    assert!(field("new: new.bin").unwrap().contains(entropy::LABEL));

    let c = run(&root, &base, "2.0", "20270101T000003Z");
    let f = &c.findings[0];
    assert!(
        f.fields
            .iter()
            .any(|x| x.name == "upgrade" && x.value.0 == "1.0 to 2.0")
    );

    std::fs::write(
        base.join("snapshots/app/2.0-20270101T000004Z.json"),
        b"{ not json",
    )
    .unwrap();
    let c = run(&root, &base, "2.0", "20270101T000005Z");
    assert!(c.notes[0].starts_with("The previous install snapshot could not be read"));
    assert!(c.findings.is_empty());
}
