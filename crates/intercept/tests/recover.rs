//! Phase 6 Task 3.3: a session killed after the CA went into the trust stores leaves a marker; the
//! next start removes the CA from every store. A fake platform stands in for the OS stores, so no
//! real trust store is touched.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use core_lib::{CaCert, CoreError, LaunchPlan, Platform, QuitSent, StoreResult, TrustScope};
use intercept::ca::mint::SessionCa;
use intercept::ca::{ca_root, recover, session_dir, trust};

const STORES: [&str; 2] = ["system store", "NSS database"];

struct FakeStores {
    home: PathBuf,
    /// (store, CA name) pairs currently trusted.
    trusted: RefCell<BTreeSet<(&'static str, String)>>,
    /// A store whose tool fails to add the CA.
    refuses: Option<&'static str>,
    /// Folders made owner-only.
    private: RefCell<Vec<PathBuf>>,
    /// A store whose tool fails to remove the CA.
    sticks: Cell<Option<&'static str>>,
}

impl FakeStores {
    fn new(home: &Path, refuses: Option<&'static str>) -> Self {
        Self {
            home: home.to_path_buf(),
            trusted: RefCell::new(BTreeSet::new()),
            refuses,
            private: RefCell::new(Vec::new()),
            sticks: Cell::new(None),
        }
    }
}

impl Platform for FakeStores {
    fn data_roots(&self) -> Result<Vec<PathBuf>, CoreError> {
        Ok(Vec::new())
    }
    fn home_dir(&self) -> Result<PathBuf, CoreError> {
        Ok(self.home.clone())
    }
    fn make_private(&self, dir: &Path) -> Result<(), CoreError> {
        self.private.borrow_mut().push(dir.to_path_buf());
        Ok(())
    }
    fn quit_app(&self, _: u32) -> Result<QuitSent, CoreError> {
        Ok(QuitSent::Sent)
    }
    fn force_kill(&self, _: u32) -> Result<(), CoreError> {
        Ok(())
    }
    fn launch_app(&self, _: &LaunchPlan) -> Result<(), CoreError> {
        Ok(())
    }
    fn trust_ca(&self, ca: &CaCert) -> Vec<StoreResult> {
        STORES
            .iter()
            .map(|&store| {
                if self.refuses == Some(store) {
                    return StoreResult {
                        store,
                        result: Err(format!("{store}: tool not found")),
                    };
                }
                self.trusted.borrow_mut().insert((store, ca.name.clone()));
                StoreResult {
                    store,
                    result: Ok(()),
                }
            })
            .collect()
    }
    /// As on Linux for `--intercept`: only the NSS database is needed.
    fn store_needed(&self, store: &str, _scope: TrustScope) -> bool {
        store == "NSS database"
    }
    fn untrust_ca(&self, ca: &CaCert) -> Vec<StoreResult> {
        STORES
            .iter()
            .map(|&store| {
                if self.sticks.get() == Some(store) {
                    return StoreResult {
                        store,
                        result: Err(format!("{store}: removal failed")),
                    };
                }
                self.trusted.borrow_mut().remove(&(store, ca.name.clone()));
                StoreResult {
                    store,
                    result: Ok(()),
                }
            })
            .collect()
    }
}

#[test]
fn killed_session_ca_removed_from_every_store_on_next_start() {
    let home = tempfile::tempdir().unwrap();
    let platform = FakeStores::new(home.path(), None);
    let dir = ca_root(&platform).unwrap().join("s1");
    {
        let ca = SessionCa::create(&platform, &dir, "s1").unwrap();
        let added = trust::install(&platform, &ca.cert, TrustScope::App).unwrap();
        assert!(added.iter().all(|r| r.result.is_ok()));
        assert_eq!(platform.trusted.borrow().len(), STORES.len());
        // Killed here: no removal runs.
    }
    assert!(dir.join(trust::MARKER).is_file());

    let found = recover::recover(&platform).unwrap();
    assert_eq!(found.len(), 1);
    assert!(
        found[0]
            .result
            .as_ref()
            .unwrap()
            .iter()
            .all(|r| r.result.is_ok())
    );
    assert!(platform.trusted.borrow().is_empty());
    assert!(!dir.exists(), "key, certificate and marker deleted");
    // A second start finds nothing left to remove.
    assert!(recover::recover(&platform).unwrap().is_empty());
}

#[test]
fn needed_store_refusing_the_ca_stops_install_and_removal_still_runs() {
    let home = tempfile::tempdir().unwrap();
    let platform = FakeStores::new(home.path(), Some("NSS database"));
    let dir = ca_root(&platform).unwrap().join("s1");
    let ca = SessionCa::create(&platform, &dir, "s1").unwrap();
    let err = trust::install(&platform, &ca.cert, TrustScope::App).unwrap_err();
    assert!(err.to_string().contains("NSS database"), "{err}");
    assert!(dir.join(trust::MARKER).is_file());

    let removed = trust::remove(&platform, &ca.cert);
    // The NSS database never took the CA, so it has nothing to report.
    assert_eq!(
        removed.iter().map(|r| r.store).collect::<Vec<_>>(),
        ["system store"]
    );
    assert!(platform.trusted.borrow().is_empty());
    assert!(!dir.exists());
}

#[test]
fn store_not_needed_refusing_the_ca_is_reported_not_fatal() {
    let home = tempfile::tempdir().unwrap();
    let platform = FakeStores::new(home.path(), Some("system store"));
    let ca = SessionCa::create(&platform, &ca_root(&platform).unwrap().join("s1"), "s1").unwrap();
    let added = trust::install(&platform, &ca.cert, TrustScope::App).unwrap();
    assert!(
        added
            .iter()
            .any(|r| r.store == "system store" && r.result.is_err())
    );
}

#[test]
fn ca_folder_is_owner_only() {
    let home = tempfile::tempdir().unwrap();
    let platform = FakeStores::new(home.path(), None);
    let dir = session_dir(&platform, "s1").unwrap();
    let root = ca_root(&platform).unwrap();
    assert_eq!(dir, root.join("s1"));
    assert!(root.is_dir());
    assert!(platform.private.borrow().contains(&root));
}

#[test]
fn ca_folder_stays_while_a_store_may_hold_the_ca() {
    let home = tempfile::tempdir().unwrap();
    let platform = FakeStores::new(home.path(), None);
    let dir = ca_root(&platform).unwrap().join("s1");
    let ca = SessionCa::create(&platform, &dir, "s1").unwrap();
    trust::install(&platform, &ca.cert, TrustScope::App).unwrap();
    platform.sticks.set(Some("system store"));
    let removed = trust::end(&platform, Some(&ca.cert), true);
    assert!(removed.iter().any(|r| r.result.is_err()));
    assert!(dir.join(trust::MARKER).is_file());
    assert!(dir.join("ca.key").is_file());

    platform.sticks.set(None);
    let found = recover::recover(&platform).unwrap();
    assert!(
        found[0]
            .result
            .as_ref()
            .unwrap()
            .iter()
            .all(|r| r.result.is_ok())
    );
    assert!(!dir.exists());
}

#[test]
fn ca_never_trusted_is_deleted_at_the_end() {
    let home = tempfile::tempdir().unwrap();
    let platform = FakeStores::new(home.path(), None);
    let dir = ca_root(&platform).unwrap().join("s1");
    let ca = SessionCa::create(&platform, &dir, "s1").unwrap();
    assert!(trust::end(&platform, Some(&ca.cert), false).is_empty());
    assert!(!dir.exists());
    assert!(platform.trusted.borrow().is_empty());
}

#[test]
fn unreadable_ca_marker_is_reported_and_its_folder_kept() {
    let home = tempfile::tempdir().unwrap();
    let platform = FakeStores::new(home.path(), None);
    let root = ca_root(&platform).unwrap();
    let garbled = root.join("s1");
    let oversized = root.join("s2");
    for (dir, text) in [
        (&garbled, b"{not json".to_vec()),
        (&oversized, vec![b' '; 64 * 1024 + 1]),
    ] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(trust::MARKER), text).unwrap();
    }
    let found = recover::recover(&platform).unwrap();
    assert_eq!(found.len(), 2);
    for r in &found {
        assert!(
            matches!(r.result, Err(intercept::InterceptError::Marker(..))),
            "{r:?}"
        );
        assert!(
            r.dir.join(trust::MARKER).is_file(),
            "nothing guessed, nothing deleted"
        );
    }
    assert!(found.iter().any(|r| {
        r.result
            .as_ref()
            .is_err_and(|e| e.to_string().contains("64 KiB"))
    }));
}
