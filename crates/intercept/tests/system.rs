//! Phase 7 Task 1.3: a start after a simulated crash removes every item the markers list, and a
//! refused consent makes no change. A fake platform and a fake backend stand in for sudo, nft and
//! the trust stores: nothing on this machine is changed.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use core_lib::{AppId, CaCert, CoreError, LaunchPlan, Platform, QuitSent, StoreResult, TrustScope};
use intercept::ca::mint::SessionCa;
use intercept::ca::{ca_root, recover, trust};
use intercept::state::Seen;
use intercept::system::ChildArgs;
use intercept::system::elevate::{Backend, Finished};
use intercept::system::marker::{self, Marker};
use intercept::system::session;
use record::RecordError;
use record::consent::Ask;
use record::quit::SystemProcesses;

#[derive(Default)]
struct Fake {
    home: PathBuf,
    calls: RefCell<Vec<String>>,
}

impl Fake {
    fn called(&self, what: String) {
        self.calls.borrow_mut().push(what);
    }
}

fn ok(store: &'static str) -> Vec<StoreResult> {
    vec![StoreResult {
        store,
        result: Ok(()),
    }]
}

impl Platform for Fake {
    fn data_roots(&self) -> Result<Vec<PathBuf>, CoreError> {
        Ok(vec![self.home.clone()])
    }
    fn home_dir(&self) -> Result<PathBuf, CoreError> {
        Ok(self.home.clone())
    }
    fn make_private(&self, _dir: &Path) -> Result<(), CoreError> {
        Ok(())
    }
    fn quit_app(&self, _pid: u32) -> Result<QuitSent, CoreError> {
        Ok(QuitSent::Sent)
    }
    fn force_kill(&self, _pid: u32) -> Result<(), CoreError> {
        Ok(())
    }
    fn launch_app(&self, _plan: &LaunchPlan) -> Result<(), CoreError> {
        Ok(())
    }
    fn trust_ca(&self, ca: &CaCert) -> Vec<StoreResult> {
        self.called(format!("trust {}", ca.name));
        ok("fake store")
    }
    fn untrust_ca(&self, ca: &CaCert) -> Vec<StoreResult> {
        self.called(format!("untrust {}", ca.name));
        ok("fake store")
    }
    fn free_gid(&self) -> Result<u32, CoreError> {
        self.called("free_gid".to_owned());
        Ok(46001)
    }
}

#[derive(Default)]
struct FakeBackend {
    calls: Vec<String>,
    removed: RefCell<Vec<Option<String>>>,
}

impl Backend for FakeBackend {
    fn start(
        &mut self,
        gid: u32,
        _child: &ChildArgs,
        _token: &mut dyn FnMut(&str) -> Result<(), String>,
    ) -> Result<u16, String> {
        self.calls.push(format!("start {gid}"));
        Ok(40000)
    }
    fn finish(&mut self, _app: &AppId, _har: &Path, _seen: &mut Seen) -> Finished {
        (Err("not started".to_owned()), Ok(()), Vec::new())
    }
    fn remove(&self, token: Option<&str>) -> Result<(), String> {
        self.removed.borrow_mut().push(token.map(str::to_owned));
        Ok(())
    }
}

struct No;

impl Ask for No {
    fn yes(&mut self, _question: &str) -> bool {
        false
    }
    fn wait_enter(&mut self, _message: &str) {}
}

#[test]
fn start_after_crash_removes_every_listed_item() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake {
        home: dir.path().to_path_buf(),
        ..Fake::default()
    };
    // The killed session: redirect marker with a pf token, and a trusted session CA with its marker.
    let path = marker::path(&fake).unwrap();
    let m = Marker {
        redirect: "pf anchor com.apple/umberwatch".to_owned(),
        gid: 46001,
        token: Some("7".to_owned()),
    };
    marker::write(&fake, &path, &m).unwrap();
    let ca = SessionCa::create(&fake, &ca_root(&fake).unwrap().join("s1"), "s1").unwrap();
    trust::install(&fake, &ca.cert, TrustScope::System).unwrap();
    let ca_marker = ca.cert.pem.with_file_name(trust::MARKER);
    assert!(path.is_file() && ca_marker.is_file());

    // The next start.
    let backend = FakeBackend::default();
    assert_eq!(session::recover(&fake, &backend).unwrap(), Some(Ok(())));
    let recovered = recover::recover(&fake).unwrap();
    assert_eq!(recovered.len(), 1);

    assert_eq!(*backend.removed.borrow(), vec![Some("7".to_owned())]);
    assert!(
        fake.calls
            .borrow()
            .contains(&format!("untrust {}", ca.cert.name))
    );
    assert!(!path.exists(), "system marker left");
    assert!(!ca_marker.exists(), "CA marker left");
    // Nothing left: a third start does nothing.
    assert_eq!(session::recover(&fake, &backend).unwrap(), None);
}

#[test]
fn refused_consent_makes_no_change() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake {
        home: dir.path().to_path_buf(),
        ..Fake::default()
    };
    let mut backend = FakeBackend::default();
    let mut out = Vec::new();
    let result = session::run(
        &fake,
        &SystemProcesses,
        &mut No,
        &mut out,
        &mut backend,
        None,
        false,
    );
    assert!(matches!(result, Err(RecordError::Declined)));
    assert!(backend.calls.is_empty(), "the helper was started");
    assert!(fake.calls.borrow().is_empty(), "{:?}", fake.calls.borrow());
    assert!(!marker::path(&fake).unwrap().exists());
}
