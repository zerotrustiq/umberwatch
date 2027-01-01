//! A trust store the app needs and cannot take the CA stops `record --intercept` before consent:
//! the app is not quit or launched and no store is changed. Fakes stand in for the OS.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use core_lib::apps::InstallKind;
use core_lib::signatures::Signatures;
use core_lib::{
    AppId, CaCert, CoreError, Coverage, LaunchPlan, Platform, QuitSent, SourceKind, StoreResult,
};
use intercept::session;
use record::consent::Ask;
use record::quit::{Proc, Processes};
use sources::discover::{AppDiscovery, Install};

struct Fake {
    home: PathBuf,
    calls: RefCell<Vec<&'static str>>,
}

impl Platform for Fake {
    fn data_roots(&self) -> Result<Vec<PathBuf>, CoreError> {
        Ok(Vec::new())
    }
    fn home_dir(&self) -> Result<PathBuf, CoreError> {
        Ok(self.home.clone())
    }
    fn make_private(&self, _: &Path) -> Result<(), CoreError> {
        Ok(())
    }
    fn quit_app(&self, _: u32) -> Result<QuitSent, CoreError> {
        self.calls.borrow_mut().push("quit");
        Ok(QuitSent::Sent)
    }
    fn force_kill(&self, _: u32) -> Result<(), CoreError> {
        self.calls.borrow_mut().push("kill");
        Ok(())
    }
    fn launch_app(&self, _: &LaunchPlan) -> Result<(), CoreError> {
        self.calls.borrow_mut().push("launch");
        Ok(())
    }
    fn trust_preflight(&self) -> Result<(), String> {
        Err("certutil is not installed".to_owned())
    }
    fn trust_ca(&self, _: &CaCert) -> Vec<StoreResult> {
        self.calls.borrow_mut().push("trust");
        Vec::new()
    }
}

/// The app's main process is running.
struct Running(PathBuf);

impl Processes for Running {
    fn list(&self) -> Vec<Proc> {
        vec![Proc {
            pid: 10,
            parent: None,
            exe: Some(self.0.join("app")),
            cmd: vec![self.0.join("app").display().to_string()],
            keylog_env: Vec::new(),
            appimage: None,
        }]
    }
}

struct Yes;

impl Ask for Yes {
    fn yes(&mut self, _: &str) -> bool {
        true
    }
    fn wait_enter(&mut self, _: &str) {}
}

#[test]
fn missing_store_tool_stops_before_the_app_is_touched() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path().join("App");
    let fake = Fake {
        home: home.path().to_path_buf(),
        calls: RefCell::new(Vec::new()),
    };
    let found = AppDiscovery {
        app: AppId("app".to_owned()),
        install: Some(Install {
            kind: InstallKind::Dir,
            root: root.clone(),
            exe: Some(root.join("app")),
            msix: None,
            appimage: None,
        }),
        version: None,
        coverage: Coverage::empty(SourceKind::Discovery),
    };
    let mut out = Vec::new();
    let err = session::run(
        &fake,
        &Running(root),
        &mut Yes,
        &mut out,
        "App",
        &found,
        Arc::new(Signatures::embedded().unwrap()),
        true,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("certutil is not installed"),
        "{err}"
    );
    assert!(fake.calls.borrow().is_empty(), "{:?}", fake.calls.borrow());
}
