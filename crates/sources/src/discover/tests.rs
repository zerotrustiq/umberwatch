use std::path::Path;

use core_lib::apps::AppsFile;
use core_lib::{AppImageProc, AppImageVars, CoreError, LaunchPlan, MsixPackage, QuitSent};

use super::*;

#[derive(Default)]
struct FakePlatform {
    msix: Vec<MsixPackage>,
    appimages: Vec<AppImageProc>,
}

impl Platform for FakePlatform {
    fn data_roots(&self) -> Result<Vec<PathBuf>, CoreError> {
        Ok(Vec::new())
    }
    fn home_dir(&self) -> Result<PathBuf, CoreError> {
        Ok(PathBuf::new())
    }
    fn make_private(&self, _: &Path) -> Result<(), CoreError> {
        Ok(())
    }
    fn msix_packages(&self, _: &str) -> Result<Vec<MsixPackage>, CoreError> {
        Ok(self.msix.clone())
    }
    fn appimage_processes(&self) -> Vec<AppImageProc> {
        self.appimages.clone()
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
}

fn app(root: &Path, candidates: &str) -> AppEntry {
    let text = format!("[[app]]\nid = \"x\"\nname = \"X\"\n{candidates}");
    let text = text.replace("ROOT", &root.to_string_lossy().replace('\\', "/"));
    AppsFile::parse(&text).unwrap().app.remove(0)
}

fn no_env(_: &str) -> Option<OsString> {
    None
}

/// A minimal asar holding one packed `package.json`.
pub(crate) fn asar_with(package_json: &str) -> Vec<u8> {
    let json = format!(
        r#"{{"files":{{"package.json":{{"size":{},"offset":"0"}}}}}}"#,
        package_json.len()
    );
    let header_size = (json.len() + 8) as u32;
    let mut v = Vec::new();
    for n in [4, header_size, header_size - 4, json.len() as u32] {
        v.extend(n.to_le_bytes());
    }
    v.extend(json.as_bytes());
    v.extend(package_json.as_bytes());
    v
}

#[test]
fn macos_bundle_reads_info_plist() {
    let tmp = tempfile::tempdir().unwrap();
    let contents = tmp.path().join("Claude.app/Contents");
    std::fs::create_dir_all(&contents).unwrap();
    std::fs::write(
        contents.join("Info.plist"),
        r#"<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleShortVersionString</key><string>0.14.10</string></dict></plist>"#,
    )
    .unwrap();
    let a = app(
        tmp.path(),
        "[[app.install]]\nos = \"macos\"\nkind = \"bundle\"\npath = \"ROOT/Claude.app\"\n",
    );
    let d = discover(&a, "macos", &no_env, &FakePlatform::default());
    assert!(d.install.is_some());
    assert_eq!(d.version.as_deref(), Some("0.14.10"));
}

#[test]
fn linux_dir_reads_package_json_from_asar() {
    let tmp = tempfile::tempdir().unwrap();
    let res = tmp.path().join("claude-desktop/resources");
    std::fs::create_dir_all(&res).unwrap();
    std::fs::write(tmp.path().join("claude-desktop/claude-desktop"), b"").unwrap();
    std::fs::write(res.join("app.asar"), asar_with(r#"{"version":"1.0.3"}"#)).unwrap();
    let a = app(
        tmp.path(),
        "[[app.install]]\nos = \"linux\"\nkind = \"dir\"\npath = \"ROOT/claude-desktop\"\nexe = \"claude-desktop\"\n",
    );
    let d = discover(&a, "linux", &no_env, &FakePlatform::default());
    assert_eq!(d.version.as_deref(), Some("1.0.3"));
}

#[test]
fn windows_squirrel_takes_newest_and_records_unreadable_exe() {
    let tmp = tempfile::tempdir().unwrap();
    for ver in ["app-1.9.0", "app-1.10.0"] {
        let dir = tmp.path().join("AnthropicClaude").join(ver);
        std::fs::create_dir_all(dir.join("resources/app")).unwrap();
        std::fs::write(dir.join("claude.exe"), b"not a PE").unwrap();
        let pkg = format!(r#"{{"version":"{}"}}"#, ver.trim_start_matches("app-"));
        std::fs::write(dir.join("resources/app/package.json"), pkg).unwrap();
    }
    let env = |v: &str| (v == "LOCALAPPDATA").then(|| tmp.path().as_os_str().to_owned());
    let a = app(
        tmp.path(),
        "[[app.install]]\nos = \"windows\"\nkind = \"squirrel\"\npath = \"{LOCALAPPDATA}/AnthropicClaude\"\nexe = \"claude.exe\"\n",
    );
    let d = discover(&a, "windows", &env, &FakePlatform::default());
    assert!(d.install.unwrap().root.ends_with("app-1.10.0"));
    assert_eq!(d.version.as_deref(), Some("1.10.0"));
    assert!(d.coverage.cannot_see.is_empty(), "fallback succeeded");
}

#[test]
fn windows_msix_version_from_full_name() {
    let tmp = tempfile::tempdir().unwrap();
    let pkg = MsixPackage {
        full_name: "Claude_1.2.3.0_x64__pzs8sxrjxfjjc".to_owned(),
        root: tmp.path().to_path_buf(),
    };
    let a = app(
        tmp.path(),
        "[[app.install]]\nos = \"windows\"\nkind = \"msix\"\nfamily = \"Claude_pzs8sxrjxfjjc\"\nexe = \"app/Claude.exe\"\n",
    );
    let d = discover(
        &a,
        "windows",
        &no_env,
        &FakePlatform {
            msix: vec![pkg],
            ..FakePlatform::default()
        },
    );
    assert_eq!(d.version.as_deref(), Some("1.2.3.0"));
    assert_eq!(d.install.unwrap().msix.unwrap().app_id, None);
}

#[test]
fn missing_app_lists_every_path_checked() {
    let tmp = tempfile::tempdir().unwrap();
    let a = app(
        tmp.path(),
        "[[app.install]]\nos = \"linux\"\nkind = \"dir\"\npath = \"ROOT/a\"\n\n[[app.install]]\nos = \"linux\"\nkind = \"dir\"\npath = \"ROOT/b\"\nexe = \"b\"\n\n[[app.install]]\nos = \"macos\"\nkind = \"bundle\"\npath = \"ROOT/c\"\n",
    );
    let d = discover(&a, "linux", &no_env, &FakePlatform::default());
    assert!(d.install.is_none());
    assert_eq!(
        d.coverage.not_present,
        vec![tmp.path().join("a"), tmp.path().join("b")]
    );
}

const APPIMAGE: &str = "[[app.install]]\nos = \"linux\"\nkind = \"appimage\"\nname = \"cursor*.AppImage\"\ndirs = [\"ROOT/a\", \"ROOT/b\", \"ROOT/missing\"]\nexe = \"usr/share/cursor/cursor\"\n";

#[test]
fn appimage_not_running_newest_match_wins_and_nothing_inside_is_read() {
    let tmp = tempfile::tempdir().unwrap();
    let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
    for (dir, name) in [
        ("a", "Cursor-1.0.0-x86_64.AppImage"),
        ("b", "CURSOR-2.0.0.appimage"),
        ("b", "other.AppImage"),
        ("b", "cursor-3.0.0.AppImage.zsync"),
    ] {
        std::fs::create_dir_all(tmp.path().join(dir)).unwrap();
        let f = std::fs::File::create(tmp.path().join(dir).join(name)).unwrap();
        if name.starts_with("Cursor-1") {
            f.set_modified(old).unwrap();
        }
    }
    let a = app(tmp.path(), APPIMAGE);
    let d = discover(&a, "linux", &no_env, &FakePlatform::default());
    let install = d.install.unwrap();
    let file = tmp.path().join("b/CURSOR-2.0.0.appimage");
    assert_eq!(
        (install.root.as_path(), install.appimage.as_deref()),
        (file.as_path(), Some(file.as_path()))
    );
    assert!(install.packed());
    assert_eq!(d.version.as_deref(), Some("2.0.0"));
    assert!(
        crate::fuses::read(&install)
            .1
            .cannot_see
            .contains(&APPIMAGE_PACKED.to_owned())
    );
}

#[test]
fn appimage_running_reads_the_mount_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let mount = tmp.path().join(".mount_cursorAAAA");
    let app_dir = mount.join("usr/share/cursor");
    std::fs::create_dir_all(app_dir.join("resources/app")).unwrap();
    std::fs::write(
        app_dir.join("resources/app/package.json"),
        r#"{"version":"2.1.42"}"#,
    )
    .unwrap();
    let file = tmp.path().join("Package/cursor.sh.AppImage");
    let running = AppImageProc {
        exe: app_dir.join("cursor"),
        vars: AppImageVars {
            file: file.clone(),
            mount: mount.clone(),
        },
    };
    let a = app(tmp.path(), APPIMAGE);
    let platform = FakePlatform {
        appimages: vec![running],
        ..FakePlatform::default()
    };
    let d = discover(&a, "linux", &no_env, &platform);
    let install = d.install.unwrap();
    assert_eq!(install.root, mount);
    assert_eq!(install.appimage, Some(file));
    assert!(!install.packed());
    assert_eq!(d.version.as_deref(), Some("2.1.42"));
}

#[test]
fn appimage_names_and_versions() {
    assert!(appimage::glob_match(
        "cursor*.AppImage",
        "cursor.sh.AppImage"
    ));
    assert!(appimage::glob_match(
        "cursor*.AppImage",
        "Cursor-2.1.42-x86_64.APPIMAGE"
    ));
    assert!(!appimage::glob_match(
        "cursor*.AppImage",
        "cursor.AppImage.zsync"
    ));
    assert!(!appimage::glob_match(
        "cursor*.AppImage",
        "my-cursor.AppImage"
    ));
    let version = |n: &str| appimage::version_from_name(Path::new(n));
    assert_eq!(
        version("Cursor-2.1.42-x86_64.AppImage").as_deref(),
        Some("2.1.42")
    );
    assert_eq!(version("cursor.sh.AppImage"), None);
}
