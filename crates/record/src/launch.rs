//! Network-log flags and the launch plan: the saved original command line plus our flags.

use std::path::{Path, PathBuf};

use core_lib::LaunchPlan;
use core_lib::apps::InstallKind;
use sources::discover::Install;

use crate::RecordError;

pub const RAW_LOG: &str = "netlog.json";

/// No `--net-log-max-size-mb`: any size limit switches Chromium to bounded mode (final file only at stop).
pub fn log_flags(raw_log: &Path, keep_protocols: bool) -> Vec<String> {
    let mut flags = vec![
        format!("--log-net-log={}", raw_log.display()),
        "--net-log-capture-mode=Everything".to_owned(),
    ];
    if !keep_protocols {
        flags.extend(["--disable-http2".to_owned(), "--disable-quic".to_owned()]);
    }
    flags
}

/// Build the launch for an install. `original` is the saved main-process command line (argv[0] first),
/// empty when the app was not running; `extra` is appended and `env` added (both empty for a normal relaunch).
pub fn plan(
    install: &Install,
    original: &[String],
    extra: &[String],
    env: &[(String, String)],
) -> Result<LaunchPlan, RecordError> {
    let env = env.to_vec();
    let argv0 = original.first().map(PathBuf::from);
    let mut args: Vec<String> = original.iter().skip(1).cloned().collect();
    args.extend_from_slice(extra);
    // An AppImage runs from its file: the saved argv0 points into a mount folder gone after quit,
    // and its AppRun passes the arguments on to the app (`exec ... "$@"`).
    let exe = install
        .appimage
        .clone()
        .or(argv0)
        .or_else(|| install.exe.clone());
    match (install.kind, &install.msix) {
        (InstallKind::Bundle, _) => Ok(LaunchPlan::Bundle {
            bundle: install.root.clone(),
            args,
            env,
        }),
        (_, Some(m)) => Ok(LaunchPlan::Msix {
            family: m.family.clone(),
            app_id: m.app_id.clone().ok_or_else(|| {
                RecordError::Launch("no Application Id in AppxManifest.xml".to_owned())
            })?,
            exe: exe.ok_or_else(|| {
                RecordError::Launch("the exe inside the package is unknown".to_owned())
            })?,
            args_line: windows_command_line(&args),
            env,
        }),
        _ => Ok(LaunchPlan::Exe {
            exe: exe.ok_or_else(|| RecordError::Launch("the app's exe is unknown".to_owned()))?,
            args,
            env,
        }),
    }
}

/// Join arguments the way `CommandLineToArgvW` splits them.
pub fn windows_command_line(args: &[String]) -> String {
    args.iter()
        .map(|a| windows_quote(a))
        .collect::<Vec<_>>()
        .join(" ")
}

fn windows_quote(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_owned();
    }
    let mut out = String::from('"');
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appimage_relaunch_runs_the_file_with_the_saved_arguments() {
        let install = Install {
            kind: InstallKind::AppImage,
            root: PathBuf::from("/tmp/.mount_cursorAAAA"),
            exe: Some(PathBuf::from(
                "/tmp/.mount_cursorAAAA/usr/share/cursor/cursor",
            )),
            msix: None,
            appimage: Some(PathBuf::from("/home/u/Cursor.AppImage")),
        };
        let original = [
            "/tmp/.mount_cursorAAAA/usr/share/cursor/cursor".to_owned(),
            "--no-sandbox".to_owned(),
        ];
        let plan = plan(&install, &original, &["--disable-quic".to_owned()], &[]).unwrap();
        assert_eq!(
            plan,
            LaunchPlan::Exe {
                exe: PathBuf::from("/home/u/Cursor.AppImage"),
                args: vec!["--no-sandbox".to_owned(), "--disable-quic".to_owned()],
                env: Vec::new(),
            }
        );
    }
}
