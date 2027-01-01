//! Seeded-secret case for the logs source: log text, other helpers' names and the account name in the
//! path never reach share/ or the terminal; only times, counts and app versions are reported.

mod common;

use cli::pipeline::{Capture, report};
use core_lib::apps::AppsFile;
use core_lib::signatures::Signatures;
use core_lib::{Coverage, SourceKind};
use sources::logs;

use common::rendered;

const OLDER: &str = "2026-12-10 09:00:00 [info] Starting app { appVersion: '3.1623.1', isPackaged: true }\n\
2026-12-10 09:00:01 [info] [seedhelper] worker forked\n";

const NEWER: &str = "2026-12-20 10:00:00 [info] Starting app { appVersion: '20.3155.1', isPackaged: true }\r\n\
2026-12-20 10:00:01 [info] [seedhelper] worker forked\r\n\
2026-12-20 10:00:02 [info] [chat] prompt \"seedlogprompt-31\" token=seedlogtoken-77\r\n\
continuation seedlogcont-12\r\n\
2026-12-20 10:00:05 [info] [umber-finch] worker forked\r\n\
2026-12-21 08:00:00 [info] Starting app { appVersion: '20.3155.2', isPackaged: true }\r\n";

#[test]
fn claude_logs_hold_no_seeded_secret() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("seed-account-name");
    let dir = home.join("Library/Logs/Claude");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("main1.log"), OLDER).unwrap();
    std::fs::write(dir.join("main.log"), NEWER).unwrap();
    std::fs::write(
        dir.join("mcp.log"),
        "2026-12-20 10:00:00 [info] seedmcplog-5\n",
    )
    .unwrap();
    let apps = AppsFile::embedded().unwrap();
    let app = apps.get("claude-desktop").unwrap();
    let h = home.clone();
    let env = move |v: &str| (v == "HOME").then(|| h.clone().into_os_string());
    let sigs = Signatures::embedded().unwrap();
    let check = logs::check(app, "macos", &env, &sigs).unwrap();
    assert_eq!(check.findings.len(), 1);
    let redacted = report(Capture {
        sigs: &sigs,
        app_name: "Claude",
        app_id: "claude-desktop",
        command: "scan",
        observations: Vec::new(),
        source: Coverage::empty(SourceKind::CacheSimple),
        other_coverage: Vec::new(),
        notes: Vec::new(),
        offline: true,
        canaries: &[],
        home: Some(&home),
        local: vec![check],
        cached: Default::default(),
    });
    let outputs = rendered(&redacted).unwrap();
    for (name, text) in &outputs {
        for seed in [
            "seed-account-name",
            "seedhelper",
            "seedlogprompt",
            "seedlogtoken",
            "seedlogcont",
            "seedmcplog",
        ] {
            assert!(!text.contains(seed), "{name} holds {seed}");
        }
    }
    let [(_, md), ..] = outputs;
    assert!(
        md.contains("log line on this machine [umber-finch-worker-forked]"),
        "{md}"
    );
    assert!(md.contains("2026-12-20 10:00:05"), "{md}");
    assert!(
        md.contains("20.3155.1 (2026-12-20 to 2026-12-21, shipped the module)"),
        "{md}"
    );
    assert!(
        md.contains("logs: dates covered 2026-12-10 to 2026-12-21"),
        "{md}"
    );
}
