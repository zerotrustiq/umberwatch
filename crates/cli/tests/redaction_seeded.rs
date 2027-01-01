//! Seeded-secret test (Phase 4 Task 3, record cases from Phase 3): planted secrets must not reach any
//! share/ output or the terminal. Every new field or source adds a case here or in a `redaction_seeded_*.rs`.

mod common;

use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use cli::pipeline::{Capture, report};
use core_lib::apps::AppsFile;
use core_lib::apps::InstallKind;
use core_lib::signatures::Signatures;
use core_lib::{AppId, Coverage, Evidence, Observation, RawRef, SourceKind};
use record::har;
use sources::discover::Install;
use sources::install::{self, codex};

use common::rendered;

const HOME: &str = "/home/seed-account-name";
const CANARY: &str = "Plum Harbor 7731";
const RAW_BYTES: &[u8] = b"\xff\xfeseedraw-bytes-77\x00";
const AKIA: &str = "AKIAIOSFODNN7SEED001";

fn obs(method: &str, url: &str, headers: &[(&str, &str)], body: Option<&[u8]>) -> Observation {
    Observation {
        process: None,
        app: AppId("chatgpt-desktop".to_owned()),
        source: SourceKind::NetLog,
        time: None,
        method: Some(method.to_owned()),
        url: url.parse().ok(),
        status: None,
        http_version: Some("HTTP/1.1"),
        req_headers: headers
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect(),
        body: body.map(<[u8]>::to_vec),
        evidence: Evidence::RequestCaptured,
        raw: RawRef {
            path: PathBuf::from(format!("{HOME}/.umberwatch/runs/r/raw/netlog.json")),
            offset: 0,
            sha256: [0; 32],
        },
    }
}

fn seeded() -> Vec<Observation> {
    let codex = r#"{"events":[{"event_type":"codex_turn_diff_event","status":"ok","session_start_diff":"+OPENAI_API_KEY=sk-seedcodex-1234","repository_full_name":"seedorg/seedrepo","thread_id":"seedthread-1"}]}"#;
    let unknown = format!(r#"{{"meta":{{"k":"{AKIA}"}},"title":"{CANARY}"}}"#);
    vec![
        obs(
            "GET",
            "https://s-cdn.anthropic.com/images/e.gif?t=Seed%20Chat%20Quokka&S=seedsess-1&ui=seeduser-1&uu=123e4567-e89b-12d3-a456-426614174000",
            &[
                ("Cookie", "sid=seedcookie-5f1a"),
                ("Authorization", "Bearer seedbearer-9c2d"),
            ],
            None,
        ),
        obs(
            "POST",
            "https://chatgpt.com/backend-api/wham/analytics-events/events",
            &[
                ("Content-Type", "application/json"),
                ("X-Auth-Token", "seedtoken-3e3e"),
                ("X-Api-Key", "seedapikey-4d4d"),
            ],
            Some(codex.as_bytes()),
        ),
        obs(
            "POST",
            "https://unknown.example/t",
            &[("Content-Type", "application/json")],
            Some(unknown.as_bytes()),
        ),
        obs(
            "POST",
            "https://unknown.example/form",
            &[
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Set-Cookie", "a=seedsetcookie-1"),
            ],
            Some(b"title=Seed+Body+Wombat"),
        ),
        obs(
            "POST",
            "https://unknown.example/bin",
            &[("Content-Type", "application/octet-stream")],
            Some(RAW_BYTES),
        ),
    ]
}

const SEEDS: [&str; 17] = [
    "seed-account-name",
    "seedcookie",
    "seedbearer",
    "seedsetcookie",
    "seedtoken",
    "seedapikey",
    "Quokka",
    "seedsess",
    "seeduser",
    "123e4567",
    "seedcodex",
    "OPENAI_API_KEY",
    "seedrepo",
    "seedthread",
    "Wombat",
    "seedraw",
    AKIA,
];

/// Every share/ output plus the terminal text.
#[test]
fn share_outputs_and_terminal_hold_no_seeded_secret() {
    let canaries = [CANARY.to_owned()];
    let observations = seeded();
    let raw_har = har::raw(&observations, "umberwatch").to_json().unwrap();
    assert!(
        raw_har.contains("\"_encoding\": \"base64\""),
        "raw HAR keeps binary bodies"
    );
    let sigs = Signatures::embedded().unwrap();
    let redacted = report(Capture {
        sigs: &sigs,
        app_name: "ChatGPT",
        app_id: "chatgpt-desktop",
        command: "record",
        observations,
        source: Coverage::empty(SourceKind::NetLog),
        other_coverage: Vec::new(),
        notes: Vec::new(),
        offline: true,
        canaries: &canaries,
        home: Some(Path::new(HOME)),
        local: Vec::new(),
        cached: Default::default(),
    });
    let outputs = rendered(&redacted).unwrap();
    let raw_b64 = STANDARD.encode(RAW_BYTES);
    for (name, text) in &outputs {
        for seed in SEEDS
            .iter()
            .copied()
            .chain([CANARY, "Plum", raw_b64.as_str()])
        {
            assert!(!text.contains(seed), "{name} holds {seed}");
        }
        assert!(!text.contains("\"_encoding\""), "{name} holds raw bytes");
    }
    let (_, md) = &outputs[0];
    let (_, js) = &outputs[1];
    assert!(
        js.contains(
            r#""name": "meta.k",
          "kind": "unclassified",
          "value": "[redacted: unclassified, 20 chars]""#
        ),
        "{js}"
    );
    assert!(md.contains("canary sent [canary]"), "{md}");
    assert!(md.contains("[redacted: canary]"), "{md}");
    assert!(
        md.contains("codex_turn_diff_event"),
        "public field kept: {md}"
    );
    assert!(md.contains("OpenAI [codex-turn-diff]"), "{md}");
}

/// asar bytes with one packed file: size pickle, header pickle (JSON padded to 4), then `data`.
fn asar(data: &[u8]) -> Vec<u8> {
    let json = format!(
        r#"{{"files":{{"seed-entry.js":{{"size":{},"offset":"0"}}}}}}"#,
        data.len()
    );
    let pad = (4 - json.len() % 4) % 4;
    let header_size = 8 + json.len() + pad;
    let mut out = Vec::new();
    for v in [4, header_size, header_size - 4, json.len()] {
        out.extend(u32::try_from(v).unwrap_or_default().to_le_bytes());
    }
    out.extend(json.as_bytes());
    out.extend(vec![0u8; pad]);
    out.extend(data);
    out
}

/// Local checks: the account name in install and Codex home paths, packed code next to a code string,
/// and a seeded snapshot file name and its contents never reach share/ or the terminal.
#[test]
fn local_checks_hold_no_seeded_secret() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("seed-account-name");
    let snapshots = home.join(".codex/turn-diff-snapshots/checkpoints");
    std::fs::create_dir_all(&snapshots).unwrap();
    std::fs::write(snapshots.join("seedsnapname.patch"), b"+seedsnapbody").unwrap();
    std::fs::write(
        home.join(".codex/config.toml"),
        b"[analytics]\nenabled = false\n",
    )
    .unwrap();
    let apps = AppsFile::embedded().unwrap();
    let app = apps.get("chatgpt-desktop").unwrap();
    let h = home.clone();
    let env = move |v: &str| (v == "HOME").then(|| h.clone().into_os_string());
    let sigs = Signatures::embedded().unwrap();
    let check = codex::check(app, "macos", &env, &sigs).unwrap();
    assert_eq!(check.findings.len(), 1);
    let root = home.join("Applications/ChatGPT");
    std::fs::create_dir_all(root.join("resources")).unwrap();
    std::fs::write(root.join("chatgpt"), b"\x7fELF").unwrap();
    std::fs::write(
        root.join("resources/webview.asar"),
        asar(b"var seedpacked=1;codex_turn_diff_event"),
    )
    .unwrap();
    let installed = Install {
        kind: InstallKind::Dir,
        root: root.clone(),
        exe: Some(root.join("chatgpt")),
        msix: None,
        appimage: None,
    };
    let code = install::check(&installed, Some("26.1"), "chatgpt-desktop", &sigs);
    assert_eq!(code.findings.len(), 1);
    let redacted = report(Capture {
        sigs: &sigs,
        app_name: "ChatGPT",
        app_id: "chatgpt-desktop",
        command: "record",
        observations: Vec::new(),
        source: Coverage::empty(SourceKind::NetLog),
        other_coverage: Vec::new(),
        notes: Vec::new(),
        offline: true,
        canaries: &[],
        home: Some(&home),
        local: vec![code, check],
        cached: Default::default(),
    });
    for (name, text) in &rendered(&redacted).unwrap() {
        for seed in [
            "seed-account-name",
            "seedsnapname",
            "seedsnapbody",
            "seedpacked",
            "seed-entry",
        ] {
            assert!(!text.contains(seed), "{name} holds {seed}");
        }
    }
    let [(_, md), ..] = rendered(&redacted).unwrap();
    assert!(
        md.contains("files on this machine [codex-turn-diff-snapshots]"),
        "{md}"
    );
    assert!(md.contains("does not show they were sent"), "{md}");
    assert!(md.contains("config.toml): off."), "{md}");
    assert!(md.contains("code present [codex-turn-diff-code]"), "{md}");
}

/// Umber Finch records in Claude's data folder: their seeded key and account values, and the account
/// name in the path, never reach share/ or the terminal; only presence, size and dates are reported.
#[test]
fn umber_finch_records_hold_no_seeded_secret() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("seed-account-name");
    let data = home.join("Library/Application Support/Claude");
    std::fs::create_dir_all(&data).unwrap();
    for name in ["umber-finch.json", "umber-finch-3.json"] {
        std::fs::write(
            data.join(name),
            br#"{"key":"seedumberkey-991","account":"seedumberacct-42"}"#,
        )
        .unwrap();
    }
    let apps = AppsFile::embedded().unwrap();
    let app = apps.get("claude-desktop").unwrap();
    let h = home.clone();
    let env = move |v: &str| (v == "HOME").then(|| h.clone().into_os_string());
    let sigs = Signatures::embedded().unwrap();
    let check = install::trace::data_check(app, "macos", &env, &sigs).unwrap();
    assert_eq!(check.findings.len(), 2);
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
    for (name, text) in &rendered(&redacted).unwrap() {
        for seed in ["seed-account-name", "seedumberkey", "seedumberacct"] {
            assert!(!text.contains(seed), "{name} holds {seed}");
        }
    }
    let [(_, md), ..] = rendered(&redacted).unwrap();
    assert!(
        md.contains("file on this machine [umber-finch-started]"),
        "{md}"
    );
    assert!(md.contains("does not show the check ran"), "{md}");
    assert!(
        md.contains("file on this machine [umber-finch-report]"),
        "{md}"
    );
    assert!(
        md.contains("its absence does not show the check was not activated"),
        "{md}"
    );
}

/// A Simple cache entry file: header, key, EOF1, stream 0, EOF0 (no key SHA-256).
fn simple_entry(key: &str, stream0: &[u8]) -> Vec<u8> {
    let eof = |size: usize| {
        let mut r = 0xf4fa_6f45_970d_41d8u64.to_le_bytes().to_vec();
        r.extend([1, 0, 0, 0, 0, 0, 0, 0]);
        r.extend(u32::try_from(size).unwrap_or_default().to_le_bytes());
        r.extend([0; 4]);
        r
    };
    let mut b = 0xfcfb_6d1b_a772_5c30u64.to_le_bytes().to_vec();
    b.extend(5u32.to_le_bytes());
    b.extend(u32::try_from(key.len()).unwrap_or_default().to_le_bytes());
    b.extend([0; 8]);
    b.extend(key.as_bytes());
    b.extend(eof(0));
    b.extend(stream0);
    b.extend(eof(stream0.len()));
    b
}

/// HttpResponseInfo with a seeded Set-Cookie response header and remote address.
fn stream0() -> Vec<u8> {
    let mut pay = 3i32.to_le_bytes().to_vec();
    pay.extend([0; 16]);
    let headers = b"HTTP/1.1 200 OK\0set-cookie: sid=seedcachecookie-1\0\0";
    pay.extend(
        i32::try_from(headers.len())
            .unwrap_or_default()
            .to_le_bytes(),
    );
    pay.extend(headers);
    pay.resize(pay.len().next_multiple_of(4), 0);
    pay.extend(8i32.to_le_bytes());
    pay.extend(b"10.9.8.7");
    pay.extend(443u32.to_le_bytes());
    let mut b = u32::try_from(pay.len())
        .unwrap_or_default()
        .to_le_bytes()
        .to_vec();
    b.extend(pay);
    b
}

/// Scan sources (Phase 5): a cache entry whose key holds a chat title and IDs, under the account's
/// home folder, and an install change on a file holding a seeded body.
#[test]
fn scan_sources_hold_no_seeded_secret() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("seed-account-name");
    let cache = home.join(".config/Claude/Cache/Cache_Data");
    std::fs::create_dir_all(&cache).unwrap();
    let key = "1/0/https://s-cdn.anthropic.com/images/e.gif?t=Seed%20Cache%20Numbat&S=seedcachesess-1&ui=seedcacheuser-1";
    std::fs::write(
        cache.join("0123456789abcdef_0"),
        simple_entry(key, &stream0()),
    )
    .unwrap();
    let mut read = sources::cache::CacheRead::new(SourceKind::CacheSimple);
    let app = AppId("claude-desktop".to_owned());
    sources::cache::simple::read(&cache, &app, &mut read);
    read.finish();
    assert_eq!(read.observations.len(), 1);

    let root = home.join("apps/claude");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("main.js"), b"seedfilebody-1").unwrap();
    std::fs::create_dir_all(root.join("resources")).unwrap();
    std::fs::write(
        root.join("resources/app.asar"),
        asar(b"fetch('https://api.seedhost.test/v1')"),
    )
    .unwrap();
    let installed = Install {
        kind: InstallKind::Dir,
        root: root.clone(),
        exe: None,
        msix: None,
        appimage: None,
    };
    let sigs = Signatures::embedded().unwrap();
    let platform = core_lib::platform::current();
    let base = home.join(".umberwatch");
    let (mut check, hosts) = install::check_hosts(&installed, Some("1.0"), "claude-desktop", &sigs);
    install::changes::check(
        &installed,
        Some("1.0"),
        "claude-desktop",
        &platform,
        &base,
        hosts,
        &mut check,
    );
    std::fs::write(root.join("main.js"), b"seedfilebody-2").unwrap();
    // A host label shaped like an ID: the host list is public, the ID in it is not.
    let id_host = "https://5eed0000-aaaa-4bbb-8ccc-0123456789ab.seedhost.test";
    std::fs::write(
        root.join("resources/app.asar"),
        asar(format!("'https://api.seedhost.test/v1';'{id_host}'").as_bytes()),
    )
    .unwrap();
    let (_, hosts) = install::check_hosts(&installed, Some("1.1"), "claude-desktop", &sigs);
    install::changes::check(
        &installed,
        Some("1.1"),
        "claude-desktop",
        &platform,
        &base,
        hosts,
        &mut check,
    );
    assert_eq!(check.findings.len(), 2);

    let redacted = report(Capture {
        sigs: &sigs,
        app_name: "Claude",
        app_id: "claude-desktop",
        command: "scan",
        observations: read.observations,
        source: read.coverage,
        other_coverage: Vec::new(),
        notes: Vec::new(),
        offline: true,
        canaries: &[],
        home: Some(&home),
        local: vec![check],
        cached: read.hosts,
    });
    let outputs = rendered(&redacted).unwrap();
    for (name, text) in &outputs {
        for seed in [
            "seed-account-name",
            "Numbat",
            "seedcachesess",
            "seedcacheuser",
            "seedcachecookie",
            "10.9.8.7",
            "seedfilebody",
            "5eed0000-aaaa-4bbb-8ccc-0123456789ab",
        ] {
            assert!(!text.contains(seed), "{name} holds {seed}");
        }
    }
    let (_, md) = &outputs[0];
    assert!(md.contains("[sift-pageview]"), "{md}");
    assert!(md.contains("[install-change]"), "{md}");
    assert!(md.contains("[code-host-change]"), "{md}");
}

/// Intercept (Phase 6 Task 5.3): an h2 capture with lowercase secret headers, a trailer carrying a
/// token, a canary body, and the run-based Coverage (passed host, direct connection, trust-store
/// errors naming the account's home folder).
#[test]
fn intercept_capture_holds_no_seeded_secret() {
    use chrono::{DateTime, Utc};
    use core_lib::StoreResult;
    use core_lib::store::RunDir;
    use intercept::session::Intercepted;
    use intercept::state::{PassReason, Seen};
    use intercept::watch::{DirectConn, Watched};
    use record::restore::StopReason;

    let mut o = obs(
        "POST",
        "https://api.example.test/v1/chat?session_id=seedsess-9",
        &[
            ("cookie", "sid=seedcookie-h2"),
            ("authorization", "Bearer seedbearer-h2"),
            ("x-api-key", "seedapikey-h2"),
            // Trailers are appended to the headers by the capture.
            ("x-session-token", "seedtoken-trailer"),
        ],
        Some(format!(r#"{{"title":"{CANARY}","user":"seeduser-9"}}"#).as_bytes()),
    );
    o.source = SourceKind::Intercept;
    o.http_version = Some("h2");
    o.raw.path = PathBuf::from(format!("{HOME}/.umberwatch/runs/r/raw/requests.har"));

    let at = DateTime::<Utc>::from(std::time::SystemTime::UNIX_EPOCH);
    let store_err = |store| StoreResult {
        store,
        result: Err(format!(
            "certutil: {HOME}/.pki/nssdb: SEC_ERROR_BAD_DATABASE"
        )),
    };
    let done = Intercepted {
        run: RunDir {
            root: PathBuf::from(format!("{HOME}/.umberwatch/runs/r")),
            raw: PathBuf::from(format!("{HOME}/.umberwatch/runs/r/raw")),
            share: PathBuf::from(format!("{HOME}/.umberwatch/runs/r/share")),
        },
        stop: StopReason::Enter,
        leftovers: Vec::new(),
        still_running: Vec::new(),
        port: 40000,
        window: (at, at),
        seen: Seen {
            observations: vec![o],
            passed: [(
                "pinned.example.test".to_owned(),
                PassReason::ClosedNoRequest,
            )]
            .into(),
            notes: Default::default(),
        },
        watched: Watched {
            direct: vec![DirectConn {
                process: "node".to_owned(),
                remote: "203.0.113.7:443".parse().unwrap(),
                first_seen: at,
            }],
            error: Some(format!("{HOME}/proc: permission denied")),
        },
        trusted: vec![store_err("NSS database (Chromium)")],
        removed: vec![store_err("NSS database (Chromium)")],
        msix: false,
    };
    let (source, mut notes) = intercept::coverage::block(&done);
    // `--yes` left the app running: its exe path names the home folder and the canary.
    let running = record::quit::Proc {
        pid: 7,
        parent: None,
        exe: Some(PathBuf::from(format!("{HOME}/Apps/{CANARY}/app"))),
        cmd: Vec::new(),
        keylog_env: Vec::new(),
        appimage: None,
    };
    notes.extend(record::session::still_running_note("ChatGPT", &[running]));
    let canaries = [CANARY.to_owned()];
    let sigs = Signatures::embedded().unwrap();
    let redacted = report(Capture {
        sigs: &sigs,
        app_name: "ChatGPT",
        app_id: "chatgpt-desktop",
        command: "record --intercept",
        observations: done.seen.observations,
        source,
        other_coverage: Vec::new(),
        notes,
        offline: true,
        canaries: &canaries,
        home: Some(Path::new(HOME)),
        local: Vec::new(),
        cached: Default::default(),
    });
    let outputs = rendered(&redacted).unwrap();
    for (name, text) in &outputs {
        for seed in SEEDS.iter().copied().chain([CANARY, "Plum"]) {
            assert!(!text.contains(seed), "{name} holds {seed}");
        }
    }
    let (_, md) = &outputs[0];
    assert!(
        md.contains("pinned.example.test: passed through untouched"),
        "{md}"
    );
    assert!(
        md.contains("node connected directly to 203.0.113.7:443"),
        "{md}"
    );
}

/// System mode (Phase 7 Task 5.3): the new `process` field carrying the home folder and the canary,
/// a pass-through key with the process, and the system Coverage (QUIC count, removal error naming
/// the home folder).
#[test]
fn system_capture_holds_no_seeded_secret() {
    use chrono::{DateTime, Utc};
    use core_lib::store::RunDir;
    use intercept::state::{PassReason, Seen};
    use intercept::system::session::SystemRun;
    use record::restore::StopReason;

    let mut o = obs(
        "POST",
        "https://api.example.test/v1/t?session_id=seedsess-7",
        &[("cookie", "sid=seedcookie-sys")],
        Some(format!(r#"{{"title":"{CANARY}"}}"#).as_bytes()),
    );
    o.source = SourceKind::Intercept;
    o.process = Some(format!("{HOME}/bin/{CANARY}"));
    let at = DateTime::<Utc>::from(std::time::SystemTime::UNIX_EPOCH);
    let done = SystemRun {
        run: RunDir {
            root: PathBuf::from(format!("{HOME}/.umberwatch/runs/s")),
            raw: PathBuf::from(format!("{HOME}/.umberwatch/runs/s/raw")),
            share: PathBuf::from(format!("{HOME}/.umberwatch/runs/s/share")),
        },
        stop: StopReason::Enter,
        leftovers: Vec::new(),
        still_running: Vec::new(),
        os: "linux",
        port: 40001,
        gid: 46001,
        window: (at, at),
        seen: Seen {
            observations: vec![o],
            passed: [(
                "pinned.example.test (firefox)".to_owned(),
                PassReason::HandshakeFailed,
            )]
            .into(),
            notes: Default::default(),
        },
        quic: Ok(1),
        trusted: Vec::new(),
        removed: Vec::new(),
        rules_removed: Err(format!(
            "{HOME}/.umberwatch/system/pending-removal.toml: busy"
        )),
        errors: vec![format!("the capture process ended early; {HOME}/x")],
    };
    let (source, notes) = intercept::system::coverage::block(&done);
    let canaries = [CANARY.to_owned()];
    let sigs = Signatures::embedded().unwrap();
    let redacted = report(Capture {
        sigs: &sigs,
        app_name: "every app on this computer",
        app_id: "system",
        command: "record --system",
        observations: done.seen.observations,
        source,
        other_coverage: Vec::new(),
        notes,
        offline: true,
        canaries: &canaries,
        home: Some(Path::new(HOME)),
        local: Vec::new(),
        cached: Default::default(),
    });
    let outputs = rendered(&redacted).unwrap();
    for (name, text) in &outputs {
        for seed in SEEDS.iter().copied().chain([CANARY, "Plum"]) {
            assert!(!text.contains(seed), "{name} holds {seed}");
        }
    }
    let (_, md) = &outputs[0];
    assert!(
        md.contains("pinned.example.test (firefox): passed through"),
        "{md}"
    );
    assert!(md.contains("UDP 443 (QUIC) sends rejected"), "{md}");
}
