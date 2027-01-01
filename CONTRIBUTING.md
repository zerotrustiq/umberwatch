# Contributing

Issues and pull requests are welcome. For a wrong finding, see [docs/wrong-finding.md](docs/wrong-finding.md). For a security issue, see [SECURITY.md](SECURITY.md).

## Layout

```
crates/core       shared types: evidence, coverage, rules, redaction, platform trait
crates/sources    app discovery and on-disk readers: cache, asar, install snapshot, Codex home
crates/owner      who owns a host: cached certificate, DNS and TLS lookups
crates/record     NetLog recording and app relaunch
crates/intercept  local proxy, session certificate authority, --system redirect
crates/cli        the umberwatch binary and reports
helpers/windows-redirect  separate WinDivert helper (LGPL), not part of the workspace
crates/core/rules/signatures.toml  trackers, storage keys, code strings and vendors
crates/core/apps.toml     where each app is installed, per OS
```

## Commands

- Test all: `cargo nextest run --workspace`
- One test: `cargo nextest run -p <crate> <test_name>`
- Lint: `CARGO_BUILD_WARNINGS=deny cargo clippy --workspace --all-targets --all-features`
- Windows check from macOS or Linux: `cargo xwin clippy --workspace --all-targets`
- Format: `cargo fmt --all`
- Dependencies and licenses: `cargo deny check`
- Minimum Rust version: `cargo hack check --rust-version --workspace --all-targets`
- Snapshots: `cargo insta review` (never edit `.snap` files by hand)

CI runs all of these on Linux, macOS and Windows for every pull request.

## Rules

- No telemetry, crash reporting, update checks or analytics, and no dependency that does any of these. Ask in an issue before adding a dependency that opens sockets.
- Every file umberwatch reads is untrusted. In parser code: no `unwrap`, `expect`, `panic!` or unchecked indexing; cap allocations by the bytes left in the file, never by a length read from it; on an unknown format, skip the source and record why in its `Coverage`.
- Never write into an app's install or data folders. Copy cache and database files to a temp folder before opening them.
- Every source returns a `Coverage` record, even when it found nothing. Each finding has exactly one evidence level, never upgraded. Never print "clean", "safe" or "nothing was sent".
- Every new field or source gets a seeded-secret case in the redaction test.
- OS-specific code goes only behind the `Platform` trait. App paths go in `crates/core/apps.toml`, not in code.
- Rules go in `crates/core/rules/signatures.toml`, each with an `evidence_url`.
- No GPL or LGPL code in the main binary (`cargo deny` checks this). `unsafe_code` is forbidden.
- Library crates use `thiserror`; the `cli` crate uses `anyhow`. Never discard a `Result` with `let _ =`.

## License

By contributing you agree that your work is released under the project license, [PolyForm Noncommercial 1.0.0](LICENSE).
