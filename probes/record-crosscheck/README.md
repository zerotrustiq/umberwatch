# Record cross-check (Phase 4 Task 4)

Goal: prove that `umberwatch record` shows every request the app's Chromium network stack sent, by comparing it with a mitmproxy capture of the same session. mitmproxy is a test tool here; it is not shipped.

Status: tooling built, runs not done here (no target app on the build machine). Log each run in `probes/RESULTS.md`.

## Pass rule

- Every Chromium-stack request the proxy saw is in the record output (same method, host, path and request body size).
- A request record misses must appear in the report's Coverage as not observable (Node or helper process). A miss with no Coverage line blocks launch and becomes a failing test before it is fixed.
- If an app refuses the launch flags, record says "not supported" for that app. Log that; don't guess.

## Steps, per app and OS

1. Install mitmproxy and trust its CA certificate for the current user, following mitmproxy's own docs for the OS (macOS keychain, Windows user certificate store, Linux NSS database in `~/.pki/nssdb`).
2. Start the proxy, writing flows to a file: `mitmdump -p 8080 -w flows.mitm`.
3. Point the OS proxy setting at `127.0.0.1:8080` (macOS Network settings, Windows Proxy settings, or the desktop's proxy setting on Linux). Chromium uses the OS proxy unless told otherwise. Record starts the app with its own launch flags and has no way to add `--proxy-server`, so the OS setting stands in for it.
4. Run `umberwatch record <app-id> --offline`, use the app for a few minutes (send a chat, open settings), then press Enter to stop.
5. Stop mitmproxy, turn the OS proxy setting off again, and export a HAR: `mitmdump -nr flows.mitm --set hardump=proxy.har`.
6. Compare (both inputs are local files; `requests.har` holds the unredacted requests, so keep the output private):

   ```
   python3 -I probes/record-crosscheck/compare.py ~/.umberwatch/runs/<run>/raw/requests.har proxy.har ~/.umberwatch/runs/<run>/share/report.json
   ```

   The script prints every `MISSING` request, every `SIZE` difference, and the record's "cannot see" lines. It exits 1 when anything is missing.
7. For each `MISSING` line, check that a "cannot see" line explains it (for example the Node process). If none does, write a failing test for it before any fix.
8. ChatGPT: the Codex diff upload can't be reproduced live (switched off server-side on 31 Dec 2026). Check it with the synthetic `codex_turn_diff_event` body in the Electron fixture (`tests/fixtures/electron`) plus whatever the real app sends during the run.

Body sizes can differ when a body is compressed on one side; a `SIZE` line is a question to answer, not a pass or a fail.
