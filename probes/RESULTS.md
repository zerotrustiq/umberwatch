# Phase 1 probe results

This file records what the Phase 1 probes found and what still has to be run. Only probes that actually ran have results. Run date for everything below: 1 Jan 2027, Linux machine with none of the 3 target apps installed.

## Summary

| Probe | Status |
|---|---|
| 1.1 Lister against the 2 Sift evidence files | Ran. Both files parsed |
| 1.2 Index dates, blockfile count, fuse scan | Built. Fuse scan ran on a non-target Electron binary. Index and blockfile paths not yet run on real data |
| 1.3 Real caches and fuses of Claude, ChatGPT, Cursor | Not run here (no app on this machine) |
| 2.2 NetLog flags on Mac or Windows | Not run here (no app on this machine) |
| 2.3 Windows MSIX launch and `chromiumFlags` | Not run here (no app on this machine) |

## 1.1 Sift evidence files

- Source: github.com/DavidBellamy/claude-sift-beacon-evidence, downloaded to a temp folder outside the repo, not committed.
- SHA-256 matched for both files:
  - `198745b96454e578_0`: `ccc793dd6ed197c16f9cdf82435b9e3a77eacec06779a955d269728b92145d0c`
  - `2fc9766c30157916_0`: `6c5d32245caddeb4190a95ea18685689c6baebcce3290d45fe22eb02c75ebd5f`
- Command: `cache_lister cache <folder> --hosts s-cdn.anthropic.com`

| File | Header version | Layout | Stream 0 | Stream 1 | URL (IDs blanked) | Request time (stream 0) |
|---|---|---|---|---|---|---|
| `198745b96454e578_0` | 5 | 24 B | 4928 B | 43 B | `https://s-cdn.anthropic.com/images/#?` with 79 query keys, values blanked | 2026-09-11 20:46:34 UTC |
| `2fc9766c30157916_0` | 5 | 24 B | 5328 B | 19833 B | `https://s-cdn.anthropic.com/s.js` | 2026-11-25 01:02:41 UTC |

- Backend: Simple. No `index-dir`, so the date window comes from stream 0 only: 2026-09-11 to 2026-11-25.
- Raw byte hits of `s-cdn.anthropic.com` across both files: 6.

Facts learned, which change the parser design (Phase 5 Task 1):
- EOF1's `stream_size` is 0 in both files. Stream 1's size has to come from positions (EOF1 offset minus the key end), not from that field. The first lister version trusted the field and rejected both files.
- The EOF0 flags are 3 (CRC and key SHA-256), so the 32 B key hash sits before EOF0.
- In stream 0 (HttpResponseInfo pickle) the request and response times are at payload offset 12, not 8. An extra-flags int follows the flags int.
- Both keys are `1/0/<url>` with no `_dk_<top-site> <frame-site>` part. The tech spec §5.2 key format (`1/0/_dk_...`) is not the only one: the parser must accept both.

## 1.2 Fuse scan on a non-target Electron binary

This checks the scan code only, not any target app.
- Binary: `/opt/aide/aide` (an Electron app already on this machine, 185,804,896 bytes).
- 1 sentinel found. Version byte `0x01`, length 8, raw `10110001`: RunAsNode on, CookieEncryption off, NodeOptions on, NodeCliInspect on, AsarIntegrity off, OnlyLoadFromAsar off, BrowserV8Snapshot off, FileProtocolExtraPrivileges on.
- Only 8 fuses here, so this older Electron build has no WasmTrapHandlers fuse. The reader must accept shorter lists as well as longer ones.

## 1.3 Real caches and fuses: not run here (no app on this machine)

Needed per app (Claude Desktop, ChatGPT desktop, Cursor) and per OS (macOS, Windows, Linux where the app exists):
1. Build the lister: `cargo build --release --manifest-path probes/cache_lister/Cargo.toml`.
2. Cache: `cache_lister cache "<profile>/Cache/Cache_Data" --hosts <comma-separated tracker hosts>` (try `<profile>/Cache` if that folder is missing). Profile folders are in tech spec §5.1. The lister copies the folder to a temp dir and reads only the copy.
3. Fuses: macOS `cache_lister fuse /Applications/<App>.app` (it finds every `Contents/Frameworks/*.framework` binary); Windows and Linux `cache_lister fuse <main exe>`.
4. Record here: backend, header or index version, entry count, date window, tracker hits and fuse bytes. Leave out URLs unless they are blanked.

## 2. NetLog flags: not run here (no app on this machine)

### 2.1 Quit and relaunch commands

| OS | Quit fully | Relaunch with flags |
|---|---|---|
| macOS | `osascript -e 'quit app "<App>"'`, then wait until no process is left | `open -n -a "<App>" --args --log-net-log=<f> --net-log-capture-mode=Everything` |
| Windows exe | close the window and the tray icon, then check `Get-Process <name>` is empty | `Start-Process <exe> -ArgumentList '--log-net-log=<f>','--net-log-capture-mode=Everything'` |
| Windows MSIX | same as exe | `Invoke-CommandInDesktopPackage -PackageFamilyName <PFN> -AppId <Id> -Command <exe> -Args '<flags>' -PreventBreakaway` |
| Linux | `pkill -TERM -f '^<binary>'`, then wait until no process is left | `<binary> --log-net-log=<f> --net-log-capture-mode=Everything` |

Quit fully first: a single-instance app passes a second launch's arguments to the running copy, and the flags then do nothing.

### 2.2 and 2.3 How to run

- macOS or Linux: `probes/netlog_probe.sh <App name or binary> <log file>`.
- Windows: `probes/netlog_probe.ps1 -Exe <exe> -Log <file>`, plus `-PackageFamilyName` and `-AppId` for MSIX, plus `-ChromiumFlagsDir <...\LocalCache\Roaming\Claude>` for the `chromiumFlags` test. That test backs up `claude_desktop_config.json` and restores it at the end, even on error. Claude documents `chromiumFlags` for GPU switches only, so the value format (with or without `--`) is untested.
- Each script prints the 4 checks (file grows, `bytes` params in `SOCKET_BYTES_SENT`/`SSL_SOCKET_BYTES_SENT`, flags on the main process command line, file ends with `]}`) as counts only, then deletes the log, because it holds tokens.
- Needed: a Mac or Windows machine with Claude Desktop installed and signed in (then ChatGPT and Cursor), and a real chat message sent during the run.

### Results per app

| App | OS | Grows | Bodies | Flags on command line | Ends with `]}` | MSIX launch | `chromiumFlags` |
|---|---|---|---|---|---|---|---|
| Claude Desktop | - | not run | not run | not run | not run | not run | not run |
| ChatGPT desktop | - | not run | not run | not run | not run | not run | n/a |
| Cursor | - | not run | not run | not run | not run | n/a | n/a |

## Unverified install paths (Phase 2 Task 1)

For the Phase 1 probe owner. These are in `apps.toml` or left out, and none has been checked on a real machine:
- ChatGPT on Linux: install path unknown. `apps.toml` tries `/opt/ChatGPT` with exe `chatgpt` until a real install is probed.
- ChatGPT on Windows: the exe path inside the MSIX package `OpenAI.Codex_2p2nqsd0c76g0` is unknown, so `apps.toml` gives no `exe`.
- Claude on Linux: the exe name under `/usr/lib/claude-desktop` is assumed to be `claude-desktop`.
- Second Claude MSIX family `AnthropicPBC.Claude_fnn82j28hfe8t`, named in one GitHub issue: not in `apps.toml` until seen on a real machine.

## Record cross-check (Phase 4 Task 4)

Steps and script: `probes/record-crosscheck/`. Pass: every Chromium-stack request the proxy saw is in the record output, or a "cannot see" line in Coverage explains it.

| App | macOS | Windows | Linux |
|---|---|---|---|
| Claude Desktop | not run here | not run here | not run here |
| ChatGPT desktop | not run here | not run here | not run here |
| Cursor | not run here | not run here | not run here |

Misses found: none yet, because nothing has run. Each miss gets a line here: the request, the Coverage line that explains it, or the failing test that was added.

## Launch gate (Phase 4 Task 6)

Launch waits until every line below is checked. Status on 1 Jan 2027: not passed.

- [ ] All P0 checks for this release pass in CI on macOS, Windows and Linux: fmt, clippy with warnings denied, tests, `cargo deny`.
- [ ] Seeded-secret test passes (`crates/cli/tests/redaction_seeded.rs`).
- [ ] Offline job passes (GitHub Actions `offline` job: no inet socket, no resolver connect).
- [ ] Record cross-check above passes for 3 apps on 3 OSes (where each app exists).
- [ ] Record runs for 3 apps on 3 OSes, plus the manual macOS and Windows probe runs, logged in this file.
- [ ] NFR-8 neutral-wording review of terminal, Markdown and JSON output: facts only (what, to whom, when); no "clean", "safe" or "nothing was sent"; no blame words.
- [ ] `docs/wrong-finding.md` process in place and linked from the README.

## Phase 7: `record --system` manual probes (probe on real OS)

Not run: this machine is Linux with no root access for the agent, no Mac and no Windows. The Linux path is proven by the CI job `system-e2e` (network namespace). Each probe below logs: date, OS build, umberwatch commit, the command, pass or fail per step, and the exact error text on failure.

### macOS 14, 15 and 26 (pf)

| Step | Pass when | Result |
|---|---|---|
| 3.1a `sudo pfctl -a com.apple/umberwatch -f -` with the rules from `pf_anchor` | loads with no error | not run |
| 3.1b `route-to` plus `rdr` reach a test listener: `curl https://example.com` while recording | request in `raw/requests.har` | not run |
| 3.1c `group != <gid>` excludes the capture child (its upstream connections are not looped back) | no "own listener" note in Coverage | not run; if it fails, use `user != nobody` with the child as `nobody` |
| 3.1d `pfctl -E` token parsed and `pfctl -X <token>` puts pf back to its old on/off state | `pfctl -s info` status equal before and after | not run |
| 3.2 `pfctl -s state` lookup matches the redirected connection (the fixtures in `tests/fixtures/system/` are written from the documented format, not captured) | capture works for curl | not run |
| Safari and one AI app recorded | requests captured; Safari QUIC falls back to TCP | not run |
| After Enter: `sudo pfctl -a com.apple/umberwatch -s rules` | empty | not run |
| After `kill -9` of the helper, the next `umberwatch scan` | rules and CA gone | not run |

### Windows 11 24H2 and a current Insider build (WinDivert helper)

| Step | Pass when | Result |
|---|---|---|
| 4.1a the helper builds (`cargo build --manifest-path helpers/windows-redirect/Cargo.toml`) and WinDivert64.sys loads | "ready" on the pipe | not run (helper never compiled: no Windows target here) |
| 4.1b reflect variant: interface address (what `run.rs` does; the listener binds 0.0.0.0) | curl captured | not run; the 127.0.0.1 variant needs a loopback flag setter windivert 0.6 lacks |
| 4.1c Windows Firewall prompt when the listener binds 0.0.0.0 | note yes or no | not run; if yes, a temporary rule goes in the marker |
| 4.1d Defender on the helper zip; driver policy error 1275 on Insider builds | note the outcome | not run |
| Edge and one AI app recorded | requests captured | not run |
| After Enter and after ending the helper in Task Manager | WinDivert handle gone, CA removed | not run |
