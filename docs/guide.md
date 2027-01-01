# User guide

App names used below: `claude-desktop`, `chatgpt-desktop`, `cursor`. Install paths are found automatically from `apps.toml`.

## scan: read what the apps left on disk

```sh
umberwatch scan                  # every app found
umberwatch scan claude-desktop   # one app
```

Scan does not start or stop any app. It reads:

- the HTTP cache: each stored request, its status and date, and the certificate and DNS aliases the cache kept for each host;
- every `.asar` archive: whether its header matches the hash the app ships, and whether known code strings are present;
- for Claude Desktop, the Umber Finch records in its data folder (`umber-finch.json`, `umber-finch-2.json`, `umber-finch-3.json`), which show how far that device check got. Only each file's size and modified date are read, never its contents;
- for Claude Desktop, its `main.log` files, for the `[umber-finch] worker forked` line the app writes when that module starts, and the app versions started. Only times, counts and version numbers are reported, never other log text. When the logs cover a version that shipped the module and show other helpers starting but not this one, the report says no evidence was found for those dates only;
- for Claude Desktop, its Local Storage (`Local Storage/leveldb` in the data folder), for the two Glistening Summit values: `cai_glistening_summit.next` (the check started) and `cai_glistening_summit.last` (it prepared a report, single sign-on logins only). The files are read from a copy. Only the times in the values are reported, never the values, which can hold your account ID. Neither value shows the server accepted a report;
- a snapshot of the install folder (path, size and SHA-256 of every file), compared with the one from your last scan. It also keeps the list of web hosts (`https://<host>`) found in the app's asar archives. The first scan saves a baseline. Snapshots are kept in `~/.umberwatch/snapshots/<app>/`.

Options: `--offline` (no DNS or certificate lookups).

## record: watch an app while you use it

```sh
umberwatch record claude-desktop
```

umberwatch finds the app, asks before it quits it, and starts it again with Chromium's network log turned on. Use the app as usual, then press Enter. If the app was running before, it is started again normally when recording stops.

Options:

- `--offline`: no DNS or certificate lookups. Hosts the rules file does not name show their owner as "unknown (offline)".
- `--canary "<text>"`: look for this text in everything the app sends. Repeatable. See [Test whether a chat title leaves your machine](#test-whether-a-chat-title-leaves-your-machine).
- `--keep-protocols`: leave HTTP/2 and QUIC on. Request bodies are then not decoded.
- `--yes`: skip the consent prompt, for scripts.

### record --intercept: decrypt the app's traffic

```sh
umberwatch record cursor --intercept
```

The app is started again with its traffic sent through a local proxy on 127.0.0.1. umberwatch creates a certificate authority for this session only, adds it to the trust stores the app reads, and removes it when you press Enter. Other apps are not affected. This also catches traffic from the app's Node process when that process honours the proxy settings.

On Linux this needs `certutil` (see [Install](install.md)). Adding the certificate authority may ask for your admin password, or Windows asks you to confirm.

### record --system: every app's web traffic

```sh
umberwatch record --system            # every app
umberwatch record --system cursor     # also restart Cursor with the session certificate authority
```

For this session only, all TCP 80 and 443 traffic of the computer goes through the local proxy, and UDP 443 (QUIC) is blocked so apps fall back to TCP. It needs your admin password.

- Linux: an nftables table named `inet umberwatch`.
- macOS: pf rules in the anchor `com.apple/umberwatch`.
- Windows: the separate WinDivert helper (see [Install](install.md)).

This captures browsers too, including passwords, cookies and sign-in tokens, in `raw/`. Every change is listed in `~/.umberwatch/system/pending-removal.toml` before it is made, and undone when you press Enter. If umberwatch is killed, web traffic fails until umberwatch starts again (it removes the rules first) or the computer restarts. The consent prompt prints the commands to undo it by hand.

## What a run writes

Each run writes `~/.umberwatch/runs/<time>-<command>/`:

- `share/report.md`, `share/report.json`, `share/requests.har`: the redacted report. No cookies, auth headers, tokens, identifiers, user content or Wi-Fi names. This is the folder to share.
- `raw/`: the unredacted evidence, readable by your account only. Never share it.
- `manifest.sha256`: a hash of every file in the run.

## Re-run after every app update

An app's settings can stay the same while the code behind them changes. The result worth trusting is a run on the build you have now, so run umberwatch again after each update.

## Test whether a chat title leaves your machine

1. Start a chat in the app and give it a title nobody else would use, such as `Plum Harbor 7731`.
2. Run `umberwatch record claude-desktop --canary "Plum Harbor 7731"` and use the app as usual.
3. If any request carries the title, the report shows a "canary sent" finding naming the host. The canary text itself is redacted from `share/`.

## Worked cases

### ChatGPT desktop and Codex diffs

On 31 Dec 2026 mooth.ai reported that ChatGPT desktop sent `codex_turn_diff_event` requests holding workspace diffs even with the privacy switch off (https://mooth.ai/blog/chatgpt-desktop-privacy-switch-bypass). OpenAI switched the feature off server-side the same day. For ChatGPT desktop, umberwatch reports:

- whether the string `codex_turn_diff_event` is in the app's `.asar` archives, with the hit count and app version;
- whether `turn-diff-snapshots/checkpoints` exists in the Codex home (`CODEX_HOME`, else `~/.codex`), with its file count, total size and date range. The files hold your own code and are never opened. Their presence does not show they were sent;
- the `[analytics] enabled` value in the Codex `config.toml`: off, on, or not set;
- in record mode, any `codex_turn_diff_event` request, with host, time and field names. The diff values are redacted in `share/`.

The Codex home location is confirmed on macOS only; on Windows and Linux the report says it is not verified.

### Claude Desktop and the Sift cache files

The public evidence repo (https://github.com/DavidBellamy/claude-sift-beacon-evidence) holds 2 cache files from a Claude Desktop install. To see what scan makes of them on Linux:

1. Download `198745b96454e578_0` and `2fc9766c30157916_0` and check their SHA-256 against the repo's `SHA256SUMS.txt`.
2. Put both in `~/.config/Claude/Cache/Cache_Data/` (use an empty test account if that folder already exists).
3. Run `umberwatch scan claude-desktop --offline`.

The report shows one `sift-pageview` finding, evidence "request stored in the cache", dated 11 Sep 2026. The host is `s-cdn.anthropic.com`, but the certificate the cache kept names Sift Science, Inc. as the owner, so the owner is found without any network lookup. The chat title and IDs are redacted in `share/`.

### An install change between versions

In December 2026 Claude Desktop for Windows shipped a file, `umber-finch.bin`, that later builds removed. A version number alone did not show it. To catch a change like this:

1. Run `umberwatch scan claude-desktop` once to save a baseline.
2. After the next update, run it again. New, changed and removed files are listed in one "install change" finding. A new high-entropy file carries the label "encrypted-looking (high entropy, hint only)". Hosts added to or removed from the app's code are listed in a "code host change" finding, with the two versions and dates compared. A host in the code does not show the app contacted it. A snapshot saved by an umberwatch version before this list existed has no hosts, so hosts are compared from the next scan.
