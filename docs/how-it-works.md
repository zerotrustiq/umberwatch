# How it works

umberwatch answers one question: what did this app send, to whom and when. Every method it uses sees some traffic and misses other traffic, so each report says how strong each finding is and what the run could not see.

## Evidence levels

Each finding has exactly one level. A weaker level is never shown as a stronger one.

| Level | Meaning | Comes from |
|---|---|---|
| code present on disk | The code or file exists. It does not show the code ran or sent anything. | asar archives, Codex home, Claude Desktop data folder, logs and Local Storage, install snapshot |
| host contacted | A history file names the host. No request content. | no source in this release |
| request stored in the cache | The cache holds the request and its response. | `scan` |
| request captured live | The request was seen while it was sent. | `record`, `--intercept`, `--system` |
| not observable by this method | This method cannot see this kind of traffic. It is not a sign the traffic is absent. | every mode |

## Coverage and wording

Every source reports what it read and the dates it covered, even when it found nothing.

- "no known tracker matched": the source found requests, and none matched a rule.
- "no evidence found": the source found nothing, for the dates shown.

Neither means nothing was sent. umberwatch never says "clean" or "safe".

## What each mode sees

### scan

Reads the Chromium HTTP cache, the app's `.asar` archives and the install folder. The cache keeps only what the app fetched and was allowed to store: POST bodies, `no-store` responses, `sendBeacon` and keepalive requests are never stored, and old entries are evicted by size. An empty cache means "no evidence found" for the dates it covers, and no more than that.

Cache files are copied to a temporary folder before they are read. umberwatch never writes into an app's install or data folders. If the running app keeps a cache file locked, which can happen on Windows, that file is skipped (the whole cache folder, if it is the `index` file) and listed under "What this scan cannot see". A copy taken while the app runs may also be inconsistent, so quit the app first for the fullest read.

### record

Restarts the app with Chromium's own network log (NetLog) turned on and rebuilds the requests from it. It sees what the windows and web views send. It cannot see traffic from the app's Node process or helper processes, which use their own network code; the report lists these under "What this recording cannot see". By default HTTP/2 and QUIC are turned off for the session so request bodies can be decoded; `--keep-protocols` leaves them on.

### record --intercept

Restarts the app with its traffic sent through a local proxy on 127.0.0.1, in the same way mitmproxy and Burp work. umberwatch creates a certificate authority for this session only, adds it to the trust stores the app reads (the NSS database on Linux, and `NODE_EXTRA_CA_CERTS` for Node), and makes a certificate for each host on the fly. This also captures Node traffic that honours the proxy settings.

- A connection that skips the proxy is listed as a direct connection, "not observable".
- A host that rejects the session certificate (certificate pinning) is passed through untouched and listed as "not observable".
- The certificate authority is removed from every store when you press Enter, and its folder is deleted.

### record --system

Sends every app's TCP 80 and 443 traffic into the same local proxy, using the OS firewall: nftables on Linux, pf on macOS, and a separate WinDivert helper on Windows. UDP 443 is blocked so apps fall back to TCP. This needs admin rights and captures browsers too.

## Undo and recovery

Before umberwatch changes a trust store or the firewall, it writes the change to a marker file. It undoes every change when you press Enter. If a run is killed, the next start of umberwatch removes leftover firewall rules and certificate authorities before doing anything else.

Captured requests are written to `raw/requests.jsonl` as they arrive, so a crash does not lose them.

## Owners

For each host, umberwatch names the company behind it from the rules file (`crates/core/rules/signatures.toml`), the certificate the cache kept, or live DNS and certificate lookups. The live certificate is fetched only while the owner is still unknown. `--offline` skips the live lookups.

## Redaction

Before any report is written, values are redacted by default: only known safe fields survive into `share/`. Cookies, auth headers, tokens, identifiers, user content, raw bodies and Wi-Fi names never reach `share/`. `raw/` keeps everything and is readable by your account only.

## Rules

Trackers, storage keys, code strings and vendors are data in `crates/core/rules/signatures.toml`, not code. Each entry cites an `evidence_url`. To report a rule that is wrong, see [A finding looks wrong?](wrong-finding.md).
