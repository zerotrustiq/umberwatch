# FAQ

### Does umberwatch send my data anywhere?

No. It has no telemetry, crash reports or update checks. Its only own network traffic is DNS and certificate lookups to name who owns each host. `--offline` turns those off.

### The report says "no evidence found". Does that mean nothing was sent?

No. It means this source found nothing for the dates shown. Each mode misses some traffic; the report lists what it could not see. See [How it works](how-it-works.md).

### Which mode should I use?

- `scan` first: it changes nothing and shows what the app already left on disk.
- `record` to see what the app sends right now.
- `record --intercept` to also decrypt the app's traffic, including Node traffic that uses the proxy.
- `record --system` only when you want every app's web traffic; it needs admin rights and captures browsers too.

### Is it safe to share the report?

Share only `share/`. It is redacted: no cookies, auth headers, tokens, identifiers, user content or Wi-Fi names. Never share `raw/`: it holds your unredacted traffic.

### Does umberwatch change my apps?

It never writes into an app's install or data folders. `record` quits and restarts the app only after you agree. `--intercept` and `--system` add a session certificate authority, and `--system` adds firewall rules; both are removed when you press Enter, or at the next start if umberwatch was killed.

### Which apps and systems are supported?

Claude Desktop, ChatGPT desktop and Cursor, on macOS, Windows and Linux. Mobile apps are not covered.

### Why are the binaries unsigned?

Signing certificates from Apple and Microsoft cost money each year. Use the curl steps in [Install](install.md), check the hash, or build from source.

### A finding looks wrong. What do I do?

See [A finding looks wrong?](wrong-finding.md).
