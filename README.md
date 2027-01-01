# umberwatch

See what Claude, ChatGPT and Cursor sent from your machine.

umberwatch is a local command-line tool for macOS, Windows and Linux. It reads what these desktop apps left on disk, or records them while you use them, and shows what each app sent, to whom and when.

- It sends nothing anywhere: no telemetry, no crash reports, no update checks. Its only own traffic is DNS and certificate lookups to name who owns each host, and `--offline` turns those off.
- It never says "clean" or "safe". When it finds nothing, it says "no evidence found" and the dates it covered.

umberwatch is independent. It is not affiliated with Anthropic, OpenAI or Anysphere.

## Documentation

- [Install](docs/install.md)
- [User guide](docs/guide.md): every command, option and report
- [How it works](docs/how-it-works.md): evidence levels, and what each mode can and cannot see
- [FAQ](docs/faq.md)
- [A finding looks wrong?](docs/wrong-finding.md)
- [Contributing](CONTRIBUTING.md) and [security policy](SECURITY.md)
- Background: [How to see what Claude Desktop, ChatGPT and Cursor sent from your computer](https://zerotrustiq.com/articles/what-ai-desktop-apps-sent-from-your-computer/), on the Umber Finch, Sift and Codex cases and which mode sees each

## Install

```sh
brew install zerotrustiq/tap/umberwatch                 # macOS, Linux
scoop bucket add zerotrustiq https://github.com/zerotrustiq/scoop-bucket
scoop install zerotrustiq/umberwatch                    # Windows
cargo install umberwatch                                # any OS, needs Rust 1.95+
```

Or download the binary for your OS from the [releases page](https://github.com/zerotrustiq/umberwatch/releases) and check it against `SHA256SUMS`. Binaries are not signed with an Apple or Microsoft certificate; [docs/install.md](docs/install.md) has the curl steps that avoid the OS block, and how to build from source.

## Use

```sh
umberwatch scan                              # read what every installed app left on disk
umberwatch record claude-desktop             # restart the app with network logging and record it
umberwatch record cursor --intercept         # also decrypt its traffic through a local proxy
umberwatch record --system                   # capture every app's web traffic (needs admin)
```

App names: `claude-desktop`, `chatgpt-desktop`, `cursor`. `record` asks before it quits or restarts anything, and records until you press Enter.

Run `scan` before you clear an app's cache, reinstall it or uninstall it. Apps delete old cache entries over time, a reinstall can remove the app's records, and app logs roll over, so those traces are then gone. On Windows, quit the app fully first, since it can lock its cache files while it runs.

Each run writes a folder in `~/.umberwatch/runs/`. `share/` holds the redacted report you can share. `raw/` holds the unredacted evidence and is readable by you only.

## Limits

Each mode sees some traffic and not other traffic, and every report lists what it could not see. Scan only finds what the app's cache kept; record only sees the app's Chromium network stack. See [How it works](docs/how-it-works.md).

## License

[PolyForm Noncommercial 1.0.0](LICENSE): free for personal and other noncommercial use. Commercial use is not allowed. umberwatch is source-available, not open source.
