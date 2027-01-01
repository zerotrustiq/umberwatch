# Install

Binaries are on the [GitHub releases page](https://github.com/zerotrustiq/umberwatch/releases), with a `SHA256SUMS` file. They are not signed with an Apple or Microsoft certificate.

## With a package manager

macOS (Apple silicon and Intel) and Linux (x86_64), with [Homebrew](https://github.com/zerotrustiq/homebrew-tap):

```sh
brew install zerotrustiq/tap/umberwatch
```

Windows, with [Scoop](https://github.com/zerotrustiq/scoop-bucket):

```powershell
scoop bucket add zerotrustiq https://github.com/zerotrustiq/scoop-bucket
scoop install zerotrustiq/umberwatch
```

Both check the release's SHA-256 before installing. `record --system` on Windows still needs the helper zip (see below).

## With curl

curl downloads are not quarantined on macOS and get no Mark of the Web on Windows, so the OS does not block them. Check the hash before you run the file.

macOS (Apple silicon; use `x86_64-apple-darwin` on an Intel Mac):

```sh
base=https://github.com/zerotrustiq/umberwatch/releases/latest/download
curl -fsSLO "$base/umberwatch-aarch64-apple-darwin"
curl -fsSLO "$base/SHA256SUMS"
grep umberwatch-aarch64-apple-darwin SHA256SUMS | shasum -a 256 -c
chmod +x umberwatch-aarch64-apple-darwin
mv umberwatch-aarch64-apple-darwin /usr/local/bin/umberwatch
```

Linux (static binary, any distribution): the same steps with `umberwatch-x86_64-unknown-linux-musl`, using `sha256sum -c` in place of `shasum -a 256 -c`.

Windows (PowerShell; `curl.exe` ships with Windows 10 and later):

```powershell
$base = "https://github.com/zerotrustiq/umberwatch/releases/latest/download"
curl.exe -fsSLO "$base/umberwatch-x86_64-pc-windows-msvc.exe"
curl.exe -fsSLO "$base/SHA256SUMS"
(Get-FileHash umberwatch-x86_64-pc-windows-msvc.exe -Algorithm SHA256).Hash.ToLower()
Select-String umberwatch-x86_64-pc-windows-msvc.exe SHA256SUMS
```

The two hashes must be the same.

`record --system` on Windows also needs the optional `umberwatch-windows-system-helper.zip` from the same release page. Unzip it and put `umberwatch-windows-system-helper.exe` (with the WinDivert files from the zip) in the same folder as the umberwatch binary. It is a separate program because WinDivert is LGPL.

## From a browser download

- macOS 15 and later: the first run is blocked. Open System Settings > Privacy & Security and click "Open Anyway", or run `xattr -d com.apple.quarantine umberwatch-aarch64-apple-darwin`.
- Windows: SmartScreen shows "Windows protected your PC". Click "More info", then "Run anyway". If Smart App Control is on, Windows blocks unsigned programs with no "More info" option; build from source or turn Smart App Control off.

## Upgrading on macOS

Download the new copy and `mv` it over the old path. Don't `cp` over the old binary: macOS can kill a binary whose file was changed in place.

## Build from source

With Rust installed (the toolchain version is pinned in `rust-toolchain.toml`; the minimum is 1.95):

```sh
cargo install --git https://github.com/zerotrustiq/umberwatch cli
# or, in a clone:
cargo build --release   # binary: target/release/umberwatch
```

## Extra tools for `record --intercept` on Linux

Chromium-based apps on Linux read certificates from the NSS database, so `--intercept` needs `certutil` (package `libnss3-tools` on Debian and Ubuntu, `nss-tools` on Fedora, `nss` on Arch). umberwatch stops before touching the app if it is missing.
