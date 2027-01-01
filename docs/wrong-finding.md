# Reporting a wrong finding

A wrong finding is any line in an umberwatch report that states something the evidence does not support: a host named as the wrong owner, a request tied to the wrong tracker, an evidence level higher than the source proves, or a "no evidence found" where evidence exists.

## How to report it

Open an issue on the umberwatch GitHub repository with:

1. The umberwatch version (`umberwatch --version`), your OS and version, and the app name and version (the report's first lines).
2. The finding, copied from `share/report.md` or `share/report.json`. Send only files from `share/`; they are redacted. Never attach anything from `raw/`: it holds your unredacted traffic.
3. What you think is wrong and why, with a link to your source if you have one.

## What happens next

1. The report is checked against the rule or code that produced it: `crates/core/rules/signatures.toml` for trackers, code strings and local traces (every entry cites an `evidence_url`), or the source reader in the code.
2. If the finding is wrong, a test that reproduces it is added first, then the rule or code is fixed so the test passes.
3. The fix ships in the next release: a new version tag builds the binaries and `SHA256SUMS` in CI. The release notes name the wrong finding, which versions showed it, and what changed.
4. The issue is answered with the release that fixes it. Re-run umberwatch with that release to get a corrected report.

If the finding is right, the issue is answered with the evidence behind it.
