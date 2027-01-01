# Security policy

## Supported versions

Only the latest release gets security fixes.

## Reporting a vulnerability

Please report it privately through GitHub: open the repository's Security tab and click "Report a vulnerability". Do not open a public issue.

Include the umberwatch version, your OS, the steps to reproduce, and what an attacker could do. Never attach anything from a run's `raw/` folder: it holds unredacted traffic.

You will get a reply within 7 days. Once a fix is released, the advisory is published and credits you, unless you ask not to be named.

## In scope

- Secrets or personal data reaching a run's `share/` folder.
- A session certificate authority or firewall rule left behind after a run.
- Files in `raw/` or the certificate authority folder readable by other accounts.
- A crafted cache, asar, plist or other app file that makes umberwatch crash, hang or run code.
- Any network traffic from umberwatch beyond DNS and certificate lookups.

A wrong finding that is not a security issue goes in a normal issue; see [docs/wrong-finding.md](docs/wrong-finding.md).
