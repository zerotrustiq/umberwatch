#!/usr/bin/env python3
"""Compare umberwatch record output with a mitmproxy capture of the same session (Phase 4 Task 4).

Usage: compare.py <run>/raw/requests.har <proxy.har> [<run>/share/report.json]

Requests are compared by method, host, path and request body size. Every request the proxy saw must be
in the record output, or be covered by a "cannot see" line in the report's Coverage. Exit code 1 when
any proxy request is missing from the record output. Standard library only; reads local files only.
"""

import json
import sys
from collections import defaultdict
from urllib.parse import urlsplit


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def body_size(req):
    size = req.get("bodySize")
    if isinstance(size, int) and size >= 0:
        return size
    text = (req.get("postData") or {}).get("text") or ""
    return len(text.encode("utf-8"))


def requests(har):
    """(method, host, path) -> list of body sizes. CONNECT tunnels are skipped."""
    out = defaultdict(list)
    for entry in har.get("log", {}).get("entries", []):
        req = entry.get("request", {})
        method = req.get("method", "").upper()
        if method == "CONNECT":
            continue
        url = urlsplit(req.get("url", ""))
        out[(method, (url.hostname or "").lower(), url.path or "/")].append(body_size(req))
    return out


def main(argv):
    if len(argv) not in (3, 4):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    record = requests(load(argv[1]))
    proxy = requests(load(argv[2]))
    missing, size_differs = [], []
    for key, sizes in sorted(proxy.items()):
        left = list(record.get(key, []))
        for size in sizes:
            if size in left:
                left.remove(size)
            elif left:
                size_differs.append((key, size, left.pop(0)))
            else:
                missing.append((key, size))
    seen = sum(len(s) for s in proxy.values())
    print(f"proxy requests: {seen}; missing from record: {len(missing)}; body size differs: {len(size_differs)}")
    for (method, host, path), size in missing:
        print(f"MISSING  {method} {host}{path} ({size} bytes)")
    for (method, host, path), want, got in size_differs:
        print(f"SIZE     {method} {host}{path}: proxy {want} bytes, record {got} bytes")
    if len(argv) == 4:
        print("Record coverage, what it cannot see (each miss must be explained here):")
        for cov in load(argv[3]).get("coverage", []):
            for line in cov.get("cannot_see", []):
                print(f"  {cov.get('source')}: {line}")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
