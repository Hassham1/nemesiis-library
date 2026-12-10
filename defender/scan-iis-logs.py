#!/usr/bin/env python3
"""
scan-iis-logs.py — cross-platform IIS log scanner for CVE-2026-142748 (NemesIIS)
exploitation indicators.

Scan copied IIS W3C logs (u_ex*.log) offline — run on your SOC box, not the server.
Matches: percent-encoded curly quotes / line separator (%E2%80%9C %E2%80%9D %E2%80%A8),
the /(X(A))/ cookieless token, long /.../ traversal runs, ..%20/ legacy traversal.

Output: console summary + per-IP aggregation (+ JSON with --out). Exit 1 when hits.

Usage:
  python3 scan-iis-logs.py --logs /path/to/LogFiles
  python3 scan-iis-logs.py --logs "u_ex*.log" --out findings.json
"""

import argparse
import glob
import json
import os
import re
import sys
from collections import Counter

NEMESIS_PATTERNS = [
    ("nemesiis:curly-quote", re.compile(r"%E2%80%9[CD]", re.I)),
    ("nemesiis:line-separator", re.compile(r"%E2%80%A[89]", re.I)),
    ("nemesiis:cookieless-token", re.compile(r"/\(X\(A\)\)/", re.I)),
    ("nemesiis:traversal", re.compile(r"/\.{3}/(?:\.{3}/){3,}", re.I)),
    ("nemesiis:legacy-parent", re.compile(r"\.\.%20/", re.I)),
]
CIP_RE = re.compile(r"^(\S+\s+){8}(\S+)")   # W3C: c-ip is typically field 9


def scan_file(path, hits):
    """One indicator per line."""
    try:
        fh = open(path, "r", encoding="utf-8", errors="ignore")
    except OSError as e:
        print(f"[!] cannot open {path}: {e}")
        return probed
    with fh:
        for lineno, line in enumerate(fh, 1):
            if line.startswith("#"):        # W3C directives
                continue
            ip = None
            m = CIP_RE.match(line)
            if m:
                ip = m.group(2)
            for name, rx in NEMESIS_PATTERNS:
                if rx.search(line):
                    hits.append({"file": os.path.basename(path), "line": lineno,
                                 "rule": name, "ip": ip,
                                 "snippet": line.strip()[:300]})
                    break
    return None


def main():
    ap = argparse.ArgumentParser(description="IIS log scanner for NemesIIS exploitation indicators")
    ap.add_argument("--logs", required=True, help="log directory or glob (u_ex*.log)")
    ap.add_argument("--out", help="write findings JSON here")
    args = ap.parse_args()

    files = []
    for p in ([args.logs] if os.path.isfile(args.logs) else glob.glob(os.path.join(args.logs, "**", "u_ex*.log"), recursive=True)
              if os.path.isdir(args.logs) else glob.glob(args.logs, recursive=True)):
        files.append(p)
    files = sorted(set(files))
    if not files:
        print("[!] no u_ex*.log files found for: " + args.logs)
        sys.exit(2)

    print(f"[*] scanning {len(files)} log files ...")
    hits = []
    for f in files:
        scan_file(f, hits)

    if not hits:
        print("[=] clean: no exploitation indicators found")
        sys.exit(0)

    per_ip = Counter(h["ip"] or "?" for h in hits)
    per_rule = Counter(h["rule"] for h in hits)
    print(f"[!] {len(hits)} INDICATOR LINES FOUND")
    print("    by rule:", ", ".join(f"{k}: {v}" for k, v in per_rule.most_common()))
    print("    by source IP:", ", ".join(f"{k}: {v}" for k, v in per_ip.most_common(10)))
    for h in hits[:25]:
        print(f"    {h['file']}:{h['line']} [{h['rule']}] ip={h['ip']} {h['snippet'][:120]}")
    if args.out:
        json.dump({"hits": hits, "per_ip": dict(per_ip), "per_rule": dict(per_rule)},
                  open(args.out, "w"), indent=2)
        print(f"[+] findings written: {args.out}")
    print("[=] suspected exploitation: preserve the log files for IR, hunt w3wp child "
          "processes and web shells, and review what the source IP requested next.")
    sys.exit(1)


if __name__ == "__main__":
    main()
