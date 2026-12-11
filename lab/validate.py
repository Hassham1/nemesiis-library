#!/usr/bin/env python3
"""
validate.py — behavioral conformance suite for the NemesIIS library tooling.

Runs every branch of our orchestration/detection code against the sim_iis.py
simulator (which implements the documented real-IIS response behaviors) and
asserts the expected outcome. This validates OUR tooling; validating that real
IIS behaves as simulated is covered by upstream's lab evidence + your own
Windows-VM run (docs/validation-checklist.md).

Run:  python3 lab/validate.py
Exit: 0 all pass, 1 failures.
"""

import importlib
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
POCS = os.path.join(HERE, "..", "pocs")
sys.path.insert(0, POCS)
sys.path.insert(0, HERE)

import sim_iis                                    # noqa: E402
import nemesiis_poc as nemesiis                   # noqa: E402
Nemesiis = importlib.import_module("Nemesiis")    # noqa: E402

BASE_PORT = 18100
RESULTS = []
URLS = {}


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond), detail))
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))


def main():
    modes = ["vulnerable", "header_only", "patched", "patched_detailed", "targetframework",
             "csharp", "waf", "cloud400", "httpsys"]
    servers = {}
    for i, mode in enumerate(modes):
        port = BASE_PORT + i
        URLS[mode] = f"http://127.0.0.1:{port}"
        servers[mode] = sim_iis.make_server(port, mode)
    time.sleep(0.3)

    try:
        run_suite()
    finally:
        for s in servers.values():
            s.shutdown()

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print(f"\n=== conformance: {passed}/{len(RESULTS)} passed ===")
    json.dump([{"name": n, "pass": ok, "detail": d} for n, ok, d in RESULTS],
              open(os.path.join(HERE, "last-validate.json"), "w"), indent=2)
    sys.exit(0 if passed == len(RESULTS) else 1)


def run_suite():
    print("[suite 1] discovery + fingerprint (vulnerable)")
    ep = Nemesiis.probe_endpoint("127.0.0.1", BASE_PORT, timeout=5, verify=False)
    check("discovery: live HTTP found", ep and "error" not in ep)
    fp = Nemesiis.fingerprint(ep)
    check("fingerprint: IIS candidate detected",
          fp["is_candidate"] and "IIS" in fp["server"] and fp["aspnet_version"] == "4.0.30319")

    print("[suite 2] patch map (vulnerable build)")
    ver = nemesiis.runtime_build(URLS["vulnerable"], 5, True)
    assessment = nemesiis.describe_build(ver) if ver else ""
    check("patch map: build leaked from error page", ver == "4.8.4805.0", f"got {ver}")
    check("patch map: classified pre-December-2026", "before the December 2026 update" in assessment)

    print("[suite 3] NemesIIS active — body channel (chunked response)")
    with tempfile.TemporaryDirectory() as ev:
        v = Nemesiis.nemesiis_active(URLS["vulnerable"], 5, True, 0, ev)
        check("active: vulnerable via body marker",
              v.get("vulnerable") and v.get("channel") == "body"
              and v.get("hostname") == "SIM-LAB-01" and v.get("http_status") == "200")
        vt = open(os.path.join(ev, "verdict.txt")).read()
        rq = open(os.path.join(ev, "request.txt"), "rb").read()
        check("evidence: verdict.txt complete (MachineName, nonce, sha256)",
              "SIM-LAB-01" in vt and "request_sha256" in vt and "date_utc" in vt)
        check("evidence: request.txt is the crafted GET",
              rq.startswith(b"GET /(X(A))/") and b"Windows/WinSxS/" in rq)
        rt = open(os.path.join(ev, "response.txt"), "rb").read()
        check("evidence: raw response captured incl. marker", b"NEMESIIS-RCE:SIM-LAB-01" in rt)

    print("[suite 4] NemesIIS active — header channel (body rewritten)")
    with tempfile.TemporaryDirectory():
        v = Nemesiis.nemesiis_active(URLS["header_only"], 5, True, 0, None)
        check("active: vulnerable via X-NemesIIS header when body rewritten",
              v.get("vulnerable") and v.get("channel") == "header:X-NemesIIS"
              and v.get("hostname") == "")

    print("[suite 5] patched build (bare 400)")
    v = Nemesiis.nemesiis_active(URLS["patched"], 5, True, 0, None)
    check("patched: stops at 2x400, classified as IIS patched build",
          v.get("patched") and v.get("checked") == 2
          and "bare Bad Request" in v.get("last_400_from", ""))

    print("[suite 6] targetFramework site (all 404)")
    v = Nemesiis.nemesiis_active(URLS["targetframework"], 5, True, 0, None)
    check("tf-site: full sweep, honestly inconclusive",
          (not v.get("vulnerable")) and v.get("checked") == len(nemesiis.WINSXS_DIRS) + len(nemesiis.WINSXS_PAGES)
          and "legacy path off" in v.get("stopped", ""))

    print("[suite 7] C# site (500 after compile delay)")
    v = Nemesiis.nemesiis_active(URLS["csharp"], 5, True, 0, None)
    check("csharp-site: compile_note explains VB payload death",
          (not v.get("vulnerable")) and "C#" in v.get("compile_note", ""))

    print("[suite 8] WAF shape-block (403)")
    v = Nemesiis.nemesiis_active(URLS["waf"], 5, True, 0, None)
    check("waf: stops at 3x403", (not v.get("vulnerable")) and "3x403" in v.get("stopped", ""))

    print("[suite 9] 400-sender classification")
    v = Nemesiis.nemesiis_active(URLS["cloud400"], 5, True, 0, None)
    check("cloud edge: 400 empty body classified", "cloud front end" in v.get("last_400_from", ""))
    v = Nemesiis.nemesiis_active(URLS["httpsys"], 5, True, 0, None)
    check("http.sys: Invalid URL classified", "http.sys" in v.get("last_400_from", ""))

    print("[suite 10] fixed-build classification")
    check("4.8.4813.0 classified installed",
          "is installed" in nemesiis.describe_build("4.8.4813.0"))
    check("4.8.9366.0 classified installed (4.8.1 line)",
          "is installed" in nemesiis.describe_build("4.8.9366.0"))
    check("4.7.4100.0 classified pre-update",
          "before the December 2026 update" in nemesiis.describe_build("4.7.4100.0"))

    print("[suite 11] end-to-end CLI (Nemesiis.py, authorized)")
    root = tempfile.mkdtemp()
    r = subprocess.run([sys.executable, "Nemesiis.py", "-t", "127.0.0.1",
                        "--ports", str(BASE_PORT), "--authorized", "--delay", "0",
                        "--timeout", "5", "--evidence-root", root],
                       cwd=POCS, capture_output=True, text=True, timeout=120)
    check("e2e: pipeline exit 0", r.returncode == 0, r.stderr[-200:] if r.returncode else "")
    sm = open(os.path.join(root, sorted(os.listdir(root))[0], "summary.md")).read()
    check("e2e: summary.md reports 1 vulnerable host", "VULNERABLE: **1**" in sm and "SIM-LAB-01" in sm)
    csv = open(os.path.join(root, sorted(os.listdir(root))[0], "results.csv")).read()
    check("e2e: results.csv marks vulnerable + hostname",
          ",True," in csv and "SIM-LAB-01" in csv)

    print("[suite 12] safe mode (no --authorized => no active traffic)")
    root2 = tempfile.mkdtemp()
    r2 = subprocess.run([sys.executable, "Nemesiis.py", "-t", "127.0.0.1",
                         "--ports", str(BASE_PORT), "--delay", "0",
                         "--evidence-root", root2],
                        cwd=POCS, capture_output=True, text=True, timeout=120)
    csv2 = open(os.path.join(root2, sorted(os.listdir(root2))[0], "results.csv")).read()
    check("safe mode: active check skipped, no exploit traffic", r2.returncode == 0 and "skipped" in csv2)


if __name__ == "__main__":
    main()
