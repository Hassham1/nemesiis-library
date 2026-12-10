# Authorized Scanning Runbook — NemesIIS (CVE-2026-142748)

> Platform-generic flow — the same phases apply to any bug-bounty platform (managed or
> public); only portal-scope vocabulary differs.

Authorized-testing runbook. Read Phase 0 before running anything.

---

## Phase 0 — Scope hygiene (per target, in the portal — do not skip)

1. **Check the target's Scope page** before any traffic: in-scope hostnames/IP ranges,
   explicit exclusions, and whether **automated scanning** is allowed at all. Some
   programs restrict or prohibit automated tooling — those get manual-only testing.
2. **Proxy vs direct:** many managed-platform targets are reached through the platform's
   gateway (attribution). If the target is proxy-designated, test through the proxy —
   **do not** go direct-to-origin unless the program lists origin IP ranges in scope.
   NemesIIS is plain HTTP/1.1 → works through the proxy.
3. **Shared infrastructure:** never probe hosts/IPs adjacent to the target that the
   program didn't list (shared CDN origins, neighbor IPs on a range boundary).
4. **Testing windows / maintenance:** respect them; some gov-adjacent programs have them.
5. If scope wording is ambiguous (origin IP? scanning allowed?), ask the program manager
   before the first packet. Ambiguity resolved after exploitation is not ambiguity.

## Phase 1 — Build the candidate list

- Export the program's in-scope inventory from the portal (hostnames + IPs).
- Cross-reference your existing recon artifacts and portal data.
- Passive fingerprint filter — keep hosts showing ANY of:
  - `X-AspNet-Version` (4.0.30319 / 2.0.50727 = classic ASP.NET, best candidates)
  - `X-Powered-By: ASP.NET`
  - `__VIEWSTATE` / `__doPostBack` / `WebResource.axd` / `.aspx` routes
  - WSUS defaults: ports 8530/8531
  - OWA / RDWeb / Citrix StoreFront pages (claimed NemesIIS-reachable, untested publicly)
- One URL per line in `targets.txt`. Dedupe hostnames that share an origin.

## Phase 2 — Patch map + safe recon (whole candidate list, no exploit traffic)

```bash
python3 pocs/Nemesiis.py -l targets.txt --authorized --evidence-root pass1/
```

Per endpoint: HTTP discovery, IIS/ASP.NET fingerprint, **patch map** (reads the runtime
build from detailed error pages and classifies it against the December 2026 fixed
builds), endpoint health. Bucket the CSV:

| Signal | Meaning | Action |
|---|---|---|
| `patch_status`: "before the December 2026 update" | confirmed unpatched | → Phase 3 |
| `patch_status`: "is installed" | patched | drop |
| `classic_aspnet=False` | not classic ASP.NET | NemesIIS N/A — drop |
| no build visible (generic error pages) | patch level unknown | → Phase 3 (active check decides) |
| connection errors | dead / firewalled | drop |

## Phase 3 — Active NemesIIS pass (survivors only)

```bash
python3 pocs/Nemesiis.py -l candidates.txt --authorized \
    --evidence-root pass2/ --delay 0.8
```

- Sequential by design, no concurrency; `--delay 0.8` on managed targets.
- Interpretation:
  - `200` + marker (body or `X-NemesIIS` header) → **vulnerable**, evidence auto-saved
    (`request.txt`, `response.txt`, `verdict.txt`, request SHA-256) → Phase 4, submit fast
  - `400` ×2 → patched build, drop
  - `404` on all 46 names → NOT conclusive: legacy path handling off (`targetFramework`
    ≥ 4.6.2), or an unknown WinSxS directory. Resolve only with an authorized same-build
    box (`--winsxs`); else note as untested
  - `500` after a delay → page compiled as C# (`defaultLanguage`); payload is dead there
- WAF note: the payload contains `%E2%80%9C/%E2%80%A8` + `/...` runs; public IDS rules
  exist. A WAF block is not "not vulnerable" — it's "can't test from here" unless origin
  is separately in scope.
- Edge-evasion options: `--transport h3` (QUIC — most network sensors blind) or
  `--transport h2` (HPACK hides the raw URI from legacy IDS), and `--double-encode`
  (experimental — verify on your lab VM first). Full matrix: `docs/waf-bypass-notes.md`.
  Response-side `X-NemesIIS` header detection survives body-rewriting edges regardless.
- CVE-2026-145705 (the companion http.sys flaw, fixed by the *Windows OS* update) is a
  separate vulnerability from a separate patch channel — verify both when remediation
  advice is requested, but this runbook validates NemesIIS only.

## Phase 4 — Reporting

- Submit through the platform **fast** — public PoCs and nuclei templates are already
  out; collision and patch-lag windows close quickly.
- Attach per finding:
  - target URL + UTC timestamp of test
  - full raw request (`request.txt`) + raw response (`response.txt`) with the marker
  - `verdict.txt` (MachineName, HTTP status, nonce, request hash)
  - impact statement: unauthenticated code execution in the application pool context,
    pre-auth (deserialization runs before any page or login logic)
  - remediation: **.NET Framework** Dec-2026 cumulative (not the OS update);
    `UseLegacyPathHandling=false` alone is ineffective without
    `targetFramework ≥ 4.6.2`
- Severity expectation: unauth pre-auth RCE = Critical tier on standard taxonomies.
- One finding per target; don't chain unrelated config-hardening noise into the report.

## Standing rules

- Sequential, rate-limited, business-quiet hours when possible.
- Every active stage gated (`--authorized`) — keep it that way.
- No target outside the program's official scope listing, ever.
- PoC scripts are for lab environments and systems you own or are explicitly authorized
  to test.
- If a host crashes or behaves oddly: stop, capture logs, notify the program manager.

---

## Quick flow: IP list → PoC (command reference)

```bash
# P1: IP list -> live HTTP
nmap -Pn -n --open -p 80,443,8530,8531 -iL ips.txt -oG - \
  | awk '/open/{split($0,a," "); print a[2]}' > live_ips.txt
httpx -l live_ips.txt -p 80,443,8530,8531 -tech-detect -status-code \
      -web-server -title -rate-limit 50 -threads 15 -o httpx.txt

# P2: IIS/ASP.NET candidates
grep -Ei 'microsoft-iis|aspnet|asp\.net|iis' httpx.txt | awk '{print $1}' | sort -u > iis_candidates.txt

# P3: patch map + safe recon (no exploit traffic)
python3 pocs/Nemesiis.py -l iis_candidates.txt --authorized --evidence-root pass1/
#   bucket on: patch_status ("before December update" = unpatched), classic_aspnet

# P4: active NemesIIS on survivors (evidence auto-generated per vulnerable host)
python3 pocs/Nemesiis.py -l candidates.txt --authorized --evidence-root pass2/ --delay 0.8
```

Report PoC bundle per vulnerable host (auto-created in `pass2/<host>/`): `request.txt`
(the exact GET), `response.txt` (200 + marker or X-NemesIIS header), `verdict.txt`
(MachineName, nonce, SHA-256). Narrative: single pre-auth GET → VB injected in
`Shared Sub New` compiles → executes before auth → `NEMESIIS-RCE:<hostname>`.
Repro: `python3 pocs/nemesiis_poc.py --target <url>` → exit 1; fresh nonce per run =
fresh compile = marker reproduces (same-nonce repeat = 500, expected).
Remediation: .NET Framework Dec-2026 cumulative (NOT the OS update);
`UseLegacyPathHandling=false` alone is ineffective without `targetFramework ≥ 4.6.2`.

Lab-validate before first target: see `lab/README.md` — a stock IIS VM fires the PoC
(200+marker); patching the VM returns 400. ~20 minutes, guarantees tooling sanity.
