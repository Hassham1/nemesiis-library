# Upstream toolkit (OffSeq Cybersecurity) — MIT © 2026 OffSeq

Verbatim copies of the blue-team tools from
[offseq/nemesiis-check](https://github.com/offseq/nemesiis-check) (MIT), the reference
implementation maintained by OffSeq Cybersecurity alongside
[nemesiis.org](https://nemesiis.org). CI-tested, plus lab-tested against Windows
Server 2025 + IIS 10 and hardened/container ASP.NET cases. **Contains no exploit and
never sends exploit-shaped requests.**

| File | Answers | Run on |
|---|---|---|
| `Check-NemesIIS.ps1` | Is this server patched? (authoritative) — compares every `System.Web.dll` (incl. GAC + running `w3wp.exe`) against the fixed build for that OS build. Verdicts: `PATCHED` / `NOT_AFFECTED_PLATFORM` / `VULNERABLE_UNPATCHED` / `NO_FIX_AVAILABLE_REVIEW` (e.g. Server 2012 R2 — no fix exists) / `PATCHED_PENDING_RESTART` / `UNKNOWN`. JSON output | the IIS host (elevated) |
| `nemesiis_exposure.py` | Is ASP.NET Framework serving this URL from outside? Six benign GETs per target; never sends exploit-shaped requests | any machine |
| `hunt_iis_logs.py` | Has anyone tried? — hunts IIS W3C **and HTTP.sys HTTPERR** logs (plain/.gz/.bz2/.zip), matches Microsoft Azure WAF patterns (HIGH, verbatim) + Corelight signatures (MEDIUM/LOW). **Include HTTPERR**: most breakout attempts are 400'd by http.sys before IIS logs them | any machine with the logs |
| `queries/nemesiis_high.kql` / `.spl` | The HIGH-confidence rule as Sentinel (KQL) and Splunk (SPL) queries (W3C logs; HTTPERR not covered) | Sentinel / Splunk |

## Precedence vs this repo's own tooling

- **Patch verdicts → trust the upstream `Check-NemesIIS.ps1`** (lab-tested by OffSeq on
  real Windows Server 2025 + IIS 10). This repo's earlier `defender/Check-NemesIIS.ps1`
  (site-config + log audit) is complementary but **untested**.
- **Log hunting → upstream `hunt_iis_logs.py`** covers IIS W3C + HTTPERR + archives and
  is the tested reference; this repo's `scan-iis-logs.py` is a lighter offline variant.

## Tests upstream

```
python3 tests/scanner/test_nemesiis_exposure.py
python3 tests/hunter/test_hunt_iis_logs.py
pwsh -c "Invoke-Pester tests/ps1"   # Pester 5/6
```
