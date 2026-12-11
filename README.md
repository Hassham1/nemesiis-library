# NemesIIS Library — CVE-2026-142748

> **Authorized testing only.** Everything in this repository is for security teams,
> bug-bounty researchers working inside program scope, and defenders. The maintainers
> are not responsible for misuse.
>
> **Usage policy:** the PoC scripts in this repository are provided for **lab environments
> and systems you own or are explicitly authorized to test** — nothing else. If you did not
> build the machine, or you are not the owner, do not run these tools against it.

A complete, open library for **CVE-2026-142748 (NemesIIS)** — the unauthenticated RCE in
classic ASP.NET dynamic compilation disclosed December 8, 2026:

| Field | Value |
|---|---|
| Component | ASP.NET Framework dynamic compilation (`VBCodeGenerator`) |
| Access | Unauthenticated, **one crafted GET request** |
| Impact | Code execution as the application-pool identity, pre-auth |
| Affected | .NET Framework 3.5 / 4.6.2–4.8.1 on Windows Server 2012–2025 and Windows 11; ASP.NET Core not affected |
| Fixed by | **.NET Framework** cumulative update 2026-12-08 (`System.Web.dll` 4.8.4813.0 / 4.8.9366.0 / 4.7.4152.0) |
| Public PoC | [dinosn/CVE-2026-142748](https://github.com/dinosn/CVE-2026-142748) (MIT, bundled verbatim) |

## Contents

```
nemesiis-library/
├── pocs/
│   ├── nemesiis_poc.py        # public PoC (dinosn/CVE-2026-142748, MIT) — verbatim
│   ├── Nemesiis.py            # all-in-one pipeline: discover → fingerprint → patch map
│   │                          #   → NemesIIS check (gated by --authorized)
│   ├── fetch-lab-poc.sh       # fetches the upstream reverse-shell lab PoC (sha256-pinned)
│   └── fetch-105519-poc.sh    # fetches the CVE-2026-105519 disclosure/RCE PoC (sha256-pinned)
├── nuclei/
│   ├── CVE-2026-142748.yaml       # detection template (46 WinSxS payload variants, safe)
│   └── CVE-2026-142748-build.yaml # passive patch-triage template (runtime build disclosure)
├── defender/
│   ├── Check-NemesIIS.ps1     # Windows audit: patch level, configs, log scan
│   ├── scan-iis-logs.py       # cross-platform IIS log scanner (exploitation indicators)
│   └── upstream/              # OffSeq nemesiis-check toolkit (MIT): authoritative host
│                              #   patch check, exposure scanner, IIS+HTTPERR log hunter,
│                              #   Sentinel/Splunk queries — lab-tested, use as primary
├── detection/
│   └── suricata.rules         # network IDS rules (VulnCheck, public, attributed)
├── lab/
│   ├── validate.py            # 22-assertion behavioral conformance suite (22/22 green)
│   ├── sim_iis.py             # documented real-IIS response-shape simulator
│   ├── setup-windows-lab.ps1  # in-guest kit for the real-IIS acceptance criteria (R1-R7)
│   ├── build-vm.sh            # unattended Windows 11 ARM64 lab VM builder (Fusion)
│   ├── vm/                    # Autounattend.xml + first-logon setup script
│   └── README.md              # real-Windows lab recipe (upstream htb-lab, credited)
├── skills/artex/SKILL.md      # agent skill: end-to-end assessment & remediation workflow
├── docs/                      # study note, authorized scanning runbook,
│   └── validation-checklist.md#   validation ledger — proven vs assumed vs to-run
└── LICENSE
```

## Quick start — researchers (authorized scope only)

```bash
# safe phases: discovery, fingerprint, patch map (no exploit traffic)
python3 pocs/Nemesiis.py -t 10.0.0.5

# full auto incl. active NemesIIS check — the --authorized FLAG asserts your scope
python3 pocs/Nemesiis.py -l targets.txt --authorized --delay 0.8

# nuclei sweep (detection + patch triage)
nuclei -l targets.txt -t nuclei/ -severity critical,info -v

# edge-evasion transport for WAF'd targets (see docs/waf-bypass-notes.md)
python3 pocs/Nemesiis.py -l targets.txt --authorized --transport h3
```

Vulnerable hosts produce a complete evidence bundle: raw request, raw response with the
`NEMESIIS-RCE:<MachineName>` marker (or the `X-NemesIIS` header on body-rewriting CDNs),
nonce, SHA-256, UTC timestamp — everything triage asks for.

## Quick start — defenders

```powershell
# on the IIS host: audit patch level, configs, exposure + exact fix commands
powershell -ExecutionPolicy Bypass -File defender\Check-NemesIIS.ps1 -ReportFile report.txt

# scan IIS logs for exploitation attempts
powershell -ExecutionPolicy Bypass -File defender\Check-NemesIIS.ps1 -ScanLogs
```
```bash
# cross-platform log scan (copy logs anywhere, scan offline)
python3 defender/scan-iis-logs.py --logs "C:\inetpub\logs\LogFiles" --out findings.json
```

### Fix fast

1. **Install the .NET Framework December 2026 cumulative update** — *this is not the
   Windows OS update; both channels matter.* Fixed `System.Web.dll` builds:
   `4.8.4813.0` (4.8 line) · `4.8.9366.0` (4.8.1 line) · `4.7.4152.0` (4.7 line).
2. Interim, if you cannot patch immediately: set
   `<httpRuntime targetFramework="4.6.2"/>` or later (note: `UseLegacyPathHandling=false`
   alone is **ineffective** on sites that declare no targetFramework). Classic pipeline
   mode and `defaultLanguage="c#"` also block the published payload — but patch anyway.
3. Hunt for compromise if logs show exploitation: processes spawned by `w3wp.exe`,
   web shells, unexpected WinSxS `default.aspx` compiles in the ASP.NET temp folder.
4. For the authoritative patch verdict use `defender/upstream/Check-NemesIIS.ps1`
   (OffSeq's lab-tested host check: GAC + running-worker DLL versions, pending-restart
   detection, `NO_FIX_AVAILABLE_REVIEW` verdict for Server 2012/2012 R2).

## Detection summary

| Layer | Rule/Template | Signal |
|---|---|---|
| Network IDS | `detection/suricata.rules` (VulnCheck) | `%E2%80%9C/9D` + `%E2%80%A8` in URI, long-path `...` traversal |
| Scanner | `nuclei/CVE-2026-142748.yaml` | body marker or `X-NemesIIS` header (46 WinSxS variants) |
| Scanner | `nuclei/CVE-2026-142748-build.yaml` | runtime build disclosure (patch triage, info) |
| Host logs | `defender/scan-iis-logs.py`, `Check-NemesIIS.ps1 -ScanLogs` | IIS 404s with encoded curly quotes/line separators |
| Host config | `Check-NemesIIS.ps1` | vulnerable `System.Web.dll` build, missing `targetFramework` |
| Host patch (authoritative) | [`offseq/nemesiis-check`](https://github.com/offseq/nemesiis-check) (MIT, bundled in `defender/upstream/`) | `System.Web.dll` vs fixed builds incl. GAC + running workers, pending-restart detection |
| EDR | — | ⚠ the weaponized reverse-shell variant (upstream htb-lab) writes **no marker** and answers 500 — marker scanners miss it; watch for `w3wp.exe` outbound HTTP + in-memory assembly load + reverse connections |

## Key technical facts

- No application is needed: the WinSxS copies of the ASP.NET Web Administration Tool
  `default.aspx` compile as VB.NET (no language directive).
- Unicode curly quotes (U+201C/201D) break the VB string; U+2028 is a line separator —
  both are legal in Windows paths.
- Injected code runs in `Shared Sub New` **before** page/auth code.
- `<compilation defaultLanguage="c#">` blocks the published payload (C# needs an ASCII
  quote to break `#line`, which is an invalid path character) — but patch C# sites anyway.
- `cookieless="UseCookies"` does **not** help; Classic pipeline mode does.
- `UseLegacyPathHandling=false` alone is ineffective without a `targetFramework`.

## Credits

- **[dinosn](https://github.com/dinosn)** — author of the PoC this library is built around
  ([CVE-2026-142748](https://github.com/dinosn/CVE-2026-142748), MIT, bundled verbatim in
  `pocs/`) and of the reverse-shell lab variant + real-Windows lab recipe
  ([CVE-2026-142748-htb-lab](https://github.com/dinosn/CVE-2026-142748-htb-lab)). The
  detection templates, payload variants and pipeline in this repo are built directly on
  his work — the heavy lifting is his.
- **Searchlight Cyber** — "NemesIIS: The Path to RCE in Microsoft IIS" research
- **VulnCheck** — "CVE-2026-142748: Microsoft .NET Framework RCE Analysis" + network rules
- Vendor: [MSRC CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- Full study notes in `docs/`.

## License

MIT — see [LICENSE](LICENSE). The bundled `pocs/nemesiis_poc.py` retains its upstream
MIT license and provenance header (Copyright (c) dinosn).
