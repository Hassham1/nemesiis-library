# PoCs

| File | What | Provenance |
|---|---|---|
| `nemesiis_poc.py` | CVE-2026-142748 marker-only PoC (46 WinSxS variants, header+body detection, patch-triage helpers) | **verbatim** from [dinosn/CVE-2026-142748](https://github.com/dinosn/CVE-2026-142748) (MIT), updated 2026-12-10 |
| `Nemesiis.py` | all-in-one pipeline: HTTP discovery → IIS/ASP.NET fingerprint → patch map → NemesIIS check (gated by `--authorized`) | this library |

**CVE-2026-105519 (separate out-of-band-fixed flaw, Dec 10):** a second gated lab PoC —
protected-source disclosure + conditional machineKey-to-ViewState RCE on classic
ASP.NET Forms-auth estates. Fetch via `./fetch-105519-poc.sh` (sha256-pinned, no
upstream license → fetch rather than redistribute). Study note:
`docs/cve-2026-105519.md`.

**Lab reverse-shell variant (fetched, not redistributed):** the author publishes a validated
reverse-shell RCE variant — in-memory second-stage assembly, no disk writes — at
[dinosn/CVE-2026-142748-htb-lab](https://github.com/dinosn/CVE-2026-142748-htb-lab),
labeled *"Private, lab use only"* with **no license file**. Out of respect for that
distribution intent (and default copyright), this repo does **not** redistribute the file —
run `./fetch-lab-poc.sh` to pull it from the author's own repository, pinned by sha256.
Use only inside your own lab machines (HTB-style) for RCE-depth validation. It is also a
**detection blind spot for marker scanners** — see
`docs/nemesiis-cve-2026-142748.md` §9 for the defender view.

## Scope note

This repository covers **CVE-2026-142748 (NemesIIS) only.** The same-day companion
Windows flaw (CVE-2026-145705, http.sys range over-read) is a separate vulnerability
fixed by a separate patch channel — install both updates, but its tooling and study
are out of scope here.

## Usage

```bash
# safe auto pipeline (discovery, fingerprint, patch map, preconditions)
python3 Nemesiis.py -l targets.txt

# full auto incl. active NemesIIS check — the flag asserts your scope
python3 Nemesiis.py -l targets.txt --authorized
```
