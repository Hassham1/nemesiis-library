#!/bin/sh
# fetch-105519-poc.sh — pull the upstream CVE-2026-105519 PoC (protected-source
# disclosure + conditional machineKey-to-ViewState RCE) from the author's own repo,
# pinned by sha256. The upstream repository carries no license file (default:
# all rights reserved), so this repo fetches rather than redistributes.
#
# LAB USE ONLY — lab machines or systems you own and are explicitly authorized to test.
#
# Source: https://github.com/dinosn/CVE-2026-105519 (poc.py @ main, 2026-12-11)
# Upstream-validated on: Windows Server 2022 build 20348.6016 (vulnerable) /
# 20348.6019 KB5143584 (fixed control).

set -e
URL="https://raw.githubusercontent.com/dinosn/CVE-2026-105519/main/poc.py"
EXPECTED="bb88321ba3a72e1993d04f7c8ce7e8087b33be47d510234ddbd8a4e1578294ae"
OUT="${1:-poc-105519.py}"

echo "[*] fetching upstream CVE-2026-105519 PoC ..."
curl -fsSL "$URL" -o "$OUT"
echo "[*] verifying sha256 ..."
echo "$EXPECTED  $OUT" | shasum -a 256 -c -
python3 "$OUT" --selftest
echo "[+] fetched: $OUT (sha256 pinned OK, selftest passed)"
echo "    LAB USE ONLY - run it against lab machines or systems you own and are authorized to test."
