# Real-Windows lab — how to get a vulnerable machine

Goal: close validation steps **R1–R7** (`docs/validation-checklist.md`) against a real
IIS/ASP.NET Framework server.

## Proven recipe (upstream: dinosn/CVE-2026-142748-htb-lab)

The upstream `LAB.md` + `Autounattend.xml` build an unattended Windows Server 2025
Evaluation machine (x64): eval ISO → Standard Desktop Experience, in-box .NET 4.8.1
(`System.Web.dll` 4.8.9316.0 = vulnerable), stock Default Web Site, updates disabled,
IIS features on, port 80 open. **Follow their LAB.md directly** — it includes the
setup pitfalls (product-key/index conflict, WillWipeDisk placement, 260-char logon
commands, Public-profile WinRM) and was verified end-to-end by its author on
2026-12-09 (WS2025 Desktop + Server Core vulnerable; WS2022 patched control → 400).

Routes: unattended QEMU/KVM (x64 Linux) or by hand in any hypervisor (Fusion/ESXi/
Hyper-V/VirtualBox — anything that runs x64 Windows).

## Architecture note (why this matters)

The recipe targets the **x64** eval ISO. On Apple Silicon hosts:

- VMware Fusion **cannot run x64 Windows guests** (hypervisors on ARM don't emulate x64)
- `qemu-system-x86_64` falls back to TCG emulation — a Windows install would take days
- Practical options: build the VM on **any x64 machine** (Linux box, old Intel Mac,
  cloud instance, HTB-style lab) and reach it over the network; or attempt the
  experimental Windows 11 ARM64 route (upstream-untested — not valid as acceptance)

## Running validation against a remote lab machine

No Windows is needed on the attacking machine — only TCP reachability:

```bash
# from the lab machine's perspective: attacker reaches VM:80; done.
python3 pocs/Nemesiis.py -t <vm-ip> --authorized --delay 0.3
# expected on unpatched WS2025: patch map "before the December 2026 update",
# phase 5 marker: NEMESIIS-RCE:<hostname>  → evidence in results/<ts>/<host>/

python3 pocs/nemesiis_poc.py --target http://<vm-ip>       # R2: exit 1 + marker

# after installing the .NET December 2026 cumulative update on the VM (R3):
# expect 2x400 stop + patch map "is installed" + exit 0
```

Acceptance criteria: `docs/validation-checklist.md` (R1–R7). Sign off the release
claim "tested against real IIS" only after R1 (vulnerable) and R3 (patched control)
both match.

## Machine verification (section 4 of the upstream LAB.md)

On the guest, expect on the unpatched machine:
- `System.Web.dll` file version starting `4.8.9316.0` (WS2025 eval image)
- WinSxS: `amd64_netfx4-aspnet_webadmin_..._4.0.15912.0_none_a9a412720117039d` and
  `x86_netfx4-aspnet_webadmin_..._4.0.15912.0_none_f151494915932ca3` — **both already
  built into `pocs/nemesiis_poc.py`**, so no `--winsxs` override needed for this image
- No `C:\inetpub\wwwroot\web.config`; `http://localhost/` returns 200

## Hygiene

- The VM must not be internet-exposed; keep it host-only/NAT-restricted.
- The `Autounattend.xml` contains the Administrator password in plaintext — keep it
  out of published repos and delete the in-guest copies after setup (upstream
  `finish.ps1` does this).
- Snapshot the disk right after the IIS setup so you can return to the vulnerable state
  (or to it post-patch for the R3 control).
