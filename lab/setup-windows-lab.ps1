<#
.SYNOPSIS
    Real-Windows validation kit for the NemesIIS library (docs/validation-checklist.md R1-R7).

.DESCRIPTION
    Run this INSIDE a Windows VM (see docs/validation-checklist.md for the VM recipe):
      - enables IIS + ASP.NET 4.8 features (stock Default Web Site, no targetFramework)
      - verifies the System.Web.dll build state (vulnerable vs fixed)
      - stages the repo tooling into C:\lab
      - runs the R1/R2/R3 acceptance steps against localhost
    Requires: admin shell, Python 3 on PATH (or -PythonPath), the library folder
    copied to the guest (or -RepoDir pointing at a shared-folder mount).

.PARAMETER RepoDir
    Path to this library inside the guest (default C:\lab\nemesiis-library).

.PARAMETER PythonPath
    python executable (default: python).

.PARAMETER AfterUpdate
    Set AFTER installing the .NET December 2026 update: runs the R3 patched-state checks.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\setup-windows-lab.ps1 -RepoDir \\vmware-host\Shared Folders\lab\nemesiis-library
#>
param(
    [string]$RepoDir = "C:\lab\nemesiis-library",
    [string]$PythonPath = "python",
    [switch]$AfterUpdate
)
$ErrorActionPreference = "Continue"

function Step($n, $text) { Write-Host "`n=== [R$n] $text ===" -ForegroundColor Cyan }

# ---------------------------------------------------------------- features
if (-not $AfterUpdate) {
    Write-Host "=== enabling IIS + ASP.NET 4.8 (stock Default Web Site) ==="
    $feat = @("IIS-WebServerRole","IIS-WebServer","IIS-CommonHttpFeatures","IIS-StaticContent",
              "IIS-DefaultDocument","IIS-HttpErrors","IIS-ApplicationDevelopment",
              "IIS-ASPNET45","IIS-NetFxExtensibility45","IIS-ISAPIExtensions",
              "IIS-ISAPIFilter","IIS-HealthAndDiagnostics","IIS-HttpLogging","IIS-RequestMonitor")
    foreach ($f in $feat) {
        Enable-WindowsOptionalFeature -Online -FeatureName $f -All -NoRestart | Out-Null
    }
    Write-Host "reboot if prompted, then re-run this script."
}

# ---------------------------------------------------------------- [R1-pre] build state
Step "0" "System.Web.dll build state (authoritative patch check)"
foreach ($dll in @("C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll",
                   "C:\Windows\Microsoft.NET\Framework\v4.0.30319\System.Web.dll")) {
    if (Test-Path $dll) {
        $v = [version](Get-Item $dll).VersionInfo.FileVersion
        $arch = if ($dll -like "*Framework64*") { "x64" } else { "x86" }
        $line = if ($v.Build -ge 9000) { "4.8.1" } elseif ($v.Minor -eq 8) { "4.8" } else { "other" }
        $state = switch ($line) {
            "4.8.1" { if ($v -ge [version]"4.8.9366.0") { "FIXED" } else { "VULNERABLE" } }
            "4.8"   { if ($v -ge [version]"4.8.4813.0") { "FIXED" } else { "VULNERABLE" } }
            default { "check manually" }
        }
        Write-Host ("  [{0}] {1} System.Web.dll {2}" -f $state, $arch, $v)
    }
}

# ---------------------------------------------------------------- staging
if (Test-Path $RepoDir) {
    Step "S" "staging tooling"
    if (-not (Test-Path C:\lab)) { New-Item -ItemType Directory -Path C:\lab | Out-Null }
    Write-Host "  repo at: $RepoDir"
    Write-Host ("  poc present: " + (Test-Path (Join-Path $RepoDir "pocs\nemesiis_poc.py")))
}

# ---------------------------------------------------------------- R2/R1 checks
$py = $PythonPath
$target = "http://localhost:80"

Step "R2" "upstream PoC against stock IIS (expect exit 1 + marker when unpatched; 0 when patched)"
& $py (Join-Path $RepoDir "pocs\nemesiis_poc.py") --target $target
Write-Host ("  R2 exit code: {0} (1 = VULNERABLE marker seen, 0 = not confirmed)" -f $LASTEXITCODE)

Step "R1" "full pipeline (Nemesiis.py) — expect patch map + marker + evidence bundle"
& $py (Join-Path $RepoDir "pocs\Nemesiis.py") -t "127.0.0.1" --ports 80 --authorized --delay 0 `
    --evidence-dir C:\lab\evidence
Write-Host ("  R1 exit code: {0}" -f $LASTEXITCODE)
if (Test-Path C:\lab\evidence\summary.md) {
    Write-Host "  --- summary.md ---"
    Get-Content C:\lab\evidence\summary.md | Select-Object -First 25
}

if ($AfterUpdate) {
    Step "R3" "patched-state acceptance (expect 2x400 stop + patch map 'is installed')"
    & $py (Join-Path $RepoDir "pocs\Nemesiis.py") -t "127.0.0.1" --ports 80 --authorized --delay 0 `
        --evidence-dir C:\lab\evidence-patched
    Write-Host ("  R3 exit code: {0} (0 = not vulnerable, as expected after patching)" -f $LASTEXITCODE)
}

Step "R6" "defender audit script self-test"
& powershell -ExecutionPolicy Bypass -File (Join-Path $RepoDir "defender\Check-NemesIIS.ps1") -ReportFile C:\lab\audit.txt
Write-Host "  audit written: C:\lab\audit.txt"

Write-Host "`n=== done — compare against docs/validation-checklist.md acceptance criteria ==="
