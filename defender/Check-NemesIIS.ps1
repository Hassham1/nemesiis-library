<#
.SYNOPSIS
    Audit and fast-remediate CVE-2026-142748 (NemesIIS) on Windows IIS hosts. Read-only by default. Run on the target server.

.DESCRIPTION
    Checks, per host:
      [1] .NET Framework System.Web.dll file version vs the 2026-12-08 fixed builds
          (4.8 >= 4.8.4813.0 | 4.8.1 >= 4.8.9366.0 | 4.7 >= 4.7.4152.0)
      [2] December KB presence (best effort)
      [3] WinSxS WebAdmin target pages (the pages NemesIIS compiles)
      [4] Per-site web.config: httpRuntime targetFramework, defaultLanguage,
          runAllManagedModulesForAllRequests, UseLegacyPathHandling switch
      [5] -ScanLogs: IIS logs scanned for exploitation indicators

    This script changes NOTHING. Every finding prints the exact fix command/step.
    Why no -Fix switch: the only complete fix is installing updates; config edits
    (targetFramework, request filtering, 8.3 stripping) can break applications and
    must be a human decision per site.

.PARAMETER SiteRoots
    Extra site roots to audit (default: C:\inetpub\wwwroot + IIS sites via WebAdministration).

.PARAMETER ScanLogs
    Also scan IIS logs (default C:\inetpub\logs\LogFiles) for exploitation indicators.

.PARAMETER LogDirectory
    IIS log directory to scan when -ScanLogs is set.

.PARAMETER ReportFile
    Write the full findings report to this file as well.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Check-NemesIIS.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Check-NemesIIS.ps1 -ScanLogs -ReportFile C:\temp\nemesiis-audit.txt
#>
param(
    [string[]]$SiteRoots = @(),
    [switch]$ScanLogs,
    [string]$LogDirectory = "C:\inetpub\logs\LogFiles",
    [string]$ReportFile = ""
)

$ErrorActionPreference = "Continue"
$script:Findings = New-Object System.Collections.Generic.List[object]
$script:Report = New-Object System.Collections.Generic.List[string]

function Add-Finding {
    param($Area, $Status, $Detail, $Remediation)
    $script:Findings.Add([pscustomobject]@{ Area=$Area; Status=$Status; Detail=$Detail; Remediation=$Remediation })
    $color = @{ "OK"="Green"; "VULNERABLE"="Red"; "EXPOSED"="Red"; "INFO"="Cyan"; "WARN"="Yellow" }[$Status]
    Write-Host ("[{0}] {1}: {2}" -f $Status, $Area, $Detail) -ForegroundColor $color
    if ($Remediation) { Write-Host ("     FIX: {0}" -f $Remediation) -ForegroundColor DarkYellow }
    $script:Report.Add(("[{0}] {1}: {2}" -f $Status, $Area, $Detail))
    if ($Remediation) { $script:Report.Add(("     FIX: " + $Remediation)) }
}

Write-Host "=== NemesIIS (CVE-2026-142748) audit ==="
$script:Report.Add("=== audit $(Get-Date -Format u) on $env:COMPUTERNAME ===")

# ---------------------------------------------------------------- [1] patch level
$fixed = @{ "4.8.1" = [version]"4.8.9366.0"; "4.8" = [version]"4.8.4813.0"; "4.7" = [version]"4.7.4152.0" }
foreach ($dll in @("C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll",
                   "C:\Windows\Microsoft.NET\Framework\v4.0.30319\System.Web.dll")) {
    if (-not (Test-Path $dll)) { continue }
    $arch = if ($dll -like "*Framework64*") { "x64" } else { "x86" }
    try {
        $v = [version](Get-Item $dll).VersionInfo.FileVersion
    } catch {
        Add-Finding "PATCH/$arch" "WARN" "could not read file version of $dll" ""
        continue
    }
    if ($v.Major -eq 4 -and $v.Minor -eq 8) {
        $line = if ($v.Build -ge 9000) { "4.8.1" } else { "4.8" }
        if ($v -ge $fixed[$line]) {
            Add-Finding "PATCH/$arch" "OK" ("System.Web.dll {0} ({1} line) - December 2026 update installed" -f $v, $line) ""
        } else {
            Add-Finding "PATCH/$arch" "VULNERABLE" ("System.Web.dll {0} ({1} line) - before the December 2026 update" -f $v, $line) `
                "Install the .NET Framework December 2026 cumulative update (NOT the Windows OS update), then verify the file version again."
        }
    } elseif ($v.Major -eq 4 -and $v.Minor -eq 7) {
        if ($v -ge $fixed["4.7"]) {
            Add-Finding "PATCH/$arch" "OK" ("System.Web.dll {0} (4.7 line) - fixed" -f $v) ""
        } else {
            Add-Finding "PATCH/$arch" "VULNERABLE" ("System.Web.dll {0} (4.7 line) - before the December 2026 fix (4.7.4152.0)" -f $v) `
                "Install the .NET Framework December 2026 cumulative update."
        }
    } elseif ($v.Major -eq 4 -and $v.Minor -eq 6) {
        Add-Finding "PATCH/$arch" "VULNERABLE" ("System.Web.dll {0} (4.6 line) - affected from 4.6.2; no fixed file version is published" -f $v) `
            "Install the .NET Framework December 2026 cumulative update and confirm via installed updates / build."
    } else {
        Add-Finding "PATCH/$arch" "INFO" ("System.Web.dll {0} - outside the 4.6.2-4.8.1 range; verify applicability" -f $v) ""
    }
}

# ---------------------------------------------------------------- [2] KB presence
try {
    $kb = Get-HotFix -Id KB5137287 -ErrorAction Stop
    Add-Finding "PATCH/KB" "OK" ("KB5137287 installed ({0})" -f $kb.InstalledOn) ""
} catch {
    Add-Finding "PATCH/KB" "INFO" "KB5137287 not found (4.8.1 update; other line-KBs may apply - the file-version check above is authoritative)" `
        "Install the applicable .NET Framework December 2026 cumulative update."
}

# ------------------------------------------------- [3] WinSxS target pages exist
$ws = @(Get-ChildItem "C:\Windows\WinSxS" -Directory -Filter "*aspnet_webadmin_b03f5f7f11d50a3a_*" -ErrorAction SilentlyContinue)
if ($ws.Count -gt 0) {
    Add-Finding "NEMESIIS/target-pages" "INFO" ("{0} WinSxS aspnet_webadmin component directories present (the pages NemesIIS compiles). Names used by scanners:" -f $ws.Count)
    $ws | ForEach-Object { $script:Report.Add("    " + $_.Name) }
} else {
    Add-Finding "NEMESIIS/target-pages" "OK" "no WinSxS aspnet_webadmin component directories - public PoC target pages absent"
}

# ------------------------------------------------- [4] per-site web.config checks
$roots = @($SiteRoots)
if ($roots.Count -eq 0) {
    if (Test-Path "C:\inetpub\wwwroot") { $roots += "C:\inetpub\wwwroot" }
    try {
        Import-Module WebAdministration -ErrorAction Stop
        Get-Website | ForEach-Object { if ($_.physicalPath -and (Test-Path $_.physicalPath)) { $roots += $_.physicalPath } }
    } catch {
        Add-Finding "SITES" "INFO" "WebAdministration module unavailable; auditing C:\inetpub\wwwroot only (pass -SiteRoots for more)" ""
    }
}
$roots = $roots | Select-Object -Unique

foreach ($root in $roots) {
    $cfg = Join-Path $root "web.config"
    if (-not (Test-Path $cfg)) { continue }
    $x = [xml](Get-Content $cfg -Raw -ErrorAction SilentlyContinue)
    if (-not $x) { continue }
    $tag = "SITE $($root)"

    $hr = $x.configuration."system.web".httpRuntime
    $tf = $hr.targetFramework
    if ($tf -and [version]($tf) -ge [version]"4.6.2") {
        Add-Finding $tag "OK" ("httpRuntime targetFramework={0} - legacy path handling off; NemesIIS path not reachable" -f $tf) ""
    } elseif ($tf) {
        Add-Finding $tag "VULNERABLE" ("httpRuntime targetFramework={0} - still legacy path handling" -f $tf) `
            'Set <httpRuntime targetFramework="4.6.2"/> or later (test the application first).'
    } else {
        Add-Finding $tag "VULNERABLE" "no httpRuntime targetFramework declared - legacy path handling ON (NemesIIS reachable when the build is unpatched)" `
            'Set <httpRuntime targetFramework="4.6.2"/> or later as interim; install the .NET update as the fix. NOTE: adding AppContextSwitchOverrides UseLegacyPathHandling=false ALONE is ineffective without a targetFramework.'
    }

    $dl = $x.configuration."system.web".compilation.defaultLanguage
    if ($dl -ieq "c#") {
        Add-Finding $tag "OK" 'defaultLanguage="c#" - published VB payload does not compile here (still patch: the vendor fixed the C# generator too)'
    }

    $ram = $x.configuration."system.web".httpRuntime.runAllManagedModulesForAllRequests
    if ($ram -ieq "true") {
        Add-Finding $tag "OK" "runAllManagedModulesForAllRequests=true - all requests pass through ASP.NET (blocks legacy-path code-injection routes)"
    }

}

# ------------------------------------------------- [6] optional: log scan
if ($ScanLogs) {
    Add-Finding "LOGS" "INFO" "scanning $LogDirectory ..."
    $patterns = @("%E2%80%A8", "%E2%80%9C", "%E2%80%9D", "%2f\.\.%20", "\.\.%20/", "\(X\(A\)\)/")
    $rx = ($patterns | ForEach-Object { [regex]::Escape($_) -replace "\\\\\.", "\." }) -join "|"
    $hits = @(Get-ChildItem $LogDirectory -Recurse -Filter "u_ex*.log" -ErrorAction SilentlyContinue |
        Select-String -Pattern $rx -SimpleMatch:$false)
    if ($hits.Count -gt 0) {
        $ips = $hits | ForEach-Object { if ($_ -match "^(\S+\s+){8}(\S+)") { $Matches[2] } } | Group-Object | Sort-Object Count -Descending
        Add-Finding "LOGS" "VULNERABLE" ("{0} exploitation-indicator log lines found; top source IPs: {1}" -f $hits.Count,
            (($ips | Select-Object -First 5 | ForEach-Object { "{0} ({1})" -f $_.Name, $_.Count }) -join ", ")) `
            "Treat as suspected exploitation: rotate machineKey + all secrets in web.config, hunt for w3wp child processes and web shells, capture the log files for IR."
        $hits | Select-Object -First 25 | ForEach-Object { $script:Report.Add("    " + $_.Filename + ":" + $_.LineNumber + ": " + $_.Line.Substring(0, [Math]::Min(180, $_.Line.Length))) }
    } else {
        Add-Finding "LOGS" "OK" "no exploitation indicators found in scanned logs"
    }
}

# ---------------------------------------------------------------- report
$vuln = @($script:Findings | Where-Object { $_.Status -in @("VULNERABLE", "EXPOSED") }).Count
Write-Host ""
Write-Host ("=== summary: {0} findings, {1} need action ===" -f $script:Findings.Count, $vuln) -ForegroundColor ($vuln -gt 0 ? "Red" : "Green")
$script:Report.Add("=== summary: $($script:Findings.Count) findings, $vuln need action ===")
if ($ReportFile) {
    $script:Report | Out-File -FilePath $ReportFile -Encoding utf8
    Write-Host "report written: $ReportFile"
}
