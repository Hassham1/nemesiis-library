# lab-setup.ps1 — runs at first logon (from the unattend CD) on the NemesIIS lab VM.
# Sequence: VMware Tools (NIC driver) -> disable updates -> IIS + ASP.NET 4.8 -> firewall.
# Writes progress to C:\lab-status.txt and C:\lab-setup.log.

$log = "C:\lab-status.txt"
function Mark($t) { "$(Get-Date -Format HH:mm:ss)  $t" | Tee-Object -FilePath $log -Append }

Mark "phase A: locate unattend/tools CDs"
$vols = Get-Volume | Where-Object { $_.DriveLetter }
$setupCd  = $vols | Where-Object { Test-Path ($_.DriveLetter + ":\lab-setup.ps1") } | Select-Object -First 1
$toolsCd  = $vols | Where-Object { Test-Path ($_.DriveLetter + ":\setup64.exe") } | Select-Object -First 1
if ($toolsCd) { Mark ("tools CD on " + $toolsCd.DriveLetter + ":") } else { Mark "tools CD NOT found" }

Mark "phase B: disable Windows Update (keep the in-box build)"
New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" -Force | Out-Null
Set-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU" -Name NoAutoUpdate -Value 1
Stop-Service wuauserv -ErrorAction SilentlyContinue
Set-Service wuauserv -StartupType Disabled
Mark "updates disabled"

Mark "phase C: VMware Tools silent install (vmxnet3 NIC driver)"
if ($toolsCd) {
    $p = Start-Process -FilePath ($toolsCd.DriveLetter + ":\setup64.exe") `
        -ArgumentList "/S /v`"/qn REBOOT=R`"" -PassThru -Wait
    Mark ("tools installer exit " + $p.ExitCode)
} 

Mark "phase D: wait for a working network adapter"
$nic = $null
foreach ($i in 1..12) {
    Start-Sleep 10
    $nic = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Up" } | Select-Object -First 1
    if ($nic) { break }
}
if (-not $nic) {
    Mark "no NIC up after tools install - scheduling reboot via RunOnce"
    New-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" -Force | Out-Null
    Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" -Name "LabPhaseB" `
        -Value "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $($setupCd.DriveLetter):\lab-setup.ps1"
    shutdown.exe /r /t 10 /f
    exit
}
Mark ("NIC up: " + $nic.Name + " " + $nic.InterfaceDescription)

Mark "phase E: network private + remote mgmt token"
try { Set-NetConnectionProfile -InterfaceIndex $nic.ifIndex -NetworkCategory Private } catch {}
reg.exe add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f | Out-Null

Mark "phase F: IIS + ASP.NET 4.8 (this takes a few minutes)"
$feat = "IIS-WebServerRole","IIS-WebServer","IIS-CommonHttpFeatures","IIS-StaticContent", `
        "IIS-DefaultDocument","IIS-HttpErrors","IIS-HealthAndDiagnostics","IIS-HttpLogging", `
        "IIS-ApplicationDevelopment","IIS-NetFxExtensibility45","IIS-ASPNET45", `
        "IIS-ISAPIExtensions","IIS-ISAPIFilter","IIS-Security","IIS-RequestFiltering"
$r = Enable-WindowsOptionalFeature -Online -FeatureName $feat -All -NoRestart
Mark ("IIS enable result: RestartNeeded=" + $r.RestartNeeded)

Mark "phase G: firewall rules"
netsh.exe advfirewall firewall add rule name="HTTP-80-In" dir=in action=allow protocol=TCP localport=80 profile=any | Out-Null
netsh.exe advfirewall firewall add rule name="WinRM-5985-In" dir=in action=allow protocol=TCP localport=5985 profile=any | Out-Null
sc.exe config winrm start= auto | Out-Null
sc.exe start winrm 2>$null | Out-Null

Mark "phase H: verify"
$sw = (Get-Item "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll" -ErrorAction SilentlyContinue).VersionInfo.FileVersion
Mark ("System.Web.dll (Framework64): " + $sw)
$ws = @(Get-ChildItem "C:\Windows\WinSxS" -Directory -Filter "*aspnet_webadmin*" -ErrorAction SilentlyContinue)
Mark ("WinSxS aspnet_webadmin dirs: " + $ws.Count)
$ws | ForEach-Object { Mark ("  " + $_.Name) }
try { $code = (Invoke-WebRequest "http://127.0.0.1/" -UseBasicParsing).StatusCode; Mark ("local IIS status: " + $code) } catch { Mark ("local IIS error: " + $_.Exception.Message) }
Mark "LAB READY - host may now run the validation against this machine's IP"
