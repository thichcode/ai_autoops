<#
.SYNOPSIS
  CIS Benchmark Level 1 Hardening for Windows Server / Windows Host.
.USAGE
  Run in elevated PowerShell (Run as Administrator):
    .\cis-windows.ps1 -DryRun
    .\cis-windows.ps1
#>
param(
  [switch]$DryRun
)

$ErrorActionPreference = "Stop"

function Write-CisLog($Msg) {
  Write-Host "[CIS-WIN] $Msg"
}

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin -and -not $DryRun) {
  Write-Error "Please run PowerShell as Administrator to apply CIS Windows hardening."
  exit 1
}

if ($DryRun) {
  Write-CisLog "(dry-run) Would enable Windows Firewall (Domain, Public, Private)"
  Write-CisLog "(dry-run) Would enable Microsoft Defender Real-Time & PUA Protection"
  Write-CisLog "(dry-run) Would disable SMBv1 (EnableSMB1Protocol = False)"
  Write-CisLog "(dry-run) Would enforce RDP Network Level Authentication (UserAuthentication = 1)"
  Write-CisLog "(dry-run) Would set account password/lockout policy (minlen 14, maxage 90, lockout 5)"
  Write-CisLog "(dry-run) Would disable AutoRun/AutoPlay and enable PowerShell ScriptBlockLogging"
  exit 0
}

# 1. Firewall
Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True
Write-CisLog "Enabled Windows Firewall on Domain, Public, Private profiles."

# 2. Microsoft Defender
try {
  Set-MpPreference -DisableRealtimeMonitoring $false -PUAProtection Enabled
  Write-CisLog "Enabled Microsoft Defender Real-Time & PUA protection."
} catch {
  Write-Warning "Could not configure Microsoft Defender (third-party EDR may be active): $_"
}

# 3. Disable SMBv1
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
Write-CisLog "Disabled SMBv1 protocol."

# 4. Enforce RDP NLA
$rdpKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
if (Test-Path $rdpKey) {
  Set-ItemProperty -Path $rdpKey -Name "UserAuthentication" -Value 1
  Write-CisLog "Enforced Network Level Authentication (NLA) on RDP."
}

# 5. Password & Lockout Policy
net accounts /minpwlen:14 /maxpwage:90 /minpwage:1 /uniquepw:24 /lockoutthreshold:5 /lockoutduration:15 /lockoutwindow:15 | Out-Null
Write-CisLog "Applied CIS account password & lockout policy."

# 6. Disable AutoPlay & Enable PowerShell ScriptBlockLogging
$autoRunKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
New-Item -Path $autoRunKey -Force | Out-Null
Set-ItemProperty -Path $autoRunKey -Name "NoDriveTypeAutoRun" -Value 255 -Type DWord

$psLogKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
New-Item -Path $psLogKey -Force | Out-Null
Set-ItemProperty -Path $psLogKey -Name "EnableScriptBlockLogging" -Value 1 -Type DWord
Write-CisLog "Disabled AutoRun and enabled PowerShell ScriptBlockLogging."

Write-CisLog "CIS Level 1 Windows hardening complete."
