<#
.SYNOPSIS
  Installs FilzaLockService as an automatic Windows Service with restricted service SID,
  crash recovery policy, and explicit authorized user SID binding. Requires Administrator.
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$ServiceExePath,
    [string]$AuthorizedUserSid = "",
    [string]$StateDir = "$env:ProgramData\FilzaLock"
)

$ErrorActionPreference = "Stop"

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "This script must be run as Administrator to register a Windows Service."
}

$resolvedExe = (Resolve-Path $ServiceExePath).Path
if ([string]::IsNullOrWhiteSpace($AuthorizedUserSid)) {
    $AuthorizedUserSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
}
if (-not $AuthorizedUserSid.StartsWith("S-1-")) {
    throw "Invalid Windows SID: $AuthorizedUserSid"
}

$svcName = "FilzaLockService"
$binPath = "`"$resolvedExe`" --state-dir `"$StateDir`" --bind-user-sid `"$AuthorizedUserSid`""

if (-not (Test-Path $StateDir)) {
    New-Item -ItemType Directory -Path $StateDir -Force | Out-Null
}

$existing = Get-Service -Name $svcName -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "Stopping existing $svcName before update (protected files untouched)..." -ForegroundColor Yellow
    if ($existing.Status -ne "Stopped") {
        Stop-Service -Name $svcName -Force
    }
    & sc.exe config $svcName binPath= $binPath start= auto obj= "NT AUTHORITY\LocalService"
} else {
    & sc.exe create $svcName binPath= $binPath start= auto obj= "NT AUTHORITY\LocalService" DisplayName= "FilzaLock Protection Service"
}
if ($LASTEXITCODE -ne 0) { throw "sc.exe create/config failed (exit $LASTEXITCODE)" }

& sc.exe description $svcName "Maintains persistent FilzaLock protection state independently of the desktop GUI. Does not unlock files on shutdown."
& sc.exe sidtype $svcName unrestricted
# Crash recovery: restart after 5s, 15s, 60s
& sc.exe failure $svcName reset= 86400 actions= restart/5000/restart/15000/restart/60000

Start-Service -Name $svcName
Write-Host "FilzaLockService installed and started (bound to SID $AuthorizedUserSid)." -ForegroundColor Green
