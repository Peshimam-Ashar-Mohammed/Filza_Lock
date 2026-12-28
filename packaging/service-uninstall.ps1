<#
.SYNOPSIS
  Stops and removes FilzaLockService cleanly.
  NEVER deletes user vaults, %LOCALAPPDATA%\FilzaLock, or recovery metadata.
#>
param(
    [switch]$Force
)

$ErrorActionPreference = "Stop"

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "This script must be run as Administrator to remove a Windows Service."
}

$svcName = "FilzaLockService"
$existing = Get-Service -Name $svcName -ErrorAction SilentlyContinue
if (-not $existing) {
    Write-Host "FilzaLockService is not installed." -ForegroundColor Yellow
    exit 0
}

if ($existing.Status -ne "Stopped") {
    Write-Host "Stopping $svcName (protected files and state store are preserved)..." -ForegroundColor Cyan
    Stop-Service -Name $svcName -Force:$Force
}

& sc.exe delete $svcName
if ($LASTEXITCODE -ne 0) { throw "sc.exe delete failed (exit $LASTEXITCODE)" }

Write-Host "FilzaLockService removed. User vaults, SQLite DB, and service state store were preserved." -ForegroundColor Green
