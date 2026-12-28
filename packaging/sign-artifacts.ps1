<#
.SYNOPSIS
  Authenticode-signs FilzaLock release binaries and verifies every signature.
  Never hardcodes certificates or private key passwords — supply via environment variables:
    FLZ_SIGN_CERT_PATH      Path to PFX file (or use FLZ_SIGN_THUMBPRINT for cert store/HSM)
    FLZ_SIGN_CERT_PASSWORD  Password for PFX file (read from env, never echoed)
    FLZ_SIGN_THUMBPRINT     Certificate SHA-1 thumbprint in Windows Cert Store / hardware token
    FLZ_TIMESTAMP_URL       RFC 3161 timestamp server (default: DigiCert)
#>
param(
    [Parameter(Mandatory = $true)]
    [string[]]$Files,
    [string]$TimestampUrl = $(if ($env:FLZ_TIMESTAMP_URL) { $env:FLZ_TIMESTAMP_URL } else { "http://timestamp.digicert.com" })
)

$ErrorActionPreference = "Stop"

$signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
if (-not $signtool) {
    throw "signtool.exe not found. Install the Windows SDK."
}

$usePfx = -not [string]::IsNullOrWhiteSpace($env:FLZ_SIGN_CERT_PATH)
$useThumb = -not [string]::IsNullOrWhiteSpace($env:FLZ_SIGN_THUMBPRINT)
if (-not $usePfx -and -not $useThumb) {
    throw "Signing credentials not configured. Set FLZ_SIGN_CERT_PATH (with FLZ_SIGN_CERT_PASSWORD) or FLZ_SIGN_THUMBPRINT."
}

foreach ($file in $Files) {
    if (-not (Test-Path $file)) {
        throw "Artifact not found for signing: $file"
    }
    $resolved = (Resolve-Path $file).Path
    $signArgs = @("sign", "/fd", "SHA256", "/tr", $TimestampUrl, "/td", "SHA256", "/d", "FilzaLock")
    if ($usePfx) {
        $signArgs += @("/f", $env:FLZ_SIGN_CERT_PATH)
        if ($env:FLZ_SIGN_CERT_PASSWORD) {
            $signArgs += @("/p", $env:FLZ_SIGN_CERT_PASSWORD)
        }
    } else {
        $signArgs += @("/sha1", $env:FLZ_SIGN_THUMBPRINT)
    }
    $signArgs += $resolved

    Write-Host "Signing: $resolved" -ForegroundColor Cyan
    & $signtool @signArgs
    if ($LASTEXITCODE -ne 0) { throw "signtool sign failed for $resolved (exit $LASTEXITCODE)" }

    & $signtool verify /pa /all $resolved
    if ($LASTEXITCODE -ne 0) { throw "Signature verification failed for $resolved (exit $LASTEXITCODE)" }
    Write-Host "Verified signature: $resolved" -ForegroundColor Green
}
