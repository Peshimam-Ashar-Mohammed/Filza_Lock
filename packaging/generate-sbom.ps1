<#
.SYNOPSIS
  Generates a deterministic CycloneDX 1.5 JSON SBOM from target\dist\libs without external downloads.
#>
param(
    [string]$LibsDir = "target\dist\libs",
    [string]$OutputFile = "target\dist\sbom-cyclonedx.json",
    [string]$AppVersion = "1.1.0"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $LibsDir)) {
    throw "Directory not found: $LibsDir (run mvn package first)"
}

$components = @()
Get-ChildItem $LibsDir -Filter "*.jar" | Sort-Object Name | ForEach-Object {
    $hash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $base = [System.IO.Path]::GetFileNameWithoutExtension($_.Name)
    $version = "unknown"
    $name = $base
    if ($base -match "^(.+?)-(\d[\d\.\-a-zA-Z]*)$") {
        $name = $Matches[1]
        $version = $Matches[2]
    }
    $components += [ordered]@{
        type = "library"
        name = $name
        version = $version
        hashes = @([ordered]@{ alg = "SHA-256"; content = $hash })
        properties = @([ordered]@{ name = "filename"; value = $_.Name })
    }
}

$sbom = [ordered]@{
    bomFormat = "CycloneDX"
    specVersion = "1.5"
    version = 1
    metadata = [ordered]@{
        timestamp = (Get-Date).ToUniversalTime().ToString("o")
        component = [ordered]@{
            type = "application"
            name = "FilzaLock"
            version = $AppVersion
        }
    }
    components = $components
}

$parent = Split-Path -Parent $OutputFile
if ($parent -and -not (Test-Path $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
$sbom | ConvertTo-Json -Depth 6 | Set-Content -Path $OutputFile -Encoding utf8
Write-Host "Generated CycloneDX SBOM with $($components.Count) components at $OutputFile" -ForegroundColor Green
