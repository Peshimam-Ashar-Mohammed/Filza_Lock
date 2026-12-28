<#
.SYNOPSIS
  Builds FilzaLock production GUI-only distribution (app-image or WiX exe/msi installer)
  plus the persistent Windows Protection Service (FilzaLockService.exe).
#>
param(
    [ValidateSet("app-image", "exe", "msi")]
    [string]$PackageType = "app-image",
    [string]$Version = "1.1.0",
    [string]$OutputDir = "packaging\output",
    [switch]$SkipServiceBuild,
    [switch]$PerMachine
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

try {
    Write-Host "==> [1/5] Building Java application and staging target\dist..." -ForegroundColor Cyan
    & mvn -B package -DskipTests=false
    if ($LASTEXITCODE -ne 0) { throw "Maven package failed (exit $LASTEXITCODE)" }

    if (-not $SkipServiceBuild) {
        Write-Host "==> [2/5] Publishing FilzaLockService (win-x64)..." -ForegroundColor Cyan
        $svcOut = Join-Path $RepoRoot "target\dist\service"
        if (Test-Path $svcOut) { Remove-Item -Recurse -Force $svcOut }
        & dotnet publish "service\FilzaLockService\FilzaLockService.csproj" `
            -c Release -r win-x64 --self-contained false -o $svcOut
        if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed (exit $LASTEXITCODE)" }
    } else {
        Write-Host "==> [2/5] Skipping service build (-SkipServiceBuild)." -ForegroundColor Yellow
    }

    Write-Host "==> [3/5] Running jpackage (GUI-only native subsystem)..." -ForegroundColor Cyan
    if (Test-Path $OutputDir) {
        $targetPath = Join-Path $OutputDir "FilzaLock"
        if (Test-Path $targetPath) { Remove-Item -Recurse -Force $targetPath }
    } else {
        New-Item -ItemType Directory -Path $OutputDir | Out-Null
    }

    $mainJar = "filzalock-$Version.jar"
    if (-not (Test-Path (Join-Path "target\dist" $mainJar))) {
        $found = Get-ChildItem "target\dist\filzalock-*.jar" | Select-Object -First 1
        if (-not $found) { throw "No filzalock-*.jar found in target\dist" }
        $mainJar = $found.Name
    }

    $jpArgs = @(
        "--type", $PackageType,
        "--name", "FilzaLock",
        "--app-version", $Version,
        "--vendor", "FilzaLock",
        "--description", "Lock. Protect. Control. - Windows Privacy and File Protection",
        "--input", "target\dist",
        "--main-jar", $mainJar,
        "--main-class", "com.filza.lock.app.Launcher",
        "--icon", "src\main\resources\icons\filzalock.ico",
        "--dest", $OutputDir,
        "--java-options", "-Dprism.lcdtext=false"
    )

    if ($PackageType -ne "app-image") {
        $jpArgs += @("--win-dir-chooser", "--win-menu", "--win-shortcut", "--win-upgrade-uuid", "9E4B87A1-4F2C-4D3E-8A91-6C5B2E7F0D14")
        if (-not $PerMachine) {
            $jpArgs += "--win-per-user-install"
        }
    }

    & jpackage @jpArgs
    if ($LASTEXITCODE -ne 0) { throw "jpackage failed (exit $LASTEXITCODE)" }

    Write-Host "==> [4/5] Generating SHA-256 checksums..." -ForegroundColor Cyan
    $checksumFile = Join-Path $OutputDir "SHA256SUMS.txt"
    $artifacts = Get-ChildItem $OutputDir -File | Where-Object { $_.Extension -in ".exe", ".msi" }
    if ($artifacts) {
        $lines = foreach ($a in $artifacts) {
            $h = (Get-FileHash $a.FullName -Algorithm SHA256).Hash
            "$h  $($a.Name)"
        }
        $lines | Set-Content -Path $checksumFile -Encoding utf8
    }

    Write-Host "==> [5/5] Done. Artifacts written to: $OutputDir" -ForegroundColor Green
}
finally {
    Pop-Location
}
