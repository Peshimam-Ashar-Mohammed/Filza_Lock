# Building & Packaging FilzaLock

> For end-user installation steps see [docs/guides/INSTALLATION.md](docs/guides/INSTALLATION.md). For safe removal see [docs/guides/UNINSTALL.md](docs/guides/UNINSTALL.md).

## Prerequisites

- **OS:** Windows 10 or Windows 11 (64-bit, NTFS recommended for Standard Lock)
- **JDK:** Java 21 LTS (with `jpackage` included)
- **Build Tool:** Apache Maven 3.9+
- **Optional (for `.exe`/`.msi` installer):** WiX Toolset 3.11+ on `PATH` (required by `jpackage --type exe` / `--type msi`). Without WiX, `jpackage --type app-image` produces a complete self-contained portable Windows bundle (`FilzaLock.exe` + embedded runtime).

## Build & Run Automated Tests

```powershell
# Compile and run all unit tests + real Windows NTFS integration tests
mvn test

# Build JARs and stage runtime dependencies under target/dist/
mvn package
```

## Run From Source (Development)

```powershell
mvn javafx:run
```

Or run the packaged JAR directly:

```powershell
java -jar target\dist\filzalock-1.0.0.jar
```

## Package Windows Application (`jpackage`)

### Portable Self-Contained App Image (no WiX required)

```powershell
jpackage `
  --type app-image `
  --name FilzaLock `
  --app-version 1.0.0 `
  --vendor "FilzaLock" `
  --description "Lock. Protect. Control." `
  --input target\dist `
  --main-jar filzalock-1.0.0.jar `
  --main-class com.filza.lock.app.Launcher `
  --icon src\main\resources\icons\filzalock.ico `
  --dest packaging\output `
  --java-options "-Dprism.lcdtext=false"
```

This creates `packaging\output\FilzaLock\FilzaLock.exe` with an embedded Java 21 runtime — no separate Java installation required on the target machine.

### Windows Installer (`.exe` or `.msi`, requires WiX Toolset 3.x)

Install WiX Toolset 3.11+ (e.g., via `winget install WiXToolset.WiXToolset` or the WiX 3.14 release archive), then run:

```powershell
jpackage `
  --type exe `
  --name FilzaLock `
  --app-version 1.0.0 `
  --vendor "FilzaLock" `
  --description "Lock. Protect. Control." `
  --input target\dist `
  --main-jar filzalock-1.0.0.jar `
  --main-class com.filza.lock.app.Launcher `
  --icon src\main\resources\icons\filzalock.ico `
  --dest packaging\output `
  --win-dir-chooser `
  --win-menu `
  --win-shortcut `
  --win-per-user-install `
  --java-options "-Dprism.lcdtext=false"
```

Notice `--win-per-user-install`: FilzaLock does **not** require administrator privileges for installation, core usage, or per-user File Explorer context-menu registration (`HKCU\Software\Classes`).

## Production Build Script (GUI-Only + Service + Checksums)

```powershell
# Self-contained GUI-only app image + FilzaLockService publish
.\packaging\build-installer.ps1 -PackageType app-image

# Windows .exe installer (requires WiX Toolset 3.11+)
.\packaging\build-installer.ps1 -PackageType exe

# Generate CycloneDX SBOM
.\packaging\generate-sbom.ps1 -LibsDir target\dist\libs -OutputFile target\dist\sbom-cyclonedx.json

# Authenticode signing (requires env vars: FLZ_SIGN_CERT_PATH or FLZ_SIGN_THUMBPRINT)
.\packaging\sign-artifacts.ps1 -Files packaging\output\FilzaLock-1.1.0.exe
```

## Build & Run `FilzaLockService` (.NET 10)

```powershell
dotnet build service\FilzaLockService\FilzaLockService.csproj -c Release
.\service\FilzaLockService\bin\Release\net10.0-windows\FilzaLockService.exe --self-test
```

## Local Application Data

By default, FilzaLock stores its SQLite database, logs, default encrypted vaults, and backups under:

```text
%LOCALAPPDATA%\FilzaLock\
├── filzalock.db
├── logs\filzalock.log
├── vaults\
└── backups\
```

You can override this path for testing using `-Dfilzalock.data.dir=<path>`.
