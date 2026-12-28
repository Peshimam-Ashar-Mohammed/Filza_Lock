# FilzaLock

**Lock. Protect. Control.**

FilzaLock is a Windows 10/11 (x64) privacy and file-protection application built with **Java 21**, **JavaFX 21**, **SQLite**, **JNA**, and an optional **C# / .NET 10 Windows Protection Service**. It prioritizes honest security engineering: real cryptography and OS primitives where available, explicit transparency where OS limitations apply, and zero hidden backdoors.

> **Current status:** `v1.1.0` — **BETA READY** (31/31 automated unit/integration/adversarial tests passing on Windows 11). Elevated SCM service lifecycle, WiX installer testing, Windows 10 VM testing, and Authenticode code signing remain tracked in [docs/release/RELEASE_CHECKLIST.md](docs/release/RELEASE_CHECKLIST.md).

---

## Protection Modes

| Mode | Mechanism | Best For | Honest Limits |
|---|---|---|---|
| **Standard Lock** *(default)* | Windows NTFS DACLs (`Advapi32` / binary PACL verification) + hard-link & `FileIdentity` TOCTOU defense | Fast in-place access control without moving or encrypting files | **NOT encryption.** NTFS owners implicitly retain `WRITE_DAC` (same-user bypass possible via `icacls`/`Set-Acl`); Admins, `SYSTEM`, and offline disk extraction bypass NTFS ACLs. |
| **Encrypted Vault** *(optional)* | Streaming 64 KiB chunked **AES-256-GCM** (`.flvault` / `.flblob`) with per-chunk nonces, AAD binding, and `PBKDF2WithHmacSHA256` (310,000 iterations) | True confidentiality & integrity offline and outside FilzaLock | Losing **both** password and recovery key permanently prevents decryption. Full metadata rollback resistance requires an external TPM/hardware counter. |

---

## Key Features (v1.1.0)

- **Persistent Windows Protection Service (`FilzaLockService`)**: Optional zero-NuGet C#/.NET 10 Win32 SCM service with ACL-protected Named Pipe IPC (`\\.\pipe\FilzaLock.ProtectionService.v1`), caller SID verification before payload allocation, concurrency cap (`SemaphoreSlim(16)`), 2s per-request timeout, DPAPI-keyed **HMAC-SHA256** state store, and zero-secret audit log. Closing or killing the GUI never unlocks files.
- **Native Win32 COM Double-Click Shortcuts**: `.lnk` PIN launchers are created natively in-process via `IShellLinkW` + `IPersistFile` (zero PowerShell, zero `cmd.exe`, zero `wscript.exe`, zero console flash; full UTF-16 Unicode & 8.3 short-path canonicalization).
- **Clean Cascading Explorer Context Menu**: Single neutral HKCU parent menu (`Privacy`, `Secure Access`, `Protected Items`, or safe custom label) with *Open securely*, *Protect*, *Restore access*, and *Manage protection*. Anti-impersonation filtering, `FilzaLockManaged=1` ownership markers, and GUI-only launcher enforcement.
- **Single-Instance & Enhanced System Tray**: OS `FileLock` + 256-bit token-authenticated loopback activation socket prevents duplicates and forwards Explorer actions cleanly. Tray displays live service status, protected/locked counts, and `Relock Viewing Items`.
- **Discreet Presentation**: Optional user-defined dashboard aliases (e.g., `"Personal Archive"`) and reversible Hidden attribute without hiding FilzaLock's installation, service registration, or startup entry.
- **Dashboard Protection Status**: Dedicated status panel showing Protection Service, GUI, Startup, Protected/Locked counts, Vaults, Last Backup, Recovery Readiness, and Explorer Menu — **never displays green if the service is unavailable or DB integrity fails**.
- **PIN-Protected Exit & Persistent Rate Limiting**: Normal shutdown (close button, tray exit, `Ctrl+Q`) verifies the master PIN/password against SQLite-backed rate limits that survive restarts.
- **Safe Recovery & Database Durability**: SQLite WAL mode with `PRAGMA wal_checkpoint(PASSIVE)` and `PRAGMA quick_check`-verified pre-migration backups (schema **v4**), plus zero-JavaFX `StandaloneRecoveryCli`.

---

## Repository Layout

```text
FilzaLock/
├── README.md                        Project overview (this file)
├── SECURITY.md                      Security model, cryptography & known limitations
├── BUILD.md                         Build, test, packaging & service build instructions
├── CHANGELOG.md                     Release history
├── pom.xml                          Maven configuration (Java 21, JavaFX 21, JNA, SQLite)
├── run-filzalock.bat                Development launcher (console visible — dev only)
├── run-recovery.bat                 Standalone Recovery CLI wrapper (zero JavaFX)
├── .github/workflows/ci.yml         SHA-pinned CI (Ubuntu, Windows, Service, OSV-Scanner)
├── src/                             Java 21 application & JUnit 5 test suites
│   └── main/java/com/filza/lock/
│       ├── app/                     Launcher, FilzaLockApp, AppContext, SingleInstanceManager
│       ├── crypto/                  CryptoUtils, ChunkedStreamCipher, VaultContainer
│       ├── integration/             Cascading Explorer HKCU context-menu integration
│       ├── ipc/                     Named-pipe IPC client, protocol & status models
│       ├── model/                   Domain records & enums
│       ├── recovery/                RecoveryKeyService & StandaloneRecoveryCli
│       ├── security/                PasswordHasher, RateLimitService, SessionManager
│       ├── service/                 Auth, Lock, Vault, Settings, SystemTray, UninstallPrep
│       ├── storage/                 SQLite DatabaseManager (v1–v4) & repositories
│       ├── util/                    AppPaths, FormatUtils
│       ├── view/                    Dark-purple JavaFX views, controls & icons
│       └── windows/                 NTFS ACLs, FileIdentity/hard-link checks, COM shortcuts
├── service/FilzaLockService/        Optional C# / .NET 10 Win32 SCM Protection Service
├── packaging/                       jpackage installer, service install/uninstall, signing & SBOM
└── docs/                            Structured documentation & historical audit archive
    ├── README.md                    Full documentation index
    ├── security/                    Architecture diagram & threat model
    ├── guides/                      Installation, uninstall & disaster recovery guides
    ├── release/                     Release checklist & Windows 10/11 validation plan
    └── audits/                      Historical v1.0.0 audit & remediation reports
```

---

## Quick Start

```powershell
# Build & run all Java tests (including NTFS ACL, hard-link, COM shortcut & IPC tests)
mvn -B package

# Build & self-test the optional Windows Protection Service
dotnet build service\FilzaLockService\FilzaLockService.csproj -c Release
.\service\FilzaLockService\bin\Release\net10.0-windows\FilzaLockService.exe --self-test

# Create GUI-only Windows app image (no WiX required)
.\packaging\build-installer.ps1 -PackageType app-image
```

See [BUILD.md](BUILD.md) for complete build/packaging commands and [docs/README.md](docs/README.md) for all guides.

---

## Documentation

- **Security:** [SECURITY.md](SECURITY.md) · [Threat Model](docs/security/THREAT_MODEL.md) · [Architecture](docs/security/SECURITY_ARCHITECTURE.md)
- **User Guides:** [Installation](docs/guides/INSTALLATION.md) · [Uninstall](docs/guides/UNINSTALL.md) · [Recovery Guide](docs/guides/RECOVERY_GUIDE.md) · [Disaster Recovery](docs/guides/DISASTER_RECOVERY.md)
- **Release & Testing:** [Release Checklist](docs/release/RELEASE_CHECKLIST.md) · [Windows Validation Plan](docs/release/WINDOWS_VALIDATION_PLAN.md) · [Changelog](CHANGELOG.md)
- **Components:** [Protection Service README](service/FilzaLockService/README.md) · [Packaging README](packaging/README.md)
- **Historical Audits:** [docs/audits/](docs/audits/)
