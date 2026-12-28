# Changelog

## v1.1.0 — Production Transformation (Dedicated Feature Branch)
### Added
- **Persistent Windows Protection Service (`service/FilzaLockService/`)**: zero-NuGet C#/.NET 10 Win32 SCM service with dedicated Named Pipe IPC (`\\.\pipe\FilzaLock.ProtectionService.v1`), explicit `PipeSecurity` ACLs, caller SID impersonation verification, 64 KiB framed allowlisted JSON protocol, SHA-256 integrity-checked state store with `.bak` fallback, and non-sensitive event audit log.
- **Java IPC Client (`com.filza.lock.ipc.*`)**: connects with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, syncs non-sensitive item transition states, degrades honestly to Standalone Mode when unavailable.
- **Single-Instance Manager (`SingleInstanceManager`)**: OS `FileLock` + loopback activation socket authenticated with a fresh 256-bit per-session token; forwards Explorer actions to the running instance.
- **Cascading Explorer Context Menu (v2)**: single clean parent menu (`Privacy`, `Secure Access`, `Protected Items`, or safe custom label) with anti-impersonation filtering, `FilzaLockManaged=1` ownership markers, legacy v1 cleanup, and strict console-free command enforcement.
- **Discreet Presentation & DB Migration v4**: additive `display_alias`, `discreet_icon_path`, and `discreet_hidden_attr` columns; user-controlled dashboard aliases; optional reversible Hidden attribute; `SettingsView` toggles.
- **Hard-Link & File Identity TOCTOU Hardening (`WindowsFileIdentityUtil`)**: Win32 `GetFileInformationByHandle` detects `nNumberOfLinks > 1` (rejected for Standard Lock) and verifies volume serial + 64-bit file index before ACL mutation.
- **Vault Monotonic Metadata Counter**: `manifestVersion` added to `VaultHeader` (backward compatible with v1 vaults) with rollback warning when primary lags backup.
- **Database Integrity & Verified Pre-Migration Backups**: `PRAGMA wal_checkpoint(PASSIVE)` + `PRAGMA quick_check` verification before saving `filzalock.db.pre-v<N>.bak`, plus `DatabaseManager.verifyIntegrity()`.
- **UI/UX Upgrades**: Dashboard **Protection Status** card (never green when service unavailable), Onboarding informed startup consent + PIN-protected exit defaults, `Ctrl+Q` authorized exit shortcut, upgraded `SystemTrayService` with live service status & `Relock Viewing Items`, updated `AboutView` with accurate dependency versions.
- **Packaging, Signing, SBOM & CI Scripts**: `packaging/build-installer.ps1`, `service-install.ps1`, `service-uninstall.ps1`, `sign-artifacts.ps1`, `generate-sbom.ps1`, and updated `.github/workflows/ci.yml` with pinned SHAs, service build/self-test, SBOM generation, and secret pattern check.
- **Regression Suite**: `ProductionTransformationTest` covering single-instance IPC, label/launcher policies, live named-pipe service E2E + crash restart persistence, real NTFS hard links, TOCTOU swaps, DB migration v3→v4, vault rollback warning, and corruption detection.
- **Documentation**: organized repository docs under `docs/` (`security/`, `guides/`, `release/`, `audits/`), added `docs/README.md`, `service/FilzaLockService/README.md`, and `packaging/README.md`, and updated `README.md`, `SECURITY.md`, `BUILD.md`, and `RELEASE_CHECKLIST.md`.

### Changed
- `AppContext.APP_VERSION` bumped from `1.0.0` to `1.1.0`.
- `WindowsExplorerIntegrationService` now registers cascading v2 menus instead of 4 flat top-level entries.

## v1.0.0 — Security Remediation
- Persistent SQLite rate limiting, standalone recovery CLI, binary PACL verification, hardened chunked AES-256-GCM cipher, dependency upgrades, OSV-Scanner CI.
