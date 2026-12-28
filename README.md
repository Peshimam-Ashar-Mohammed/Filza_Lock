# FilzaLock

**Lock. Protect. Control.**

FilzaLock is a Windows 10/11 (64-bit) privacy and file-protection desktop application built with **Java 21**, **JavaFX 21**, **Maven**, **JNA**, and **SQLite**. It features a restrained, Linux-inspired dark-purple interface designed to feel like a serious desktop security utility.

## Protection Modes

FilzaLock offers **two distinct protection modes**:

1. **Standard Lock (Default)** — Password-based access control using native Windows NTFS Access Control Lists (ACLs) via JNA (`Advapi32`).
   - Preserves original file and folder locations.
   - Does **not** encrypt, move, or overwrite files.
   - Captures exact original security descriptors (SDDL, Owner SID, inheritance state) before restricting access and restores them accurately on unlock.
   - *Honest limitation:* NTFS ACL protection is not encryption. Windows Administrators, file owners using `icacls`/`takeown`, or offline disk access can bypass Standard Lock.

2. **Encrypted Vault (Optional)** — Strong file confidentiality using streaming chunked **AES-256-GCM** encryption.
   - Random 256-bit Master Vault Key (MVK) wrapped independently by password and recovery key via `PBKDF2WithHmacSHA256` (310,000 iterations).
   - Unique 96-bit GCM nonce per chunk derived from a fresh random per-file base nonce.
   - Authenticated metadata (encrypted vault directory manifest) and per-chunk Associated Authenticated Data (AAD) preventing reordering, swapping, truncation, or trailing-byte tampering.
   - Recovery keys genuinely unwrap and re-wrap the Master Vault Key without re-encrypting vault blobs.
   - Original files are never deleted automatically on import.

## Features

- **Optional Persistent Windows Protection Service (`FilzaLockService`)**: Zero-dependency C#/.NET 10 Win32 SCM service with ACL-protected Named Pipe IPC, caller SID verification, strictly allowlisted operations, SHA-256 integrity-checked state store, and non-sensitive audit log. Closing or killing the GUI never unlocks protected files.
- **Single-Instance & Enhanced System Tray**: OS `FileLock` + token-authenticated activation socket prevents duplicate GUI instances. Tray displays live service status, protected/locked item counts, and quick relock actions.
- **First-Time Onboarding Wizard**: Create master password with strength meter, generate cryptographically random recovery key (`SecureRandom`), copy/save/print key, mandatory backup confirmation, and informed startup consent.
- **Dashboard & Protection Status**: Real-time statistics and dedicated Protection Status panel (never green if the protection service is unavailable or DB integrity fails).
- **My Locks & Discreet Presentation**: Search, filter, sort, lock/unlock, change password, reset via recovery key, edit neutral dashboard aliases (e.g., `"Personal Archive"`), view ACL/SDDL details, safe protection removal, and non-destructive list removal.
- **Encrypted Vaults**: Create, unlock, lock (clears MVK from memory), import/export with progress reporting and post-encryption verification, verify integrity, backup, change password, recover via recovery key, rotate recovery key, and monotonic `manifestVersion` rollback warning.
- **Windows File Explorer Integration (Cascading v2)**: Per-user (`HKCU\Software\Classes`) single neutral cascading menu (`Privacy`, `Secure Access`, `Protected Items`) — no admin required, GUI-only launcher enforced (never invokes `.bat`, `cmd.exe`, or `powershell.exe`):
  - *Open securely*
  - *Protect*
  - *Restore access*
  - *Manage protection*
- **Activity Logs**: Timestamped non-sensitive audit trail with event filtering, search, and CSV export. Never logs passwords, recovery keys, encryption keys, or file contents.
- **Auto-Lock & System Tray**: Configurable inactivity timeout (Disabled, 1, 5, 10, 15, 30 min), minimize-to-tray, desktop notifications, and launch-with-Windows toggle (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`).
- **Safe Uninstall Preparation**: Inspects all managed items and vaults, requires master password authentication, restores and verifies Standard Lock NTFS ACLs, cleans Explorer registry entries, and exports an Emergency Recovery Guide (containing no secrets).

## Project Structure

```text
src/main/java/com/filza/lock/
├── app          Launcher, FilzaLockApp, AppContext, CliArgs
├── crypto       CryptoUtils, ChunkedStreamCipher, VaultContainer, VaultCryptoException
├── integration  ExplorerIntegrationService, WindowsExplorerIntegrationService
├── model        Domain records and enums
├── recovery     RecoveryKeyService, EmergencyRecoveryReport
├── security     PasswordHasher, PasswordPolicy, BruteForceGuard, SessionManager, SensitiveData
├── service      AuthService, LockService, VaultService, ActivityLogService, SettingsService,
│                UninstallPrepService, SystemTrayService
├── storage      DatabaseManager, repositories (SQLite WAL + migrations)
├── util         AppPaths, FormatUtils
├── view         JavaFX views, custom controls, SVG icons
└── windows      FileProtectionProvider, WindowsAclService, WindowsFilesystemUtil
```

## Quick Start

See [BUILD.md](BUILD.md) for prerequisites, building `FilzaLockService`, running tests, and creating GUI-only Windows packages with `jpackage` / `packaging\build-installer.ps1`.

See [INSTALLATION.md](INSTALLATION.md), [UNINSTALL.md](UNINSTALL.md), [DISASTER_RECOVERY.md](DISASTER_RECOVERY.md), and [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md) for operational guides.

See [SECURITY.md](SECURITY.md) and [THREAT_MODEL.md](THREAT_MODEL.md) for the full threat model, cryptographic specification, Windows service architecture, and known limitations.
