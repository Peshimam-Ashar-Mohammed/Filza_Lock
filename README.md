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

- **First-Time Onboarding Wizard**: Create master password with strength meter, generate cryptographically random recovery key (`SecureRandom`), copy/save/print key, mandatory backup confirmation.
- **Dashboard**: Real-time statistics from SQLite (total protected, locked, unlocked, encrypted vaults), security status banner, quick actions, and recent audit activity.
- **My Locks**: Search, filter, sort, lock/unlock, change password, reset password via item recovery key, view ACL/SDDL details, safe protection removal (restores ACLs before removing record), non-destructive list removal.
- **Encrypted Vaults**: Create, unlock, lock (clears MVK from memory), import files/folders with progress reporting and post-encryption verification, export/decrypt, verify integrity, backup, change password, recover via recovery key, rotate recovery key.
- **Windows File Explorer Integration**: Per-user (`HKCU\Software\Classes`) context menu entries — no administrator rights required:
  - *Lock with FilzaLock*
  - *Unlock with FilzaLock*
  - *Open FilzaLock*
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

See [BUILD.md](BUILD.md) for prerequisites, running from source, executing tests, and creating the Windows package with `jpackage`.

See [SECURITY.md](SECURITY.md) for the full threat model, cryptographic specification, Windows ACL design, and known limitations.
