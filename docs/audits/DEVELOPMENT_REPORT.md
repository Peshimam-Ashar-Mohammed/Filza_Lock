# FilzaLock v1.0.0 — Development Report

## Implemented Features

- **Design System & Application Shell** (`styles.css`, `Icons.java`, `Controls.java`, `MainShellView`):
  - Restrained Linux-inspired dark-purple palette (`#100D16`, `#171220`, `#15101E`, `#20182B`, `#A970E8`, `#C9A8F5`, `#382847`, `#F2EDF8`, `#A69BAD`).
  - Sidebar navigation: Dashboard, My Locks, Encrypted Vaults, Activity Logs, Settings, About FilzaLock, plus Lock Session.
  - Custom controls: show/hide password input, segmented password strength meter, animated toggle switches, status/mode pills, SVG vector icons.
- **Welcome & Onboarding** (`WelcomeView`, `OnboardingView`):
  - Terminal-inspired welcome screen with pixel/dot padlock illustration, Get Started, Existing Setup / Recovery, and About link.
  - 3-step setup wizard: Master Password → Cryptographically Random Recovery Key (`FLK-XXXX-...`, 120-bit entropy via `SecureRandom`, Copy / Save / Print, mandatory saved checkbox) → Complete Setup.
- **Authentication & Recovery** (`AuthService`, `PasswordHasher`, `RecoveryKeyService`, `BruteForceGuard`, `SessionManager`):
  - `PBKDF2WithHmacSHA256` (310,000 iterations default, 256-bit random salt, constant-time verification).
  - Persistent brute-force lockout backoff in SQLite.
  - Configurable inactivity auto-lock (Disabled, 1, 5, 10, 15, 30 min) clearing unlocked vault keys from memory.
  - Recovery key verification and rotation for Master Password, Standard Lock items, and Encrypted Vaults.
- **Standard Lock — Windows NTFS ACL Integration** (`WindowsAclService`, `WindowsFilesystemUtil`, `LockService`):
  - Captures exact original security descriptors (`OWNER | GROUP | DACL`) as SDDL via JNA `Advapi32`.
  - Refuses non-NTFS/ReFS filesystems, symlinks/junctions/reparse points, drive roots, and Windows system directories.
  - Persists `PENDING_LOCK` snapshot in SQLite before mutating permissions (crash recovery reconciles interrupted operations on startup).
  - Verifies locked state on lock and accessibility on unlock/removal; rolls back on verification failure.
- **Two Unlocking Methods**:
  - **In-app**: My Locks screen unlock/relock dialogs.
  - **Windows File Explorer**: Real per-user (`HKCU\Software\Classes`) context menu (*Lock with FilzaLock*, *Unlock with FilzaLock*, *Open FilzaLock*) launching `ExplorerAuthView` via `--action=lock|unlock --path="..."`. No admin elevation required.
- **Optional Encrypted Vault** (`CryptoUtils`, `ChunkedStreamCipher`, `VaultContainer`, `VaultService`):
  - Directory-based `.flvault` container with atomic header writes (`vault.flmeta` + `vault.flmeta.bak`).
  - Streaming 64 KiB chunked **AES-256-GCM** encryption with unique deterministic chunk nonces from a fresh per-file random base nonce, per-chunk AAD (`Magic|Version|FileId|ChunkIndex|IsFinal`), and SHA-256 verification.
  - Encrypted directory manifest hides filenames and structure.
  - Recovery key genuinely unwraps the 256-bit Master Vault Key (MVK) and re-wraps it under a new password.
  - Originals are never deleted automatically during import.
- **Dashboard, My Locks, Activity Logs, Settings, About, Uninstall Prep**:
  - Live SQLite metrics (no hardcoded demo counts).
  - Search/sort/filter across My Locks and Activity Logs, CSV export of non-sensitive logs.
  - Tabbed Settings (General, Security, Encryption, Integration, Uninstall & Safety) including Windows Startup (`HKCU\...\Run`), System Tray minimization, Emergency Recovery Guide export (no secrets), and authenticated Standard Lock ACL restoration before uninstalling.

## Tested Features (`mvn test` — 10/10 Passed)

| Test Suite | Tests | Result |
|---|---|---|
| `SecurityAndRecoveryTest` | 5 | Passed (PBKDF2 hashing, policy/strength, recovery key uniqueness & normalization, brute-force lockout, master auth lifecycle & log secret check) |
| `EncryptedVaultTest` | 3 | Passed (nonce uniqueness, empty/large multi-chunk AES-256-GCM, wrong key / file-ID swap / bit-flip / truncation / trailing byte detection, full nested Unicode vault workflow, backup, MVK recovery & rotation) |
| `DatabaseAndServiceTest` | 1 | Passed (SQLite migrations, crash recovery reconciliation, uninstall prep auth & ACL restoration, emergency guide secret check, log filtering & CSV export) |
| `WindowsAclIntegrationTest` | 1 | Passed on real Windows 11 NTFS (`日本語_тест_secret.txt` lock/deny/wrong-pw/unlock/relock/recovery/remove, empty folder lock/deny/restore, nested directory tree lock/deny/restore) |

## Known Limitations & Security Assumptions

- **Standard Lock is not encryption**: Windows Administrators, file owners using `icacls`/`takeown`, or offline disk access can bypass NTFS ACLs.
- **Temporary unlock & auto-lock**: Restoring NTFS ACLs leaves the item accessible until relocked; auto-lock cannot revoke handles already held by external processes.
- **Virtual drive mounting**: Not bundled for Encrypted Vaults (requires an external kernel driver such as WinFsp or Dokany).
- **No backdoors**: Losing both a vault password and its recovery key permanently prevents decryption.
- **Unsupported Standard Lock targets**: FAT32/exFAT volumes, UNC/network paths, symlinks/junctions/reparse points, drive roots, and Windows system directories.

## Test Launcher & Packaging Status

- **Quick test launcher:** `run-filzalock.bat` (launches `target\dist\filzalock-1.0.0.jar` with console logs visible for testing; builds automatically if missing).
- **Portable Windows app image (built):** `packaging\output\FilzaLock\FilzaLock.exe` (includes bundled Java 21 runtime).
- **Windows `.exe` installer:** Ready to build after testing using `jpackage --type exe` with WiX Toolset v3.14 (installed at `C:\Program Files (x86)\WiX Toolset v3.14`; exact command in [BUILD.md](../../BUILD.md)). The installer build was deferred when the test launcher was requested so you can verify the app first before publishing.
