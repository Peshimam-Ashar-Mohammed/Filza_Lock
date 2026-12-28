# FilzaLock — Engineering Audit & Remediation Report

**Branch:** `audit/security-remediation`  
**Base Commit:** `aa49f7b` (`main`)  
**Scope:** Full security, cryptography, transaction-safety, Windows integration, standalone recovery, and CI/CD audit.

---

## 1. Issues Discovered & Remediated

| Priority | Issue Found | Root Cause / Impact | Fix Implemented |
|---|---|---|---|
| **P0** | Overstated Standard Lock security boundary | `WindowsAclService` retains `READ_CONTROL \| WRITE_DAC \| FILE_READ_ATTRIBUTES` (`0x00060080`), AND on Windows NTFS the **file owner implicitly holds `WRITE_DAC`**. The same Windows user can bypass Standard Lock with `icacls`/`Set-Acl`/Explorer Security tab without the FilzaLock PIN. | Updated `WindowsAclService.LIMITATION_NOTICE` and `SECURITY.md` to state honestly that Standard Lock is a *convenience access-control layer*, not a hard same-user security boundary. Documented that true enforcement requires a privileged broker/dedicated SID or Encrypted Vault (AES-256-GCM). |
| **P0** | No independent recovery utility | Restoring ACLs/paths required launching the full JavaFX application. | Built `com.filza.lock.recovery.StandaloneRecoveryCli` (zero JavaFX dependency): `--list`, `--dry-run`, `--restore-all`, `--restore-id <id>`, `--db <path>`, `--report <path>`. Restores ACLs, clears `Hidden+System`, removes `.lnk`, renames `.flzdata` back, verifies accessibility, never deletes user data, emits non-sensitive reports. |
| **P0** | Missing persistent rate limiting on recovery, item, vault & Explorer auth | `BruteForceGuard` only covered `AuthService.login()`. Master recovery, item unlock/recovery, vault unlock/recovery, and Explorer launches had no persistent throttling. | Added SQLite migration **v3** (`rate_limits` table), `RateLimitRepository`, and `RateLimitService` with persistent exponential backoff across `master:login`, `master:recovery`, `item:<id>`, `item-recovery:<id>`, `vault:<id>`, and `vault-recovery:<id>`. Shared across GUI and Explorer invocations. |
| **P1** | Misleading in-memory `RECENT_NONCES` tracker | `CryptoUtils.RECENT_NONCES` cleared itself at 100,000 entries and did not persist across restarts, creating a false uniqueness guarantee. | Removed ephemeral nonce cache; documented exact NIST SP 800-38D 96-bit random nonce guidance (`<= 2^32` invocations per key) and enforced `MAX_CHUNKS_PER_FILE = 1L << 28` in `deriveChunkNonce()`. |
| **P1** | Missing `fsync` durability and overwrite guard on streaming cipher | `ChunkedStreamCipher` moved temp files without `FileChannel.force(true)` and relied on caller to prevent overwriting existing files on decrypt. | Added `syncFileDurably()` (`FileChannel.force(true)`) before atomic rename on both encrypt and decrypt, plus an explicit overwrite guard inside `decryptFile()`. |
| **P1** | Stale backup metadata bug (**caught during testing!**) | `VaultContainer.writeHeaderAtomically()` copied the *old* `vault.flmeta` into `vault.flmeta.bak` before moving the new header in, leaving `.bak` 1 full transaction behind (so post-import corruption reverted to 0 entries and flagged real blobs as orphaned!). | Fixed `writeHeaderAtomically()` to validate & `fsync` the staged header, atomically replace `vault.flmeta`, then validate/copy/`fsync`/atomically replace `vault.flmeta.bak` with the newly committed header. Added `readHeaderWithFallback()` and staged header mutation for crash-safe password/recovery rotation. |
| **P1** | No transaction journal, rollback, orphan detection, or backup health check for vaults | Failed/cancelled multi-file imports could leave uncommitted `.flblob` files behind; no orphan/temp scanner or backup validator existed. | Added `import.journal.tmp` transaction journal, rollback of uncommitted `.flblob` files on error/cancel, atomic manifest commit (in-memory list mutated only after commit succeeds), `detectOrphanedBlobs()`, `cleanupOrphanedBlobs(dryRun)`, and `checkBackupHealth()` in `VaultService`. |
| **P1** | Overconfident relock wording on temporary unlock | Relocking reapplied NTFS ACLs without explicitly warning that external viewer processes holding open handles retain access until closed. | Updated `LockService.relockItem()` audit and UI result messages to warn that any viewer app with an already-open handle may retain access until closed. |
| **P1** | Unchecked registry key deletion in Explorer integration | `WindowsExplorerIntegrationService.deleteKeyRecursively()` deleted `FilzaLock.*` keys without verifying FilzaLock ownership. | Added `"FilzaLockManaged"="1"` marker on registration and ownership check before deleting any HKCU registry key. |
| **P1** | No CI/CD pipeline | Repository lacked automated Linux & Windows build/test verification. | Added `.github/workflows/ci.yml` with `ubuntu-latest` (unit tests) and `windows-latest` (full build + ALL tests including real Windows NTFS ACL integration tests + artifact upload). Fails on any failure; zero silent skipping. |

---

## 2. Database Migrations & Backwards Compatibility

- **v1 → v2:** Added nullable `original_path`, `launcher_path` columns + index on `protected_items`. All v1 records continue working unchanged.
- **v2 → v3:** Added `rate_limits (scope PRIMARY KEY, failed_attempts, locked_until, updated_at)`. Existing databases auto-migrate safely inside a transaction on startup.
- **Vault container format (`FLVAULT` v1 / `FLB1` v1):** 100% preserved and backwards compatible with existing vaults.

---

## 3. Tests Executed vs Not Executed

### Actually Executed on This Windows 11 NTFS Host (`mvn -B package`)
- `SecurityAndRecoveryTest` — **6 tests**: password hashing, 6-char min PIN/password policy, recovery key uniqueness/normalization, brute-force guard, master auth lifecycle (no secrets logged), `CliArgs` double-space path parsing.
- `EncryptedVaultTest` — **3 tests**: nonce uniqueness/distinctness, empty/large multi-chunk AES-256-GCM + wrong key / file-ID swap / bit-flip / truncation / trailing bytes, full Unicode nested vault workflow + backup + MVK recovery & rotation.
- `DatabaseAndServiceTest` — **1 test**: SQLite migrations v1–v3, crash recovery, uninstall prep, emergency guide secret check, log filtering & CSV export.
- `AuditRemediationTest` — **4 tests**: persistent rate limiting across master recovery, item unlock, and vault unlock; chunk reordering + overwrite protection; corrupted `vault.flmeta` recovering latest committed header from `vault.flmeta.bak` + orphan detection/cleanup + backup health check + cancelled import rollback; `StandaloneRecoveryCli` dry-run and real restore with non-sensitive report.
- `WindowsAclIntegrationTest` — **1 test (real Windows 11 NTFS)**: Unicode file lock/deny/wrong-pw/unlock/relock/recovery/remove, empty folder, nested directory tree, and full Double-Click PIN Launcher (`.lnk` + `.flzdata` + `AccessDeniedException` + restore).

### Not Executed in This Environment (Cannot Be Tested Without Extra Accounts / Hardware)
- **Multi-account / Administrator vs Standard User ACL testing** (only a single local Windows account session is available here).
- **Physical drive disconnection / FAT32 / exFAT live volume testing** (only local NTFS `C:` is mounted for automated testing).
- **Disk-full (`ENOSPC`) fault injection** (avoided filling system drive).
- **Privileged Windows broker service / dedicated SID architecture** (documented as intentionally out of scope due to elevation/installer complexity; Encrypted Vault provides the real confidentiality boundary).
- **GitHub Actions workflow execution** (workflow file committed; runs automatically on GitHub push/PR).

---

## 4. Remaining Limitations & Release Readiness

- **Standard Lock** remains a convenience access-control layer on NTFS — never claim it protects against the same Windows user, Administrators, or offline disk access.
- **Temporary unlock** cannot revoke open file handles already held by external apps.
- **Virtual drive mounting** for Encrypted Vaults requires a third-party kernel driver (WinFsp/Dokany) and is not bundled.
- **Windows `.exe` installer** (`jpackage --type exe` with WiX 3.14) can be built whenever ready for final release publishing.
- **Verdict:** Ready for **beta / pre-release testing** after running the GitHub Actions CI matrix on `audit/security-remediation`.
