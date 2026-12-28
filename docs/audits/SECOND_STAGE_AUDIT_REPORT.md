# FilzaLock — Second-Stage Code-Level Security Audit Report

- **Branch:** `audit/security-remediation` (not merged to `main`; no release published)
- **Baseline commit audited:** `b3b97cd`
- **Verdict:** **BETA READY** (do **not** treat as `PRODUCTION READY` until live `windows-latest` + `ubuntu-latest` CI runs pass on this commit, automated SBOM/CVE scanning runs in CI, dependency upgrades are applied, multi-account Windows testing is completed, and the installer is code-signed)

---

## 1. Confirmed Vulnerabilities & 2. Severity / Evidence

| ID | Severity | Component | Confirmed Issue & Reproducible Evidence | Status |
|---|---|---|---|---|
| S2-01 | **High** | `FilzaLockApp.requestAuthorizedExit()` & `AuthService` | Exit authentication called `AuthService.verifyMasterPassword()`, bypassing `RateLimitService` completely (unlimited exit-prompt brute force). `changeMasterPassword()` and `rotateMasterRecoveryKey()` called `hasher.verify()` directly without rate limiting, and `verifyMasterRecoveryKey()` bypassed `SCOPE_MASTER_RECOVERY`. | **Fixed** |
| S2-02 | **High** | `FilzaLockApp.requestAuthorizedExit()` / `shutdown()` | Allowed multiple concurrent exit authorization dialogs (e.g., repeated tray clicks), `shutdown()` was non-idempotent (`ctx.close()` invoked twice via exit + `stop()`), password field was not cleared on cancel/hidden/submit, and `RejectedExecutionException`/background `Throwable` could leave the button stuck on `"Verifying..."` without wiping `chars`. | **Fixed** |
| S2-03 | **Medium** | `AuthService.resetMasterPasswordWithRecoveryKey()` / `changeMasterPassword()` | Cleared `bruteForceGuard` in memory and unused `SCOPE_MASTER_LOGIN` without calling `repository.updateLockoutState(0, null)`, so a persisted SQLite login lockout survived restart even after valid recovery. | **Fixed** |
| S2-04 | **Medium** | `WindowsAclService.verifyLockedDetailed()` | Binary `PACL` inspection did not validate `aceSize >= 16` before reading ACE SID pointer at offset 8, did not check canonical DACL ordering (`ACCESS_ALLOWED_ACE` for target SID with overlapping data mask appearing before `ACCESS_DENIED_ACE`), and did not verify `SYSTEM` (`S-1-5-18`) held `0x001F01FF` full-control access. | **Fixed** |
| S2-05 | **Medium** | `ChunkedStreamCipher.decryptFile()` | `baseNonce` was not wiped in `finally`; truncated headers (`< 37` bytes) or truncation right before `finalFlag` leaked raw `EOFException` instead of `VaultCryptoException`; `decryptFile()` lacked an explicit `MAX_CHUNKS_PER_FILE` loop guard; export used `atomicMove(..., REPLACE_EXISTING)`, leaving a TOCTOU overwrite window against an existing target path. | **Fixed** |
| S2-06 | **Medium** | `VaultContainer` | `parseAndValidateHeader()` did not enforce `PasswordHasher.ALGORITHM.equals(header.kdfAlgorithm)` or an upper bound on `header.kdfIterations` (crafted metadata CPU/DoS risk); `saveManifest()` mutated live `UnlockedVault` header before atomic commit succeeded; `writeHeaderAtomically()` did not clean up `.tmp` files in `finally`; invalid Base64 in header fields threw raw `IllegalArgumentException` instead of `VaultCryptoException`. | **Fixed** |
| S2-07 | **Medium** | `LockService.lockNewItem()` | No immediate existence/reparse-point TOCTOU revalidation directly before `protectionProvider.applyRestrictiveAcl(...)` (after optional move and shortcut creation). | **Fixed** |
| S2-08 | **Info / Dep** | `pom.xml` dependencies | Advisory lookup flagged known issues in upstream versions: `logback-classic`/`logback-core` `1.5.12` (path traversal in `SiftingAppender`/`MDCDiscriminator`, **not used** in `src/main/resources/logback.xml`), `jackson-databind` `2.18.1` (polymorphic `@JsonTypeInfo`/PTV bypasses, **not used** in `src/`), and `sqlite-jdbc` `3.46.1.3` (monitor native SQLite engine updates). Automated OWASP/OSV scanning is not yet wired into CI. | **Open (Upgrade & CI scan recommended)** |

### Cryptographic Nonce Uniqueness Proof (Audited)
- `ChunkedStreamCipher.encryptFile()` generates a fresh 96-bit `baseNonce` per file via `SecureRandom` (`CryptoUtils.generateNonce()`).
- `CryptoUtils.deriveChunkNonce(baseNonce, chunkIndex)` XORs the monotonic 64-bit `chunkIndex` (`0 <= chunkIndex < 2^28`, enforced on both encrypt and decrypt) into bytes `[4..11]` of `baseNonce`.
  - **Intra-file:** Distinct indices XORed into the same base nonce are strictly bijective ⇒ **0 intra-file nonce collisions**.
  - **Cross-file:** Under one 256-bit MVK across `q` files, collision probability is approximately `q^2 / 2^97` (well below NIST SP 800-38D's `2^32` invocation guidance for random 96-bit nonces).
- No ephemeral in-memory nonce cache is relied upon.

---

## 3. Exact Source Files Modified

- `src/main/java/com/filza/lock/service/AuthService.java`
  - Added `verifyMasterPasswordRateLimited(char[] password, String auditContext)` with `SCOPE_MASTER_VERIFY` and `SensitiveData.wipe(password)` in `finally`.
  - Routed `verifyMasterPassword()`, `changeMasterPassword()`, and `rotateMasterRecoveryKey()` through `verifyMasterPasswordRateLimited(...)`.
  - Rate-limited `verifyMasterRecoveryKey()` with `SCOPE_MASTER_RECOVERY`.
  - Persisted lockout reset via `repository.updateLockoutState(0, null)` in `changeMasterPassword()` and `resetMasterPasswordWithRecoveryKey()`.
- `src/main/java/com/filza/lock/app/FilzaLockApp.java`
  - Added `activeExitStage` guard (single modal dialog; brings existing dialog to front) and `AtomicBoolean shuttingDown` (idempotent `shutdown()`).
  - Updated `requestAuthorizedExit()` to use `verifyMasterPasswordRateLimited(chars, "App Exit")`, wipe `pw` on cancel/hide/submit, handle `RejectedExecutionException` and `Throwable` (wiping `chars` on error), and state normal-shutdown scope in the dialog text.
- `src/main/java/com/filza/lock/windows/WindowsAclService.java`
  - Added `aceSize < 16` bounds check before reading ACE SID pointer.
  - Added `sawAllowForTargetBeforeDeny` check for canonical DACL ordering.
  - Added `sawSystemFullControl` check for `S-1-5-18` (`0x001F01FF`).
  - Included `allowBeforeDeny` and `systemFull` in verification diagnostics.
- `src/main/java/com/filza/lock/crypto/ChunkedStreamCipher.java`
  - Wrapped header reads in `try/catch (EOFException)` → `VaultCryptoException`.
  - Wrapped decrypt loop in `try/finally` wiping `baseNonce`.
  - Added `chunkIndex >= CryptoUtils.MAX_CHUNKS_PER_FILE` guard and `finalFlag` `EOFException` handling.
  - Added `atomicMoveNoReplace(tempFile, targetFile)` for exports (no `REPLACE_EXISTING`).
- `src/main/java/com/filza/lock/crypto/VaultContainer.java`
  - Enforced `PasswordHasher.ALGORITHM.equals(header.kdfAlgorithm)` and `10_000 <= header.kdfIterations <= 5_000_000`.
  - Added strict Base64 decoding (`decodeBase64Strict`) throwing `VaultCryptoException`.
  - Staged `saveManifest()` via `copyHeader()` so live header mutates only after durable atomic commit succeeds.
  - Cleaned up `.tmp` files in `try/finally` inside `writeHeaderAtomically()`.
- `src/main/java/com/filza/lock/service/LockService.java`
  - Added immediate `Files.exists(..., NOFOLLOW_LINKS)` and `!isReparsePointOrSymlink(...)` TOCTOU revalidation before `applyRestrictiveAcl(...)`.

---

## 4. Tests Added

- `src/test/java/com/filza/lock/AuditRemediationTest.java`
  - `verifyMasterPasswordRateLimitedWipesBuffersAndProtectsPasswordChangeAndRotation`: verifies caller `char[]` wiping on success & failure, lockout across exit/password-change/recovery-rotation, persistence across restart, and clearing of persisted `master_auth` login lockout upon recovery.
  - `chunkedStreamCipherAdversarialTruncationAndHeaderTampering`: verifies `VaultCryptoException` (not raw `EOFException`) on truncated header, truncation before `finalFlag`, mid-chunk truncation, flipped GCM tag bit, trailing appended byte, wrong key, invalid `kdfAlgorithm`, and excessive `kdfIterations`.
  - `recoveryFailureNeverDeletesRecoveryRecordOrMarksUnlocked`: verifies failed restoration leaves the SQLite record, `LOCKED` status, and `originalSddl` snapshot untouched.
- `src/test/java/com/filza/lock/WindowsAclIntegrationTest.java`
  - Asserts `allowBeforeDeny=false` and `systemFull=true` on the real locked NTFS folder's binary `PACL` verification result alongside protected DACL, `OI|CI` inheritance, and exact `DENY_DATA_MASK_INT`.

---

## 5. Actual Test & Verification Results

Executed on Windows 11 amd64 (NTFS `C:`), JDK 21.0.11, Maven 3.9.11:

- **Command:** `mvn -B verify` → **`BUILD SUCCESS`** (14.756 s)
- **Totals:** `Tests run: 18, Failures: 0, Errors: 0, Skipped: 0`
  - `AuditRemediationTest`: `7 run, 0 failures, 0 errors, 0 skipped` (3.124 s)
  - `DatabaseAndServiceTest`: `1 run, 0 failures, 0 errors, 0 skipped` (0.318 s)
  - `EncryptedVaultTest`: `3 run, 0 failures, 0 errors, 0 skipped` (0.747 s)
  - `SecurityAndRecoveryTest`: `6 run, 0 failures, 0 errors, 0 skipped` (0.565 s)
  - `WindowsAclIntegrationTest`: `1 run, 0 failures, 0 errors, 0 skipped` (2.143 s — real NTFS ACL, Unicode, empty dir, nested dir, `.lnk` double-click launcher, binary `PACL` checks)
- **Standalone Recovery CLI smoke test:** `.\run-recovery.bat --help` → exit code `0` (zero JavaFX dependency).
- **Unsigned distribution JAR SHA-256 (`target\dist\filzalock-1.0.0.jar`):** `FBA925F152F595680631D2A37566AF8828030B3CE47ED5011AEA029AE6669061`
- **Not executed locally (disclosed honestly):**
  - Live GitHub Actions `ubuntu-latest` and `windows-latest` CI runs on this commit (not yet pushed when report was generated).
  - Automated OWASP Dependency-Check / OSV / Trivy scan (plugin not configured in `pom.xml`; only manual `search_web` advisory checks were run).
  - Multi-account Windows tests (Standard User vs Administrator), disk-full (`ENOSPC`) simulation, FAT32/exFAT/network-share live tests, and Authenticode code signing.

---

## 6. Unresolved Risks

1. **Standard Lock security boundary (architectural):** Non-elevated ACL restoration retains `WRITE_DAC`, and NTFS file owners implicitly hold `WRITE_DAC`. The same Windows user (via `icacls`/`Set-Acl`/Explorer Security tab), Administrators, `SYSTEM`, or offline disk access can bypass Standard Lock. Use **Encrypted Vault** for confidentiality.
2. **Exit PIN prompt scope (architectural):** Protects only normal application shutdown; cannot prevent Task Manager, `Stop-Process`, or administrators from terminating the process.
3. **Temporary unlock / open handles (architectural):** Relocking an item does not revoke already-open file handles held by external viewer applications.
4. **Java memory wiping (language limit):** `Arrays.fill` is best-effort due to GC copying and immutable `String` values inside JavaFX `PasswordField.getText()`.
5. **Vault metadata rollback (architectural):** An attacker with write access to the vault directory could swap `vault.flmeta` with an older valid snapshot from the same vault without an external monotonic counter.
6. **Hard-link detection:** `WindowsFilesystemUtil` does not yet reject files with multiple NTFS hard links (`nNumberOfLinks > 1`).
7. **Dependency currency & CI scanning:** `logback` (`1.5.12`), `jackson-databind` (`2.18.1`), and `sqlite-jdbc` (`3.46.1.3`) should be upgraded to latest patched releases and scanned automatically via CI.
8. **Packaging & signing:** `packaging/output/FilzaLock/FilzaLock.exe` is stale relative to these changes, the WiX `.exe` installer has not been rebuilt, and builds remain **unsigned**.
