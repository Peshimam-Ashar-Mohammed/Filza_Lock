# FilzaLock — Production Readiness Report

**Branch:** `audit/security-remediation`  
**Date:** 2026-12-28  
**Build:** `target/dist/filzalock-1.0.0.jar` (unsigned)  
**Verdict:** **`BETA READY`** *(not yet `PRODUCTION READY` — see Section 6)*

---

## 1. Executive Summary
This engineering pass addressed the real-world Windows CI failure in `WindowsAclService.verifyLocked()`, hardened cryptography and vault durability, added persistent rate limiting across all auth and recovery endpoints, built an independent zero-JavaFX recovery CLI + runnable batch launcher, added automatic pre-migration SQLite backups, strengthened registry ownership safety, and hardened the GitHub Actions CI pipeline.

## 2. Critical Fix — Windows ACL Verification (`WindowsAclService`)
- **Root cause of `windows-latest` CI failure:** `verifyLocked()` relied on fragile SDDL substring matching (`contains("(D;") && contains(userSid)`) and resolved SIDs via `Advapi32Util.getAccountByName(System.getProperty("user.name"))` instead of the authoritative process token SID.
- **Fix:**
  - Replaced SID lookup with native Win32 `OpenProcessToken` + `GetTokenInformation(TokenUser)`.
  - Replaced SDDL substring check with binary `PACL` parsing via `GetNamedSecurityInfoW`, `GetSecurityDescriptorControl` (`SE_DACL_PROTECTED`), `GetAclInformation`, `GetAce`, and native `EqualSid`.
  - Validates exact denied access mask (`0x0001017F`) excluding `INHERIT_ONLY_ACE`, and verifies `OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE` on directories.
  - Added automatic Win32 extended-length prefix (`\\?\`) for paths `>= 248` chars.
  - Added structured `AclVerificationResult` diagnostics (no secrets) logged and surfaced on lock failure.

## 3. Changes Completed by Phase
- **Phase A (Baseline & Threat Model):** Added [THREAT_MODEL.md](../security/THREAT_MODEL.md), [SECURITY_ARCHITECTURE.md](../security/SECURITY_ARCHITECTURE.md), [PRODUCTION_READINESS_AUDIT.md](PRODUCTION_READINESS_AUDIT.md), [RECOVERY_GUIDE.md](../guides/RECOVERY_GUIDE.md).
- **Phase B (Windows ACL):** Hardened `FileProtectionProvider`, `WindowsAclService`, `LockService`, and `WindowsAclIntegrationTest` with native binary ACE validation.
- **Phase C (Crypto & Vaults):** Removed ephemeral `RECENT_NONCES` cache, enforced `MAX_CHUNKS_PER_FILE`, added `fsync` durability (`FileChannel.force(true)`), overwrite guard, staged header mutation, validated `.bak` sync (fixing stale-backup bug), `import.journal.tmp` rollback, orphan detection/cleanup, and backup health check.
- **Phase D (DB, Auth & Recovery):** Added SQLite v3 migration (`rate_limits`), `RateLimitRepository`, `RateLimitService` across all auth/recovery scopes, automatic pre-migration DB backups (`filzalock.db.pre-v<N>.bak`), `StandaloneRecoveryCli`, and `run-recovery.bat`.
- **Phase E (Explorer & Filesystem):** Added `FilzaLockManaged=1` ownership checks before deleting any HKCU registry key and `\\?\` long-path handling.
- **Phase F (UX & Trust):** Honest Standard Lock `WRITE_DAC` / same-user bypass disclosure, open-handle relock warnings, `View (PIN)` vs `Permanent Unlock` separation, 6-char min PIN/password, Master PIN/password exit authorization.
- **Phase G (CI/CD):** Hardened [.github/workflows/ci.yml](../../.github/workflows/ci.yml) with SHA-pinned actions, `permissions: contents: read`, Ubuntu unit tests, Windows full build + NTFS integration tests, standalone recovery CLI smoke test, and SHA-256 checksum generation.

## 4. Test Results Actually Executed (`mvn -B package`)
| Suite | Tests Run | Failures | Errors | Skipped |
|---|---:|---:|---:|---:|
| `SecurityAndRecoveryTest` | 6 | 0 | 0 | 0 |
| `EncryptedVaultTest` | 3 | 0 | 0 | 0 |
| `DatabaseAndServiceTest` | 1 | 0 | 0 | 0 |
| `AuditRemediationTest` | 4 | 0 | 0 | 0 |
| `WindowsAclIntegrationTest` (real Windows 11 NTFS) | 1 | 0 | 0 | 0 |
| **Total** | **15** | **0** | **0** | **0** |

## 5. Known Limitations & Items Not Executed Locally
- Standard Lock cannot block the same Windows user running `icacls`/`Set-Acl`, Administrators, SYSTEM, or offline disk access (inherent to NTFS without a privileged broker service / dedicated SID).
- Temporary unlock/relock cannot revoke file handles already opened by external viewer apps.
- Virtual drive mounting for Encrypted Vaults is not bundled (requires WinFsp/Dokany).
- Not executed on this single-account host: multi-account Administrator vs Standard User ACL tests, physical drive disconnect / FAT32 / exFAT live tests, disk-full (`ENOSPC`) fault injection, OV/EV Authenticode code signing (no certificate configured — builds are explicitly unsigned).

## 6. Why Verdict is `BETA READY` (Not Yet `PRODUCTION READY`)
1. The updated binary ACE verification must pass in the live `windows-latest` GitHub Actions runner after this push.
2. Code signing, multi-account Windows testing, and final `jpackage --type exe` installer/uninstaller end-to-end verification remain before a `PRODUCTION READY` release sign-off.
