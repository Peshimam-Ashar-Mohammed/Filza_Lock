# FilzaLock — Production Readiness Audit Log

| ID | Severity | Component | Finding | Status |
|---|---|---|---|---|
| **ACL-01** | **Critical** | `WindowsAclService.java` | `verifyLocked()` used fragile SDDL substring matching (`contains("(D;") && contains(userSid)`) and `System.getProperty("user.name")` instead of process token SID, causing `windows-latest` CI failure (`Lock verification failed`). | **Fixed** (replaced with `OpenProcessToken`+`TokenUser` SID resolution and binary `PACL`/`GetAce`/`EqualSid` mask+`SE_DACL_PROTECTED`+`OI/CI` verification + structured diagnostics) |
| **ACL-02** | **High** | `WindowsAclService.java` | Standard Lock retains `WRITE_DAC` (and NTFS file owners implicitly hold `WRITE_DAC`), allowing same-user bypass via `icacls`/`Set-Acl`. | **Documented / Accepted Boundary** (honestly documented as convenience access control; Encrypted Vault provides real confidentiality) |
| **ACL-03** | **Medium** | `WindowsAclService.java` | Long local paths (`>= 248` chars) lacked Win32 extended-length prefix (`\\?\`). | **Fixed** (`toWin32Path()`) |
| **CRYPTO-01** | **Medium** | `CryptoUtils.java` | Ephemeral in-memory `RECENT_NONCES` cache reset at 100,000 entries and did not persist across restarts. | **Fixed** (removed false-comfort cache, enforced `MAX_CHUNKS_PER_FILE`, documented NIST SP 800-38D bounds) |
| **VAULT-01** | **High** | `VaultContainer.java` | `vault.flmeta.bak` was copied *before* committing the new header, leaving `.bak` 1 full transaction stale. | **Fixed** (validate staged header, `fsync`, atomic replace primary, then validate/copy/`fsync`/atomic replace `.bak`) |
| **VAULT-02** | **Medium** | `VaultService.java` | Multi-file imports lacked rollback journal, orphan blob detection, and backup health checks. | **Fixed** (`import.journal.tmp`, rollback, `detectOrphanedBlobs()`, `cleanupOrphanedBlobs()`, `checkBackupHealth()`) |
| **VAULT-03** | **Medium** | `ChunkedStreamCipher.java` | Missing `fsync` durability and explicit destination overwrite guard inside `decryptFile()`. | **Fixed** (`syncFileDurably()` + overwrite rejection) |
| **AUTH-01** | **High** | `AuthService`/`LockService`/`VaultService` | Rate limiting only covered master login, not recovery/item/vault/Explorer endpoints. | **Fixed** (DB migration v3 `rate_limits` + `RateLimitService` across all scopes) |
| **DB-01** | **Medium** | `DatabaseManager.java` | Schema migrations ran without automatic pre-migration database backup. | **Fixed** (`backupDatabaseBeforeMigration()`) |
| **REC-01** | **High** | Recovery | No standalone zero-JavaFX recovery executable/launcher. | **Fixed** (`StandaloneRecoveryCli` + `run-recovery.bat`) |
| **REG-01** | **Medium** | `WindowsExplorerIntegrationService.java` | Registry cleanup deleted keys without explicit ownership marker. | **Fixed** (`FilzaLockManaged=1` check before deletion) |
| **CI-01** | **Medium** | `.github/workflows/ci.yml` | Actions unpinned, no least-privilege `permissions`, no Recovery CLI smoke test, no checksums. | **Fixed** (SHA-pinned actions, `permissions: contents: read`, CLI smoke test, `SHA256SUMS.txt`) |
| **ENV-01** | **Info** | Release / Testing | Code-signing certificate, multi-account Windows test, disk-full injection, and WinFsp virtual drive not available in this host environment. | **Open / Documented** (builds explicitly marked unsigned) |
