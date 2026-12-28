# FilzaLock Security Architecture

FilzaLock is built around honest security engineering: real cryptographic and OS mechanisms where available, explicit transparency where limitations exist, and zero fake protection or hidden backdoors.

## 1. Password Hashing & Brute-Force Protection

- **Algorithm:** `PBKDF2WithHmacSHA256`
- **Default Cost:** `310,000` iterations (OWASP-aligned), 256-bit random salt (`SecureRandom`), 256-bit derived output.
- **Format:** `pbkdf2-sha256$<iterations>$<saltBase64>$<hashBase64>`
- **Comparison:** Constant-time comparison via `MessageDigest.isEqual`.
- **Rehashing:** Verifiers with iteration counts below the configured target are upgraded automatically on successful authentication.
- **Lockout Backoff:** `BruteForceGuard` enforces temporary lockout after consecutive failed master logins (default 5 failures → 30s base cooldown with exponential backoff up to 15 min). State is persisted in SQLite so restarting FilzaLock does not reset lockout.
- **Memory Hygiene:** Password `char[]` and derived key `byte[]` buffers are wiped (`Arrays.fill(..., 0)`) in `finally` blocks. Note: Java memory wiping is **best-effort** due to garbage-collector copying and immutable `String` instances inside JavaFX `PasswordField.getText()`.
- **Exit Authorization Scope:** When `requirePasswordToExit` is enabled, closing FilzaLock prompts for the master PIN/password with persistent rate limiting (`SCOPE_MASTER_VERIFY`). This guards **only normal application shutdown**; it cannot prevent Task Manager, `Stop-Process`, or administrators from terminating the process.

## 2. Recovery Keys

- **Generation:** `SecureRandom` over an unambiguous 32-character Crockford-inspired alphabet (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`).
- **Format:** `FLK-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX` (24 characters = **120 bits** of cryptographic entropy).
- **Storage:** Only the salted PBKDF2-SHA256 verifier is stored for master and item recovery keys. Plaintext recovery keys are never stored or logged.
- **Rotation:** Rotating a recovery key immediately invalidates the old key. For Encrypted Vaults, rotation re-wraps the existing Master Vault Key (MVK) under a key derived from the new recovery key without re-encrypting vault data blobs.

## 3. Standard Lock (Windows NTFS ACLs)

Standard Lock protects files and folders **in place** without encrypting or relocating data.

### How It Works
1. Verifies filesystem is `NTFS` or `ReFS` (refuses FAT32/exFAT/UNC paths).
2. Refuses symbolic links, junctions, reparse points, drive roots, and Windows system directories.
3. Captures the exact original security descriptor (`OWNER | GROUP | DACL`) as an SDDL string via JNA `GetNamedSecurityInfoW` + `ConvertSecurityDescriptorToStringSecurityDescriptorW`.
4. Persists a `PENDING_LOCK` record with the original SDDL **before** mutating permissions (crash safety).
5. Applies a protected DACL (`D:P`):
   - Denies data/execute/delete/child-delete mask `0x0001017F` to the current user SID (with `(OI)(CI)` inheritance on folders).
   - Preserves `READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES` (`0x00060080`) for the current user SID so FilzaLock can inspect and restore the exact original ACL without requesting elevation.
   - Preserves `SYSTEM` full control (`(A;;FA;;;SY)`).
6. Reads back and verifies the applied DACL before marking the item `LOCKED`. On failure, rolls back immediately.
7. On unlock or protection removal, restores the exact original SDDL and verifies actual file/directory accessibility.

### Honest Limitations (CRITICAL)
- Standard Lock is a **convenience access-control layer**, NOT encryption and NOT a hard security boundary against the same Windows user.
- Because the **file owner implicitly retains `WRITE_DAC` and `READ_CONTROL`** on Windows NTFS via the Security Reference Monitor (and FilzaLock also retains `0x00060080` for non-elevated restoration), **the same Windows user can bypass Standard Lock directly** using `icacls`, `Set-Acl`, or File Explorer's Security tab without knowing the FilzaLock PIN.
- Removing `WRITE_DAC` from the DACL alone would NOT prevent the owner from bypassing it; true enforcement would require a separate privileged broker service running under a dedicated Windows security identity (significantly higher complexity and elevated installation).
- Windows **Administrators** and **offline disk access** can also bypass NTFS ACL protection.
- Files with multiple NTFS hard links (`nNumberOfLinks > 1`) are not currently rejected by `WindowsFilesystemUtil`.
- Temporary unlocking restores permissions until relocked. Reapplying ACLs on relock **cannot revoke handles already opened by external viewer applications**.
- Use **Encrypted Vault (AES-256-GCM)** when true confidentiality or protection against same-user/offline access is required.

## 3b. Standalone Recovery CLI (Zero JavaFX Dependency)

If the main GUI cannot start or has been removed, recover Standard Lock items directly from SQLite:

```powershell
java -cp "target\dist\filzalock-1.0.0.jar;target\dist\libs\*" `
  com.filza.lock.recovery.StandaloneRecoveryCli --dry-run

java -cp "target\dist\filzalock-1.0.0.jar;target\dist\libs\*" `
  com.filza.lock.recovery.StandaloneRecoveryCli --restore-all --report recovery-report.txt
```

## 4. Encrypted Vault (AES-256-GCM)

Encrypted Vault provides **true confidentiality and integrity** independent of NTFS permissions or FilzaLock itself.

### Container Format (`.flvault`)
- `vault.flmeta` (with `vault.flmeta.bak` backup written before every atomic replace):
  - `vaultId` (UUID), `kdfAlgorithm`, `kdfIterations`
  - `passwordSalt` + `wrappedKeyByPassword` (AES-256-GCM encrypted 256-bit MVK, AAD = `flvault:v1:pwkey:<vaultId>`)
  - `recoverySalt` + `wrappedKeyByRecovery` (AES-256-GCM encrypted 256-bit MVK, AAD = `flvault:v1:reckey:<vaultId>`)
  - `manifestNonce` + `encryptedManifest` (AES-256-GCM encrypted JSON directory listing including relative paths, SHA-256 hashes, timestamps, sizes; AAD = `flvault:v1:manifest:<vaultId>`)
- `blobs/<file-uuid>.flblob` (streaming chunked encrypted files):
  - Header (37 bytes): `FLB1` (4B) | Version `1` (1B) | ChunkSize `65536` (4B) | FileId UUID (16B) | Random BaseNonce (12B)
  - Chunks: `CiphertextLength` (4B) | `IsFinal` (1B) | `AES-256-GCM(chunk) || 16B Tag`
  - Per-chunk nonce: `BaseNonce XOR chunkIndex` (strictly unique per chunk; fresh random BaseNonce per file).
  - Per-chunk AAD: `Magic(4) || Version(1) || FileId(16) || ChunkIndex(8) || IsFinal(1)` (blocks reordering, file swapping, truncation, and extension).
  - Writes go to `.tmp.<uuid>` and are moved atomically after flush; blobs are verified immediately after encryption.
  - Export enforces path-traversal checks (`resolved.startsWith(normDest)`).

### Limitations
- Losing **both** the vault password and the vault recovery key permanently prevents decryption. There is no backdoor.
- An attacker with write access to the vault directory could swap `vault.flmeta` with an older valid snapshot from the same vault (rollback attack) unless an external monotonic counter is maintained.
- Virtual drive mounting (transparent Explorer browsing of decrypted vault contents) is not bundled because it requires a third-party Windows kernel filesystem driver (e.g., WinFsp or Dokany).

## 5. Logging & Privacy

- SLF4J + Logback writes rolling logs to `%LOCALAPPDATA%\FilzaLock\logs\filzalock.log`.
- SQLite `activity_logs` records event types, outcomes, target names/paths, and timestamps.
- Passwords, recovery keys, encryption keys, and file contents are **never** written to logs or emergency recovery reports.

## 6. Crash Recovery & Uninstall Safety

- Any item left in `PENDING_LOCK` or `PENDING_UNLOCK` is reconciled automatically on startup against live NTFS state.
- Uninstall preparation requires master password authentication, restores and verifies every Standard Lock item's original ACL, removes HKCU Explorer registry keys, and explicitly guides the user to export/back up Encrypted Vaults. It **never** deletes user files or destroys vaults.
