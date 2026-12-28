# FilzaLock Threat Model (v1.1.0)

## Scope & Assets
- **Assets protected:** user files & folders (integrity, availability, and — for Encrypted Vault — confidentiality), master/item/vault credentials, recovery keys, original NTFS ACL snapshots (`filzalock.db`), and service protection state (`service-state.json`).
- **Deployment model:** offline Windows 10/11 (64-bit) desktop application with optional persistent Windows Protection Service (`FilzaLockService`). No cloud backend, telemetry, or remote secret escrow.

## Threat Actors & Boundaries

| Actor | Standard Lock (NTFS ACL) | Encrypted Vault (AES-256-GCM) |
|---|---|---|
| Casual / accidental user browsing | Deterred (Access Denied + optional `.lnk` PIN launcher) | Protected |
| Other non-admin Windows local user | Blocked by NTFS DACL (subject to OS config) | Protected |
| Same Windows user using `icacls`/`Set-Acl`/Explorer Security | **NOT blocked** (NTFS file owner implicitly retains `WRITE_DAC`) | Protected (requires password or recovery key) |
| Local Administrator / SYSTEM | **NOT blocked** | Protected against offline reading (not against live keylogging/RAM scraping while unlocked) |
| Offline disk extraction / dual-boot OS | **NOT blocked** | Protected (ciphertext + authenticated metadata) |
| Hard-link alias bypass | **Blocked** (files with `nNumberOfLinks > 1` rejected before lock) | Protected (file copied/encrypted as independent blob) |
| Symlink / junction / TOCTOU swap | **Blocked** (`NOFOLLOW_LINKS`, reparse-point check, Win32 `FileIdentity` check) | Protected (`NOFOLLOW_LINKS` + skip symlinks) |
| Unauthorized IPC client (Named Pipe) | Blocked by `PipeSecurity` ACL + caller SID verification + `SECURITY_IDENTIFICATION` | N/A (service never holds vault keys) |
| Malformed/tampered IPC payload | Rejected (64 KiB frame cap, JSON validation, strict command allowlist) | N/A |
| Duplicate GUI launch / forged activation | Blocked (`FileLock` + 256-bit random per-session token) | N/A |
| Brute-force password guessing | Mitigated (PBKDF2-SHA256 310k + persistent SQLite rate limits) | Mitigated (PBKDF2-SHA256 310k + persistent SQLite rate limits) |
| Vault metadata rollback | N/A | Partially detected via `manifestVersion` vs `.bak` (full defense needs TPM/external counter) |
| GUI crash / Task Manager kill | Files remain locked; service state persists | Vault keys cleared on termination; ciphertext intact |
| Service crash / Windows restart | Files remain locked; state store SHA-256 verified on restart | Unaffected |

## Out-of-Scope / Explicit Non-Goals
- Defending against a compromised Windows kernel, malware with administrator rights, or memory scraping while a vault is unlocked.
- Intercepting arbitrary OS file-open syscalls on raw NTFS paths (requires a signed Windows kernel filesystem minifilter driver).
- Recovering lost Encrypted Vault data without either the vault password or recovery key (no backdoor exists).
- Concealing FilzaLock's installation, service registration, or startup entry from administrators or security tools.
