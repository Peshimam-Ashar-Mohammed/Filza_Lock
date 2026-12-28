# FilzaLock Threat Model

## Scope & Assets
- **Assets protected:** user files & folders (integrity, availability, and — for Encrypted Vault — confidentiality), master/item/vault credentials, recovery keys, original NTFS ACL snapshots (`filzalock.db`).
- **Deployment model:** offline single-user Windows 10/11 (64-bit) desktop application. No cloud backend, telemetry, or remote secret escrow.

## Threat Actors & Boundaries

| Actor | Standard Lock (NTFS ACL) | Encrypted Vault (AES-256-GCM) |
|---|---|---|
| Casual / accidental user browsing | Deterred (Access Denied + optional `.lnk` PIN launcher) | Protected |
| Other non-admin Windows local user | Blocked by NTFS DACL (subject to OS config) | Protected |
| Same Windows user using `icacls`/`Set-Acl`/Explorer Security | **NOT blocked** (NTFS file owner implicitly retains `WRITE_DAC`) | Protected (requires password or recovery key) |
| Local Administrator / SYSTEM | **NOT blocked** | Protected against offline reading (not against live keylogging/RAM scraping while unlocked) |
| Offline disk extraction / dual-boot OS | **NOT blocked** | Protected (ciphertext + authenticated metadata) |
| Brute-force password guessing (in-app / Explorer / recovery) | Mitigated (PBKDF2-SHA256 310k + persistent SQLite rate limits) | Mitigated (PBKDF2-SHA256 310k + persistent SQLite rate limits) |
| Malformed/tampered vault files | N/A | Detected (128-bit GCM tag + per-chunk AAD + SHA-256 + validated `.bak` fallback) |
| Application crash mid-operation | Reconciled via `PENDING_LOCK`/`PENDING_UNLOCK` + `StandaloneRecoveryCli` | Protected via `import.journal.tmp` rollback + `fsync` + atomic header/backup sync |

## Out-of-Scope / Explicit Non-Goals
- Defending against a compromised Windows kernel, malware with administrator rights, or memory scraping while a vault is unlocked.
- Intercepting arbitrary OS file-open syscalls on raw NTFS paths (requires a signed Windows kernel filesystem minifilter driver).
- Recovering lost Encrypted Vault data without either the vault password or recovery key (no backdoor exists).
