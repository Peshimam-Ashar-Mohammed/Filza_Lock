# FilzaLock Security Architecture (v1.1.0)

FilzaLock is built around honest security engineering: real cryptographic and OS mechanisms where available, explicit transparency where limitations exist, and zero fake protection or hidden backdoors.

## 1. Persistent Windows Protection Service (`FilzaLockService`)

- **Component:** `service/FilzaLockService/` (zero external NuGet dependencies, Win32 SCM host).
- **Identity:** Designed to run under `NT AUTHORITY\LocalService` with `sc.exe sidtype unrestricted` (`NT SERVICE\FilzaLockService`).
- **IPC Channel:** Windows Named Pipe (`\\.\pipe\FilzaLock.ProtectionService.v1`) protected by explicit `PipeSecurity` ACLs (`SYSTEM`, `Administrators`, and the explicitly bound user SID).
- **Client Hardening:** Java client (`NamedPipeProtectionServiceClient`) rejects non-local pipe paths, connects with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` to prevent server impersonation, validates server PID via `GetNamedPipeServerProcessId`, and checks response count/sequence bounds.
- **Server Hardening:** `PipeServer` bounds concurrency (`SemaphoreSlim(16)`), enforces a 2-second per-request timeout, uses `PipeOptions.FirstPipeInstance` to detect pipe squatting on startup, reads only the 4-byte header before verifying caller SID via `RunAsClient`, and explicitly rejects `Anonymous`, `Null`, and `Network (S-1-5-2)` SIDs.
- **Framing & Allowlist:** 4-byte big-endian length-prefixed UTF-8 JSON capped at 64 KiB. Only strictly allowlisted commands are accepted (`PING`, `GET_STATUS`, `SYNC_ITEM_STATE`, `REMOVE_ITEM_STATE`, `LIST_ITEMS`, `VERIFY_STATE`).
- **No Arbitrary Privileges:** The service NEVER executes arbitrary shell commands or unrestricted path ACL edits from the GUI. It NEVER receives passwords, PINs, recovery keys, or encryption keys.
- **State Persistence:** `%ProgramData%\FilzaLock\service-state.json` (plus synchronized `.bak`), schema v2, atomic temp-file writes with `Flush(flushToDisk: true)`, **DPAPI-protected HMAC-SHA256** (`state-hmac.key.dpapi`, constant-time `CryptographicOperations.FixedTimeEquals`) covering **every** field including `DisplayLabel`, and monotonic `Sequence` counter.
- **Honest State Integrity Note:** DPAPI HMAC-SHA256 prevents tampering by unprivileged users without the service identity. It CANNOT defeat local Administrators, SYSTEM, or anyone who controls the service account itself; full rollback resistance requires an external TPM/hardware monotonic counter.
- **Shutdown Semantics:** Closing or killing the GUI, or stopping/shutting down the service, **NEVER** automatically unlocks protected files or deletes lock records.
- **Degraded/Offline Handling:** If the service is stopped or unavailable, the Dashboard never shows a green healthy status — it displays **Standalone Mode** with diagnostic details.

## 2. Password Hashing & Brute-Force Protection

- **Algorithm:** `PBKDF2WithHmacSHA256` (default `310,000` iterations, 256-bit random salt, 256-bit derived output).
- **Comparison:** Constant-time `MessageDigest.isEqual`.
- **Persistent Rate Limiting:** SQLite `rate_limits` table protects master login, exit authorization (`SCOPE_MASTER_VERIFY`), password change, recovery-key reset/rotation, item unlock/recovery, vault unlock/recovery, and Explorer authentication. Lockouts survive restarts.
- **Memory Hygiene:** Mutable `char[]` and `byte[]` buffers are wiped in `finally` blocks (best-effort in Java due to GC copying and JavaFX `PasswordField` internals).
- **PIN-Protected Exit Scope:** Guards normal shutdown (window close, tray exit, `Ctrl+Q`). Cannot prevent Task Manager, `Stop-Process`, or administrators from terminating an ordinary GUI process.

## 3. Standard Lock (Windows NTFS ACLs)

Standard Lock protects files and folders **in place** without encrypting or relocating data.

- Verifies filesystem is `NTFS` or `ReFS` (rejects FAT32/exFAT/UNC paths).
- Rejects symbolic links, junctions, reparse points, drive roots, Windows system directories, **and files with multiple NTFS hard links (`nNumberOfLinks > 1`)**.
- Captures native Win32 `FileIdentity` (`volumeSerial` + 64-bit `fileIndex`) via `GetFileInformationByHandle` and re-verifies identity immediately before ACL mutation (TOCTOU defense).
- Persists `PENDING_LOCK` with exact original SDDL **before** mutating permissions.
- **Symlink/Reparse Refusal on Lock AND Restore:** Both `applyRestrictiveAcl()` and `restoreSnapshot()` refuse symbolic links, junctions, and reparse points so ACL restoration cannot be redirected to system files.
- Reads back the live binary PACL (`GetAclInformation` + `GetAce` + `EqualSid`) to verify `SE_DACL_PROTECTED`, exact deny mask (`0x0001017F`), inheritance flags, and `SYSTEM` full control.

### Honest Limitations (CRITICAL)
- **Same-user bypass:** Because the **file owner implicitly retains `WRITE_DAC` and `READ_CONTROL`** on NTFS (and Standard Lock retains `0x00060080` for non-elevated restoration), the **same Windows user** can restore permissions via `icacls`, `Set-Acl`, or Explorer's Security tab without the FilzaLock PIN.
- **Background service reality:** A background protection service alone does **not** eliminate NTFS owner `WRITE_DAC` bypass for files owned by the user unless file ownership is transferred to a dedicated privileged identity (which carries elevated recovery complexity and OS policy implications). Therefore, Standard Lock remains honestly classified as a **convenience access-control layer**.
- **Administrators / SYSTEM / offline disk:** Can bypass NTFS ACLs. Use **Encrypted Vault (AES-256-GCM)** when true confidentiality is required.

## 4. Encrypted Vault (AES-256-GCM)

- Streaming 64 KiB chunked `AES/GCM/NoPadding` (`.flblob` format) with fresh 96-bit random base nonce per file and unique per-chunk nonce (`BaseNonce XOR chunkIndex`).
- Per-chunk AAD binds magic, version, `fileId`, `chunkIndex`, and `isFinal` (defeats reordering, truncation, duplication, swapping, and trailing bytes).
- Metadata header (`vault.flmeta` + synced `vault.flmeta.bak`) includes monotonic `manifestVersion` (backward compatible with v1 vaults where missing defaults to `0`). If `primary.manifestVersion < backup.manifestVersion`, FilzaLock emits a rollback warning.
- **Rollback Limitation:** Complete rollback resistance against an attacker with full write access to the vault directory requires an external trusted monotonic counter (e.g., hardware TPM NV counter or remote attestation).

## 5. Single-Instance, Explorer Menu, GUI-Only Launcher & Discreet Presentation

- **Single-Instance:** OS `FileLock` (`instance.lock`) plus loopback-only activation socket authenticated with a fresh 256-bit random per-session token.
- **Cascading Explorer Menu:** Single neutral parent menu (`Privacy`, `Secure Access`, or `Protected Items`) with `Open securely`, `Protect`, `Restore access`, and `Manage protection`. Rejects Windows system / security-product impersonation labels. Uses `FilzaLockManaged=1` ownership markers on every key.
- **GUI-Only Enforcement:** `WindowsExplorerIntegrationService.isConsoleFreeCommand(...)` and `WindowsShortcutService` forbid `.bat`, `.cmd`, `cmd.exe`, `powershell.exe`, and `java.exe` in Explorer/Startup/shortcut targets. Double-click `.lnk` shortcuts are created natively in-process via Win32 COM (`IShellLinkW` + `IPersistFile`) with zero shell or script spawns. Production installer omits `--win-console`.
- **Discreet Presentation:** User-controlled dashboard aliases (`display_alias`) and optional reversible Hidden attribute (never treated as a security boundary; never hides FilzaLock installation, service, or startup entry).

## 6. Database Safety & Standalone Recovery

- SQLite WAL mode with `synchronous = FULL`, `foreign_keys = ON`, and `busy_timeout = 5000`.
- Schema migration **v4** is additive (`display_alias`, `discreet_icon_path`, `discreet_hidden_attr`).
- Every migration runs `PRAGMA wal_checkpoint(PASSIVE)` and verifies the pre-migration backup with `PRAGMA quick_check` before atomically finalizing `filzalock.db.pre-v<N>.bak`.
- `StandaloneRecoveryCli` has zero JavaFX dependency and never deletes user data.
