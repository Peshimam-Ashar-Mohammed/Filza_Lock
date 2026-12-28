# FilzaLock Security Architecture

## 1. Layers
- **Presentation (`view`):** JavaFX 21 UI (no crypto or ACL logic in views).
- **Services (`service`):** `AuthService`, `LockService`, `VaultService`, `ActivityLogService`, `SettingsService`, `UninstallPrepService`, `SystemTrayService`.
- **Security & Recovery (`security`, `recovery`):** `PasswordHasher` (PBKDF2WithHmacSHA256, 310,000 iterations, 256-bit random salt, constant-time compare), `PasswordPolicy` (min 6 chars), `RateLimitService` (persistent SQLite exponential backoff), `SessionManager` (inactivity auto-lock), `RecoveryKeyService` (120-bit `SecureRandom` keys), `StandaloneRecoveryCli` (zero JavaFX).
- **Cryptography (`crypto`):** `CryptoUtils`, `ChunkedStreamCipher` (`.flblob` v1, 64 KiB streaming AES-256-GCM chunks, monotonic chunk nonce XORed into random 96-bit file base nonce, per-chunk AAD, `fsync` + atomic rename), `VaultContainer` (`.flvault` v1, independent password/recovery wrapping of 256-bit MVK, encrypted manifest, validated `.bak` sync).
- **Windows Integration (`windows`, `integration`):** `WindowsAclService` (authoritative process token SID via `GetTokenInformation(TokenUser)`, native binary `PACL`/`GetAce`/`EqualSid` verification, `\\?\` long-path handling), `WindowsShortcutService` (env-var-safe PowerShell `WScript.Shell` `.lnk` launcher), `WindowsExplorerIntegrationService` (per-user `HKCU\Software\Classes` with `FilzaLockManaged=1` ownership marker).
- **Persistence (`storage`):** SQLite WAL mode with `PRAGMA foreign_keys = ON`, `PRAGMA synchronous = FULL`, transactional schema migrations (`v1`→`v2`→`v3`), and automatic pre-migration database backups.

## 2. Valid State Transitions (`protected_items`)
- New item → `PENDING_LOCK` (snapshot persisted first) → `LOCKED` (after binary ACE read-back verification) or rolled back/deleted (or `ERROR` if rollback fails).
- `LOCKED` → `PENDING_UNLOCK` → `UNLOCKED` (after ACL restore & accessibility verification) or `ERROR` / `MISSING`.
- `UNLOCKED` → `PENDING_LOCK` → `LOCKED` (refreshes snapshot & verifies binary ACEs).
- `PENDING_LOCK` / `PENDING_UNLOCK` discovered at startup → reconciled by `LockService.performCrashRecovery()`.
- Permanent Unlock → restores ACL, clears `Hidden+System`, deletes `.lnk`, renames `.flzdata` back to original path, verifies accessibility, then deletes DB row (never deletes user files).
