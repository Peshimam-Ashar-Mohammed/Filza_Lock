# FilzaLock Security Architecture Overview (v1.1.0)

```text
+-------------------------------------------------------------------+
|  Windows Explorer (Cascading HKCU Menu: "Privacy")                |
|  Double-Click .lnk  -->  FilzaLock.exe (GUI-only, no console)     |
+------------------------------+------------------------------------+
                               | SingleInstanceManager (FileLock +
                               | 256-bit loopback session token)
                               v
+-------------------------------------------------------------------+
|  FilzaLock Desktop GUI (Java 21 + JavaFX 21)                      |
|  - Dashboard Protection Status (never green if service offline)   |
|  - Standard Lock (NTFS ACLs + Hard-Link & FileIdentity TOCTOU)    |
|  - Encrypted Vault (Streaming AES-256-GCM + manifestVersion)      |
|  - Discreet Presentation (Aliases + reversible metadata)          |
|  - Persistent SQLite Rate Limits & v4 Migrations w/ quick_check   |
|  - PIN-Protected Exit (Ctrl+Q / Close / Tray; never unlocks)      |
+------------------------------+------------------------------------+
                               | Named Pipe IPC (\\.\pipe\FilzaLock.ProtectionService.v1)
                               | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION
                               | 4-byte length-prefixed JSON, <= 64 KiB, allowlist
                               | ZERO secrets transported over IPC
                               v
+-------------------------------------------------------------------+
|  FilzaLockService (C# / .NET 10 Win32 SCM Service)                |
|  - Identity: LocalService + unrestricted Service SID              |
|  - PipeSecurity ACL: SYSTEM, Admins, explicitly bound user SID    |
|  - RunAsClient caller SID check on every request                  |
|  - StateStore: %ProgramData%\FilzaLock\service-state.json         |
|    (atomic fsync write + .bak fallback + SHA-256 digest + seq)    |
|  - Stop/Shutdown NEVER unlocks files or deletes lock records      |
+-------------------------------------------------------------------+

Independent Emergency Recovery (Zero JavaFX, Zero Service required):
  StandaloneRecoveryCli  -->  reads %LOCALAPPDATA%\FilzaLock\filzalock.db
```

## Key Design Decisions
1. **Why a separate C#/.NET Win32 SCM service?** Windows SCM requires a native service dispatcher (`StartServiceCtrlDispatcherW`), and `.NET` provides first-class `PipeSecurity`, `NamedPipeServerStreamAcl`, and `WindowsIdentity` impersonation APIs with zero NuGet supply-chain risk.
2. **Why no arbitrary ACL execution in the service?** Turning the service into an arbitrary privileged file broker widens the local privilege escalation (LPE) attack surface dramatically. `FilzaLockService` accepts only strictly allowlisted state-management commands and never executes shell commands or unrestricted path ACL edits.
3. **Why Standard Lock remains honestly classified:** Even with a background service, files owned by the interactive Windows user remain modifiable via NTFS owner implicit `WRITE_DAC` unless file ownership is transferred to a dedicated privileged identity. Encrypted Vault (`AES-256-GCM`) provides true confidentiality against same-user, admin-offline, and disk-extraction threats.
4. **Why GUI-only packaging?** `run-filzalock.bat` is strictly for development. Production builds use `jpackage` without `--win-console`, and `WindowsExplorerIntegrationService.isConsoleFreeCommand(...)` enforces zero-console Explorer, Startup, and shortcut targets.
