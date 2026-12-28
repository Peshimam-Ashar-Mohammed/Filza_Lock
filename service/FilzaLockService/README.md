# FilzaLock Protection Service (`FilzaLockService`)

Zero-external-dependency C# / .NET 10 Windows Service (Win32 SCM host) that maintains FilzaLock's protection state independently of the desktop GUI.

## Files
- `FilzaLockService.csproj` — targets `net10.0-windows`, zero NuGet packages
- `Program.cs` — CLI entry point (`--console`, `--state-dir`, `--pipe-name`, `--bind-user-sid`, `--self-test`)
- `ScmHost.cs` — minimal Win32 SCM dispatcher (`StartServiceCtrlDispatcherW` / `RegisterServiceCtrlHandlerExW`)
- `PipeServer.cs` — ACL-protected Named Pipe server (`\\.\pipe\FilzaLock.ProtectionService.v1`) with `SemaphoreSlim(16)`, 2s timeout, `FirstPipeInstance` squat detection, and caller SID verification before reading payloads
- `StateStore.cs` — atomic fsync state persistence (`service-state.json` + `.bak`) authenticated with **DPAPI-keyed HMAC-SHA256** (`state-hmac.key.dpapi`, constant-time verification, covers all fields including `DisplayLabel`)
- `Protocol.cs` — strictly allowlisted IPC command definitions (never transports passwords, PINs, recovery keys, or encryption keys)

## Build & Self-Test

```powershell
dotnet build FilzaLockService.csproj -c Release
.\bin\Release\net10.0-windows\FilzaLockService.exe --self-test
```

## Security Guarantees & Limits
- Closing or killing the GUI, or stopping/shutting down the service, **never** unlocks protected files or deletes lock records.
- Non-admin clients are denied `CreateNewInstance` (`0x4`), and `Anonymous` / `Network (S-1-5-2)` callers are explicitly rejected.
- DPAPI HMAC-SHA256 protects against unprivileged tampering; it cannot resist local Administrators, `SYSTEM`, or an attacker controlling the service account itself. Full rollback resistance requires an external TPM/hardware monotonic counter.

See [../../SECURITY.md](../../SECURITY.md) and [../../docs/release/WINDOWS_VALIDATION_PLAN.md](../../docs/release/WINDOWS_VALIDATION_PLAN.md).
