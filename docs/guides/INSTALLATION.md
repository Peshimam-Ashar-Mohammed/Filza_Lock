# Installing FilzaLock on Windows

## System Requirements
- Windows 10 or Windows 11 (x64)
- NTFS or ReFS volume for Standard Lock (Encrypted Vault works on any writable volume)
- .NET 10 Runtime (required only if installing the optional `FilzaLockService` framework-dependent binary; Java runtime is embedded inside the `jpackage` app image/installer)

## Standard GUI Installation (Per-User, No Admin Required)
1. Download or build the installer using `packaging\build-installer.ps1 -PackageType exe` (requires WiX Toolset 3.11+).
2. Run the installer (`FilzaLock-1.1.0.exe`). Note: unsigned development builds will trigger Windows SmartScreen until signed with a trusted Authenticode certificate.
3. Launch FilzaLock from the Start Menu or Desktop shortcut (`FilzaLock.exe` — zero console/CMD window).
4. Complete the 3-step onboarding wizard:
   - Create your master PIN/password (6+ characters).
   - Save your Master Recovery Key offline.
   - Review informed startup consent (`Start minimized to tray when Windows starts`) and PIN-protected normal exit.

## Optional Persistent Protection Service (Requires Administrator)
To run `FilzaLockService` independently of the desktop GUI:

```powershell
# Run in an elevated PowerShell prompt
.\packaging\service-install.ps1 -ServiceExePath "C:\Path\To\FilzaLockService.exe"
```

The script:
- Installs `FilzaLockService` under `NT AUTHORITY\LocalService` with unrestricted service SID type.
- Configures automatic startup and crash recovery (`restart/5s/15s/60s`).
- Binds the Named Pipe IPC ACL explicitly to `SYSTEM`, `Administrators`, and the authorized user SID.
- Never modifies or unlocks existing protected files.

## Explorer Integration
Enable or customize the cascading context menu in **Settings → Integration**:
- Default neutral parent label: **Privacy**
- Recommended alternatives: **Secure Access**, **Protected Items**
- Submenu entries: *Open securely*, *Protect*, *Restore access*, *Manage protection*

## Upgrades & Repair
- Re-running the installer upgrades binaries while preserving `%LOCALAPPDATA%\FilzaLock\` (SQLite DB, backups, vaults) and `%ProgramData%\FilzaLock\` (service state store).
- Database migrations (including v3 → v4) automatically checkpoint WAL and create an integrity-verified pre-migration backup (`backups\filzalock.db.pre-v<N>.bak`).
