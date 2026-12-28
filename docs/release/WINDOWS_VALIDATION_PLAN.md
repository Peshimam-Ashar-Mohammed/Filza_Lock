# FilzaLock v1.1.0 — Windows 10/11 & Elevated SCM Validation Plan

Run this reproducible checklist on disposable **Windows 10 x64** and **Windows 11 x64** VMs before promoting FilzaLock from `BETA READY` to `RELEASE CANDIDATE`.

## 1. Elevated Windows Service (SCM) Validation
1. Open elevated PowerShell and install:
   `.\packaging\service-install.ps1 -ServiceExePath "<path>\FilzaLockService.exe" -AuthorizedUserSid "<standard-user-SID>"`
2. Verify service account, startup mode, and SID type:
   `sc.exe qc FilzaLockService`
   `sc.exe qsidtype FilzaLockService`
   `sc.exe qfailure FilzaLockService`
3. Verify directory ACL on `C:\ProgramData\FilzaLock\` (only `SYSTEM`, `Administrators`, `NT SERVICE\FilzaLockService`).
4. Verify service binary ACL (non-admin cannot overwrite `FilzaLockService.exe`).
5. **Kill test:** Terminate `FilzaLockService.exe` via `taskkill /F`; confirm SCM auto-restarts it within 5s and `service-state.json` HMAC passes.
6. **Reboot test:** Restart Windows; confirm `FilzaLockService` auto-starts before GUI launches and locked files remain locked.
7. **Uninstall test:** Run `.\packaging\service-uninstall.ps1`; confirm service removed while vaults, DB, and `service-state.json` remain intact.

## 2. Multi-Account Isolation Testing
- Log in as **User A (Standard User)**: lock a file and confirm `FilzaLock` GUI shows `Service Active`.
- Log in as **User B (Second Standard User)**: confirm connecting to `\\.\pipe\FilzaLock.ProtectionService.v1` returns `ACCESS_DENIED` or `Unauthorized IPC caller`, and User B cannot read User A's locked file or `service-state.json`.
- Log in as **Administrator**: confirm documented boundary (admins can bypass NTFS ACLs and inspect service state; **cannot** decrypt Encrypted Vault contents without password or recovery key).

## 3. Installer & GUI-Only Launcher Verification
1. Build WiX installer: `.\packaging\build-installer.ps1 -PackageType exe`.
2. Verify Authenticode signatures: `signtool verify /pa /all FilzaLock-1.1.0.exe`.
3. Test clean install, upgrade from v1.0.0 (preserving `filzalock.db` & `.flvault`), repair, interrupted upgrade, and uninstall.
4. Inspect `HKCU\Software\Classes\*\shell\FilzaLock.Menu\shell\01.Open\command` — confirm it points solely to `"<installdir>\FilzaLock.exe" --action=view --path="%1"` (no `.bat`, `.cmd`, `cmd.exe`, `powershell.exe`, or `java.exe`).
5. Double-click a protected `.lnk` item in Explorer covering: correct PIN, wrong PIN, cancellation, Unicode/double-space paths, missing file, and stopped service — confirm **zero console window flashes**.
