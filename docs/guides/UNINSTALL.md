# Safely Uninstalling FilzaLock

FilzaLock **never** silently unlocks protected files during shutdown and **never** deletes your vaults or user data during uninstallation.

## Step 1: Restore Standard Lock Items (Recommended Before Uninstall)
1. Open FilzaLock and sign in with your master password.
2. Navigate to **Settings → Uninstall & Safety**.
3. Enter your master password and click **Restore All Standard Locks & Clean Explorer Menu**.
4. Confirm every Standard Lock item reports `UNLOCKED` and verified accessible.
5. Export or back up any **Encrypted Vaults** you want to retain in decrypted or portable form.

## Step 2: Remove the Protection Service (If Installed)
In an elevated PowerShell prompt:

```powershell
.\packaging\service-uninstall.ps1
```

This stops and deletes the `FilzaLockService` registration while preserving user data, vaults, and `service-state.json`.

## Step 3: Uninstall the GUI Application
Use **Windows Settings → Apps → Installed apps → FilzaLock → Uninstall**.

## Preserved Data Locations
The uninstaller leaves these intact to prevent accidental data loss:
- `%LOCALAPPDATA%\FilzaLock\filzalock.db` (protection records & recovery snapshots)
- `%LOCALAPPDATA%\FilzaLock\backups\` (pre-migration database backups & vault backups)
- `%LOCALAPPDATA%\FilzaLock\vaults\` (encrypted `.flvault` containers)
- `%ProgramData%\FilzaLock\` (service state store & non-sensitive event log)

Only delete these manually after confirming all files are accessible and all vaults are safely backed up or exported.
