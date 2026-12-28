# FilzaLock Disaster Recovery Guide

This guide covers recovery when the GUI fails, the protection service stops unexpectedly, Windows restarts mid-operation, or database/vault metadata is damaged.

## 1. GUI Won't Start / App Uninstalled (Standard Lock Recovery)
Use the zero-JavaFX **Standalone Recovery CLI**:

```powershell
# Preview actions without modifying files or ACLs
java -cp "target\dist\filzalock-1.0.0.jar;target\dist\libs\*" `
  com.filza.lock.recovery.StandaloneRecoveryCli --dry-run

# Restore all managed Standard Lock items and save a non-sensitive report
java -cp "target\dist\filzalock-1.0.0.jar;target\dist\libs\*" `
  com.filza.lock.recovery.StandaloneRecoveryCli --restore-all --report recovery-report.txt
```

The CLI restores saved SDDL snapshots, clears Hidden/System attributes on Double-Click PIN Launcher backing paths (`.flzdata`), removes `.lnk` launchers, renames items back to their original names, and verifies accessibility. It **never** deletes user data or logs secrets.

## 2. Protection Service Crashed or Unavailable
- Protected files remain protected; no permissions are automatically reverted.
- Inspect service status in PowerShell: `Get-Service FilzaLockService`.
- Restart the service: `Start-Service FilzaLockService`.
- Review non-sensitive diagnostics in `%ProgramData%\FilzaLock\service-events.log`.
- If `service-state.json` is damaged, the service falls back to validated `service-state.json.bak` and reports `DEGRADED` status to the Dashboard.

## 3. Corrupted SQLite Database
- Check integrity from FilzaLock's Dashboard Protection Status panel (`PRAGMA quick_check`).
- Locate pre-migration verified backups in `%LOCALAPPDATA%\FilzaLock\backups\filzalock.db.pre-v<N>.bak`.
- Copy the backup over `filzalock.db` only after preserving a copy of the damaged database file (and any `.wal`/`.shm` files).

## 4. Damaged Encrypted Vault Metadata (`vault.flmeta`)
- FilzaLock automatically attempts recovery from the synchronized backup `vault.flmeta.bak`.
- If a rollback warning appears (`primary.manifestVersion < backup.manifestVersion`), stop modifying the vault, inspect both metadata files, and restore from your last known-good backup.
- **No backdoor:** If you lose **both** your vault password and vault recovery key, encrypted `.flblob` files cannot be decrypted.

## 5. Manual Windows NTFS Fallback
If FilzaLock records are completely lost and you own the file (or hold Administrator rights):

```powershell
icacls "C:\Path\To\LockedItem" /reset /T /C
```

(This resets inherited permissions from the parent folder. Always verify access afterward.)
