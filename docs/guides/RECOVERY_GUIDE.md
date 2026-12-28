# FilzaLock Recovery Guide

## 1. Standard Recovery (GUI Available)
- **Forgot Master Password:** Click *Forgot password? Use recovery key* on the Login screen and enter your `FLK-...` master recovery key.
- **Forgot Item PIN / Password:** Open *My Locks* → `...` → *Reset PIN / Password via Recovery Key* (requires an item-specific recovery key).
- **Forgot Encrypted Vault Password:** Open *Encrypted Vaults* → *Recover via Key*. This genuinely unwraps the AES-256 Master Vault Key (MVK) and re-wraps it under your new password.

## 2. Disaster Recovery (GUI Cannot Start)
Use the standalone zero-JavaFX CLI utility (`run-recovery.bat` or `java -cp ...`):

```powershell
# Preview everything without changing files or ACLs
.\run-recovery.bat --dry-run

# Restore all Standard Lock items, remove .lnk launchers, restore original names, and write a report
.\run-recovery.bat --restore-all --report recovery-report.txt

# Restore a single item by ID
.\run-recovery.bat --restore-id <ITEM_ID> --report single-recovery.txt
```

Database location (default): `%LOCALAPPDATA%\FilzaLock\filzalock.db`. Pre-migration backups live in `%LOCALAPPDATA%\FilzaLock\backups\`.

## 3. Manual Windows Recovery (Last Resort)
If `filzalock.db` is completely lost, open **Administrator PowerShell** and run:
```powershell
icacls "C:\path\to\locked-item" /reset /T
attrib -h -s "C:\path\to\.item.flzdata"
```
*(Encrypted Vault `.flblob` data CANNOT be recovered without either the vault password or the vault recovery key.)*
