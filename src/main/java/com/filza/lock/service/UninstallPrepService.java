package com.filza.lock.service;

import com.filza.lock.integration.ExplorerIntegrationService;
import com.filza.lock.model.ActivityEventType;
import com.filza.lock.model.EncryptedVault;
import com.filza.lock.model.LockStatus;
import com.filza.lock.model.ProtectedItem;
import com.filza.lock.model.ProtectionMode;
import com.filza.lock.model.UninstallCheckItem;
import com.filza.lock.recovery.EmergencyRecoveryReport;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Safely prepares FilzaLock for uninstallation without risking user data loss.
 * Restores Standard Lock NTFS ACLs and flags Encrypted Vaults for explicit user export/backup.
 */
public final class UninstallPrepService {
    public record UninstallReport(
            boolean readyToUninstall,
            List<UninstallCheckItem> items,
            String summary
    ) {}

    private final AuthService authService;
    private final LockService lockService;
    private final VaultService vaultService;
    private final ExplorerIntegrationService explorerService;
    private final ActivityLogService activityLog;

    public UninstallPrepService(
            AuthService authService,
            LockService lockService,
            VaultService vaultService,
            ExplorerIntegrationService explorerService,
            ActivityLogService activityLog
    ) {
        this.authService = authService;
        this.lockService = lockService;
        this.vaultService = vaultService;
        this.explorerService = explorerService;
        this.activityLog = activityLog;
    }

    public List<UninstallCheckItem> inspectManagedItems() {
        List<UninstallCheckItem> list = new ArrayList<>();
        for (ProtectedItem item : lockService.getAllItems()) {
            boolean needsRestore = item.status() != LockStatus.UNLOCKED;
            list.add(new UninstallCheckItem(
                    item.id(),
                    item.name(),
                    item.path(),
                    ProtectionMode.STANDARD_LOCK,
                    item.status(),
                    !needsRestore,
                    needsRestore,
                    needsRestore
                            ? "Original NTFS ACL must be restored before uninstalling."
                            : "Already unlocked and accessible."
            ));
        }
        for (EncryptedVault vault : vaultService.getAllVaults()) {
            list.add(new UninstallCheckItem(
                    vault.id(),
                    vault.name(),
                    vault.vaultPath(),
                    ProtectionMode.ENCRYPTED_VAULT,
                    LockStatus.LOCKED,
                    false,
                    true,
                    "Encrypted vault will NOT be deleted. Export/decrypt or back it up before removing FilzaLock."
            ));
        }
        return list;
    }

    public UninstallReport restoreAllStandardLocks(char[] masterPassword) {
        if (!authService.verifyMasterPassword(masterPassword)) {
            return new UninstallReport(false, inspectManagedItems(),
                    "Master password verification failed. No permissions were modified.");
        }

        List<UninstallCheckItem> results = new ArrayList<>();
        boolean allStandardRestored = true;

        for (ProtectedItem item : lockService.getAllItems()) {
            LockService.OperationResult res = lockService.forceRestoreForUninstall(item);
            if (!res.success()) {
                allStandardRestored = false;
            }
            results.add(new UninstallCheckItem(
                    item.id(),
                    item.name(),
                    item.path(),
                    ProtectionMode.STANDARD_LOCK,
                    res.success() ? LockStatus.UNLOCKED : item.status(),
                    res.success(),
                    !res.success(),
                    res.message()
            ));
        }

        for (EncryptedVault vault : vaultService.getAllVaults()) {
            results.add(new UninstallCheckItem(
                    vault.id(),
                    vault.name(),
                    vault.vaultPath(),
                    ProtectionMode.ENCRYPTED_VAULT,
                    LockStatus.LOCKED,
                    false,
                    true,
                    "Preserved on disk (" + vault.fileCount() + " file(s)). Decrypt/export separately if desired."
            ));
        }

        if (allStandardRestored && explorerService.isAvailable()) {
            explorerService.unregisterContextMenu();
            explorerService.setStartupEnabled(false);
        }

        String summary = allStandardRestored
                ? "All Standard Lock permissions restored and verified. Explorer integration cleaned up."
                : "One or more Standard Lock items could not be restored. DO NOT uninstall until resolved.";

        activityLog.record(ActivityEventType.UNINSTALL_PREP_EXECUTED, "Uninstall Prep", "",
                allStandardRestored ? "SUCCESS" : "WARNING", summary);
        return new UninstallReport(allStandardRestored, results, summary);
    }

    public void exportEmergencyRecoveryGuide(Path destination) throws IOException {
        String content = EmergencyRecoveryReport.generate(lockService.getAllItems(), vaultService.getAllVaults());
        Files.writeString(destination, content, StandardCharsets.UTF_8);
    }
}
