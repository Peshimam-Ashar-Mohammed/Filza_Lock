package com.filza.lock.recovery;

import com.filza.lock.model.EncryptedVault;
import com.filza.lock.model.ProtectedItem;
import com.filza.lock.util.FormatUtils;

import java.time.Instant;
import java.util.List;

/**
 * Generates an emergency recovery guide containing restoration metadata (SDDL descriptors and
 * vault locations) without ever writing plaintext passwords, recovery keys, or encryption keys.
 */
public final class EmergencyRecoveryReport {
    private EmergencyRecoveryReport() {}

    public static String generate(List<ProtectedItem> items, List<EncryptedVault> vaults) {
        StringBuilder sb = new StringBuilder();
        sb.append("================================================================\n");
        sb.append("  FILZALOCK EMERGENCY RECOVERY GUIDE\n");
        sb.append("  Generated: ").append(FormatUtils.formatTimestamp(Instant.now())).append("\n");
        sb.append("================================================================\n\n");
        sb.append("IMPORTANT SECURITY NOTICE:\n");
        sb.append("- This file intentionally contains NO passwords, NO recovery keys,\n");
        sb.append("  and NO encryption keys.\n");
        sb.append("- Store it safely alongside your offline recovery key backup.\n\n");

        sb.append("----------------------------------------------------------------\n");
        sb.append("1. STANDARD LOCK ITEMS (").append(items.size()).append(")\n");
        sb.append("----------------------------------------------------------------\n");
        if (items.isEmpty()) {
            sb.append("No Standard Lock items are currently managed.\n\n");
        } else {
            for (ProtectedItem item : items) {
                sb.append("Item: ").append(item.name()).append(" (").append(item.itemType().getDisplayName()).append(")\n");
                sb.append("Path: ").append(item.path()).append("\n");
                sb.append("Status: ").append(item.status().getDisplayName()).append("\n");
                sb.append("Filesystem: ").append(item.filesystem() != null ? item.filesystem() : "Unknown").append("\n");
                sb.append("Owner SID: ").append(item.ownerSid() != null ? item.ownerSid() : "Unknown").append("\n");
                if (item.originalSddl() != null && !item.originalSddl().isBlank()) {
                    sb.append("Original SDDL: ").append(item.originalSddl()).append("\n");
                }
                sb.append("Manual Windows Recovery (Administrator PowerShell if needed):\n");
                sb.append("  icacls \"").append(item.path()).append("\" /reset /T\n");
                sb.append("  (Or restore exact ACL from the Original SDDL above using Set-Acl.)\n\n");
            }
        }

        sb.append("----------------------------------------------------------------\n");
        sb.append("2. ENCRYPTED VAULTS (").append(vaults.size()).append(")\n");
        sb.append("----------------------------------------------------------------\n");
        if (vaults.isEmpty()) {
            sb.append("No Encrypted Vaults are currently registered.\n\n");
        } else {
            for (EncryptedVault vault : vaults) {
                sb.append("Vault: ").append(vault.name()).append("\n");
                sb.append("ID: ").append(vault.id()).append("\n");
                sb.append("Path: ").append(vault.vaultPath()).append("\n");
                sb.append("Files: ").append(vault.fileCount())
                        .append(" | Encrypted Size: ").append(FormatUtils.formatBytes(vault.totalEncryptedBytes())).append("\n");
                sb.append("KDF: ").append(vault.kdfAlgorithm()).append(" (").append(vault.kdfIterations()).append(" iterations)\n");
                sb.append("Last Backup: ").append(vault.lastBackupAt() != null ? FormatUtils.formatTimestamp(vault.lastBackupAt()) : "Never").append("\n");
                sb.append("NOTE: Encrypted vaults require the vault password OR vault recovery key.\n");
                sb.append("      Without either secret, encrypted data CANNOT be decrypted.\n\n");
            }
        }

        return sb.toString();
    }
}
