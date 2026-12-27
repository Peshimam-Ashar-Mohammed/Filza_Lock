package com.filza.lock.model;

public enum ActivityEventType {
    SETUP_COMPLETED("Setup Completed"),
    LOGIN_SUCCESS("Login Succeeded"),
    LOGIN_FAILED("Authentication Failed"),
    SESSION_LOCKED("Session Locked"),
    AUTO_LOCK_TRIGGERED("Auto-Lock Triggered"),
    MASTER_PASSWORD_CHANGED("Master Password Changed"),
    MASTER_RECOVERY_USED("Master Recovery Used"),
    RECOVERY_KEY_ROTATED("Recovery Key Rotated"),
    ITEM_PROTECTED("Item Protected"),
    ITEM_UNLOCKED("Item Unlocked"),
    ITEM_RELOCKED("Item Relocked"),
    ITEM_UNLOCK_FAILED("Item Auth Failed"),
    ITEM_PASSWORD_CHANGED("Item Password Changed"),
    ITEM_RECOVERY_USED("Item Recovery Used"),
    PROTECTION_REMOVED("Protection Removed"),
    ITEM_REMOVED_FROM_LIST("Removed From Management"),
    RESTORATION_COMPLETED("ACL Restoration Verified"),
    RESTORATION_FAILED("ACL Restoration Failed"),
    VAULT_CREATED("Vault Created"),
    VAULT_UNLOCKED("Vault Unlocked"),
    VAULT_LOCKED("Vault Locked"),
    VAULT_AUTH_FAILED("Vault Auth Failed"),
    VAULT_ENCRYPT_COMPLETED("Encryption Completed"),
    VAULT_DECRYPT_COMPLETED("Decryption Completed"),
    VAULT_VERIFIED("Vault Integrity Verified"),
    VAULT_BACKUP_CREATED("Vault Backup Created"),
    VAULT_PASSWORD_CHANGED("Vault Password Changed"),
    VAULT_RECOVERY_USED("Vault Recovery Used"),
    EXPLORER_INTEGRATION_CHANGED("Explorer Integration Updated"),
    SETTINGS_UPDATED("Settings Updated"),
    CRASH_RECOVERY("Crash Recovery Performed"),
    UNINSTALL_PREP_EXECUTED("Uninstall Prep Executed");

    private final String displayName;

    ActivityEventType(String displayName) {
        this.displayName = displayName;
    }

    public String getDisplayName() {
        return displayName;
    }
}
