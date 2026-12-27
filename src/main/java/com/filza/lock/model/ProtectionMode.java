package com.filza.lock.model;

public enum ProtectionMode {
    STANDARD_LOCK("Standard Lock"),
    ENCRYPTED_VAULT("Encrypted Vault");

    private final String displayName;

    ProtectionMode(String displayName) {
        this.displayName = displayName;
    }

    public String getDisplayName() {
        return displayName;
    }
}
