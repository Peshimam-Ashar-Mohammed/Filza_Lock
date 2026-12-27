package com.filza.lock.model;

public enum LockStatus {
    LOCKED("Locked"),
    UNLOCKED("Unlocked"),
    PENDING_LOCK("Pending Lock"),
    PENDING_UNLOCK("Pending Unlock"),
    MISSING("Missing"),
    ERROR("Error");

    private final String displayName;

    LockStatus(String displayName) {
        this.displayName = displayName;
    }

    public String getDisplayName() {
        return displayName;
    }
}
