package com.filza.lock.model;

import java.time.Instant;

public record ProtectedItem(
        String id,
        String name,
        String path,
        ItemType itemType,
        ProtectionMode protectionMode,
        LockStatus status,
        long sizeBytes,
        String passwordVerifier,
        String recoveryKeyVerifier,
        boolean hasRecoveryKey,
        String originalSddl,
        String ownerSid,
        boolean inheritanceProtected,
        String userSid,
        String filesystem,
        String lastError,
        Instant createdAt,
        Instant lastModifiedAt,
        Instant lastStatusChangedAt,
        String originalPath,
        String launcherPath,
        String displayAlias,
        String discreetIconPath,
        boolean discreetHiddenAttr
) {
    /** Backwards-compatible constructor without double-click launcher or discreet presentation fields. */
    public ProtectedItem(
            String id, String name, String path, ItemType itemType, ProtectionMode protectionMode,
            LockStatus status, long sizeBytes, String passwordVerifier, String recoveryKeyVerifier,
            boolean hasRecoveryKey, String originalSddl, String ownerSid, boolean inheritanceProtected,
            String userSid, String filesystem, String lastError, Instant createdAt,
            Instant lastModifiedAt, Instant lastStatusChangedAt
    ) {
        this(id, name, path, itemType, protectionMode, status, sizeBytes, passwordVerifier,
                recoveryKeyVerifier, hasRecoveryKey, originalSddl, ownerSid, inheritanceProtected,
                userSid, filesystem, lastError, createdAt, lastModifiedAt, lastStatusChangedAt,
                null, null, null, null, false);
    }

    /** Backwards-compatible constructor with double-click launcher fields only. */
    public ProtectedItem(
            String id, String name, String path, ItemType itemType, ProtectionMode protectionMode,
            LockStatus status, long sizeBytes, String passwordVerifier, String recoveryKeyVerifier,
            boolean hasRecoveryKey, String originalSddl, String ownerSid, boolean inheritanceProtected,
            String userSid, String filesystem, String lastError, Instant createdAt,
            Instant lastModifiedAt, Instant lastStatusChangedAt, String originalPath, String launcherPath
    ) {
        this(id, name, path, itemType, protectionMode, status, sizeBytes, passwordVerifier,
                recoveryKeyVerifier, hasRecoveryKey, originalSddl, ownerSid, inheritanceProtected,
                userSid, filesystem, lastError, createdAt, lastModifiedAt, lastStatusChangedAt,
                originalPath, launcherPath, null, null, false);
    }

    public boolean hasDoubleClickLauncher() {
        return launcherPath != null && !launcherPath.isBlank()
                && originalPath != null && !originalPath.isBlank();
    }

    public boolean hasDisplayAlias() {
        return displayAlias != null && !displayAlias.isBlank();
    }

    /**
     * Returns the user-facing display label respecting Discreet Presentation preferences.
     */
    public String effectiveDisplayName(boolean discreetEnabled, boolean showOriginalNames) {
        if (discreetEnabled && !showOriginalNames && hasDisplayAlias()) {
            return displayAlias;
        }
        return hasDisplayAlias() && discreetEnabled ? displayAlias : name;
    }

    public String displayPath() {
        return (originalPath != null && !originalPath.isBlank()) ? originalPath : path;
    }

    public ProtectedItem withStatus(LockStatus newStatus, String newError, Instant changedAt) {
        return new ProtectedItem(
                id, name, path, itemType, protectionMode, newStatus, sizeBytes,
                passwordVerifier, recoveryKeyVerifier, hasRecoveryKey,
                originalSddl, ownerSid, inheritanceProtected, userSid, filesystem,
                newError, createdAt, lastModifiedAt, changedAt, originalPath, launcherPath,
                displayAlias, discreetIconPath, discreetHiddenAttr
        );
    }

    public ProtectedItem withPassword(String newPasswordVerifier, Instant changedAt) {
        return new ProtectedItem(
                id, name, path, itemType, protectionMode, status, sizeBytes,
                newPasswordVerifier, recoveryKeyVerifier, hasRecoveryKey,
                originalSddl, ownerSid, inheritanceProtected, userSid, filesystem,
                lastError, createdAt, lastModifiedAt, changedAt, originalPath, launcherPath,
                displayAlias, discreetIconPath, discreetHiddenAttr
        );
    }

    public ProtectedItem withRecoveryKey(String newRecoveryVerifier, Instant changedAt) {
        return new ProtectedItem(
                id, name, path, itemType, protectionMode, status, sizeBytes,
                passwordVerifier, newRecoveryVerifier, newRecoveryVerifier != null && !newRecoveryVerifier.isBlank(),
                originalSddl, ownerSid, inheritanceProtected, userSid, filesystem,
                lastError, createdAt, lastModifiedAt, changedAt, originalPath, launcherPath,
                displayAlias, discreetIconPath, discreetHiddenAttr
        );
    }

    public ProtectedItem withSize(long newSizeBytes, Instant newModified) {
        return new ProtectedItem(
                id, name, path, itemType, protectionMode, status, newSizeBytes,
                passwordVerifier, recoveryKeyVerifier, hasRecoveryKey,
                originalSddl, ownerSid, inheritanceProtected, userSid, filesystem,
                lastError, createdAt, newModified != null ? newModified : lastModifiedAt, lastStatusChangedAt,
                originalPath, launcherPath, displayAlias, discreetIconPath, discreetHiddenAttr
        );
    }

    public ProtectedItem withSnapshot(AclSnapshot snapshot, Instant changedAt) {
        return new ProtectedItem(
                id, name, path, itemType, protectionMode, status, sizeBytes,
                passwordVerifier, recoveryKeyVerifier, hasRecoveryKey,
                snapshot.sddl(), snapshot.ownerSid(), snapshot.inheritanceProtected(),
                snapshot.userSid(), snapshot.filesystem(),
                lastError, createdAt, lastModifiedAt, changedAt, originalPath, launcherPath,
                displayAlias, discreetIconPath, discreetHiddenAttr
        );
    }

    public ProtectedItem withLauncher(String newBackingPath, String newOriginalPath, String newLauncherPath, Instant changedAt) {
        return new ProtectedItem(
                id, name, newBackingPath, itemType, protectionMode, status, sizeBytes,
                passwordVerifier, recoveryKeyVerifier, hasRecoveryKey,
                originalSddl, ownerSid, inheritanceProtected, userSid, filesystem,
                lastError, createdAt, lastModifiedAt, changedAt, newOriginalPath, newLauncherPath,
                displayAlias, discreetIconPath, discreetHiddenAttr
        );
    }

    public ProtectedItem withDiscreetPresentation(String newAlias, String newIconPath, boolean newHiddenAttr, Instant changedAt) {
        String cleanAlias = (newAlias != null && !newAlias.isBlank()) ? newAlias.trim() : null;
        String cleanIcon = (newIconPath != null && !newIconPath.isBlank()) ? newIconPath.trim() : null;
        return new ProtectedItem(
                id, name, path, itemType, protectionMode, status, sizeBytes,
                passwordVerifier, recoveryKeyVerifier, hasRecoveryKey,
                originalSddl, ownerSid, inheritanceProtected, userSid, filesystem,
                lastError, createdAt, lastModifiedAt, changedAt, originalPath, launcherPath,
                cleanAlias, cleanIcon, newHiddenAttr
        );
    }
}
