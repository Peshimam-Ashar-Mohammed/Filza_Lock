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
        Instant lastStatusChangedAt
) {
    public ProtectedItem withStatus(LockStatus newStatus, String newError, Instant changedAt) {
        return new ProtectedItem(
                id, name, path, itemType, protectionMode, newStatus, sizeBytes,
                passwordVerifier, recoveryKeyVerifier, hasRecoveryKey,
                originalSddl, ownerSid, inheritanceProtected, userSid, filesystem,
                newError, createdAt, lastModifiedAt, changedAt
        );
    }

    public ProtectedItem withPassword(String newPasswordVerifier, Instant changedAt) {
        return new ProtectedItem(
                id, name, path, itemType, protectionMode, status, sizeBytes,
                newPasswordVerifier, recoveryKeyVerifier, hasRecoveryKey,
                originalSddl, ownerSid, inheritanceProtected, userSid, filesystem,
                lastError, createdAt, lastModifiedAt, changedAt
        );
    }

    public ProtectedItem withRecoveryKey(String newRecoveryVerifier, Instant changedAt) {
        return new ProtectedItem(
                id, name, path, itemType, protectionMode, status, sizeBytes,
                passwordVerifier, newRecoveryVerifier, newRecoveryVerifier != null && !newRecoveryVerifier.isBlank(),
                originalSddl, ownerSid, inheritanceProtected, userSid, filesystem,
                lastError, createdAt, lastModifiedAt, changedAt
        );
    }

    public ProtectedItem withSize(long newSizeBytes, Instant newModified) {
        return new ProtectedItem(
                id, name, path, itemType, protectionMode, status, newSizeBytes,
                passwordVerifier, recoveryKeyVerifier, hasRecoveryKey,
                originalSddl, ownerSid, inheritanceProtected, userSid, filesystem,
                lastError, createdAt, newModified != null ? newModified : lastModifiedAt, lastStatusChangedAt
        );
    }

    public ProtectedItem withSnapshot(AclSnapshot snapshot, Instant changedAt) {
        return new ProtectedItem(
                id, name, path, itemType, protectionMode, status, sizeBytes,
                passwordVerifier, recoveryKeyVerifier, hasRecoveryKey,
                snapshot.sddl(), snapshot.ownerSid(), snapshot.inheritanceProtected(),
                snapshot.userSid(), snapshot.filesystem(),
                lastError, createdAt, lastModifiedAt, changedAt
        );
    }
}
