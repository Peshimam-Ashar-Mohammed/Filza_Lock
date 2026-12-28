package com.filza.lock.windows;

import com.filza.lock.model.AclSnapshot;
import com.filza.lock.model.FilesystemInfo;

import java.nio.file.Path;

/**
 * Abstraction for platform-specific file access-control protection.
 */
public interface FileProtectionProvider {

    /**
     * Structured outcome from independently reading back and inspecting the live ACL.
     */
    record AclVerificationResult(
            boolean locked,
            boolean daclProtected,
            int deniedMask,
            int requiredDenyMask,
            boolean inheritanceValid,
            String targetSid,
            String diagnostic
    ) {}

    boolean isSupportedPlatform();

    FilesystemInfo inspectFilesystem(Path path);

    boolean isReparsePointOrSymlink(Path path);

    default boolean hasMultipleHardLinks(Path path) {
        return false;
    }

    default java.util.Optional<WindowsFileIdentityUtil.FileIdentity> inspectFileIdentity(Path path) {
        return java.util.Optional.empty();
    }

    AclSnapshot captureSnapshot(Path path);

    void applyRestrictiveAcl(Path path, boolean isDirectory, AclSnapshot snapshot);

    void restoreSnapshot(Path path, AclSnapshot snapshot);

    boolean verifyLocked(Path path, boolean isDirectory, AclSnapshot snapshot);

    default AclVerificationResult verifyLockedDetailed(Path path, boolean isDirectory, AclSnapshot snapshot) {
        boolean ok = verifyLocked(path, isDirectory, snapshot);
        return new AclVerificationResult(ok, ok, ok ? 1 : 0, 1, ok,
                snapshot != null ? snapshot.userSid() : "", ok ? "Locked (provider check)" : "Not locked");
    }

    boolean verifyAccessible(Path path, boolean isDirectory);

    String getCurrentUserSid();

    String getLimitationNotice();
}
