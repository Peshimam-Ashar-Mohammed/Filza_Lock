package com.filza.lock.windows;

import com.filza.lock.model.AclSnapshot;
import com.filza.lock.model.FilesystemInfo;

import java.nio.file.Path;

/**
 * Abstraction for platform-specific file access-control protection.
 */
public interface FileProtectionProvider {

    boolean isSupportedPlatform();

    FilesystemInfo inspectFilesystem(Path path);

    boolean isReparsePointOrSymlink(Path path);

    AclSnapshot captureSnapshot(Path path);

    void applyRestrictiveAcl(Path path, boolean isDirectory, AclSnapshot snapshot);

    void restoreSnapshot(Path path, AclSnapshot snapshot);

    boolean verifyLocked(Path path, boolean isDirectory, AclSnapshot snapshot);

    boolean verifyAccessible(Path path, boolean isDirectory);

    String getCurrentUserSid();

    String getLimitationNotice();
}
