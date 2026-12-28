package com.filza.lock.service;

import com.filza.lock.model.AclSnapshot;
import com.filza.lock.model.ActivityEventType;
import com.filza.lock.model.FilesystemInfo;
import com.filza.lock.model.ItemType;
import com.filza.lock.model.LockStatus;
import com.filza.lock.model.ProtectedItem;
import com.filza.lock.model.ProtectionMode;
import com.filza.lock.recovery.RecoveryKeyService;
import com.filza.lock.security.PasswordHasher;
import com.filza.lock.security.PasswordPolicy;
import com.filza.lock.security.SensitiveData;
import com.filza.lock.storage.ProtectedItemRepository;
import com.filza.lock.windows.FileProtectionProvider;
import com.filza.lock.windows.WindowsFilesystemUtil;
import com.filza.lock.windows.WindowsProtectionException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Core Standard Lock service. Manages NTFS ACL capture, restrictive locking, password-verified
 * unlocking, relocking, password change, recovery, crash recovery, and safe removal.
 */
public final class LockService {
    private static final Logger log = LoggerFactory.getLogger(LockService.class);

    public record OperationResult(boolean success, String message, ProtectedItem item) {
        public static OperationResult ok(String msg, ProtectedItem item) { return new OperationResult(true, msg, item); }
        public static OperationResult fail(String msg) { return new OperationResult(false, msg, null); }
        public static OperationResult fail(String msg, ProtectedItem item) { return new OperationResult(false, msg, item); }
    }

    private final ProtectedItemRepository repository;
    private final FileProtectionProvider protectionProvider;
    private final PasswordHasher hasher;
    private final RecoveryKeyService recoveryKeyService;
    private final ActivityLogService activityLog;
    private final com.filza.lock.security.RateLimitService rateLimiter;
    private volatile com.filza.lock.ipc.ProtectionServiceClient serviceClient;

    private final Object operationLock = new Object();

    public void setServiceClient(com.filza.lock.ipc.ProtectionServiceClient client) {
        this.serviceClient = client;
    }

    public LockService(
            ProtectedItemRepository repository,
            FileProtectionProvider protectionProvider,
            PasswordHasher hasher,
            RecoveryKeyService recoveryKeyService,
            ActivityLogService activityLog
    ) {
        this(repository, protectionProvider, hasher, recoveryKeyService, activityLog, null);
    }

    public LockService(
            ProtectedItemRepository repository,
            FileProtectionProvider protectionProvider,
            PasswordHasher hasher,
            RecoveryKeyService recoveryKeyService,
            ActivityLogService activityLog,
            com.filza.lock.security.RateLimitService rateLimiter
    ) {
        this.repository = repository;
        this.protectionProvider = protectionProvider;
        this.hasher = hasher;
        this.recoveryKeyService = recoveryKeyService;
        this.activityLog = activityLog;
        this.rateLimiter = rateLimiter;
    }

    public List<ProtectedItem> getAllItems() {
        return repository.findAll();
    }

    public Optional<ProtectedItem> findByPath(Path path) {
        if (path == null) return Optional.empty();
        return repository.findByPathIgnoreCase(path.toAbsolutePath().normalize().toString());
    }

    public Optional<ProtectedItem> findById(String id) {
        return repository.findById(id);
    }

    public FilesystemInfo inspectPath(Path path) {
        return protectionProvider.inspectFilesystem(path);
    }

    public String getSecurityLimitationNotice() {
        return protectionProvider.getLimitationNotice();
    }

    public OperationResult lockNewItem(
            Path rawPath,
            char[] password,
            char[] confirmPassword,
            String optionalRecoveryKey
    ) {
        return lockNewItem(rawPath, password, confirmPassword, optionalRecoveryKey, false);
    }

    public OperationResult lockNewItem(
            Path rawPath,
            char[] password,
            char[] confirmPassword,
            String optionalRecoveryKey,
            boolean enableDoubleClickLauncher
    ) {
        try {
            String validation = PasswordPolicy.validate(password, confirmPassword);
            if (validation != null) {
                return OperationResult.fail(validation);
            }
            if (rawPath == null) {
                return OperationResult.fail("No file or folder selected.");
            }
            Path path = rawPath.toAbsolutePath().normalize();
            if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
                return OperationResult.fail("The selected file or folder does not exist.");
            }
            if (WindowsFilesystemUtil.isProtectedSystemRoot(path)) {
                return OperationResult.fail("Refusing to lock a Windows system or drive root directory.");
            }
            if (protectionProvider.isReparsePointOrSymlink(path)) {
                return OperationResult.fail(
                        "Symbolic links, junctions, and reparse points cannot be protected with Standard Lock.");
            }
            if (protectionProvider.hasMultipleHardLinks(path)) {
                return OperationResult.fail(
                        "Files with multiple NTFS hard links cannot be safely locked in place (another directory entry would still expose the file). Use Encrypted Vault instead.");
            }
            var initialIdentity = protectionProvider.inspectFileIdentity(path);

            synchronized (operationLock) {
                if (repository.findByPathIgnoreCase(path.toString()).isPresent()) {
                    return OperationResult.fail("This file or folder is already managed by FilzaLock.");
                }

                FilesystemInfo fsInfo = protectionProvider.inspectFilesystem(path);
                if (!fsInfo.supportsNtfsAcls()) {
                    return OperationResult.fail(fsInfo.reason());
                }

                boolean isDir = Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS);
                long size = WindowsFilesystemUtil.safeCalculateSize(path, null);
                Instant modified = getLastModified(path);

                // Step 1: Capture exact original security descriptor BEFORE mutating anything
                AclSnapshot snapshot = protectionProvider.captureSnapshot(path);

                String pwVerifier = hasher.hash(password);
                String recVerifier = null;
                boolean hasRec = false;
                if (optionalRecoveryKey != null && !optionalRecoveryKey.isBlank()) {
                    if (!RecoveryKeyService.hasValidFormat(optionalRecoveryKey)) {
                        return OperationResult.fail("Item recovery key has an invalid format.");
                    }
                    recVerifier = recoveryKeyService.hashRecoveryKey(optionalRecoveryKey);
                    hasRec = true;
                }

                boolean useLauncher = enableDoubleClickLauncher && WindowsFilesystemUtil.isWindows()
                        && path.getParent() != null;
                Path originalPath = path;
                Path targetPath = path;
                Path launcherPath = null;
                if (useLauncher) {
                    targetPath = com.filza.lock.windows.WindowsShortcutService.resolveBackingPath(originalPath);
                    launcherPath = com.filza.lock.windows.WindowsShortcutService.resolveLauncherPath(originalPath);
                    if (Files.exists(launcherPath, LinkOption.NOFOLLOW_LINKS)) {
                        return OperationResult.fail("A shortcut already exists at: " + launcherPath.getFileName());
                    }
                }

                Instant now = Instant.now();
                String itemName = originalPath.getFileName() != null ? originalPath.getFileName().toString() : originalPath.toString();

                // Step 2: Persist PENDING_LOCK record with full original snapshot first (crash safety!)
                ProtectedItem pending = new ProtectedItem(
                        UUID.randomUUID().toString(),
                        itemName,
                        targetPath.toString(),
                        isDir ? ItemType.FOLDER : ItemType.FILE,
                        ProtectionMode.STANDARD_LOCK,
                        LockStatus.PENDING_LOCK,
                        size,
                        pwVerifier,
                        recVerifier,
                        hasRec,
                        snapshot.sddl(),
                        snapshot.ownerSid(),
                        snapshot.inheritanceProtected(),
                        snapshot.userSid(),
                        snapshot.filesystem(),
                        null,
                        now,
                        modified,
                        now,
                        useLauncher ? originalPath.toString() : null,
                        useLauncher ? launcherPath.toString() : null
                );
                repository.insert(pending);

                // Step 3: Optionally set up Double-Click PIN Launcher (.lnk) + hidden backing path, then apply ACL
                boolean renamed = false;
                boolean shortcutCreated = false;
                try {
                    if (useLauncher) {
                        Files.move(originalPath, targetPath);
                        renamed = true;
                        com.filza.lock.windows.WindowsShortcutService.createDoubleClickLauncher(
                                launcherPath, targetPath, itemName);
                        shortcutCreated = true;
                        com.filza.lock.windows.WindowsShortcutService.setHiddenSystem(targetPath, true);
                    }

                    // TOCTOU revalidation immediately before mutating ACLs (including object identity)
                    if (!Files.exists(targetPath, LinkOption.NOFOLLOW_LINKS)
                            || protectionProvider.isReparsePointOrSymlink(targetPath)
                            || protectionProvider.hasMultipleHardLinks(targetPath)) {
                        throw new WindowsProtectionException("Target changed or became a symlink/reparse point/hard link before ACL application.");
                    }
                    var postIdentity = protectionProvider.inspectFileIdentity(targetPath);
                    if (initialIdentity.isPresent() && postIdentity.isPresent()
                            && !initialIdentity.get().sameObjectAs(postIdentity.get())) {
                        throw new WindowsProtectionException("Target filesystem identity changed during lock operation (TOCTOU detected).");
                    }
                    protectionProvider.applyRestrictiveAcl(targetPath, isDir, snapshot);
                    var verifyRes = protectionProvider.verifyLockedDetailed(targetPath, isDir, snapshot);
                    if (!verifyRes.locked()) {
                        throw new WindowsProtectionException("Lock verification failed (" + verifyRes.diagnostic() + ").");
                    }
                    var finalIdentity = protectionProvider.inspectFileIdentity(targetPath);
                    if (initialIdentity.isPresent() && finalIdentity.isPresent()
                            && !initialIdentity.get().sameObjectAs(finalIdentity.get())) {
                        throw new WindowsProtectionException("Target filesystem identity changed after ACL verification (TOCTOU detected).");
                    }

                    ProtectedItem locked = pending.withStatus(LockStatus.LOCKED, null, Instant.now());
                    repository.update(locked);
                    syncServiceState(locked);
                    activityLog.record(ActivityEventType.ITEM_PROTECTED, locked.name(), locked.displayPath(), "SUCCESS",
                            useLauncher
                                    ? "Standard Lock + Double-Click PIN Launcher applied on " + fsInfo.filesystemName() + "."
                                    : "Standard Lock applied and verified on " + fsInfo.filesystemName() + ".");
                    String msg = useLauncher
                            ? "Protected \"" + locked.name() + "\". Double-click it in Explorer to enter your PIN."
                            : "Protected \"" + locked.name() + "\" with Standard Lock.";
                    return OperationResult.ok(msg, locked);
                } catch (Exception ex) {
                    log.error("Failed applying lock to {}: {}", originalPath, ex.getMessage());
                    try {
                        if (Files.exists(targetPath, LinkOption.NOFOLLOW_LINKS)) {
                            protectionProvider.restoreSnapshot(targetPath, snapshot);
                        }
                        if (shortcutCreated) {
                            com.filza.lock.windows.WindowsShortcutService.deleteLauncherQuietly(launcherPath);
                        }
                        if (renamed && Files.exists(targetPath, LinkOption.NOFOLLOW_LINKS)
                                && !Files.exists(originalPath, LinkOption.NOFOLLOW_LINKS)) {
                            com.filza.lock.windows.WindowsShortcutService.setHiddenSystem(targetPath, false);
                            Files.move(targetPath, originalPath);
                        }
                    } catch (Exception restoreEx) {
                        log.error("Rollback failed for {}: {}", originalPath, restoreEx.getMessage());
                        ProtectedItem errItem = pending.withStatus(LockStatus.ERROR,
                                "Lock and automatic rollback failed: " + restoreEx.getMessage(), Instant.now());
                        repository.update(errItem);
                        activityLog.record(ActivityEventType.RESTORATION_FAILED, pending.name(), pending.displayPath(),
                                "ERROR", "Rollback failed after lock error.");
                        return OperationResult.fail("Lock failed and rollback needs attention: " + restoreEx.getMessage(), errItem);
                    }
                    repository.deleteById(pending.id());
                    return OperationResult.fail("Could not lock item: " + ex.getMessage());
                }
            }
        } finally {
            SensitiveData.wipe(password);
            SensitiveData.wipe(confirmPassword);
        }
    }

    /**
     * Upgrades an existing Standard Lock item (like an already-locked folder) to have a Windows
     * double-click .lnk PIN launcher so double-clicking it opens FilzaLock's PIN prompt.
     */
    public OperationResult enableDoubleClickLauncher(String itemId, char[] itemPassword) {
        try {
            synchronized (operationLock) {
                ProtectedItem item = repository.findById(itemId).orElse(null);
                if (item == null) return OperationResult.fail("Item not found.");
                if (item.hasDoubleClickLauncher()) {
                    return OperationResult.ok("Double-Click PIN Launcher is already enabled for \"" + item.name() + "\".", item);
                }
                if (!WindowsFilesystemUtil.isWindows()) {
                    return OperationResult.fail("Double-Click PIN Launchers are only supported on Windows.");
                }
                if (!hasher.verify(itemPassword, item.passwordVerifier())) {
                    activityLog.record(ActivityEventType.ITEM_UNLOCK_FAILED, item.name(), item.displayPath(), "DENIED",
                            "Incorrect PIN/password while enabling Double-Click Launcher.");
                    return OperationResult.fail("Incorrect PIN / password.");
                }

                Path originalPath = Paths.get(item.path()).toAbsolutePath().normalize();
                if (!Files.exists(originalPath, LinkOption.NOFOLLOW_LINKS) || originalPath.getParent() == null) {
                    return OperationResult.fail("Target path does not exist or cannot host a launcher: " + originalPath);
                }

                Path backingPath = com.filza.lock.windows.WindowsShortcutService.resolveBackingPath(originalPath);
                Path launcherPath = com.filza.lock.windows.WindowsShortcutService.resolveLauncherPath(originalPath);
                if (Files.exists(launcherPath, LinkOption.NOFOLLOW_LINKS)) {
                    return OperationResult.fail("A shortcut already exists at: " + launcherPath.getFileName());
                }

                AclSnapshot snapshot = toSnapshot(item);
                boolean isDir = item.itemType() == ItemType.FOLDER;
                boolean wasLocked = item.status() != LockStatus.UNLOCKED;
                boolean renamed = false;
                boolean shortcutCreated = false;

                try {
                    if (wasLocked) {
                        protectionProvider.restoreSnapshot(originalPath, snapshot);
                    }
                    Files.move(originalPath, backingPath);
                    renamed = true;
                    com.filza.lock.windows.WindowsShortcutService.createDoubleClickLauncher(
                            launcherPath, backingPath, item.name());
                    shortcutCreated = true;
                    com.filza.lock.windows.WindowsShortcutService.setHiddenSystem(backingPath, true);

                    if (wasLocked) {
                        protectionProvider.applyRestrictiveAcl(backingPath, isDir, snapshot);
                    }

                    ProtectedItem updated = item.withLauncher(
                            backingPath.toString(), originalPath.toString(), launcherPath.toString(), Instant.now());
                    repository.update(updated);
                    activityLog.record(ActivityEventType.ITEM_PROTECTED, updated.name(), updated.displayPath(), "SUCCESS",
                            "Enabled Double-Click PIN Launcher.");
                    return OperationResult.ok(
                            "Double-Click PIN Launcher enabled for \"" + updated.name() + "\"!\nDouble-click it in Explorer to enter your PIN.",
                            updated);
                } catch (Exception ex) {
                    try {
                        if (shortcutCreated) com.filza.lock.windows.WindowsShortcutService.deleteLauncherQuietly(launcherPath);
                        if (renamed && Files.exists(backingPath, LinkOption.NOFOLLOW_LINKS)) {
                            protectionProvider.restoreSnapshot(backingPath, snapshot);
                            com.filza.lock.windows.WindowsShortcutService.setHiddenSystem(backingPath, false);
                            Files.move(backingPath, originalPath);
                        }
                        if (wasLocked && Files.exists(originalPath, LinkOption.NOFOLLOW_LINKS)) {
                            protectionProvider.applyRestrictiveAcl(originalPath, isDir, snapshot);
                        }
                    } catch (Exception ignored) {}
                    return OperationResult.fail("Could not enable Double-Click PIN Launcher: " + ex.getMessage()
                            + "\nClose any open windows showing this folder and try again.");
                }
            }
        } finally {
            SensitiveData.wipe(itemPassword);
        }
    }

    public OperationResult openItemInSystemApp(ProtectedItem item) {
        if (item == null) return OperationResult.fail("Item not found.");
        Path path = Paths.get(item.path());
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            return OperationResult.fail("File or folder no longer exists on disk: " + item.path());
        }
        try {
            if (java.awt.Desktop.isDesktopSupported()
                    && java.awt.Desktop.getDesktop().isSupported(java.awt.Desktop.Action.OPEN)) {
                java.awt.Desktop.getDesktop().open(path.toFile());
                return OperationResult.ok("Opened \"" + item.name() + "\".", item);
            }
        } catch (Exception ex) {
            log.warn("Desktop.open failed for {}, falling back to explorer.exe: {}", path, ex.getMessage());
        }
        try {
            if (WindowsFilesystemUtil.isWindows()) {
                new ProcessBuilder("explorer.exe", path.toAbsolutePath().normalize().toString()).start();
                return OperationResult.ok("Opened \"" + item.name() + "\".", item);
            }
            return OperationResult.fail("No supported desktop opener available.");
        } catch (Exception ex) {
            return OperationResult.fail("Could not open item: " + ex.getMessage(), item);
        }
    }

    /**
     * Android App Lock-style temporary view: verifies PIN/password, temporarily restores NTFS ACL,
     * and opens the file/folder in its default Windows application. Keeps protection managed so the
     * user can relock with one click after viewing.
     */
    public OperationResult unlockAndView(String itemId, char[] password) {
        ProtectedItem existing = repository.findById(itemId).orElse(null);
        if (existing == null) {
            SensitiveData.wipe(password);
            return OperationResult.fail("Protected item not found.");
        }
        OperationResult unlockRes;
        if (existing.status() == LockStatus.UNLOCKED) {
            // Still require PIN/password verification before opening!
            boolean ok = hasher.verify(password, existing.passwordVerifier());
            SensitiveData.wipe(password);
            if (!ok) {
                activityLog.record(ActivityEventType.ITEM_UNLOCK_FAILED, existing.name(), existing.path(),
                        "DENIED", "Incorrect PIN/password supplied for viewing.");
                return OperationResult.fail("Incorrect PIN / password for \"" + existing.name() + "\".");
            }
            unlockRes = OperationResult.ok("Verified.", existing);
        } else {
            unlockRes = unlockItem(itemId, password);
            if (!unlockRes.success()) {
                return unlockRes;
            }
        }
        OperationResult openRes = openItemInSystemApp(unlockRes.item());
        if (!openRes.success()) {
            return OperationResult.ok(
                    "Unlocked \"" + unlockRes.item().name() + "\", but auto-open failed: " + openRes.message(),
                    unlockRes.item()
            );
        }
        return OperationResult.ok(
                "Opened \"" + unlockRes.item().name() + "\" for temporary viewing. Click Relock when done.",
                unlockRes.item()
        );
    }

    /**
     * Relocks every currently unlocked (temporarily viewed) item.
     */
    public int relockAllUnlocked() {
        int count = 0;
        for (ProtectedItem item : repository.findAll()) {
            if (item.status() == LockStatus.UNLOCKED) {
                if (relockItem(item.id()).success()) {
                    count++;
                }
            }
        }
        return count;
    }

    public OperationResult unlockItem(String itemId, char[] password) {
        try {
            synchronized (operationLock) {
                ProtectedItem item = repository.findById(itemId).orElse(null);
                if (item == null) return OperationResult.fail("Protected item not found.");

                String scope = com.filza.lock.security.RateLimitService.itemScope(itemId);
                if (rateLimiter != null && rateLimiter.isLockedOut(scope)) {
                    return OperationResult.fail(rateLimiter.lockoutMessage(scope));
                }

                if (!hasher.verify(password, item.passwordVerifier())) {
                    if (rateLimiter != null) rateLimiter.recordFailure(scope);
                    activityLog.record(ActivityEventType.ITEM_UNLOCK_FAILED, item.name(), item.path(), "DENIED",
                            "Incorrect password supplied.");
                    if (rateLimiter != null && rateLimiter.isLockedOut(scope)) {
                        return OperationResult.fail(rateLimiter.lockoutMessage(scope));
                    }
                    return OperationResult.fail("Incorrect password for \"" + item.name() + "\".");
                }
                if (rateLimiter != null) rateLimiter.recordSuccess(scope);

                Path path = Paths.get(item.path());
                if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
                    ProtectedItem missing = item.withStatus(LockStatus.MISSING, "Path no longer exists on disk.", Instant.now());
                    repository.update(missing);
                    return OperationResult.fail("The item is missing or its drive is disconnected.", missing);
                }

                AclSnapshot snapshot = toSnapshot(item);
                boolean isDir = item.itemType() == ItemType.FOLDER;

                ProtectedItem pending = item.withStatus(LockStatus.PENDING_UNLOCK, null, Instant.now());
                repository.update(pending);

                try {
                    protectionProvider.restoreSnapshot(path, snapshot);
                    if (!protectionProvider.verifyAccessible(path, isDir)) {
                        ProtectedItem err = pending.withStatus(LockStatus.ERROR,
                                "ACL restored, but item could not be verified as accessible.", Instant.now());
                        repository.update(err);
                        activityLog.record(ActivityEventType.RESTORATION_FAILED, item.name(), item.path(),
                                "WARNING", "Restored ACL could not be verified.");
                        return OperationResult.fail("Permissions restored but accessibility check failed.", err);
                    }

                    ProtectedItem unlocked = pending.withStatus(LockStatus.UNLOCKED, null, Instant.now())
                            .withSize(WindowsFilesystemUtil.safeCalculateSize(path, null), getLastModified(path));
                    repository.update(unlocked);
                    syncServiceState(unlocked);
                    activityLog.record(ActivityEventType.ITEM_UNLOCKED, unlocked.name(), unlocked.path(), "SUCCESS",
                            "Original NTFS permissions restored.");
                    activityLog.record(ActivityEventType.RESTORATION_COMPLETED, unlocked.name(), unlocked.path(), "SUCCESS",
                            "Accessibility verified after unlock.");
                    return OperationResult.ok("Unlocked \"" + unlocked.name() + "\".", unlocked);
                } catch (Exception ex) {
                    ProtectedItem err = pending.withStatus(LockStatus.ERROR, ex.getMessage(), Instant.now());
                    repository.update(err);
                    activityLog.record(ActivityEventType.RESTORATION_FAILED, item.name(), item.path(), "ERROR",
                            ex.getMessage());
                    return OperationResult.fail("Failed to unlock: " + ex.getMessage(), err);
                }
            }
        } finally {
            SensitiveData.wipe(password);
        }
    }

    public OperationResult relockItem(String itemId) {
        synchronized (operationLock) {
            ProtectedItem item = repository.findById(itemId).orElse(null);
            if (item == null) return OperationResult.fail("Protected item not found.");

            Path path = Paths.get(item.path());
            if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
                ProtectedItem missing = item.withStatus(LockStatus.MISSING, "Path not found on disk.", Instant.now());
                repository.update(missing);
                return OperationResult.fail("Item is missing or its drive is disconnected.", missing);
            }
            if (protectionProvider.isReparsePointOrSymlink(path)) {
                return OperationResult.fail("Target has been replaced with a symlink/reparse point; refusing to relock.");
            }

            boolean isDir = item.itemType() == ItemType.FOLDER;
            // Refresh snapshot from currently accessible state
            AclSnapshot snapshot = protectionProvider.captureSnapshot(path);
            ProtectedItem withFreshSnap = item.withSnapshot(snapshot, Instant.now())
                    .withStatus(LockStatus.PENDING_LOCK, null, Instant.now());
            repository.update(withFreshSnap);

            try {
                protectionProvider.applyRestrictiveAcl(path, isDir, snapshot);
                if (!protectionProvider.verifyLocked(path, isDir, snapshot)) {
                    protectionProvider.restoreSnapshot(path, snapshot);
                    ProtectedItem restored = withFreshSnap.withStatus(LockStatus.UNLOCKED,
                            "Relock verification failed; original ACL restored.", Instant.now());
                    repository.update(restored);
                    return OperationResult.fail("Relock verification failed; original permissions restored.", restored);
                }

                ProtectedItem locked = withFreshSnap.withStatus(LockStatus.LOCKED, null, Instant.now());
                repository.update(locked);
                syncServiceState(locked);
                activityLog.record(ActivityEventType.ITEM_RELOCKED, locked.name(), locked.displayPath(), "SUCCESS",
                        "NTFS ACL reapplied. External apps with already-open handles may retain access until closed.");
                return OperationResult.ok(
                        "Relocked \"" + locked.name() + "\" (NTFS ACL reapplied). Note: any viewer app that already opened this item may continue accessing it until closed.",
                        locked);
            } catch (Exception ex) {
                try {
                    protectionProvider.restoreSnapshot(path, snapshot);
                } catch (Exception ignored) {}
                ProtectedItem err = withFreshSnap.withStatus(LockStatus.ERROR, ex.getMessage(), Instant.now());
                repository.update(err);
                return OperationResult.fail("Failed to relock: " + ex.getMessage(), err);
            }
        }
    }

    public OperationResult changeItemPassword(String itemId, char[] currentPassword, char[] newPassword, char[] confirm) {
        try {
            synchronized (operationLock) {
                ProtectedItem item = repository.findById(itemId).orElse(null);
                if (item == null) return OperationResult.fail("Item not found.");
                if (!hasher.verify(currentPassword, item.passwordVerifier())) {
                    activityLog.record(ActivityEventType.ITEM_UNLOCK_FAILED, item.name(), item.path(), "DENIED",
                            "Current item password verification failed.");
                    return OperationResult.fail("Current password is incorrect.");
                }
                String err = PasswordPolicy.validate(newPassword, confirm);
                if (err != null) return OperationResult.fail(err);

                ProtectedItem updated = item.withPassword(hasher.hash(newPassword), Instant.now());
                repository.update(updated);
                activityLog.record(ActivityEventType.ITEM_PASSWORD_CHANGED, item.name(), item.path(), "SUCCESS",
                        "Item password updated.");
                return OperationResult.ok("Password updated for \"" + item.name() + "\".", updated);
            }
        } finally {
            SensitiveData.wipe(currentPassword);
            SensitiveData.wipe(newPassword);
            SensitiveData.wipe(confirm);
        }
    }

    public OperationResult resetItemPasswordWithRecoveryKey(String itemId, String rawKey, char[] newPassword, char[] confirm) {
        try {
            synchronized (operationLock) {
                ProtectedItem item = repository.findById(itemId).orElse(null);
                if (item == null) return OperationResult.fail("Item not found.");
                String scope = com.filza.lock.security.RateLimitService.itemRecoveryScope(itemId);
                if (rateLimiter != null && rateLimiter.isLockedOut(scope)) {
                    return OperationResult.fail(rateLimiter.lockoutMessage(scope));
                }
                if (!item.hasRecoveryKey() || item.recoveryKeyVerifier() == null) {
                    return OperationResult.fail("This item does not have an item-specific recovery key configured.");
                }
                if (!recoveryKeyService.verifyRecoveryKey(rawKey, item.recoveryKeyVerifier())) {
                    if (rateLimiter != null) rateLimiter.recordFailure(scope);
                    activityLog.record(ActivityEventType.ITEM_UNLOCK_FAILED, item.name(), item.path(), "DENIED",
                            "Invalid item recovery key submitted.");
                    if (rateLimiter != null && rateLimiter.isLockedOut(scope)) {
                        return OperationResult.fail(rateLimiter.lockoutMessage(scope));
                    }
                    return OperationResult.fail("Invalid recovery key for this item.");
                }
                if (rateLimiter != null) {
                    rateLimiter.recordSuccess(scope);
                    rateLimiter.recordSuccess(com.filza.lock.security.RateLimitService.itemScope(itemId));
                }
                String err = PasswordPolicy.validate(newPassword, confirm);
                if (err != null) return OperationResult.fail(err);

                ProtectedItem updated = item.withPassword(hasher.hash(newPassword), Instant.now());
                repository.update(updated);
                activityLog.record(ActivityEventType.ITEM_RECOVERY_USED, item.name(), item.path(), "SUCCESS",
                        "Item password reset via item recovery key.");
                return OperationResult.ok("Password reset for \"" + item.name() + "\".", updated);
            }
        } finally {
            SensitiveData.wipe(newPassword);
            SensitiveData.wipe(confirm);
        }
    }

    public String rotateItemRecoveryKey(String itemId, char[] currentPassword) {
        try {
            synchronized (operationLock) {
                ProtectedItem item = repository.findById(itemId).orElse(null);
                if (item == null) throw new IllegalArgumentException("Item not found.");
                if (!hasher.verify(currentPassword, item.passwordVerifier())) {
                    throw new IllegalArgumentException("Current password is incorrect.");
                }
                String newKey = recoveryKeyService.generateRecoveryKey();
                ProtectedItem updated = item.withRecoveryKey(recoveryKeyService.hashRecoveryKey(newKey), Instant.now());
                repository.update(updated);
                activityLog.record(ActivityEventType.RECOVERY_KEY_ROTATED, item.name(), item.path(), "SUCCESS",
                        "Item recovery key rotated.");
                return newKey;
            }
        } finally {
            SensitiveData.wipe(currentPassword);
        }
    }

    /**
     * Permanently removes FilzaLock protection by restoring original ACLs, verifying accessibility,
     * and only then removing the item record. Never deletes user data.
     */
    public OperationResult removeProtection(String itemId, char[] itemPassword) {
        try {
            synchronized (operationLock) {
                ProtectedItem item = repository.findById(itemId).orElse(null);
                if (item == null) return OperationResult.fail("Item not found.");
                if (!hasher.verify(itemPassword, item.passwordVerifier())) {
                    activityLog.record(ActivityEventType.ITEM_UNLOCK_FAILED, item.name(), item.path(), "DENIED",
                            "Failed attempt to remove protection.");
                    return OperationResult.fail("Incorrect password.");
                }

                Path path = Paths.get(item.path());
                if (Files.exists(path, LinkOption.NOFOLLOW_LINKS) && item.status() != LockStatus.UNLOCKED) {
                    try {
                        protectionProvider.restoreSnapshot(path, toSnapshot(item));
                        if (!protectionProvider.verifyAccessible(path, item.itemType() == ItemType.FOLDER)) {
                            return OperationResult.fail(
                                    "Could not verify item accessibility after restoring ACL. Record retained for safety.");
                        }
                    } catch (WindowsProtectionException ex) {
                        return OperationResult.fail("Failed to restore ACL: " + ex.getMessage()
                                + " Record retained for safety.");
                    }
                }

                // If item uses a Double-Click PIN Launcher, restore original name/attributes and remove .lnk
                String restoreErr = restoreLauncherIfPresent(item, path);
                if (restoreErr != null) {
                    return OperationResult.fail(restoreErr + " Record retained for safety.");
                }

                repository.deleteById(itemId);
                removeServiceState(itemId);
                activityLog.record(ActivityEventType.PROTECTION_REMOVED, item.name(), item.displayPath(), "SUCCESS",
                        "Original permissions and location restored. Data preserved.");
                return OperationResult.ok("Protection removed from \"" + item.name() + "\". Original files preserved.", item);
            }
        } finally {
            SensitiveData.wipe(itemPassword);
        }
    }

    /**
     * Restores original ACLs using authenticated master-session authority (e.g., uninstall prep).
     */
    public OperationResult forceRestoreForUninstall(ProtectedItem item) {
        synchronized (operationLock) {
            Path path = Paths.get(item.path());
            if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
                return OperationResult.fail("Item path is missing or drive disconnected: " + item.path(), item);
            }
            if (item.status() == LockStatus.UNLOCKED
                    && protectionProvider.verifyAccessible(path, item.itemType() == ItemType.FOLDER)) {
                return OperationResult.ok("Already unlocked and accessible.", item);
            }
            try {
                if (item.status() != LockStatus.UNLOCKED) {
                    protectionProvider.restoreSnapshot(path, toSnapshot(item));
                }
                boolean ok = protectionProvider.verifyAccessible(path, item.itemType() == ItemType.FOLDER);
                if (!ok) {
                    return OperationResult.fail("ACL restored but verification failed.", item);
                }
                String launcherErr = restoreLauncherIfPresent(item, path);
                if (launcherErr != null) {
                    return OperationResult.fail(launcherErr, item);
                }
                ProtectedItem updated = item.hasDoubleClickLauncher()
                        ? item.withLauncher(item.originalPath(), null, null, Instant.now())
                              .withStatus(LockStatus.UNLOCKED, null, Instant.now())
                        : item.withStatus(LockStatus.UNLOCKED, null, Instant.now());
                repository.update(updated);
                activityLog.record(ActivityEventType.RESTORATION_COMPLETED, item.name(), item.displayPath(), "SUCCESS",
                        "Restored during uninstall preparation.");
                return OperationResult.ok("Restored and verified accessible.", updated);
            } catch (Exception ex) {
                activityLog.record(ActivityEventType.RESTORATION_FAILED, item.name(), item.displayPath(), "ERROR",
                        ex.getMessage());
                return OperationResult.fail("Restoration failed: " + ex.getMessage(), item);
            }
        }
    }

    private String restoreLauncherIfPresent(ProtectedItem item, Path backingPath) {
        if (!item.hasDoubleClickLauncher()) return null;
        try {
            Path originalPath = Paths.get(item.originalPath()).toAbsolutePath().normalize();
            Path launcherPath = Paths.get(item.launcherPath()).toAbsolutePath().normalize();
            if (Files.exists(backingPath, LinkOption.NOFOLLOW_LINKS)) {
                com.filza.lock.windows.WindowsShortcutService.setHiddenSystem(backingPath, false);
                if (!Files.exists(originalPath, LinkOption.NOFOLLOW_LINKS)) {
                    Files.move(backingPath, originalPath);
                } else {
                    return "Cannot restore original name because another file/folder already exists at: " + originalPath;
                }
            }
            com.filza.lock.windows.WindowsShortcutService.deleteLauncherQuietly(launcherPath);
            return null;
        } catch (IOException ex) {
            return "Could not restore original path/shortcut: " + ex.getMessage();
        }
    }

    /**
     * Removes the item record from FilzaLock management without deleting any files.
     */
    public OperationResult removeFromManagementOnly(String itemId) {
        synchronized (operationLock) {
            ProtectedItem item = repository.findById(itemId).orElse(null);
            if (item == null) return OperationResult.fail("Item not found.");
            repository.deleteById(itemId);
            activityLog.record(ActivityEventType.ITEM_REMOVED_FROM_LIST, item.name(), item.path(), "SUCCESS",
                    "Removed from management list. Original file contents were not deleted.");
            return OperationResult.ok("Removed \"" + item.name() + "\" from management. Files were untouched.", item);
        }
    }

    /**
     * Detects and safely reconciles any operations interrupted by a crash or sudden power loss.
     */
    public List<String> performCrashRecovery() {
        List<String> notes = new ArrayList<>();
        synchronized (operationLock) {
            for (ProtectedItem item : repository.findPendingOperations()) {
                Path path = Paths.get(item.path());
                if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
                    repository.update(item.withStatus(LockStatus.MISSING,
                            "Interrupted operation detected, but path is missing.", Instant.now()));
                    notes.add("Marked missing after interrupted operation: " + item.name());
                    continue;
                }
                boolean isDir = item.itemType() == ItemType.FOLDER;
                AclSnapshot snap = toSnapshot(item);
                if (protectionProvider.verifyLocked(path, isDir, snap)) {
                    repository.update(item.withStatus(LockStatus.LOCKED, null, Instant.now()));
                    notes.add("Recovered interrupted lock (item is locked): " + item.name());
                } else {
                    try {
                        protectionProvider.restoreSnapshot(path, snap);
                        repository.update(item.withStatus(LockStatus.UNLOCKED, null, Instant.now()));
                        notes.add("Restored original ACL after interrupted operation: " + item.name());
                    } catch (Exception e) {
                        repository.update(item.withStatus(LockStatus.ERROR,
                                "Crash recovery requires manual attention: " + e.getMessage(), Instant.now()));
                        notes.add("Needs attention after interrupted operation: " + item.name());
                    }
                }
                activityLog.record(ActivityEventType.CRASH_RECOVERY, item.name(), item.path(), "INFO",
                        "Reconciled interrupted " + item.status().name() + " state.");
            }
        }
        return notes;
    }

    /**
     * Updates optional Discreet Presentation metadata (dashboard alias, neutral icon, optional
     * reversible Hidden attribute). Original path and recovery metadata are never altered.
     */
    public OperationResult updateDiscreetPresentation(String itemId, String alias, String iconPath, boolean hiddenAttr) {
        synchronized (operationLock) {
            ProtectedItem item = repository.findById(itemId).orElse(null);
            if (item == null) return OperationResult.fail("Protected item not found.");
            String cleanAlias = null;
            if (alias != null && !alias.isBlank()) {
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < alias.length(); i++) {
                    char c = alias.charAt(i);
                    if (!Character.isISOControl(c)) sb.append(c);
                }
                cleanAlias = sb.toString().trim();
                if (cleanAlias.length() > 64) {
                    cleanAlias = cleanAlias.substring(0, 64).trim();
                }
                if (cleanAlias.isEmpty()) cleanAlias = null;
            }
            String cleanIcon = (iconPath != null && !iconPath.isBlank()) ? iconPath.trim() : null;
            ProtectedItem updated = item.withDiscreetPresentation(cleanAlias, cleanIcon, hiddenAttr, Instant.now());
            repository.update(updated);
            if (WindowsFilesystemUtil.isWindows() && !item.hasDoubleClickLauncher()) {
                Path target = Paths.get(item.path());
                if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
                    try {
                        java.nio.file.attribute.DosFileAttributeView dos = Files.getFileAttributeView(
                                target, java.nio.file.attribute.DosFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
                        if (dos != null) dos.setHidden(hiddenAttr);
                    } catch (IOException ex) {
                        log.warn("Could not toggle optional Hidden attribute on {}: {}", target, ex.getMessage());
                    }
                }
            }
            syncServiceState(updated);
            activityLog.record(ActivityEventType.SETTINGS_UPDATED, updated.name(), updated.displayPath(), "SUCCESS",
                    "Updated discreet presentation preferences.");
            return OperationResult.ok("Discreet presentation updated.", updated);
        }
    }

    public void syncAllItemsToService() {
        var client = serviceClient;
        if (client == null) return;
        try {
            for (ProtectedItem item : repository.findAll()) {
                syncServiceState(item);
            }
        } catch (Exception e) {
            log.debug("Bulk service sync skipped: {}", e.getMessage());
        }
    }

    private void syncServiceState(ProtectedItem item) {
        var client = serviceClient;
        if (client == null || item == null) return;
        try {
            String label = item.hasDisplayAlias() ? item.displayAlias() : item.name();
            client.syncItemState(new com.filza.lock.ipc.ServiceTransitionRecord(
                    item.id(), label, item.protectionMode().name(), item.status().name(),
                    item.lastStatusChangedAt().toEpochMilli()));
        } catch (Exception e) {
            log.debug("Service state sync skipped for {}: {}", item.id(), e.getMessage());
        }
    }

    private void removeServiceState(String itemId) {
        var client = serviceClient;
        if (client == null || itemId == null) return;
        try {
            client.removeItemState(itemId);
        } catch (Exception e) {
            log.debug("Service state remove skipped for {}: {}", itemId, e.getMessage());
        }
    }

    private static AclSnapshot toSnapshot(ProtectedItem item) {
        return new AclSnapshot(
                item.originalSddl(),
                item.ownerSid(),
                item.inheritanceProtected(),
                item.userSid(),
                item.filesystem(),
                item.createdAt()
        );
    }

    private static Instant getLastModified(Path path) {
        try {
            return Files.getLastModifiedTime(path, LinkOption.NOFOLLOW_LINKS).toInstant();
        } catch (IOException e) {
            return Instant.now();
        }
    }
}
