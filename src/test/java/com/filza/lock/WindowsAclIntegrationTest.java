package com.filza.lock;

import com.filza.lock.model.FilesystemInfo;
import com.filza.lock.model.LockStatus;
import com.filza.lock.recovery.RecoveryKeyService;
import com.filza.lock.security.PasswordHasher;
import com.filza.lock.service.ActivityLogService;
import com.filza.lock.service.LockService;
import com.filza.lock.storage.ActivityLogRepository;
import com.filza.lock.storage.DatabaseManager;
import com.filza.lock.storage.ProtectedItemRepository;
import com.filza.lock.util.AppPaths;
import com.filza.lock.windows.WindowsAclService;
import com.filza.lock.windows.WindowsFilesystemUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Real Windows NTFS integration tests exercising native JNA Advapi32 ACL capture,
 * restrictive locking, access-denied enforcement, exact restoration, Unicode names,
 * empty folders, nested directories, repeated cycles, and item recovery.
 */
@EnabledOnOs(OS.WINDOWS)
class WindowsAclIntegrationTest {

    @Test
    void realNtfsLockUnlockCyclesUnicodeNestedAndRecovery(@TempDir Path tempDir) throws Exception {
        FilesystemInfo fs = WindowsFilesystemUtil.detectFilesystem(tempDir);
        assertTrue(fs.supportsNtfsAcls(), "Expected NTFS temp dir on Windows, got: " + fs.filesystemName());

        AppPaths paths = new AppPaths(tempDir.resolve("appdata"));
        WindowsAclService aclService = new WindowsAclService();

        try (DatabaseManager db = new DatabaseManager(paths)) {
            PasswordHasher hasher = new PasswordHasher(20_000);
            RecoveryKeyService rks = new RecoveryKeyService(hasher);
            ActivityLogService logs = new ActivityLogService(new ActivityLogRepository(db));
            LockService lockService = new LockService(new ProtectedItemRepository(db), aclService, hasher, rks, logs);

            // 1. Unicode file repeated lock/unlock cycles
            Path unicodeFile = tempDir.resolve("日本語_тест_secret.txt");
            String payload = "Real NTFS Standard Lock payload — preserved intact!";
            Files.writeString(unicodeFile, payload, StandardCharsets.UTF_8);

            String recKey = rks.generateRecoveryKey();
            var lockRes = lockService.lockNewItem(unicodeFile, "FileLock!123".toCharArray(),
                    "FileLock!123".toCharArray(), recKey);
            assertTrue(lockRes.success(), lockRes.message());
            assertEquals(LockStatus.LOCKED, lockRes.item().status());

            // Must actually block reading!
            assertThrows(AccessDeniedException.class, () -> Files.readString(unicodeFile, StandardCharsets.UTF_8));

            // Wrong password must fail and keep it locked
            assertFalse(lockService.unlockItem(lockRes.item().id(), "WrongPass!123".toCharArray()).success());
            assertThrows(AccessDeniedException.class, () -> Files.readString(unicodeFile, StandardCharsets.UTF_8));

            // Cycle 1 unlock -> verify readable
            var unlockRes = lockService.unlockItem(lockRes.item().id(), "FileLock!123".toCharArray());
            assertTrue(unlockRes.success(), unlockRes.message());
            assertEquals(payload, Files.readString(unicodeFile, StandardCharsets.UTF_8));

            // Cycle 2 relock -> denied -> recover password -> unlock
            assertTrue(lockService.relockItem(lockRes.item().id()).success());
            assertThrows(AccessDeniedException.class, () -> Files.readString(unicodeFile, StandardCharsets.UTF_8));
            assertTrue(lockService.resetItemPasswordWithRecoveryKey(
                    lockRes.item().id(), recKey, "NewLock!456".toCharArray(), "NewLock!456".toCharArray()).success());
            assertTrue(lockService.unlockItem(lockRes.item().id(), "NewLock!456".toCharArray()).success());
            assertEquals(payload, Files.readString(unicodeFile, StandardCharsets.UTF_8));

            // Cleanly remove protection
            assertTrue(lockService.removeProtection(lockRes.item().id(), "NewLock!456".toCharArray()).success());
            assertEquals(payload, Files.readString(unicodeFile, StandardCharsets.UTF_8));

            // 2. Empty folder lock & unlock
            Path emptyDir = tempDir.resolve("EmptySecretFolder");
            Files.createDirectories(emptyDir);
            var emptyLock = lockService.lockNewItem(emptyDir, "Folder!123".toCharArray(), "Folder!123".toCharArray(), null);
            assertTrue(emptyLock.success(), emptyLock.message());
            assertThrows(AccessDeniedException.class, () -> {
                try (var s = Files.list(emptyDir)) { s.toList(); }
            });
            assertTrue(lockService.removeProtection(emptyLock.item().id(), "Folder!123".toCharArray()).success());
            try (var s = Files.list(emptyDir)) { assertEquals(0, s.count()); }

            // 3. Nested directory tree lock & unlock
            Path rootDir = tempDir.resolve("NestedProject");
            Path subDir = rootDir.resolve("sub/deep");
            Files.createDirectories(subDir);
            Path deepFile = subDir.resolve("notes.txt");
            Files.writeString(deepFile, "Nested confidential file", StandardCharsets.UTF_8);

            var nestedLock = lockService.lockNewItem(rootDir, "Nested!123".toCharArray(), "Nested!123".toCharArray(), null);
            assertTrue(nestedLock.success(), nestedLock.message());
            assertThrows(AccessDeniedException.class, () -> {
                try (var s = Files.list(rootDir)) { s.toList(); }
            });
            assertThrows(AccessDeniedException.class, () -> Files.readString(deepFile, StandardCharsets.UTF_8));

            assertTrue(lockService.removeProtection(nestedLock.item().id(), "Nested!123".toCharArray()).success());
            assertEquals("Nested confidential file", Files.readString(deepFile, StandardCharsets.UTF_8));

            // 4. Double-Click PIN Launcher (.lnk) end-to-end NTFS test (folder)
            Path launcherFolder = tempDir.resolve("Random Certs Test");
            Files.createDirectories(launcherFolder);
            Path certFile = launcherFolder.resolve("cert.txt");
            Files.writeString(certFile, "Certificate contents intact", StandardCharsets.UTF_8);

            var lnkLock = lockService.lockNewItem(
                    launcherFolder, "123456".toCharArray(), "123456".toCharArray(), null, true);
            assertTrue(lnkLock.success(), lnkLock.message());
            assertTrue(lnkLock.item().hasDoubleClickLauncher());

            Path launcherPath = Path.of(lnkLock.item().launcherPath());
            Path backingPath = Path.of(lnkLock.item().path());
            assertTrue(Files.exists(launcherPath), "Expected .lnk double-click launcher to exist");
            assertFalse(Files.exists(launcherFolder), "Original folder path should be replaced by .lnk launcher");
            assertTrue(Files.exists(backingPath), "Hidden backing folder must exist");
            assertThrows(AccessDeniedException.class, () -> {
                try (var s = Files.list(backingPath)) { s.toList(); }
            });

            // Wrong 6-char PIN fails
            assertFalse(lockService.unlockItem(lnkLock.item().id(), "654321".toCharArray()).success());

            // Temporary unlock restores access to backing folder while keeping .lnk launcher
            assertTrue(lockService.unlockItem(lnkLock.item().id(), "123456".toCharArray()).success());
            assertTrue(Files.exists(launcherPath));
            assertEquals("Certificate contents intact", Files.readString(backingPath.resolve("cert.txt"), StandardCharsets.UTF_8));

            // Relock
            assertTrue(lockService.relockItem(lnkLock.item().id()).success());
            assertThrows(AccessDeniedException.class, () -> {
                try (var s = Files.list(backingPath)) { s.toList(); }
            });

            // Verify native binary ACE structure directly on a locked folder
            var binCheck = aclService.verifyLockedDetailed(
                    Path.of(lnkLock.item().path()),
                    true,
                    new com.filza.lock.model.AclSnapshot(
                            lnkLock.item().originalSddl(),
                            lnkLock.item().ownerSid(),
                            lnkLock.item().inheritanceProtected(),
                            lnkLock.item().userSid(),
                            lnkLock.item().filesystem(),
                            lnkLock.item().createdAt()
                    )
            );
            assertTrue(binCheck.locked(), binCheck.diagnostic());
            assertTrue(binCheck.daclProtected(), binCheck.diagnostic());
            assertTrue(binCheck.inheritanceValid(), binCheck.diagnostic());
            assertTrue(binCheck.diagnostic().contains("allowBeforeDeny=false"), binCheck.diagnostic());
            assertTrue(binCheck.diagnostic().contains("systemFull=true"), binCheck.diagnostic());
            assertEquals(WindowsAclService.DENY_DATA_MASK_INT,
                    binCheck.deniedMask() & WindowsAclService.DENY_DATA_MASK_INT, binCheck.diagnostic());

            // Permanent Unlock restores original folder name, removes .lnk, restores ACL & contents
            assertTrue(lockService.removeProtection(lnkLock.item().id(), "123456".toCharArray()).success());
            assertFalse(Files.exists(launcherPath), ".lnk launcher must be removed on Permanent Unlock");
            assertFalse(Files.exists(backingPath), "Backing folder must be renamed back");
            assertTrue(Files.isDirectory(launcherFolder), "Original folder must exist again");
            assertEquals("Certificate contents intact", Files.readString(certFile, StandardCharsets.UTF_8));

            // 5. Verify authoritative process token SID resolution is non-empty valid S-1-* SID
            String tokenSid = aclService.getCurrentUserSid();
            assertNotNull(tokenSid);
            assertTrue(tokenSid.startsWith("S-1-"), "Expected valid Windows SID, got: " + tokenSid);
        }
    }
}
