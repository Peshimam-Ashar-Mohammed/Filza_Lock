package com.filza.lock;

import com.filza.lock.model.AclSnapshot;
import com.filza.lock.model.ActivityEventType;
import com.filza.lock.model.FilesystemInfo;
import com.filza.lock.model.LockStatus;
import com.filza.lock.model.ProtectedItem;
import com.filza.lock.recovery.RecoveryKeyService;
import com.filza.lock.security.BruteForceGuard;
import com.filza.lock.security.PasswordHasher;
import com.filza.lock.security.SessionManager;
import com.filza.lock.service.ActivityLogService;
import com.filza.lock.service.AuthService;
import com.filza.lock.service.LockService;
import com.filza.lock.service.UninstallPrepService;
import com.filza.lock.service.VaultService;
import com.filza.lock.storage.ActivityLogRepository;
import com.filza.lock.storage.DatabaseManager;
import com.filza.lock.storage.MasterAuthRepository;
import com.filza.lock.storage.ProtectedItemRepository;
import com.filza.lock.storage.VaultRepository;
import com.filza.lock.util.AppPaths;
import com.filza.lock.windows.FileProtectionProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class DatabaseAndServiceTest {

    private static final class MockProtectionProvider implements FileProtectionProvider {
        final Set<String> lockedPaths = new HashSet<>();

        @Override public boolean isSupportedPlatform() { return true; }
        @Override public FilesystemInfo inspectFilesystem(Path path) {
            return new FilesystemInfo("C:\\", "NTFS", true, "OK");
        }
        @Override public boolean isReparsePointOrSymlink(Path path) { return false; }
        @Override public AclSnapshot captureSnapshot(Path path) {
            return new AclSnapshot("O:S-1-5-21-1G:S-1-5-21-1D:PAI(A;;FA;;;S-1-5-21-1)",
                    "S-1-5-21-1", false, "S-1-5-21-1", "NTFS", Instant.now());
        }
        @Override public void applyRestrictiveAcl(Path path, boolean isDirectory, AclSnapshot snapshot) {
            lockedPaths.add(path.toString());
        }
        @Override public void restoreSnapshot(Path path, AclSnapshot snapshot) {
            lockedPaths.remove(path.toString());
        }
        @Override public boolean verifyLocked(Path path, boolean isDirectory, AclSnapshot snapshot) {
            return lockedPaths.contains(path.toString());
        }
        @Override public boolean verifyAccessible(Path path, boolean isDirectory) {
            return !lockedPaths.contains(path.toString());
        }
        @Override public String getCurrentUserSid() { return "S-1-5-21-1"; }
        @Override public String getLimitationNotice() { return "Mock"; }
    }

    @Test
    void crashRecoveryUninstallPrepAndCsvExport(@TempDir Path tempDir) throws Exception {
        AppPaths paths = new AppPaths(tempDir.resolve("appdata"));
        Path file1 = tempDir.resolve("doc.txt");
        Files.writeString(file1, "Important data");

        try (DatabaseManager db = new DatabaseManager(paths);
             SessionManager session = new SessionManager()) {
            PasswordHasher hasher = new PasswordHasher(20_000);
            RecoveryKeyService rks = new RecoveryKeyService(hasher);
            ActivityLogService logs = new ActivityLogService(new ActivityLogRepository(db));
            ProtectedItemRepository itemRepo = new ProtectedItemRepository(db);
            MockProtectionProvider mockWin = new MockProtectionProvider();
            LockService lockService = new LockService(itemRepo, mockWin, hasher, rks, logs);
            AuthService auth = new AuthService(new MasterAuthRepository(db), hasher, rks,
                    new BruteForceGuard(5, 30), session, logs);
            VaultService vaults = new VaultService(new VaultRepository(db), paths, rks, logs, 20_000);
            UninstallPrepService uninstall = new UninstallPrepService(auth, lockService, vaults,
                    new com.filza.lock.integration.ExplorerIntegrationService() {
                        @Override public boolean isAvailable() { return false; }
                        @Override public boolean isContextMenuRegistered() { return false; }
                        @Override public void registerContextMenu() {}
                        @Override public void unregisterContextMenu() {}
                        @Override public boolean isStartupEnabled() { return false; }
                        @Override public void setStartupEnabled(boolean enabled) {}
                        @Override public String getLaunchCommandDescription() { return "mock"; }
                        @Override public String getStatusSummary() { return "mock"; }
                    }, logs);

            String masterRec = auth.generateNewRecoveryKey();
            auth.completeOnboarding("MasterPass!1".toCharArray(), "MasterPass!1".toCharArray(), masterRec);

            // Lock file
            var lockRes = lockService.lockNewItem(file1, "ItemPass!1".toCharArray(), "ItemPass!1".toCharArray(), null);
            assertTrue(lockRes.success());
            ProtectedItem locked = lockRes.item();
            assertEquals(LockStatus.LOCKED, locked.status());

            // Simulate crash leaving PENDING_LOCK while ACL IS applied
            itemRepo.update(locked.withStatus(LockStatus.PENDING_LOCK, null, Instant.now()));
            var notes = lockService.performCrashRecovery();
            assertEquals(1, notes.size());
            assertEquals(LockStatus.LOCKED, lockService.findById(locked.id()).orElseThrow().status());

            // Uninstall prep refuses wrong master password
            assertFalse(uninstall.restoreAllStandardLocks("WrongMaster".toCharArray()).readyToUninstall());

            // Uninstall prep restores with correct master password and preserves original file
            var uReport = uninstall.restoreAllStandardLocks("MasterPass!1".toCharArray());
            assertTrue(uReport.readyToUninstall());
            assertEquals(LockStatus.UNLOCKED, lockService.findById(locked.id()).orElseThrow().status());
            assertEquals("Important data", Files.readString(file1));

            // Emergency guide export contains NO passwords
            Path guide = tempDir.resolve("guide.txt");
            uninstall.exportEmergencyRecoveryGuide(guide);
            String guideText = Files.readString(guide);
            assertTrue(guideText.contains("doc.txt"));
            assertFalse(guideText.contains("MasterPass!1"));
            assertFalse(guideText.contains("ItemPass!1"));

            // Log filtering and CSV export
            var filtered = logs.search(ActivityEventType.ITEM_PROTECTED, "doc", 50);
            assertEquals(1, filtered.size());
            Path csv = tempDir.resolve("logs.csv");
            logs.exportCsv(csv, logs.getRecent(50));
            assertTrue(Files.readString(csv).contains("Item Protected"));
        }
    }
}
