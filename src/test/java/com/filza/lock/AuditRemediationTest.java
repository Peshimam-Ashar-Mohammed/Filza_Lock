package com.filza.lock;

import com.filza.lock.crypto.ChunkedStreamCipher;
import com.filza.lock.crypto.CryptoUtils;
import com.filza.lock.crypto.VaultContainer;
import com.filza.lock.crypto.VaultCryptoException;
import com.filza.lock.model.AclSnapshot;
import com.filza.lock.model.EncryptedVault;
import com.filza.lock.model.FilesystemInfo;
import com.filza.lock.model.LockStatus;
import com.filza.lock.recovery.RecoveryKeyService;
import com.filza.lock.recovery.StandaloneRecoveryCli;
import com.filza.lock.security.BruteForceGuard;
import com.filza.lock.security.PasswordHasher;
import com.filza.lock.security.RateLimitService;
import com.filza.lock.security.SessionManager;
import com.filza.lock.service.ActivityLogService;
import com.filza.lock.service.AuthService;
import com.filza.lock.service.LockService;
import com.filza.lock.service.VaultService;
import com.filza.lock.storage.ActivityLogRepository;
import com.filza.lock.storage.DatabaseManager;
import com.filza.lock.storage.MasterAuthRepository;
import com.filza.lock.storage.ProtectedItemRepository;
import com.filza.lock.storage.RateLimitRepository;
import com.filza.lock.storage.VaultRepository;
import com.filza.lock.util.AppPaths;
import com.filza.lock.windows.FileProtectionProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Regression tests covering every security/reliability fix from the FilzaLock engineering audit.
 */
class AuditRemediationTest {

    private static final class MockWin implements FileProtectionProvider {
        final Set<String> locked = new HashSet<>();

        @Override public boolean isSupportedPlatform() { return true; }
        @Override public FilesystemInfo inspectFilesystem(Path path) {
            return new FilesystemInfo("C:\\", "NTFS", true, "NTFS");
        }
        @Override public boolean isReparsePointOrSymlink(Path path) { return false; }
        @Override public AclSnapshot captureSnapshot(Path path) {
            return new AclSnapshot("O:S-1-5-21-1G:S-1-5-21-1D:PAI(A;;FA;;;S-1-5-21-1)",
                    "S-1-5-21-1", false, "S-1-5-21-1", "NTFS", Instant.now());
        }
        @Override public void applyRestrictiveAcl(Path path, boolean isDirectory, AclSnapshot snapshot) {
            locked.add(path.toAbsolutePath().normalize().toString());
        }
        @Override public void restoreSnapshot(Path path, AclSnapshot snapshot) {
            locked.remove(path.toAbsolutePath().normalize().toString());
        }
        @Override public boolean verifyLocked(Path path, boolean isDirectory, AclSnapshot snapshot) {
            return locked.contains(path.toAbsolutePath().normalize().toString());
        }
        @Override public boolean verifyAccessible(Path path, boolean isDirectory) {
            return !locked.contains(path.toAbsolutePath().normalize().toString());
        }
        @Override public String getCurrentUserSid() { return "S-1-5-21-1"; }
        @Override public String getLimitationNotice() { return "Mock"; }
    }

    @Test
    void persistentRateLimitingProtectsAllAuthAndRecoveryEndpoints(@TempDir Path tempDir) throws Exception {
        AppPaths paths = new AppPaths(tempDir.resolve("data"));
        Path f = tempDir.resolve("item.txt");
        Files.writeString(f, "data");

        try (DatabaseManager db = new DatabaseManager(paths);
             SessionManager session = new SessionManager()) {
            PasswordHasher hasher = new PasswordHasher(15_000);
            RecoveryKeyService rks = new RecoveryKeyService(hasher);
            ActivityLogService logs = new ActivityLogService(new ActivityLogRepository(db));
            RateLimitService rl = new RateLimitService(new RateLimitRepository(db), 3, 20);
            AuthService auth = new AuthService(new MasterAuthRepository(db), hasher, rks,
                    new BruteForceGuard(3, 20), session, logs, rl);
            LockService locks = new LockService(new ProtectedItemRepository(db), new MockWin(), hasher, rks, logs, rl);
            VaultService vaults = new VaultService(new VaultRepository(db), paths, rks, logs, 15_000, rl);

            String masterRec = auth.generateNewRecoveryKey();
            auth.completeOnboarding("123456".toCharArray(), "123456".toCharArray(), masterRec);

            // 1. Master recovery rate limiting
            assertFalse(auth.resetMasterPasswordWithRecoveryKey("FLK-0000-0000-0000-0000-0000-0000", "654321".toCharArray(), "654321".toCharArray()).success());
            assertFalse(auth.resetMasterPasswordWithRecoveryKey("FLK-0000-0000-0000-0000-0000-0000", "654321".toCharArray(), "654321".toCharArray()).success());
            var third = auth.resetMasterPasswordWithRecoveryKey("FLK-0000-0000-0000-0000-0000-0000", "654321".toCharArray(), "654321".toCharArray());
            assertFalse(third.success());
            assertTrue(third.lockoutRemainingSeconds() > 0);
            assertTrue(rl.isLockedOut(RateLimitService.SCOPE_MASTER_RECOVERY));

            // 2. Item unlock & recovery rate limiting
            String itemRec = rks.generateRecoveryKey();
            var locked = locks.lockNewItem(f, "112233".toCharArray(), "112233".toCharArray(), itemRec).item();
            for (int i = 0; i < 3; i++) {
                assertFalse(locks.unlockItem(locked.id(), "999999".toCharArray()).success());
            }
            assertTrue(rl.isLockedOut(RateLimitService.itemScope(locked.id())));
            assertTrue(locks.unlockItem(locked.id(), "112233".toCharArray()).message().toLowerCase().contains("rate-limited"));

            // 3. Vault unlock & recovery rate limiting
            String vRec = vaults.generateRecoveryKey();
            EncryptedVault vault = vaults.createVault("RLVault", null, "vault1".toCharArray(), "vault1".toCharArray(), vRec);
            vaults.lockVault(vault.id());
            for (int i = 0; i < 3; i++) {
                assertThrows(VaultCryptoException.class, () -> vaults.unlockVault(vault.id(), "wrong1".toCharArray()));
            }
            assertTrue(rl.isLockedOut(RateLimitService.vaultScope(vault.id())));
            // Even valid password blocked while locked out!
            VaultCryptoException ex = assertThrows(VaultCryptoException.class,
                    () -> vaults.unlockVault(vault.id(), "vault1".toCharArray()));
            assertTrue(ex.getMessage().toLowerCase().contains("rate-limited"));
        }
    }

    @Test
    void chunkReorderingAndCorruptedTagAndOverwriteProtection(@TempDir Path tempDir) throws Exception {
        byte[] key = CryptoUtils.randomBytes(CryptoUtils.KEY_BYTES);
        UUID fileId = UUID.randomUUID();
        // 3 chunks (2 full 64KiB + partial)
        byte[] payload = new byte[64 * 1024 * 2 + 100];
        for (int i = 0; i < payload.length; i++) payload[i] = (byte) (i % 251);

        Path src = tempDir.resolve("multi.bin");
        Path blob = tempDir.resolve("multi.flblob");
        Files.write(src, payload);
        var enc = ChunkedStreamCipher.encryptFile(src, blob, key, fileId, null, null);

        // Swap chunk 0 and chunk 1 in raw blob bytes -> must fail GCM/AAD auth!
        byte[] raw = Files.readAllBytes(blob);
        int headerSize = 4 + 1 + 4 + 16 + 12;
        ByteBuffer bb = ByteBuffer.wrap(raw, headerSize, raw.length - headerSize);
        int len0 = bb.getInt();
        byte fin0 = bb.get();
        int c0Total = 5 + len0;
        byte[] c0 = new byte[c0Total];
        System.arraycopy(raw, headerSize, c0, 0, c0Total);

        bb.position(headerSize + c0Total);
        int len1 = bb.getInt();
        int c1Total = 5 + len1;
        byte[] c1 = new byte[c1Total];
        System.arraycopy(raw, headerSize + c0Total, c1, 0, c1Total);

        byte[] reordered = raw.clone();
        System.arraycopy(c1, 0, reordered, headerSize, c1Total);
        System.arraycopy(c0, 0, reordered, headerSize + c1Total, c0Total);
        Path reorderedBlob = tempDir.resolve("reordered.flblob");
        Files.write(reorderedBlob, reordered);
        assertThrows(VaultCryptoException.class,
                () -> ChunkedStreamCipher.verifyBlob(reorderedBlob, key, fileId, enc.sha256Hex()));

        // Refuse to overwrite existing destination on decrypt
        Path existing = tempDir.resolve("existing.bin");
        Files.writeString(existing, "DO_NOT_OVERWRITE");
        assertThrows(java.io.IOException.class,
                () -> ChunkedStreamCipher.decryptFile(blob, existing, key, fileId, enc.sha256Hex(), null, null));
        assertEquals("DO_NOT_OVERWRITE", Files.readString(existing));
    }

    @Test
    void vaultBackupFallbackRollbackOrphanDetectionAndBackupHealth(@TempDir Path tempDir) throws Exception {
        AppPaths paths = new AppPaths(tempDir.resolve("appdata"));
        Path srcDir = tempDir.resolve("src");
        Files.createDirectories(srcDir);
        Path f1 = srcDir.resolve("a.txt");
        Path f2 = srcDir.resolve("b.txt");
        Files.writeString(f1, "alpha", StandardCharsets.UTF_8);
        Files.writeString(f2, "beta", StandardCharsets.UTF_8);

        try (DatabaseManager db = new DatabaseManager(paths)) {
            PasswordHasher hasher = new PasswordHasher(15_000);
            RecoveryKeyService rks = new RecoveryKeyService(hasher);
            ActivityLogService logs = new ActivityLogService(new ActivityLogRepository(db));
            VaultService vaults = new VaultService(new VaultRepository(db), paths, rks, logs, 15_000);

            String rk = vaults.generateRecoveryKey();
            EncryptedVault v = vaults.createVault("SafeVault", null, "123456".toCharArray(), "123456".toCharArray(), rk);
            vaults.importPath(v.id(), srcDir, null, null);
            assertTrue(Files.exists(f1) && Files.exists(f2));

            // Create backup & verify health
            vaults.backupVault(v.id(), tempDir.resolve("backups"));
            EncryptedVault refreshed = vaults.getAllVaults().get(0);
            var health = vaults.checkBackupHealth(refreshed);
            assertTrue(health.healthy(), health.message());
            assertEquals(2, health.blobCount());

            // Corrupt primary vault.flmeta -> must recover cleanly from vault.flmeta.bak!
            Path vDir = Path.of(v.vaultPath());
            Files.writeString(vDir.resolve(VaultContainer.META_FILE), "{corrupted-json!!!");
            vaults.lockVault(v.id());
            var load = VaultContainer.readHeaderWithFallback(vDir);
            assertTrue(load.recoveredFromBackup());
            assertNotNull(load.warning());

            // Re-unlock works seamlessly via validated backup header!
            vaults.unlockVault(v.id(), "123456".toCharArray());
            assertTrue(vaults.isUnlocked(v.id()));

            // Simulate orphaned blob & temp file -> detect and clean up
            Path orphan = vDir.resolve(VaultContainer.BLOBS_DIR).resolve("orphan.flblob");
            Path tempLeftover = vDir.resolve(VaultContainer.BLOBS_DIR).resolve("stale.tmp.123");
            Files.writeString(orphan, "garbage");
            Files.writeString(tempLeftover, "partial");
            var orphanRep = vaults.detectOrphanedBlobs(v.id());
            assertEquals(1, orphanRep.orphanedBlobs().size());
            assertEquals(1, orphanRep.tempFiles().size());
            assertEquals(2, vaults.cleanupOrphanedBlobs(v.id(), true)); // dry-run preserves files
            assertTrue(Files.exists(orphan));
            assertEquals(2, vaults.cleanupOrphanedBlobs(v.id(), false));
            assertFalse(Files.exists(orphan));
            assertFalse(Files.exists(tempLeftover));

            // Cancelled multi-file import rolls back cleanly with zero new blobs
            AtomicBoolean cancelled = new AtomicBoolean(true);
            assertThrows(java.io.IOException.class,
                    () -> vaults.importPath(v.id(), srcDir, cancelled, null));
            assertFalse(vaults.detectOrphanedBlobs(v.id()).hasOrphans());
        }
    }

    @Test
    void standaloneRecoveryCliDryRunAndRestore(@TempDir Path tempDir) throws Exception {
        AppPaths paths = new AppPaths(tempDir.resolve("appdata"));
        Path target = tempDir.resolve("recoverme.txt");
        Files.writeString(target, "keep-safe");
        MockWin mock = new MockWin();

        try (DatabaseManager db = new DatabaseManager(paths)) {
            PasswordHasher hasher = new PasswordHasher(15_000);
            RecoveryKeyService rks = new RecoveryKeyService(hasher);
            ActivityLogService logs = new ActivityLogService(new ActivityLogRepository(db));
            LockService locks = new LockService(new ProtectedItemRepository(db), mock, hasher, rks, logs);
            var res = locks.lockNewItem(target, "123456".toCharArray(), "123456".toCharArray(), null);
            assertTrue(res.success());
            assertTrue(mock.locked.contains(target.toAbsolutePath().normalize().toString()));
        }

        // Dry-run does NOT mutate ACLs
        var dry = StandaloneRecoveryCli.run(paths, mock, true, null);
        assertTrue(dry.allOk());
        assertEquals(1, dry.totalExamined());
        assertTrue(mock.locked.contains(target.toAbsolutePath().normalize().toString()));

        // Real restore unlocks, updates DB status, preserves user data, emits non-sensitive report
        var real = StandaloneRecoveryCli.run(paths, mock, false, null);
        assertTrue(real.allOk());
        assertFalse(mock.locked.contains(target.toAbsolutePath().normalize().toString()));
        assertEquals("keep-safe", Files.readString(target));
        assertFalse(real.reportText().contains("123456"));

        try (DatabaseManager db = new DatabaseManager(paths)) {
            var item = new ProtectedItemRepository(db).findAll().get(0);
            assertEquals(LockStatus.UNLOCKED, item.status());
        }
    }

    @Test
    void verifyMasterPasswordRateLimitedWipesBuffersAndProtectsPasswordChangeAndRotation(@TempDir Path tempDir) throws Exception {
        AppPaths paths = new AppPaths(tempDir.resolve("appdata"));
        try (DatabaseManager db = new DatabaseManager(paths);
             SessionManager session = new SessionManager()) {
            PasswordHasher hasher = new PasswordHasher(15_000);
            RecoveryKeyService rks = new RecoveryKeyService(hasher);
            ActivityLogService logs = new ActivityLogService(new ActivityLogRepository(db));
            RateLimitService rl = new RateLimitService(new RateLimitRepository(db), 3, 20);
            MasterAuthRepository authRepo = new MasterAuthRepository(db);
            AuthService auth = new AuthService(authRepo, hasher, rks, new BruteForceGuard(3, 20), session, logs, rl);

            String recKey = auth.generateNewRecoveryKey();
            auth.completeOnboarding("123456".toCharArray(), "123456".toCharArray(), recKey);

            // Caller char[] buffer must be wiped on success and failure
            char[] goodBuf = "123456".toCharArray();
            assertTrue(auth.verifyMasterPasswordRateLimited(goodBuf, "App Exit").success());
            assertArrayEquals(new char[goodBuf.length], goodBuf);

            char[] badBuf = "000000".toCharArray();
            assertFalse(auth.verifyMasterPasswordRateLimited(badBuf, "App Exit").success());
            assertArrayEquals(new char[badBuf.length], badBuf);
            assertFalse(auth.verifyMasterPasswordRateLimited("000000".toCharArray(), "App Exit").success());
            var lockedOut = auth.verifyMasterPasswordRateLimited("000000".toCharArray(), "App Exit");
            assertFalse(lockedOut.success());
            assertTrue(lockedOut.lockoutRemainingSeconds() > 0);

            // Even correct password is blocked on exit, password change, and recovery rotation
            assertFalse(auth.verifyMasterPasswordRateLimited("123456".toCharArray(), "App Exit").success());
            assertTrue(auth.changeMasterPassword("123456".toCharArray(), "654321".toCharArray(), "654321".toCharArray())
                    .lockoutRemainingSeconds() > 0);
            assertThrows(IllegalArgumentException.class,
                    () -> auth.rotateMasterRecoveryKey("123456".toCharArray()));

            // Persisted lockout survives creating a fresh RateLimitService instance (simulated restart)
            RateLimitService rlAfterRestart = new RateLimitService(new RateLimitRepository(db), 3, 20);
            assertTrue(rlAfterRestart.isLockedOut(RateLimitService.SCOPE_MASTER_VERIFY));

            // Recovery key reset must also clear persisted login lockout in master_auth table
            authRepo.updateLockoutState(5, Instant.now().plusSeconds(60));
            assertTrue(auth.resetMasterPasswordWithRecoveryKey(recKey, "654321".toCharArray(), "654321".toCharArray()).success());
            assertEquals(0, authRepo.find().orElseThrow().failedAttempts());
            assertNull(authRepo.find().orElseThrow().lockedUntil());
        }
    }

    @Test
    void chunkedStreamCipherAdversarialTruncationAndHeaderTampering(@TempDir Path tempDir) throws Exception {
        byte[] key = CryptoUtils.randomBytes(CryptoUtils.KEY_BYTES);
        byte[] wrongKey = CryptoUtils.randomBytes(CryptoUtils.KEY_BYTES);
        UUID fileId = UUID.randomUUID();
        Path src = tempDir.resolve("secret.bin");
        Path blob = tempDir.resolve("secret.flblob");
        Files.writeString(src, "Top-secret payload for adversarial tamper testing.", StandardCharsets.UTF_8);
        var enc = ChunkedStreamCipher.encryptFile(src, blob, key, fileId, null, null);
        byte[] raw = Files.readAllBytes(blob);
        int headerSize = 4 + 1 + 4 + 16 + 12;

        // 1. Truncated header (< 37 bytes) -> VaultCryptoException (not raw EOFException)
        Path truncHeader = tempDir.resolve("trunc-hdr.flblob");
        Files.write(truncHeader, java.util.Arrays.copyOf(raw, 12));
        assertThrows(VaultCryptoException.class,
                () -> ChunkedStreamCipher.verifyBlob(truncHeader, key, fileId, enc.sha256Hex()));

        // 2. Truncated right before finalFlag byte (header + 4-byte length only)
        Path truncBeforeFlag = tempDir.resolve("trunc-flag.flblob");
        Files.write(truncBeforeFlag, java.util.Arrays.copyOf(raw, headerSize + 4));
        assertThrows(VaultCryptoException.class,
                () -> ChunkedStreamCipher.verifyBlob(truncBeforeFlag, key, fileId, enc.sha256Hex()));

        // 3. Truncated mid-chunk
        Path truncMid = tempDir.resolve("trunc-mid.flblob");
        Files.write(truncMid, java.util.Arrays.copyOf(raw, raw.length - 5));
        assertThrows(VaultCryptoException.class,
                () -> ChunkedStreamCipher.verifyBlob(truncMid, key, fileId, enc.sha256Hex()));

        // 4. Corrupted GCM authentication tag bit flip
        byte[] flipped = raw.clone();
        flipped[flipped.length - 1] ^= 0x01;
        Path flippedBlob = tempDir.resolve("flipped.flblob");
        Files.write(flippedBlob, flipped);
        assertThrows(VaultCryptoException.class,
                () -> ChunkedStreamCipher.verifyBlob(flippedBlob, key, fileId, enc.sha256Hex()));

        // 5. Trailing appended byte after final chunk
        byte[] trailing = java.util.Arrays.copyOf(raw, raw.length + 1);
        trailing[trailing.length - 1] = 0x42;
        Path trailingBlob = tempDir.resolve("trailing.flblob");
        Files.write(trailingBlob, trailing);
        assertThrows(VaultCryptoException.class,
                () -> ChunkedStreamCipher.verifyBlob(trailingBlob, key, fileId, enc.sha256Hex()));

        // 6. Wrong key
        assertThrows(VaultCryptoException.class,
                () -> ChunkedStreamCipher.verifyBlob(blob, wrongKey, fileId, enc.sha256Hex()));

        // 7. Vault metadata KDF parameter / algorithm / Base64 validation
        Path vaultDir = tempDir.resolve("meta-tamper-vault");
        RecoveryKeyService rks = new RecoveryKeyService(new PasswordHasher(15_000));
        String rk = rks.generateRecoveryKey();
        VaultContainer.createVault(vaultDir, "MetaTest", "123456".toCharArray(), rk, 15_000, rks).closeAndWipe();
        Path meta = vaultDir.resolve(VaultContainer.META_FILE);
        Path bak = vaultDir.resolve(VaultContainer.META_BACKUP_FILE);
        String validJson = Files.readString(meta, StandardCharsets.UTF_8);

        // Tamper both primary and backup to force validation failure
        String badAlgo = validJson.replace("PBKDF2WithHmacSHA256", "FAKE_KDF");
        Files.writeString(meta, badAlgo, StandardCharsets.UTF_8);
        Files.writeString(bak, badAlgo, StandardCharsets.UTF_8);
        assertThrows(VaultCryptoException.class, () -> VaultContainer.readHeader(vaultDir));

        String hugeIters = validJson.replace("15000", "99999999");
        Files.writeString(meta, hugeIters, StandardCharsets.UTF_8);
        Files.writeString(bak, hugeIters, StandardCharsets.UTF_8);
        assertThrows(VaultCryptoException.class, () -> VaultContainer.readHeader(vaultDir));
    }

    @Test
    void recoveryFailureNeverDeletesRecoveryRecordOrMarksUnlocked(@TempDir Path tempDir) throws Exception {
        AppPaths paths = new AppPaths(tempDir.resolve("appdata"));
        Path target = tempDir.resolve("fail-restore.txt");
        Files.writeString(target, "important");

        FileProtectionProvider failingRestore = new FileProtectionProvider() {
            final Set<String> locked = new HashSet<>();
            @Override public boolean isSupportedPlatform() { return true; }
            @Override public FilesystemInfo inspectFilesystem(Path path) {
                return new FilesystemInfo("C:\\", "NTFS", true, "NTFS");
            }
            @Override public boolean isReparsePointOrSymlink(Path path) { return false; }
            @Override public AclSnapshot captureSnapshot(Path path) {
                return new AclSnapshot("O:S-1-5-21-1G:S-1-5-21-1D:PAI(A;;FA;;;S-1-5-21-1)",
                        "S-1-5-21-1", false, "S-1-5-21-1", "NTFS", Instant.now());
            }
            @Override public void applyRestrictiveAcl(Path path, boolean isDirectory, AclSnapshot snapshot) {
                locked.add(path.toAbsolutePath().normalize().toString());
            }
            @Override public void restoreSnapshot(Path path, AclSnapshot snapshot) {
                throw new com.filza.lock.windows.WindowsProtectionException("Simulated ACL restore failure");
            }
            @Override public boolean verifyLocked(Path path, boolean isDirectory, AclSnapshot snapshot) {
                return locked.contains(path.toAbsolutePath().normalize().toString());
            }
            @Override public boolean verifyAccessible(Path path, boolean isDirectory) {
                return false;
            }
            @Override public String getCurrentUserSid() { return "S-1-5-21-1"; }
            @Override public String getLimitationNotice() { return "Mock"; }
        };

        try (DatabaseManager db = new DatabaseManager(paths)) {
            PasswordHasher hasher = new PasswordHasher(15_000);
            RecoveryKeyService rks = new RecoveryKeyService(hasher);
            ActivityLogService logs = new ActivityLogService(new ActivityLogRepository(db));
            LockService locks = new LockService(new ProtectedItemRepository(db), failingRestore, hasher, rks, logs);
            var res = locks.lockNewItem(target, "123456".toCharArray(), "123456".toCharArray(), null);
            assertTrue(res.success());
        }

        var report = StandaloneRecoveryCli.run(paths, failingRestore, false, null);
        assertFalse(report.allOk());
        assertEquals(1, report.failed());

        try (DatabaseManager db = new DatabaseManager(paths)) {
            var items = new ProtectedItemRepository(db).findAll();
            assertEquals(1, items.size(), "Failed restoration must never silently delete recovery record");
            assertEquals(LockStatus.LOCKED, items.get(0).status(), "Failed restoration must never mark item unlocked");
            assertNotNull(items.get(0).originalSddl());
            assertFalse(items.get(0).originalSddl().isBlank());
        }
    }
}
