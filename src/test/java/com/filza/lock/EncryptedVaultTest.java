package com.filza.lock;

import com.filza.lock.crypto.ChunkedStreamCipher;
import com.filza.lock.crypto.CryptoUtils;
import com.filza.lock.crypto.VaultCryptoException;
import com.filza.lock.model.EncryptedVault;
import com.filza.lock.model.VaultEntry;
import com.filza.lock.recovery.RecoveryKeyService;
import com.filza.lock.security.PasswordHasher;
import com.filza.lock.service.ActivityLogService;
import com.filza.lock.service.VaultService;
import com.filza.lock.storage.ActivityLogRepository;
import com.filza.lock.storage.DatabaseManager;
import com.filza.lock.storage.VaultRepository;
import com.filza.lock.util.AppPaths;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class EncryptedVaultTest {

    @Test
    void nonceUniquenessAndDerivedChunkNonceDistinctness() {
        Set<String> nonces = new HashSet<>();
        for (int i = 0; i < 500; i++) {
            assertTrue(nonces.add(Base64.getEncoder().encodeToString(CryptoUtils.generateNonce())));
        }
        byte[] base = CryptoUtils.generateNonce();
        Set<String> chunkNonces = new HashSet<>();
        for (long idx = 0; idx < 200; idx++) {
            assertTrue(chunkNonces.add(Base64.getEncoder().encodeToString(CryptoUtils.deriveChunkNonce(base, idx))));
        }
    }

    @Test
    void chunkedStreamCipherLargeEmptyAndTamperDetection(@TempDir Path tempDir) throws Exception {
        byte[] key = CryptoUtils.randomBytes(CryptoUtils.KEY_BYTES);
        UUID fileId = UUID.randomUUID();

        // 1. Empty file
        Path emptySrc = tempDir.resolve("empty.bin");
        Path emptyBlob = tempDir.resolve("empty.flblob");
        Path emptyOut = tempDir.resolve("empty_out.bin");
        Files.write(emptySrc, new byte[0]);
        var er = ChunkedStreamCipher.encryptFile(emptySrc, emptyBlob, key, fileId, null, null);
        assertEquals(0, er.originalBytes());
        ChunkedStreamCipher.decryptFile(emptyBlob, emptyOut, key, fileId, er.sha256Hex(), null, null);
        assertEquals(0, Files.size(emptyOut));

        // 2. Large multi-chunk file (512 KiB = 8 chunks)
        byte[] payload = new byte[512 * 1024 + 137];
        new SecureRandom().nextBytes(payload);
        Path src = tempDir.resolve("large.bin");
        Path blob = tempDir.resolve("large.flblob");
        Path out = tempDir.resolve("large_out.bin");
        Files.write(src, payload);
        var lr = ChunkedStreamCipher.encryptFile(src, blob, key, fileId, null, null);
        assertEquals(payload.length, lr.originalBytes());
        ChunkedStreamCipher.decryptFile(blob, out, key, fileId, lr.sha256Hex(), null, null);
        assertArrayEquals(payload, Files.readAllBytes(out));

        // 3. Wrong key rejected
        byte[] wrongKey = CryptoUtils.randomBytes(CryptoUtils.KEY_BYTES);
        assertThrows(VaultCryptoException.class,
                () -> ChunkedStreamCipher.verifyBlob(blob, wrongKey, fileId, lr.sha256Hex()));

        // 4. File ID swap rejected
        assertThrows(VaultCryptoException.class,
                () -> ChunkedStreamCipher.verifyBlob(blob, key, UUID.randomUUID(), lr.sha256Hex()));

        // 5. Single-bit ciphertext tampering rejected
        byte[] tampered = Files.readAllBytes(blob);
        tampered[tampered.length - 5] ^= 0x01;
        Path tamperedBlob = tempDir.resolve("tampered.flblob");
        Files.write(tamperedBlob, tampered);
        assertThrows(VaultCryptoException.class,
                () -> ChunkedStreamCipher.verifyBlob(tamperedBlob, key, fileId, lr.sha256Hex()));

        // 6. Truncation rejected
        byte[] truncated = new byte[tampered.length - 30];
        System.arraycopy(Files.readAllBytes(blob), 0, truncated, 0, truncated.length);
        Path truncBlob = tempDir.resolve("trunc.flblob");
        Files.write(truncBlob, truncated);
        assertThrows(VaultCryptoException.class,
                () -> ChunkedStreamCipher.verifyBlob(truncBlob, key, fileId, lr.sha256Hex()));

        // 7. Trailing appended byte rejected
        byte[] raw = Files.readAllBytes(blob);
        byte[] extended = new byte[raw.length + 1];
        System.arraycopy(raw, 0, extended, 0, raw.length);
        extended[extended.length - 1] = 0x42;
        Path extBlob = tempDir.resolve("ext.flblob");
        Files.write(extBlob, extended);
        assertThrows(VaultCryptoException.class,
                () -> ChunkedStreamCipher.verifyBlob(extBlob, key, fileId, lr.sha256Hex()));
    }

    @Test
    void fullVaultWorkflowRecoveryRotationBackupUnicode(@TempDir Path tempDir) throws Exception {
        AppPaths paths = new AppPaths(tempDir.resolve("appdata"));
        Path sourceDir = tempDir.resolve("source_data");
        Path nestedDir = sourceDir.resolve("nested");
        Path emptyDir = sourceDir.resolve("empty_folder");
        Files.createDirectories(nestedDir);
        Files.createDirectories(emptyDir);
        Path unicodeFile = nestedDir.resolve("秘密_тест_notes.txt");
        String secretText = "Confidential FilzaLock vault contents — unicode check ✓";
        Files.writeString(unicodeFile, secretText, StandardCharsets.UTF_8);

        try (DatabaseManager db = new DatabaseManager(paths)) {
            PasswordHasher hasher = new PasswordHasher(20_000);
            RecoveryKeyService rks = new RecoveryKeyService(hasher);
            ActivityLogService logs = new ActivityLogService(new ActivityLogRepository(db));
            VaultService vaultService = new VaultService(new VaultRepository(db), paths, rks, logs, 20_000);

            String recKey = vaultService.generateRecoveryKey();
            EncryptedVault vault = vaultService.createVault(
                    "Test Vault", null, "VaultPass!123".toCharArray(), "VaultPass!123".toCharArray(), recKey);

            // Import nested folder with Unicode file and empty folder
            List<VaultEntry> imported = vaultService.importPath(vault.id(), sourceDir, null, null);
            assertTrue(imported.size() >= 2);
            // Originals MUST remain intact!
            assertTrue(Files.exists(unicodeFile));

            // Integrity check
            var report = vaultService.verifyVaultIntegrity(vault.id());
            assertTrue(report.allHealthy());
            assertEquals(1, report.verifiedFiles());

            // Backup
            Path backupDir = vaultService.backupVault(vault.id(), tempDir.resolve("backups"));
            assertTrue(Files.exists(backupDir.resolve("vault.flmeta")));

            // Lock vault clears key
            vaultService.lockVault(vault.id());
            assertFalse(vaultService.isUnlocked(vault.id()));

            // Wrong password fails
            assertThrows(VaultCryptoException.class,
                    () -> vaultService.unlockVault(vault.id(), "WrongPass!999".toCharArray()));

            // Recover vault with recovery key (REAL MVK unwrap + re-wrap!)
            vaultService.recoverVaultWithRecoveryKey(
                    vault.id(), recKey, "Recovered!Pass456".toCharArray(), "Recovered!Pass456".toCharArray());

            // Export and verify exact decrypted contents
            Path exportDir = tempDir.resolve("exported");
            int exported = vaultService.exportAll(vault.id(), exportDir, null);
            assertTrue(exported >= 2);
            Path restoredUnicode = exportDir.resolve("source_data/nested/秘密_тест_notes.txt");
            assertEquals(secretText, Files.readString(restoredUnicode, StandardCharsets.UTF_8));
            assertTrue(Files.isDirectory(exportDir.resolve("source_data/empty_folder")));

            // Rotate recovery key invalidates old key
            String newRecKey = vaultService.rotateVaultRecoveryKey(vault.id(), "Recovered!Pass456".toCharArray());
            vaultService.lockVault(vault.id());
            assertThrows(VaultCryptoException.class, () -> vaultService.recoverVaultWithRecoveryKey(
                    vault.id(), recKey, "BadReset!123".toCharArray(), "BadReset!123".toCharArray()));
            vaultService.recoverVaultWithRecoveryKey(
                    vault.id(), newRecKey, "FinalPass!789".toCharArray(), "FinalPass!789".toCharArray());
            assertTrue(vaultService.isUnlocked(vault.id()));
        }
    }
}
