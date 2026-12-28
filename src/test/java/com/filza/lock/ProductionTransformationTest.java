package com.filza.lock;

import com.filza.lock.app.SingleInstanceManager;
import com.filza.lock.crypto.VaultContainer;
import com.filza.lock.integration.WindowsExplorerIntegrationService;
import com.filza.lock.ipc.NamedPipeProtectionServiceClient;
import com.filza.lock.ipc.ServiceStatus;
import com.filza.lock.ipc.ServiceTransitionRecord;
import com.filza.lock.model.AclSnapshot;
import com.filza.lock.model.AppSettings;
import com.filza.lock.model.FilesystemInfo;
import com.filza.lock.model.LockStatus;
import com.filza.lock.model.ProtectedItem;
import com.filza.lock.recovery.RecoveryKeyService;
import com.filza.lock.security.PasswordHasher;
import com.filza.lock.service.ActivityLogService;
import com.filza.lock.service.LockService;
import com.filza.lock.storage.ActivityLogRepository;
import com.filza.lock.storage.DatabaseManager;
import com.filza.lock.storage.ProtectedItemRepository;
import com.filza.lock.storage.SettingsRepository;
import com.filza.lock.util.AppPaths;
import com.filza.lock.windows.FileProtectionProvider;
import com.filza.lock.windows.WindowsAclService;
import com.filza.lock.windows.WindowsFileIdentityUtil;
import com.filza.lock.windows.WindowsFilesystemUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.BufferedWriter;
import java.io.OutputStreamWriter;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.time.Instant;
import java.util.Base64;
import java.util.HashSet;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Comprehensive regression tests for the FilzaLock Production Transformation:
 * - Single-instance detection & authenticated activation IPC
 * - Explorer cascading menu label sanitization & impersonation rejection
 * - GUI-only / console-free launcher enforcement
 * - Windows Protection Service named-pipe IPC end-to-end & crash persistence
 * - Hard-link detection & file-identity TOCTOU protection
 * - Discreet Presentation metadata & DB migration v3 -> v4 with verified pre-migration backup
 * - Vault monotonic manifestVersion & rollback detection warning
 * - SQLite integrity verification
 */
class ProductionTransformationTest {

    @Test
    void singleInstanceBlocksDuplicatesForwardsActionsAndRejectsBadTokens(@TempDir Path tempDir) throws Exception {
        Path dataDir = tempDir.resolve("appdata");
        AtomicReference<String> received = new AtomicReference<>();
        CountDownLatch latch = new CountDownLatch(1);

        try (SingleInstanceManager primary = new SingleInstanceManager(dataDir)) {
            assertTrue(primary.tryAcquire(msg -> {
                received.set(msg);
                latch.countDown();
            }));
            assertTrue(primary.isPrimary());

            // Second instance must fail to acquire
            try (SingleInstanceManager duplicate = new SingleInstanceManager(dataDir)) {
                assertFalse(duplicate.tryAcquire(msg -> {}));
                assertFalse(duplicate.isPrimary());

                // Reject forged token on loopback socket
                String[] lines = Files.readString(dataDir.resolve("instance.endpoint"), StandardCharsets.UTF_8).split("\\r?\\n");
                int port = Integer.parseInt(lines[0].trim());
                try (Socket forged = new Socket(InetAddress.getLoopbackAddress(), port)) {
                    BufferedWriter w = new BufferedWriter(new OutputStreamWriter(forged.getOutputStream(), StandardCharsets.UTF_8));
                    String fakeTok = Base64.getEncoder().encodeToString(new byte[32]);
                    w.write(fakeTok + " SHOW\n");
                    w.flush();
                }
                Thread.sleep(100);
                assertNull(received.get(), "Unauthorized token must be rejected");

                // Authenticated Explorer action forwards cleanly including Unicode/spaces
                Path unicodePath = tempDir.resolve("My Folder  \u00e9\u00e0\u00fc");
                String payload = SingleInstanceManager.encodeActionPayload("view", unicodePath);
                assertTrue(duplicate.notifyExistingInstance(payload));
                assertTrue(latch.await(3, TimeUnit.SECONDS));
                assertEquals(payload, received.get());
            }
        }

        // After primary closes cleanly, a fresh instance can acquire again
        try (SingleInstanceManager next = new SingleInstanceManager(dataDir)) {
            assertTrue(next.tryAcquire(msg -> {}));
        }
    }

    @Test
    void explorerLabelSanitizationAndConsoleFreeCommandPolicy() {
        assertEquals("Privacy", WindowsExplorerIntegrationService.sanitizeMenuLabel("Privacy"));
        assertEquals("Secure Access", WindowsExplorerIntegrationService.sanitizeMenuLabel("Secure Access"));
        assertEquals("Protected Items", WindowsExplorerIntegrationService.sanitizeMenuLabel("Protected Items"));
        assertEquals("Privacy", WindowsExplorerIntegrationService.sanitizeMenuLabel(""));
        assertEquals("Privacy", WindowsExplorerIntegrationService.sanitizeMenuLabel("   "));
        // Reject Windows / AV impersonation labels
        assertEquals("Privacy", WindowsExplorerIntegrationService.sanitizeMenuLabel("Windows Security"));
        assertEquals("Privacy", WindowsExplorerIntegrationService.sanitizeMenuLabel("Microsoft Defender"));
        assertEquals("Privacy", WindowsExplorerIntegrationService.sanitizeMenuLabel("Properties"));
        assertEquals("Privacy", WindowsExplorerIntegrationService.sanitizeMenuLabel("Run as administrator"));
        assertEquals("Privacy", WindowsExplorerIntegrationService.sanitizeMenuLabel("Delete"));
        // Strip control chars and cap length
        String sanitized = WindowsExplorerIntegrationService.sanitizeMenuLabel("My\r\nLabel\\Bad/\"Name\"12345678901234567890");
        assertFalse(sanitized.contains("\n") || sanitized.contains("\\") || sanitized.contains("\""));
        assertTrue(sanitized.length() <= 32);

        // Console-free command enforcement
        assertTrue(WindowsExplorerIntegrationService.isConsoleFreeCommand("\"C:\\Program Files\\FilzaLock\\FilzaLock.exe\""));
        assertTrue(WindowsExplorerIntegrationService.isConsoleFreeCommand("\"C:\\jdk\\bin\\javaw.exe\" -jar \"app.jar\""));
        assertFalse(WindowsExplorerIntegrationService.isConsoleFreeCommand("run-filzalock.bat"));
        assertFalse(WindowsExplorerIntegrationService.isConsoleFreeCommand("C:\\app\\launch.cmd"));
        assertFalse(WindowsExplorerIntegrationService.isConsoleFreeCommand("cmd.exe /c FilzaLock"));
        assertFalse(WindowsExplorerIntegrationService.isConsoleFreeCommand("powershell.exe -File x.ps1"));
        assertFalse(WindowsExplorerIntegrationService.isConsoleFreeCommand("\"C:\\jdk\\bin\\java.exe\" -jar app.jar"));
    }

    @Test
    void offlineProtectionServiceNeverReportsHealthy() {
        NamedPipeProtectionServiceClient missing =
                new NamedPipeProtectionServiceClient("FilzaLock.DefinitelyNotRunning." + UUID.randomUUID());
        assertFalse(missing.ping());
        ServiceStatus status = missing.queryStatus();
        assertFalse(status.available());
        assertFalse(status.integrityHealthy());
        assertFalse(status.isFullyHealthy());
        assertEquals("UNAVAILABLE", status.state());
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void protectionServiceNamedPipeEndToEndAndRestartPersistence(@TempDir Path tempDir) throws Exception {
        Path svcExe = Paths.get("service", "FilzaLockService", "bin", "Release", "net10.0-windows", "FilzaLockService.exe");
        if (!Files.exists(svcExe)) {
            return; // Skip only if .NET service binary hasn't been built in this environment
        }

        String pipeName = "FilzaLock.TestPipe." + UUID.randomUUID().toString().replace("-", "");
        Path stateDir = tempDir.resolve("svc-state");
        String userSid = new WindowsAclService().getCurrentUserSid();

        Process p1 = new ProcessBuilder(
                svcExe.toAbsolutePath().toString(),
                "--console",
                "--pipe-name", pipeName,
                "--state-dir", stateDir.toString(),
                "--bind-user-sid", userSid
        ).start();

        NamedPipeProtectionServiceClient client = new NamedPipeProtectionServiceClient(pipeName);
        try {
            waitForPipe(client, 5000);
            assertTrue(client.ping());
            ServiceStatus s1 = client.queryStatus();
            assertTrue(s1.available());
            assertTrue(s1.integrityHealthy());
            assertEquals(userSid, s1.boundUserSid());

            // Sync an item state (zero secrets!)
            assertTrue(client.syncItemState(new ServiceTransitionRecord(
                    "item-abc-1", "Personal Archive", "STANDARD_LOCK", "LOCKED", Instant.now().toEpochMilli())));
            ServiceStatus s2 = client.queryStatus();
            assertEquals(1, s2.trackedItemCount());
            assertEquals(1, s2.lockedItemCount());
            assertTrue(s2.stateSequence() > s1.stateSequence());
        } finally {
            p1.destroyForcibly();
            p1.waitFor(3, TimeUnit.SECONDS);
        }

        // Simulate restart: new service process loads persisted state!
        Process p2 = new ProcessBuilder(
                svcExe.toAbsolutePath().toString(),
                "--console",
                "--pipe-name", pipeName,
                "--state-dir", stateDir.toString(),
                "--bind-user-sid", userSid
        ).start();
        try {
            waitForPipe(client, 5000);
            ServiceStatus afterRestart = client.verifyState();
            assertTrue(afterRestart.available());
            assertTrue(afterRestart.integrityHealthy());
            assertEquals(1, afterRestart.trackedItemCount());
            assertEquals(1, afterRestart.lockedItemCount());
            assertEquals("Personal Archive", client.listTrackedItems().get(0).displayLabel());

            assertTrue(client.removeItemState("item-abc-1"));
            assertEquals(0, client.queryStatus().trackedItemCount());
        } finally {
            p2.destroyForcibly();
            p2.waitFor(3, TimeUnit.SECONDS);
        }
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void realNtfsHardLinkDetectionWorks(@TempDir Path tempDir) throws Exception {
        Path original = tempDir.resolve("orig.txt");
        Path hardlink = tempDir.resolve("alias.txt");
        Files.writeString(original, "shared-inode-content");
        Files.createLink(hardlink, original);

        WindowsAclService acl = new WindowsAclService();
        assertTrue(acl.hasMultipleHardLinks(original));
        assertTrue(acl.hasMultipleHardLinks(hardlink));

        var id1 = WindowsFileIdentityUtil.inspect(original);
        var id2 = WindowsFileIdentityUtil.inspect(hardlink);
        assertTrue(id1.isPresent() && id2.isPresent());
        assertTrue(id1.get().sameObjectAs(id2.get()));
        assertEquals(2, id1.get().linkCount());

        Files.deleteIfExists(hardlink);
        assertFalse(acl.hasMultipleHardLinks(original));
    }

    @Test
    void lockServiceRejectsHardLinksAndToctouIdentitySwaps(@TempDir Path tempDir) throws Exception {
        AppPaths paths = new AppPaths(tempDir.resolve("data"));
        Path target = tempDir.resolve("file.txt");
        Files.writeString(target, "important");

        FileProtectionProvider hardLinkProvider = new StubProvider() {
            @Override public boolean hasMultipleHardLinks(Path path) { return true; }
        };
        FileProtectionProvider toctouSwapProvider = new StubProvider() {
            final AtomicInteger calls = new AtomicInteger();
            @Override public Optional<WindowsFileIdentityUtil.FileIdentity> inspectFileIdentity(Path path) {
                int c = calls.incrementAndGet();
                return Optional.of(new WindowsFileIdentityUtil.FileIdentity(1, c == 1 ? 100L : 999L, 1, false, false));
            }
        };

        try (DatabaseManager db = new DatabaseManager(paths)) {
            PasswordHasher hasher = new PasswordHasher(15_000);
            RecoveryKeyService rks = new RecoveryKeyService(hasher);
            ActivityLogService logs = new ActivityLogService(new ActivityLogRepository(db));
            ProtectedItemRepository repo = new ProtectedItemRepository(db);

            LockService hardLock = new LockService(repo, hardLinkProvider, hasher, rks, logs);
            var hlRes = hardLock.lockNewItem(target, "123456".toCharArray(), "123456".toCharArray(), null);
            assertFalse(hlRes.success());
            assertTrue(hlRes.message().toLowerCase().contains("hard link"));

            LockService toctouLock = new LockService(repo, toctouSwapProvider, hasher, rks, logs);
            var swapRes = toctouLock.lockNewItem(target, "123456".toCharArray(), "123456".toCharArray(), null);
            assertFalse(swapRes.success());
            assertTrue(swapRes.message().toLowerCase().contains("toctou") || swapRes.message().toLowerCase().contains("identity"));
            assertTrue(repo.findAll().isEmpty(), "Failed TOCTOU lock must roll back record cleanly");
        }
    }

    @Test
    void databaseMigrationV3ToV4PreservesDataCreatesVerifiedBackupAndSupportsDiscreetAlias(@TempDir Path tempDir) throws Exception {
        AppPaths paths = new AppPaths(tempDir.resolve("appdata"));
        Files.createDirectories(paths.getDataDir());
        // Seed a realistic v3 database (without display_alias / discreet_icon_path / discreet_hidden_attr)
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + paths.getDatabasePath().toAbsolutePath());
             Statement st = c.createStatement()) {
            st.execute("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, description TEXT NOT NULL, applied_at INTEGER NOT NULL)");
            st.execute("INSERT INTO schema_migrations VALUES (1, 'v1', 1), (2, 'v2', 2), (3, 'v3', 3)");
            st.execute("""
                    CREATE TABLE protected_items (
                        id TEXT PRIMARY KEY, name TEXT NOT NULL, path TEXT NOT NULL UNIQUE,
                        item_type TEXT NOT NULL, protection_mode TEXT NOT NULL, status TEXT NOT NULL,
                        size_bytes INTEGER NOT NULL DEFAULT 0, password_verifier TEXT NOT NULL,
                        recovery_key_verifier TEXT, has_recovery_key INTEGER NOT NULL DEFAULT 0,
                        original_sddl TEXT, owner_sid TEXT, inheritance_protected INTEGER NOT NULL DEFAULT 0,
                        user_sid TEXT, filesystem TEXT, last_error TEXT,
                        created_at INTEGER NOT NULL, last_modified_at INTEGER NOT NULL,
                        last_status_changed_at INTEGER NOT NULL, original_path TEXT, launcher_path TEXT
                    )
                    """);
            st.execute("""
                    INSERT INTO protected_items VALUES (
                        'legacy-1', 'SecretDocs', 'C:\\Users\\Test\\SecretDocs', 'FOLDER', 'STANDARD_LOCK', 'LOCKED',
                        4096, 'pbkdf2-sha256$15000$AAAA$BBBB', NULL, 0,
                        'O:S-1-5-21-1D:P(A;;FA;;;SY)', 'S-1-5-21-1', 1, 'S-1-5-21-1', 'NTFS', NULL,
                        1000, 1000, 1000, NULL, NULL
                    )
                    """);
            st.execute("CREATE TABLE master_auth (id INTEGER PRIMARY KEY CHECK (id = 1), password_verifier TEXT NOT NULL, recovery_key_verifier TEXT NOT NULL, failed_attempts INTEGER NOT NULL DEFAULT 0, locked_until INTEGER, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)");
            st.execute("CREATE TABLE encrypted_vaults (id TEXT PRIMARY KEY, name TEXT NOT NULL, vault_path TEXT NOT NULL UNIQUE, file_count INTEGER NOT NULL DEFAULT 0, total_original_bytes INTEGER NOT NULL DEFAULT 0, total_encrypted_bytes INTEGER NOT NULL DEFAULT 0, kdf_algorithm TEXT NOT NULL, kdf_iterations INTEGER NOT NULL, last_backup_at INTEGER, last_backup_path TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)");
            st.execute("CREATE TABLE activity_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL, target_name TEXT, target_path TEXT, outcome TEXT NOT NULL, details TEXT, timestamp INTEGER NOT NULL)");
            st.execute("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)");
            st.execute("CREATE TABLE rate_limits (scope TEXT PRIMARY KEY, failed_attempts INTEGER NOT NULL DEFAULT 0, locked_until INTEGER, updated_at INTEGER NOT NULL)");
        }

        // Open with DatabaseManager -> upgrades v3 to v4 and creates verified pre-v4 backup!
        try (DatabaseManager db = new DatabaseManager(paths)) {
            assertTrue(db.verifyIntegrity());
            Path preV4Bak = paths.getBackupsDir().resolve("filzalock.db.pre-v4.bak");
            assertTrue(Files.exists(preV4Bak), "Pre-v4 migration backup must be created");
            assertTrue(DatabaseManager.verifySqliteFile(preV4Bak), "Pre-v4 backup must pass integrity check");

            ProtectedItemRepository repo = new ProtectedItemRepository(db);
            ProtectedItem migrated = repo.findById("legacy-1").orElseThrow();
            assertEquals("SecretDocs", migrated.name());
            assertEquals(LockStatus.LOCKED, migrated.status());
            assertNull(migrated.displayAlias());

            // Set discreet alias via LockService; real name/path/SDDL remain untouched!
            LockService locks = new LockService(repo, new StubProvider(),
                    new PasswordHasher(15_000), new RecoveryKeyService(new PasswordHasher(15_000)),
                    new ActivityLogService(new ActivityLogRepository(db)));
            var aliasRes = locks.updateDiscreetPresentation("legacy-1", "Personal Archive", null, false);
            assertTrue(aliasRes.success());
            ProtectedItem updated = repo.findById("legacy-1").orElseThrow();
            assertEquals("Personal Archive", updated.effectiveDisplayName(true, false));
            assertEquals("SecretDocs", updated.name());
            assertEquals("C:\\Users\\Test\\SecretDocs", updated.path());
            assertEquals("O:S-1-5-21-1D:P(A;;FA;;;SY)", updated.originalSddl());

            // Verify new AppSettings fields persist
            SettingsRepository sr = new SettingsRepository(db);
            AppSettings s = AppSettings.defaults().withDiscreetPresentation(true, false, "Secure Access").withStartup(false, true);
            sr.save(s);
            AppSettings loaded = sr.load();
            assertEquals("Secure Access", loaded.explorerMenuLabel());
            assertTrue(loaded.discreetPresentationEnabled());
            assertFalse(loaded.showOriginalNamesWhenUnlocked());
            assertTrue(loaded.startupConsentGiven());
        }
    }

    @Test
    void vaultMonotonicManifestVersionAndRollbackDetection(@TempDir Path tempDir) throws Exception {
        Path vaultDir = tempDir.resolve("ver-vault");
        RecoveryKeyService rks = new RecoveryKeyService(new PasswordHasher(15_000));
        String rk = rks.generateRecoveryKey();

        var uv = VaultContainer.createVault(vaultDir, "VerVault", "123456".toCharArray(), rk, 15_000, rks);
        long v1 = uv.getHeader().manifestVersion;
        assertEquals(1L, v1);

        VaultContainer.rewrapPassword(uv, "654321".toCharArray(), 15_000);
        long v2 = uv.getHeader().manifestVersion;
        assertEquals(2L, v2);

        String rk2 = rks.generateRecoveryKey();
        VaultContainer.rotateRecoveryKey(uv, rk2, rks);
        long v3 = uv.getHeader().manifestVersion;
        assertEquals(3L, v3);
        uv.closeAndWipe();

        // Simulate rollback attack: replace primary vault.flmeta with an older manifestVersion while backup is at v3
        Path meta = vaultDir.resolve(VaultContainer.META_FILE);
        String latestJson = Files.readString(meta, StandardCharsets.UTF_8);
        String rolledBack = latestJson.replace("\"manifestVersion\" : 3", "\"manifestVersion\" : 1");
        Files.writeString(meta, rolledBack, StandardCharsets.UTF_8);

        var loadRes = VaultContainer.readHeaderWithFallback(vaultDir);
        assertNotNull(loadRes.warning());
        assertTrue(loadRes.warning().toLowerCase().contains("rollback") || loadRes.warning().toLowerCase().contains("older"));
    }

    @Test
    void databaseVerifyIntegrityDetectsCorruption(@TempDir Path tempDir) throws Exception {
        Path corrupt = tempDir.resolve("corrupt.db");
        Files.writeString(corrupt, "not a sqlite database file at all!!!");
        assertFalse(DatabaseManager.verifySqliteFile(corrupt));
    }

    @Test
    void remotePipePathsRejectedByClient() {
        assertThrows(IllegalArgumentException.class,
                () -> new NamedPipeProtectionServiceClient("\\\\evil-server\\pipe\\FilzaLock.ProtectionService.v1"));
        assertThrows(IllegalArgumentException.class,
                () -> new NamedPipeProtectionServiceClient("bad\0pipe"));
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void protectionServiceAdversarialFuzzingConcurrencyAndDpapiHmacTampering(@TempDir Path tempDir) throws Exception {
        Path svcExe = Paths.get("service", "FilzaLockService", "bin", "Release", "net10.0-windows", "FilzaLockService.exe");
        if (!Files.exists(svcExe)) return;

        String pipeName = "FilzaLock.FuzzPipe." + UUID.randomUUID().toString().replace("-", "");
        Path stateDir = tempDir.resolve("fuzz-state");
        String userSid = new WindowsAclService().getCurrentUserSid();

        Process p = new ProcessBuilder(
                svcExe.toAbsolutePath().toString(),
                "--console",
                "--pipe-name", pipeName,
                "--state-dir", stateDir.toString(),
                "--bind-user-sid", userSid
        ).start();

        NamedPipeProtectionServiceClient client = new NamedPipeProtectionServiceClient(pipeName);
        String fullPipe = "\\\\.\\pipe\\" + pipeName;
        try {
            waitForPipe(client, 5000);

            // 1. Oversized frame length (> 64 KiB) rejected cleanly without crashing service
            String respOversized = sendRawPipeFrame(fullPipe, 99_999_999, new byte[0]);
            assertTrue(respOversized.contains("\"ok\":false"));

            // 2. Zero frame length rejected cleanly
            String respZero = sendRawPipeFrame(fullPipe, 0, new byte[0]);
            assertTrue(respZero.contains("\"ok\":false"));

            // 3. Malformed JSON rejected cleanly
            byte[] badJson = "{not-json!!!".getBytes(StandardCharsets.UTF_8);
            String respBadJson = sendRawPipeFrame(fullPipe, badJson.length, badJson);
            assertTrue(respBadJson.contains("\"ok\":false"));

            // 4. Disallowed shell command rejected cleanly
            byte[] badCmd = "{\"protocolVersion\":1,\"command\":\"EXEC_SHELL\"}".getBytes(StandardCharsets.UTF_8);
            String respBadCmd = sendRawPipeFrame(fullPipe, badCmd.length, badCmd);
            assertTrue(respBadCmd.contains("\"ok\":false"));

            // 5. Path-traversal itemId rejected cleanly
            byte[] badId = "{\"protocolVersion\":1,\"command\":\"SYNC_ITEM_STATE\",\"itemId\":\"../../etc/passwd\",\"status\":\"LOCKED\"}".getBytes(StandardCharsets.UTF_8);
            String respBadId = sendRawPipeFrame(fullPipe, badId.length, badId);
            assertTrue(respBadId.contains("\"ok\":false"));

            // 6. Negative timestamp rejected cleanly
            byte[] badTs = "{\"protocolVersion\":1,\"command\":\"SYNC_ITEM_STATE\",\"itemId\":\"safe-1\",\"status\":\"LOCKED\",\"updatedAtEpochMs\":-5}".getBytes(StandardCharsets.UTF_8);
            String respBadTs = sendRawPipeFrame(fullPipe, badTs.length, badTs);
            assertTrue(respBadTs.contains("\"ok\":false"));

            // 7. Concurrent clients (8 threads) updating state simultaneously without loss or corruption
            var pool = java.util.concurrent.Executors.newFixedThreadPool(8);
            var okCount = new AtomicInteger(0);
            var latch = new CountDownLatch(8);
            for (int i = 0; i < 8; i++) {
                final int idx = i;
                pool.submit(() -> {
                    try {
                        NamedPipeProtectionServiceClient c = new NamedPipeProtectionServiceClient(pipeName);
                        if (c.syncItemState(new ServiceTransitionRecord(
                                "concurrent-" + idx, "Alias " + idx, "STANDARD_LOCK", "LOCKED", Instant.now().toEpochMilli()))) {
                            okCount.incrementAndGet();
                        }
                    } finally {
                        latch.countDown();
                    }
                });
            }
            assertTrue(latch.await(10, TimeUnit.SECONDS));
            pool.shutdownNow();
            assertEquals(8, okCount.get());
            assertEquals(8, client.queryStatus().trackedItemCount());
            assertTrue(client.verifyState().integrityHealthy());

            // 8. Tamper DisplayLabel inside service-state.json -> DPAPI HMAC-SHA256 MUST fail!
            Path stateFile = stateDir.resolve("service-state.json");
            String origState = Files.readString(stateFile, StandardCharsets.UTF_8);
            Files.writeString(stateFile, origState.replace("Alias 0", "Tampered 0"), StandardCharsets.UTF_8);
            ServiceStatus tamperedStatus = client.verifyState();
            assertFalse(tamperedStatus.integrityHealthy(), "DPAPI HMAC-SHA256 must detect DisplayLabel tampering");
            assertEquals("DEGRADED", tamperedStatus.state());
        } finally {
            p.destroyForcibly();
            p.waitFor(3, TimeUnit.SECONDS);
        }
    }

    @Test
    void vaultRejectsNegativeManifestVersionAndHandlesLargeMultiChunkFiles(@TempDir Path tempDir) throws Exception {
        // Large 1 MiB file (16 x 64 KiB chunks) round-trip + duplication rejection
        byte[] key = com.filza.lock.crypto.CryptoUtils.randomBytes(com.filza.lock.crypto.CryptoUtils.KEY_BYTES);
        UUID fileId = UUID.randomUUID();
        byte[] payload = new byte[1024 * 1024 + 37];
        new java.util.Random(42).nextBytes(payload);
        Path src = tempDir.resolve("large.bin");
        Path blob = tempDir.resolve("large.flblob");
        Path out = tempDir.resolve("large-out.bin");
        Files.write(src, payload);
        var enc = com.filza.lock.crypto.ChunkedStreamCipher.encryptFile(src, blob, key, fileId, null, null);
        com.filza.lock.crypto.ChunkedStreamCipher.decryptFile(blob, out, key, fileId, enc.sha256Hex(), null, null);
        assertArrayEquals(payload, Files.readAllBytes(out));

        // Duplicate chunk 0 inside blob -> must fail GCM/AAD auth
        byte[] raw = Files.readAllBytes(blob);
        int headerSize = 4 + 1 + 4 + 16 + 12;
        int len0 = java.nio.ByteBuffer.wrap(raw, headerSize, 4).getInt();
        int c0Total = 5 + len0;
        byte[] dup = new byte[raw.length + c0Total];
        System.arraycopy(raw, 0, dup, 0, headerSize + c0Total);
        System.arraycopy(raw, headerSize, dup, headerSize + c0Total, c0Total);
        System.arraycopy(raw, headerSize + c0Total, dup, headerSize + 2 * c0Total, raw.length - headerSize - c0Total);
        Path dupBlob = tempDir.resolve("dup.flblob");
        Files.write(dupBlob, dup);
        assertThrows(com.filza.lock.crypto.VaultCryptoException.class,
                () -> com.filza.lock.crypto.ChunkedStreamCipher.verifyBlob(dupBlob, key, fileId, enc.sha256Hex()));

        // Negative manifestVersion rejected
        Path vDir = tempDir.resolve("neg-ver");
        RecoveryKeyService rks = new RecoveryKeyService(new PasswordHasher(15_000));
        VaultContainer.createVault(vDir, "Neg", "123456".toCharArray(), rks.generateRecoveryKey(), 15_000, rks).closeAndWipe();
        Path meta = vDir.resolve(VaultContainer.META_FILE);
        Path bak = vDir.resolve(VaultContainer.META_BACKUP_FILE);
        String negJson = Files.readString(meta, StandardCharsets.UTF_8).replace("\"manifestVersion\" : 1", "\"manifestVersion\" : -1");
        Files.writeString(meta, negJson, StandardCharsets.UTF_8);
        Files.writeString(bak, negJson, StandardCharsets.UTF_8);
        assertThrows(com.filza.lock.crypto.VaultCryptoException.class, () -> VaultContainer.readHeader(vDir));
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void nativeComShortcutCreationPreservesUnicodeDoubleSpacesAndRejectsShells(@TempDir Path tempDir) throws Exception {
        Path fakeExe = tempDir.resolve("FilzaLock.exe");
        Files.writeString(fakeExe, "stub");
        Path canonicalExe = fakeExe.toRealPath(java.nio.file.LinkOption.NOFOLLOW_LINKS);
        Path lnk = tempDir.resolve("My  Protected  Folder \u00e9.lnk");
        String args = "--action=view --path=\"" + tempDir.resolve(".My  Protected  Folder \u00e9.flzdata") + "\"";

        com.filza.lock.windows.WindowsShortcutService.createShortcutNative(
                lnk, fakeExe.toString(), args, tempDir.toString(), "Protected Item", fakeExe.toString(), 0);
        assertTrue(Files.exists(lnk));
        assertTrue(Files.size(lnk) > 100, "Generated .lnk file must be a valid Windows Shell Link binary");

        var details = com.filza.lock.windows.WindowsShortcutService.readShortcutNative(lnk);
        // Compare against canonical long path AND physical file identity (Windows runners use 8.3 short paths like RUNNER~1 in %TEMP%)
        assertTrue(details.targetPath().equalsIgnoreCase(canonicalExe.toString()),
                "Target mismatch: got=" + details.targetPath() + " expected=" + canonicalExe);
        assertTrue(Files.isSameFile(Paths.get(details.targetPath()), fakeExe),
                "Shortcut target must resolve to the exact same physical file");
        assertEquals(args, details.arguments());
        assertTrue(details.iconPath().equalsIgnoreCase(canonicalExe.toString()),
                "Icon path mismatch: got=" + details.iconPath() + " expected=" + canonicalExe);
        assertEquals(0, details.iconIndex());

        // Also test explicitly passing an 8.3 short path (mirrors GitHub Actions C:\Users\RUNNER~1\... behavior)
        char[] shortBuf = new char[1024];
        int shortLen = com.sun.jna.platform.win32.Kernel32.INSTANCE.GetShortPathName(
                canonicalExe.toString(), shortBuf, shortBuf.length);
        if (shortLen > 0) {
            String shortPath = new String(shortBuf, 0, shortLen);
            Path shortLnk = tempDir.resolve("ShortPathCheck.lnk");
            com.filza.lock.windows.WindowsShortcutService.createShortcutNative(
                    shortLnk, shortPath, args, tempDir.toString(), "Short Path Test", shortPath, 0);
            var shortDetails = com.filza.lock.windows.WindowsShortcutService.readShortcutNative(shortLnk);
            assertTrue(shortDetails.targetPath().equalsIgnoreCase(canonicalExe.toString()),
                    "Short-path shortcut must canonicalize to long path: got=" + shortDetails.targetPath());
            assertTrue(Files.isSameFile(Paths.get(shortDetails.targetPath()), fakeExe));
            assertTrue(shortDetails.iconPath().equalsIgnoreCase(canonicalExe.toString()));
        }

        // Verify production WindowsShortcutService contains NO PowerShell / cmd.exe / WScript process spawns
        String src = Files.readString(Paths.get("src/main/java/com/filza/lock/windows/WindowsShortcutService.java"),
                StandardCharsets.UTF_8);
        assertFalse(src.contains("ProcessBuilder"), "WindowsShortcutService must not spawn external processes");
        assertFalse(src.toLowerCase().contains("powershell.exe"), "WindowsShortcutService must not invoke PowerShell");
        assertFalse(src.toLowerCase().contains("wscript.shell"), "WindowsShortcutService must not invoke WScript.Shell");
    }

    private static String sendRawPipeFrame(String fullPipePath, int declaredLength, byte[] body) throws Exception {
        try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(fullPipePath, "rw")) {
            byte[] hdr = java.nio.ByteBuffer.allocate(4).putInt(declaredLength).array();
            raf.write(hdr);
            if (body.length > 0) raf.write(body);
            int respLen = raf.readInt();
            byte[] respBuf = new byte[respLen];
            raf.readFully(respBuf);
            return new String(respBuf, StandardCharsets.UTF_8);
        }
    }

    private static void waitForPipe(NamedPipeProtectionServiceClient client, long timeoutMs) throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            if (client.ping()) return;
            Thread.sleep(100);
        }
        fail("Timed out waiting for FilzaLockService named pipe: " + client.getDiagnostic());
    }

    private static class StubProvider implements FileProtectionProvider {
        final Set<String> locked = new HashSet<>();
        @Override public boolean isSupportedPlatform() { return true; }
        @Override public FilesystemInfo inspectFilesystem(Path path) {
            return new FilesystemInfo("C:\\", "NTFS", true, "NTFS");
        }
        @Override public boolean isReparsePointOrSymlink(Path path) { return false; }
        @Override public AclSnapshot captureSnapshot(Path path) {
            return new AclSnapshot("O:S-1-5-21-1D:PAI(A;;FA;;;S-1-5-21-1)",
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
        @Override public String getLimitationNotice() { return "Stub"; }
    }
}
