package com.filza.lock.service;

import com.filza.lock.crypto.ChunkedStreamCipher;
import com.filza.lock.crypto.VaultContainer;
import com.filza.lock.crypto.VaultCryptoException;
import com.filza.lock.model.ActivityEventType;
import com.filza.lock.model.EncryptedVault;
import com.filza.lock.model.VaultEntry;
import com.filza.lock.recovery.RecoveryKeyService;
import com.filza.lock.security.PasswordPolicy;
import com.filza.lock.security.SensitiveData;
import com.filza.lock.storage.VaultRepository;
import com.filza.lock.util.AppPaths;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/**
 * Manages optional AES-256-GCM Encrypted Vaults: creation, unlock, locking/key wiping,
 * streaming import with post-encryption verification, export/decryption, integrity audits,
 * backup snapshots, password changes, and genuine recovery-key MVK recovery.
 */
public final class VaultService {
    private static final Logger log = LoggerFactory.getLogger(VaultService.class);

    public record VaultVerifyReport(int totalFiles, int verifiedFiles, List<String> failures) {
        public boolean allHealthy() { return failures.isEmpty(); }
    }

    public record OrphanReport(List<Path> orphanedBlobs, List<Path> tempFiles, long totalBytes) {
        public boolean hasOrphans() { return !orphanedBlobs.isEmpty() || !tempFiles.isEmpty(); }
    }

    public record BackupHealthReport(boolean healthy, String backupPath, int blobCount, String message) {}

    public record ImportProgress(int currentFileIndex, int totalFiles, String currentFileName, long bytesProcessed) {}

    private static final String IMPORT_JOURNAL_FILE = "import.journal.tmp";

    private final VaultRepository repository;
    private final AppPaths paths;
    private final RecoveryKeyService recoveryKeyService;
    private final ActivityLogService activityLog;
    private final int defaultKdfIterations;
    private final com.filza.lock.security.RateLimitService rateLimiter;

    private final Map<String, VaultContainer.UnlockedVault> unlockedVaults = new ConcurrentHashMap<>();

    public VaultService(
            VaultRepository repository,
            AppPaths paths,
            RecoveryKeyService recoveryKeyService,
            ActivityLogService activityLog,
            int defaultKdfIterations
    ) {
        this(repository, paths, recoveryKeyService, activityLog, defaultKdfIterations, null);
    }

    public VaultService(
            VaultRepository repository,
            AppPaths paths,
            RecoveryKeyService recoveryKeyService,
            ActivityLogService activityLog,
            int defaultKdfIterations,
            com.filza.lock.security.RateLimitService rateLimiter
    ) {
        this.repository = repository;
        this.paths = paths;
        this.recoveryKeyService = recoveryKeyService;
        this.activityLog = activityLog;
        this.defaultKdfIterations = defaultKdfIterations;
        this.rateLimiter = rateLimiter;
    }

    public List<EncryptedVault> getAllVaults() {
        return repository.findAll();
    }

    public boolean isUnlocked(String vaultId) {
        return unlockedVaults.containsKey(vaultId);
    }

    public VaultContainer.UnlockedVault getUnlockedVault(String vaultId) {
        return unlockedVaults.get(vaultId);
    }

    public String generateRecoveryKey() {
        return recoveryKeyService.generateRecoveryKey();
    }

    public EncryptedVault createVault(
            String name,
            Path customParentDir,
            char[] password,
            char[] confirmation,
            String recoveryKey
    ) throws IOException {
        try {
            if (name == null || name.isBlank()) {
                throw new IllegalArgumentException("Vault name cannot be empty.");
            }
            String err = PasswordPolicy.validate(password, confirmation);
            if (err != null) {
                throw new IllegalArgumentException(err);
            }
            if (!RecoveryKeyService.hasValidFormat(recoveryKey)) {
                throw new IllegalArgumentException("Invalid recovery key format.");
            }

            String safeFolder = name.trim().replaceAll("[^a-zA-Z0-9._\\- ]", "_");
            Path parent = customParentDir != null ? customParentDir.toAbsolutePath().normalize() : paths.getVaultsDir();
            Path vaultDir = parent.resolve(safeFolder + ".flvault");
            int suffix = 1;
            while (Files.exists(vaultDir)) {
                vaultDir = parent.resolve(safeFolder + "_" + suffix + ".flvault");
                suffix++;
            }

            VaultContainer.UnlockedVault created = VaultContainer.createVault(
                    vaultDir, name.trim(), password, recoveryKey, defaultKdfIterations, recoveryKeyService);
            Instant now = Instant.now();
            EncryptedVault record = new EncryptedVault(
                    created.getVaultId(),
                    created.getName(),
                    vaultDir.toString(),
                    0, 0, 0,
                    created.getHeader().kdfAlgorithm,
                    created.getHeader().kdfIterations,
                    null, null,
                    now, now
            );
            repository.insert(record);
            unlockedVaults.put(record.id(), created);
            activityLog.record(ActivityEventType.VAULT_CREATED, record.name(), record.vaultPath(), "SUCCESS",
                    "AES-256-GCM vault created.");
            return record;
        } finally {
            SensitiveData.wipe(password);
            SensitiveData.wipe(confirmation);
        }
    }

    public VaultContainer.UnlockedVault unlockVault(String vaultId, char[] password) throws IOException {
        try {
            String scope = com.filza.lock.security.RateLimitService.vaultScope(vaultId);
            if (rateLimiter != null && rateLimiter.isLockedOut(scope)) {
                throw new VaultCryptoException(rateLimiter.lockoutMessage(scope));
            }
            EncryptedVault record = repository.findById(vaultId)
                    .orElseThrow(() -> new IllegalArgumentException("Vault not found."));
            Path dir = Paths.get(record.vaultPath());
            try {
                VaultContainer.UnlockedVault unlocked = VaultContainer.unlockWithPassword(dir, password);
                if (rateLimiter != null) rateLimiter.recordSuccess(scope);
                unlockedVaults.put(vaultId, unlocked);
                activityLog.record(ActivityEventType.VAULT_UNLOCKED, record.name(), record.vaultPath(), "SUCCESS",
                        "Vault key unwrapped and manifest decrypted.");
                return unlocked;
            } catch (VaultCryptoException e) {
                if (rateLimiter != null) rateLimiter.recordFailure(scope);
                activityLog.record(ActivityEventType.VAULT_AUTH_FAILED, record.name(), record.vaultPath(), "DENIED",
                        "Incorrect vault password or tampered header.");
                if (rateLimiter != null && rateLimiter.isLockedOut(scope)) {
                    throw new VaultCryptoException(rateLimiter.lockoutMessage(scope), e);
                }
                throw e;
            }
        } finally {
            SensitiveData.wipe(password);
        }
    }

    public void lockVault(String vaultId) {
        VaultContainer.UnlockedVault uv = unlockedVaults.remove(vaultId);
        if (uv != null) {
            uv.closeAndWipe();
            activityLog.record(ActivityEventType.VAULT_LOCKED, uv.getName(), uv.getVaultDir().toString(),
                    "SUCCESS", "Vault key cleared from memory.");
        }
    }

    public void lockAllVaults() {
        for (String id : new ArrayList<>(unlockedVaults.keySet())) {
            lockVault(id);
        }
    }

    /**
     * Imports a file or folder into the unlocked vault using streaming AES-256-GCM encryption.
     * Immediately verifies every encrypted blob before updating the manifest.
     * NEVER deletes original files automatically.
     */
    public List<VaultEntry> importPath(
            String vaultId,
            Path sourcePath,
            AtomicBoolean cancelled,
            Consumer<ImportProgress> progressCallback
    ) throws IOException {
        VaultContainer.UnlockedVault vault = requireUnlocked(vaultId);
        Path normSource = sourcePath.toAbsolutePath().normalize();
        if (!Files.exists(normSource, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Source path does not exist: " + normSource);
        }

        List<Path> filesToImport = new ArrayList<>();
        List<Path> emptyDirs = new ArrayList<>();
        Path baseRoot = Files.isDirectory(normSource, LinkOption.NOFOLLOW_LINKS) ? normSource.getParent() : normSource.getParent();
        if (baseRoot == null) baseRoot = normSource;

        if (Files.isRegularFile(normSource, LinkOption.NOFOLLOW_LINKS)) {
            filesToImport.add(normSource);
        } else {
            Files.walkFileTree(normSource, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                    if (attrs.isSymbolicLink()) return FileVisitResult.SKIP_SUBTREE;
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                    if (attrs.isRegularFile() && !attrs.isSymbolicLink()) {
                        filesToImport.add(file);
                    }
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult postVisitDirectory(Path dir, IOException exc) {
                    try (var stream = Files.list(dir)) {
                        if (stream.findAny().isEmpty()) {
                            emptyDirs.add(dir);
                        }
                    } catch (IOException ignored) {}
                    return FileVisitResult.CONTINUE;
                }
            });
        }

        List<VaultEntry> added = new ArrayList<>();
        List<Path> createdBlobs = new ArrayList<>();
        Path blobsDir = vault.getVaultDir().resolve(VaultContainer.BLOBS_DIR);
        Files.createDirectories(blobsDir);
        Path journalPath = vault.getVaultDir().resolve(IMPORT_JOURNAL_FILE);
        StringBuilder journalLines = new StringBuilder();

        int idx = 0;
        long bytesSoFar = 0;

        try {
            for (Path file : filesToImport) {
                if (cancelled != null && cancelled.get()) {
                    throw new IOException("Import cancelled by user.");
                }
                idx++;
                String relPath = baseRoot.relativize(file).toString().replace('\\', '/');
                UUID fileId = UUID.randomUUID();
                String blobName = fileId + ".flblob";
                Path blobPath = blobsDir.resolve(blobName);
                final int curIdx = idx;
                final long baseBytes = bytesSoFar;

                // Record intended blob in transaction journal before writing
                journalLines.append(blobName).append('\n');
                Files.writeString(journalPath, journalLines.toString());

                ChunkedStreamCipher.EncryptResult enc = ChunkedStreamCipher.encryptFile(
                        file, blobPath, vault.getMasterVaultKey(), fileId, cancelled,
                        delta -> {
                            if (progressCallback != null) {
                                progressCallback.accept(new ImportProgress(curIdx, filesToImport.size(),
                                        file.getFileName().toString(), baseBytes + delta));
                            }
                        }
                );
                createdBlobs.add(blobPath);
                bytesSoFar += enc.originalBytes();

                // Verify encrypted blob immediately after creation
                try {
                    ChunkedStreamCipher.verifyBlob(blobPath, vault.getMasterVaultKey(), fileId, enc.sha256Hex());
                } catch (Exception verifyEx) {
                    Files.deleteIfExists(blobPath);
                    createdBlobs.remove(blobPath);
                    throw new VaultCryptoException("Post-encryption verification failed for " + file.getFileName(), verifyEx);
                }

                Instant modTime;
                try {
                    modTime = Files.getLastModifiedTime(file, LinkOption.NOFOLLOW_LINKS).toInstant();
                } catch (IOException e) {
                    modTime = Instant.now();
                }

                VaultEntry entry = new VaultEntry(
                        fileId.toString(),
                        blobName,
                        relPath,
                        file.getFileName().toString(),
                        false,
                        enc.originalBytes(),
                        enc.encryptedBytes(),
                        enc.sha256Hex(),
                        Instant.now(),
                        modTime
                );
                added.add(entry);
            }

            for (Path dir : emptyDirs) {
                String relPath = baseRoot.relativize(dir).toString().replace('\\', '/');
                VaultEntry dirEntry = new VaultEntry(
                        UUID.randomUUID().toString(),
                        null,
                        relPath,
                        dir.getFileName().toString(),
                        true,
                        0, 0, null,
                        Instant.now(), Instant.now()
                );
                added.add(dirEntry);
            }

            // Atomic manifest commit: add entries to live list ONLY if saveManifest succeeds!
            int originalCount = vault.getEntries().size();
            vault.getEntries().addAll(added);
            try {
                VaultContainer.saveManifest(vault);
            } catch (Throwable commitErr) {
                while (vault.getEntries().size() > originalCount) {
                    vault.getEntries().remove(vault.getEntries().size() - 1);
                }
                throw commitErr;
            }
            Files.deleteIfExists(journalPath);
            syncVaultStats(vault);
            activityLog.record(ActivityEventType.VAULT_ENCRYPT_COMPLETED, vault.getName(), normSource.toString(),
                    "SUCCESS", "Encrypted and verified " + filesToImport.size() + " file(s). Originals preserved.");
            return added;
        } catch (Throwable t) {
            // Roll back uncommitted blobs from this failed/cancelled import batch (originals untouched!)
            for (Path blob : createdBlobs) {
                try {
                    Files.deleteIfExists(blob);
                } catch (IOException delEx) {
                    log.warn("Could not roll back uncommitted blob {}: {}", blob, delEx.getMessage());
                }
            }
            try {
                Files.deleteIfExists(journalPath);
            } catch (IOException ignored) {}
            if (t instanceof IOException io) throw io;
            if (t instanceof RuntimeException re) throw re;
            throw new IOException("Vault import failed and was rolled back cleanly: " + t.getMessage(), t);
        }
    }

    /**
     * Detects orphaned encrypted blobs and leftover temporary files inside an unlocked vault.
     */
    public OrphanReport detectOrphanedBlobs(String vaultId) throws IOException {
        VaultContainer.UnlockedVault vault = requireUnlocked(vaultId);
        Path blobsDir = vault.getVaultDir().resolve(VaultContainer.BLOBS_DIR);
        java.util.Set<String> referenced = new java.util.HashSet<>();
        for (VaultEntry e : vault.getEntries()) {
            if (!e.directory() && e.blobId() != null) {
                referenced.add(e.blobId());
            }
        }
        List<Path> orphans = new ArrayList<>();
        List<Path> temps = new ArrayList<>();
        long totalBytes = 0;

        if (Files.isDirectory(blobsDir)) {
            try (var stream = Files.list(blobsDir)) {
                for (Path p : stream.toList()) {
                    if (!Files.isRegularFile(p)) continue;
                    String fn = p.getFileName().toString();
                    if (fn.contains(".tmp.")) {
                        temps.add(p);
                        totalBytes += Files.size(p);
                    } else if (fn.endsWith(".flblob") && !referenced.contains(fn)) {
                        orphans.add(p);
                        totalBytes += Files.size(p);
                    }
                }
            }
        }
        Path journal = vault.getVaultDir().resolve(IMPORT_JOURNAL_FILE);
        if (Files.exists(journal)) {
            temps.add(journal);
            totalBytes += Files.size(journal);
        }
        return new OrphanReport(orphans, temps, totalBytes);
    }

    public int cleanupOrphanedBlobs(String vaultId, boolean dryRun) throws IOException {
        OrphanReport report = detectOrphanedBlobs(vaultId);
        if (dryRun) {
            return report.orphanedBlobs().size() + report.tempFiles().size();
        }
        int deleted = 0;
        for (Path p : report.orphanedBlobs()) {
            if (Files.deleteIfExists(p)) deleted++;
        }
        for (Path p : report.tempFiles()) {
            if (Files.deleteIfExists(p)) deleted++;
        }
        return deleted;
    }

    public BackupHealthReport checkBackupHealth(EncryptedVault vault) {
        if (vault.lastBackupPath() == null || vault.lastBackupPath().isBlank()) {
            return new BackupHealthReport(false, null, 0, "No backup has been created yet.");
        }
        Path dir = Paths.get(vault.lastBackupPath());
        if (!Files.isDirectory(dir)) {
            return new BackupHealthReport(false, dir.toString(), 0, "Backup directory is missing or disconnected.");
        }
        try {
            VaultContainer.HeaderLoadResult hdr = VaultContainer.readHeaderWithFallback(dir);
            Path blobs = dir.resolve(VaultContainer.BLOBS_DIR);
            int blobCount = 0;
            if (Files.isDirectory(blobs)) {
                try (var s = Files.list(blobs)) {
                    blobCount = (int) s.filter(p -> p.getFileName().toString().endsWith(".flblob")).count();
                }
            }
            String note = hdr.recoveredFromBackup()
                    ? "Warning: primary backup header damaged; fallback header valid."
                    : "Backup header valid (" + blobCount + " encrypted blob(s)).";
            return new BackupHealthReport(!hdr.recoveredFromBackup() && blobCount >= vault.fileCount(),
                    dir.toString(), blobCount, note);
        } catch (Exception e) {
            return new BackupHealthReport(false, dir.toString(), 0, "Backup health check failed: " + e.getMessage());
        }
    }

    public Path exportEntry(String vaultId, VaultEntry entry, Path destinationDir, AtomicBoolean cancelled)
            throws IOException {
        VaultContainer.UnlockedVault vault = requireUnlocked(vaultId);
        Path safeTarget = resolveSafeExportPath(destinationDir, entry.relativePath());
        if (entry.directory()) {
            Files.createDirectories(safeTarget);
            return safeTarget;
        }
        Path blobPath = vault.getVaultDir().resolve(VaultContainer.BLOBS_DIR).resolve(entry.blobId());
        if (!Files.exists(blobPath)) {
            throw new IOException("Encrypted blob missing: " + entry.blobId());
        }
        if (Files.exists(safeTarget)) {
            throw new IOException("Export destination already exists (refusing to overwrite): " + safeTarget);
        }

        ChunkedStreamCipher.decryptFile(
                blobPath,
                safeTarget,
                vault.getMasterVaultKey(),
                UUID.fromString(entry.id()),
                entry.sha256Hex(),
                cancelled,
                null
        );
        activityLog.record(ActivityEventType.VAULT_DECRYPT_COMPLETED, vault.getName(), safeTarget.toString(),
                "SUCCESS", "Decrypted and verified \"" + entry.displayName() + "\".");
        return safeTarget;
    }

    public int exportAll(String vaultId, Path destinationDir, AtomicBoolean cancelled) throws IOException {
        VaultContainer.UnlockedVault vault = requireUnlocked(vaultId);
        int count = 0;
        for (VaultEntry entry : vault.getEntries()) {
            if (cancelled != null && cancelled.get()) {
                throw new IOException("Export cancelled by user.");
            }
            exportEntry(vaultId, entry, destinationDir, cancelled);
            count++;
        }
        return count;
    }

    public VaultVerifyReport verifyVaultIntegrity(String vaultId) throws IOException {
        VaultContainer.UnlockedVault vault = requireUnlocked(vaultId);
        int total = 0;
        int ok = 0;
        List<String> failures = new ArrayList<>();
        Path blobsDir = vault.getVaultDir().resolve(VaultContainer.BLOBS_DIR);

        for (VaultEntry entry : vault.getEntries()) {
            if (entry.directory()) continue;
            total++;
            Path blobPath = blobsDir.resolve(entry.blobId());
            if (!Files.exists(blobPath)) {
                failures.add(entry.relativePath() + " — encrypted blob missing");
                continue;
            }
            try {
                ChunkedStreamCipher.verifyBlob(blobPath, vault.getMasterVaultKey(),
                        UUID.fromString(entry.id()), entry.sha256Hex());
                ok++;
            } catch (Exception e) {
                failures.add(entry.relativePath() + " — " + e.getMessage());
            }
        }

        activityLog.record(ActivityEventType.VAULT_VERIFIED, vault.getName(), vault.getVaultDir().toString(),
                failures.isEmpty() ? "SUCCESS" : "WARNING",
                "Verified " + ok + "/" + total + " encrypted file(s).");
        return new VaultVerifyReport(total, ok, failures);
    }

    public Path backupVault(String vaultId, Path destinationParentDir) throws IOException {
        EncryptedVault record = repository.findById(vaultId)
                .orElseThrow(() -> new IllegalArgumentException("Vault not found."));
        Path sourceDir = Paths.get(record.vaultPath());
        if (!Files.exists(sourceDir)) {
            throw new IOException("Vault directory does not exist: " + sourceDir);
        }
        Path baseBackupDir = destinationParentDir != null ? destinationParentDir : paths.getBackupsDir();
        Files.createDirectories(baseBackupDir);
        String stamp = String.valueOf(Instant.now().toEpochMilli());
        Path backupTarget = baseBackupDir.resolve(sourceDir.getFileName().toString() + ".backup-" + stamp);

        Files.walkFileTree(sourceDir, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) throws IOException {
                Path target = backupTarget.resolve(sourceDir.relativize(dir));
                Files.createDirectories(target);
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                if (!file.getFileName().toString().contains(".tmp.")) {
                    Path target = backupTarget.resolve(sourceDir.relativize(file));
                    Files.copy(file, target, StandardCopyOption.COPY_ATTRIBUTES);
                }
                return FileVisitResult.CONTINUE;
            }
        });

        repository.updateBackup(vaultId, Instant.now(), backupTarget.toString());
        activityLog.record(ActivityEventType.VAULT_BACKUP_CREATED, record.name(), backupTarget.toString(),
                "SUCCESS", "Encrypted vault backup created.");
        return backupTarget;
    }

    public void changeVaultPassword(String vaultId, char[] currentPassword, char[] newPassword, char[] confirmation)
            throws IOException {
        try {
            String err = PasswordPolicy.validate(newPassword, confirmation);
            if (err != null) throw new IllegalArgumentException(err);

            EncryptedVault record = repository.findById(vaultId)
                    .orElseThrow(() -> new IllegalArgumentException("Vault not found."));
            VaultContainer.UnlockedVault uv = VaultContainer.unlockWithPassword(Paths.get(record.vaultPath()), currentPassword);
            try {
                VaultContainer.rewrapPassword(uv, newPassword, defaultKdfIterations);
                repository.updateKdfIterations(vaultId, defaultKdfIterations);
                unlockedVaults.put(vaultId, uv);
                activityLog.record(ActivityEventType.VAULT_PASSWORD_CHANGED, record.name(), record.vaultPath(),
                        "SUCCESS", "Vault master key re-wrapped under new password.");
            } catch (Throwable t) {
                uv.closeAndWipe();
                throw t;
            }
        } finally {
            SensitiveData.wipe(currentPassword);
            SensitiveData.wipe(newPassword);
            SensitiveData.wipe(confirmation);
        }
    }

    /**
     * Genuine key recovery: uses the recovery key to decrypt the Master Vault Key (MVK)
     * and re-wraps the MVK under the new replacement password.
     */
    public void recoverVaultWithRecoveryKey(String vaultId, String rawRecoveryKey, char[] newPassword, char[] confirmation)
            throws IOException {
        try {
            String err = PasswordPolicy.validate(newPassword, confirmation);
            if (err != null) throw new IllegalArgumentException(err);

            String scope = com.filza.lock.security.RateLimitService.vaultRecoveryScope(vaultId);
            if (rateLimiter != null && rateLimiter.isLockedOut(scope)) {
                throw new VaultCryptoException(rateLimiter.lockoutMessage(scope));
            }
            EncryptedVault record = repository.findById(vaultId)
                    .orElseThrow(() -> new IllegalArgumentException("Vault not found."));
            VaultContainer.UnlockedVault uv;
            try {
                uv = VaultContainer.unlockWithRecoveryKey(Paths.get(record.vaultPath()), rawRecoveryKey);
            } catch (VaultCryptoException e) {
                if (rateLimiter != null) rateLimiter.recordFailure(scope);
                activityLog.record(ActivityEventType.VAULT_AUTH_FAILED, record.name(), record.vaultPath(),
                        "DENIED", "Invalid vault recovery key.");
                if (rateLimiter != null && rateLimiter.isLockedOut(scope)) {
                    throw new VaultCryptoException(rateLimiter.lockoutMessage(scope), e);
                }
                throw e;
            }
            if (rateLimiter != null) {
                rateLimiter.recordSuccess(scope);
                rateLimiter.recordSuccess(com.filza.lock.security.RateLimitService.vaultScope(vaultId));
            }
            VaultContainer.rewrapPassword(uv, newPassword, defaultKdfIterations);
            repository.updateKdfIterations(vaultId, defaultKdfIterations);
            unlockedVaults.put(vaultId, uv);
            activityLog.record(ActivityEventType.VAULT_RECOVERY_USED, record.name(), record.vaultPath(),
                    "SUCCESS", "Vault MVK recovered via recovery key and re-wrapped under new password.");
        } finally {
            SensitiveData.wipe(newPassword);
            SensitiveData.wipe(confirmation);
        }
    }

    public String rotateVaultRecoveryKey(String vaultId, char[] currentPassword) throws IOException {
        try {
            EncryptedVault record = repository.findById(vaultId)
                    .orElseThrow(() -> new IllegalArgumentException("Vault not found."));
            VaultContainer.UnlockedVault uv = VaultContainer.unlockWithPassword(Paths.get(record.vaultPath()), currentPassword);
            String newKey = recoveryKeyService.generateRecoveryKey();
            VaultContainer.rotateRecoveryKey(uv, newKey, recoveryKeyService);
            unlockedVaults.put(vaultId, uv);
            activityLog.record(ActivityEventType.RECOVERY_KEY_ROTATED, record.name(), record.vaultPath(),
                    "SUCCESS", "Vault MVK re-wrapped under new recovery key.");
            return newKey;
        } finally {
            SensitiveData.wipe(currentPassword);
        }
    }

    public void unregisterVaultOnly(String vaultId) {
        lockVault(vaultId);
        repository.findById(vaultId).ifPresent(v -> {
            repository.deleteById(vaultId);
            activityLog.record(ActivityEventType.ITEM_REMOVED_FROM_LIST, v.name(), v.vaultPath(),
                    "SUCCESS", "Vault unregistered from dashboard. Encrypted vault folder preserved on disk.");
        });
    }

    private VaultContainer.UnlockedVault requireUnlocked(String vaultId) {
        VaultContainer.UnlockedVault uv = unlockedVaults.get(vaultId);
        if (uv == null) {
            throw new IllegalStateException("Vault is locked. Unlock it first.");
        }
        return uv;
    }

    private void syncVaultStats(VaultContainer.UnlockedVault vault) {
        int files = 0;
        long orig = 0;
        long enc = 0;
        for (VaultEntry e : vault.getEntries()) {
            if (!e.directory()) {
                files++;
                orig += e.originalSize();
                enc += e.encryptedSize();
            }
        }
        repository.updateStats(vault.getVaultId(), files, orig, enc);
    }

    private static Path resolveSafeExportPath(Path destDir, String relativePath) throws IOException {
        Path normDest = destDir.toAbsolutePath().normalize();
        Path resolved = normDest.resolve(relativePath).normalize();
        if (!resolved.startsWith(normDest)) {
            throw new VaultCryptoException("Unsafe relative path rejected (path traversal blocked): " + relativePath);
        }
        return resolved;
    }
}
