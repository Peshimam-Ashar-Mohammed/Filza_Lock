package com.filza.lock.crypto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.filza.lock.model.VaultEntry;
import com.filza.lock.recovery.RecoveryKeyService;
import com.filza.lock.security.PasswordHasher;
import com.filza.lock.security.SensitiveData;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

/**
 * Manages on-disk Encrypted Vault metadata headers (vault.flmeta), key wrapping,
 * recovery key unwrapping/rotation, and encrypted directory manifest.
 */
public final class VaultContainer {
    public static final String MAGIC = "FLVAULT";
    public static final int FORMAT_VERSION = 1;
    public static final String META_FILE = "vault.flmeta";
    public static final String META_BACKUP_FILE = "vault.flmeta.bak";
    public static final String BLOBS_DIR = "blobs";

    private static final ObjectMapper MAPPER = new ObjectMapper()
            .enable(SerializationFeature.INDENT_OUTPUT);

    private VaultContainer() {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class VaultHeader {
        public String magic = MAGIC;
        public int formatVersion = FORMAT_VERSION;
        public String vaultId;
        public String name;
        public String kdfAlgorithm = PasswordHasher.ALGORITHM;
        public int kdfIterations;
        public String passwordSalt;
        public String wrappedKeyByPassword;
        public String recoverySalt;
        public String wrappedKeyByRecovery;
        public String recoveryKeyVerifier;
        public String manifestNonce;
        public String encryptedManifest;
        public long manifestVersion;
        public long createdAtEpochMs;
        public long updatedAtEpochMs;
    }

    public static final class UnlockedVault {
        private final Path vaultDir;
        private final VaultHeader header;
        private byte[] masterVaultKey;
        private final List<VaultEntry> entries;

        private UnlockedVault(Path vaultDir, VaultHeader header, byte[] masterVaultKey, List<VaultEntry> entries) {
            this.vaultDir = vaultDir;
            this.header = header;
            this.masterVaultKey = masterVaultKey;
            this.entries = new ArrayList<>(entries);
        }

        public Path getVaultDir() { return vaultDir; }
        public VaultHeader getHeader() { return header; }
        public String getVaultId() { return header.vaultId; }
        public String getName() { return header.name; }
        public List<VaultEntry> getEntries() { return entries; }

        public byte[] getMasterVaultKey() {
            if (masterVaultKey == null) {
                throw new IllegalStateException("Vault has been locked and its key cleared from memory");
            }
            return masterVaultKey;
        }

        public void closeAndWipe() {
            if (masterVaultKey != null) {
                SensitiveData.wipe(masterVaultKey);
                masterVaultKey = null;
            }
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    private static class ManifestPayload {
        public List<ManifestEntry> entries = new ArrayList<>();
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    private static class ManifestEntry {
        public String id;
        public String blobId;
        public String relativePath;
        public String displayName;
        public boolean directory;
        public long originalSize;
        public long encryptedSize;
        public String sha256Hex;
        public long addedAtEpochMs;
        public long originalModifiedAtEpochMs;
    }

    public static UnlockedVault createVault(
            Path vaultDir,
            String name,
            char[] password,
            String recoveryKey,
            int kdfIterations,
            RecoveryKeyService recoveryKeyService
    ) throws IOException {
        if (Files.exists(vaultDir.resolve(META_FILE))) {
            throw new IOException("A vault already exists at " + vaultDir);
        }
        Files.createDirectories(vaultDir.resolve(BLOBS_DIR));

        String vaultId = UUID.randomUUID().toString();
        byte[] mvk = CryptoUtils.randomBytes(CryptoUtils.KEY_BYTES);
        byte[] pwSalt = CryptoUtils.randomBytes(PasswordHasher.SALT_BYTES);
        byte[] recSalt = CryptoUtils.randomBytes(PasswordHasher.SALT_BYTES);

        byte[] pwKey = PasswordHasher.deriveKey(password, pwSalt, kdfIterations, CryptoUtils.KEY_BYTES * 8);
        char[] normalizedRec = RecoveryKeyService.normalize(recoveryKey);
        byte[] recKey = PasswordHasher.deriveKey(normalizedRec, recSalt, kdfIterations, CryptoUtils.KEY_BYTES * 8);

        try {
            VaultHeader header = new VaultHeader();
            header.vaultId = vaultId;
            header.name = name;
            header.kdfAlgorithm = PasswordHasher.ALGORITHM;
            header.kdfIterations = kdfIterations;
            header.passwordSalt = Base64.getEncoder().encodeToString(pwSalt);
            header.wrappedKeyByPassword = CryptoUtils.wrapKey(pwKey, mvk, aad("pwkey", vaultId));
            header.recoverySalt = Base64.getEncoder().encodeToString(recSalt);
            header.wrappedKeyByRecovery = CryptoUtils.wrapKey(recKey, mvk, aad("reckey", vaultId));
            header.recoveryKeyVerifier = recoveryKeyService.hashRecoveryKey(recoveryKey);
            header.manifestVersion = 1L;
            header.createdAtEpochMs = Instant.now().toEpochMilli();
            header.updatedAtEpochMs = header.createdAtEpochMs;

            encryptManifestInto(header, mvk, List.of());
            writeHeaderAtomically(vaultDir, header);

            return new UnlockedVault(vaultDir, header, SensitiveData.copyOf(mvk), List.of());
        } finally {
            SensitiveData.wipe(pwKey);
            SensitiveData.wipe(recKey);
            SensitiveData.wipe(normalizedRec);
            SensitiveData.wipe(mvk);
        }
    }

    public record HeaderLoadResult(VaultHeader header, boolean recoveredFromBackup, String warning) {}

    public static VaultHeader readHeader(Path vaultDir) throws IOException {
        return readHeaderWithFallback(vaultDir).header();
    }

    public static HeaderLoadResult readHeaderWithFallback(Path vaultDir) throws IOException {
        Path meta = vaultDir.resolve(META_FILE);
        Path backup = vaultDir.resolve(META_BACKUP_FILE);
        IOException primaryFailure = null;
        if (Files.exists(meta)) {
            try {
                VaultHeader primary = parseAndValidateHeader(meta);
                // Detect possible metadata rollback by comparing against synced backup version
                if (Files.exists(backup)) {
                    try {
                        VaultHeader bak = parseAndValidateHeader(backup);
                        if (primary.manifestVersion < bak.manifestVersion) {
                            return new HeaderLoadResult(primary, false,
                                    "Warning: primary vault metadata version (" + primary.manifestVersion
                                            + ") is older than backup version (" + bak.manifestVersion
                                            + "). Possible rollback or partial restore detected.");
                        }
                    } catch (Exception ignored) {}
                }
                return new HeaderLoadResult(primary, false, null);
            } catch (Exception e) {
                primaryFailure = new IOException("Primary vault metadata damaged: " + e.getMessage(), e);
            }
        }
        if (Files.exists(backup)) {
            try {
                VaultHeader recovered = parseAndValidateHeader(backup);
                return new HeaderLoadResult(recovered, true,
                        "Primary vault.flmeta was damaged/missing; recovered validated header from vault.flmeta.bak.");
            } catch (Exception be) {
                throw new VaultCryptoException("Both primary vault.flmeta and backup vault.flmeta.bak are damaged or invalid.", be);
            }
        }
        if (primaryFailure != null) {
            throw new VaultCryptoException(primaryFailure.getMessage(), primaryFailure);
        }
        throw new IOException("Vault metadata file not found: " + meta);
    }

    private static VaultHeader parseAndValidateHeader(Path file) throws IOException {
        VaultHeader header = MAPPER.readValue(file.toFile(), VaultHeader.class);
        if (header == null || !MAGIC.equals(header.magic) || header.formatVersion != FORMAT_VERSION) {
            throw new VaultCryptoException("Invalid or unsupported vault format");
        }
        if (header.vaultId == null || header.vaultId.isBlank()
                || header.passwordSalt == null || header.wrappedKeyByPassword == null
                || header.recoverySalt == null || header.wrappedKeyByRecovery == null
                || header.manifestNonce == null || header.encryptedManifest == null
                || !PasswordHasher.ALGORITHM.equals(header.kdfAlgorithm)
                || header.kdfIterations < 10_000
                || header.kdfIterations > 5_000_000
                || header.manifestVersion < 0
                || header.createdAtEpochMs < 0
                || header.updatedAtEpochMs < 0) {
            throw new VaultCryptoException("Vault header is missing required cryptographic fields or has invalid KDF parameters");
        }
        return header;
    }

    public static UnlockedVault unlockWithPassword(Path vaultDir, char[] password) throws IOException {
        VaultHeader header = readHeader(vaultDir);
        byte[] pwSalt = decodeBase64Strict(header.passwordSalt, "passwordSalt");
        byte[] pwKey = PasswordHasher.deriveKey(password, pwSalt, header.kdfIterations, CryptoUtils.KEY_BYTES * 8);
        try {
            byte[] mvk = CryptoUtils.unwrapKey(pwKey, header.wrappedKeyByPassword, aad("pwkey", header.vaultId));
            List<VaultEntry> entries = decryptManifest(header, mvk);
            return new UnlockedVault(vaultDir, header, mvk, entries);
        } finally {
            SensitiveData.wipe(pwKey);
        }
    }

    public static UnlockedVault unlockWithRecoveryKey(Path vaultDir, String recoveryKey) throws IOException {
        VaultHeader header = readHeader(vaultDir);
        byte[] recSalt = decodeBase64Strict(header.recoverySalt, "recoverySalt");
        char[] normalized = RecoveryKeyService.normalize(recoveryKey);
        byte[] recKey = PasswordHasher.deriveKey(normalized, recSalt, header.kdfIterations, CryptoUtils.KEY_BYTES * 8);
        try {
            byte[] mvk = CryptoUtils.unwrapKey(recKey, header.wrappedKeyByRecovery, aad("reckey", header.vaultId));
            List<VaultEntry> entries = decryptManifest(header, mvk);
            return new UnlockedVault(vaultDir, header, mvk, entries);
        } finally {
            SensitiveData.wipe(recKey);
            SensitiveData.wipe(normalized);
        }
    }

    public static void saveManifest(UnlockedVault vault) throws IOException {
        VaultHeader staged = copyHeader(vault.getHeader());
        staged.manifestVersion = Math.max(0L, staged.manifestVersion) + 1L;
        staged.updatedAtEpochMs = Instant.now().toEpochMilli();
        encryptManifestInto(staged, vault.getMasterVaultKey(), vault.getEntries());
        writeHeaderAtomically(vault.getVaultDir(), staged);
        // Only mutate live header AFTER durable atomic commit succeeds
        VaultHeader live = vault.getHeader();
        live.manifestNonce = staged.manifestNonce;
        live.encryptedManifest = staged.encryptedManifest;
        live.manifestVersion = staged.manifestVersion;
        live.updatedAtEpochMs = staged.updatedAtEpochMs;
    }

    public static void rewrapPassword(UnlockedVault vault, char[] newPassword, int kdfIterations) throws IOException {
        byte[] pwSalt = CryptoUtils.randomBytes(PasswordHasher.SALT_BYTES);
        byte[] pwKey = PasswordHasher.deriveKey(newPassword, pwSalt, kdfIterations, CryptoUtils.KEY_BYTES * 8);
        try {
            VaultHeader staged = copyHeader(vault.getHeader());
            staged.kdfIterations = kdfIterations;
            staged.passwordSalt = Base64.getEncoder().encodeToString(pwSalt);
            staged.wrappedKeyByPassword = CryptoUtils.wrapKey(pwKey, vault.getMasterVaultKey(), aad("pwkey", staged.vaultId));
            staged.manifestVersion = Math.max(0L, staged.manifestVersion) + 1L;
            staged.updatedAtEpochMs = Instant.now().toEpochMilli();
            writeHeaderAtomically(vault.getVaultDir(), staged);
            // Only mutate live header AFTER durable atomic commit succeeds
            VaultHeader live = vault.getHeader();
            live.kdfIterations = staged.kdfIterations;
            live.passwordSalt = staged.passwordSalt;
            live.wrappedKeyByPassword = staged.wrappedKeyByPassword;
            live.manifestVersion = staged.manifestVersion;
            live.updatedAtEpochMs = staged.updatedAtEpochMs;
        } finally {
            SensitiveData.wipe(pwKey);
        }
    }

    public static void rotateRecoveryKey(
            UnlockedVault vault,
            String newRecoveryKey,
            RecoveryKeyService recoveryKeyService
    ) throws IOException {
        byte[] recSalt = CryptoUtils.randomBytes(PasswordHasher.SALT_BYTES);
        char[] normalized = RecoveryKeyService.normalize(newRecoveryKey);
        VaultHeader staged = copyHeader(vault.getHeader());
        byte[] recKey = PasswordHasher.deriveKey(normalized, recSalt, staged.kdfIterations, CryptoUtils.KEY_BYTES * 8);
        try {
            staged.recoverySalt = Base64.getEncoder().encodeToString(recSalt);
            staged.wrappedKeyByRecovery = CryptoUtils.wrapKey(recKey, vault.getMasterVaultKey(), aad("reckey", staged.vaultId));
            staged.recoveryKeyVerifier = recoveryKeyService.hashRecoveryKey(newRecoveryKey);
            staged.manifestVersion = Math.max(0L, staged.manifestVersion) + 1L;
            staged.updatedAtEpochMs = Instant.now().toEpochMilli();
            writeHeaderAtomically(vault.getVaultDir(), staged);
            // Only mutate live header AFTER durable atomic commit succeeds
            VaultHeader live = vault.getHeader();
            live.recoverySalt = staged.recoverySalt;
            live.wrappedKeyByRecovery = staged.wrappedKeyByRecovery;
            live.recoveryKeyVerifier = staged.recoveryKeyVerifier;
            live.manifestVersion = staged.manifestVersion;
            live.updatedAtEpochMs = staged.updatedAtEpochMs;
        } finally {
            SensitiveData.wipe(recKey);
            SensitiveData.wipe(normalized);
        }
    }

    private static VaultHeader copyHeader(VaultHeader src) {
        VaultHeader c = new VaultHeader();
        c.magic = src.magic;
        c.formatVersion = src.formatVersion;
        c.vaultId = src.vaultId;
        c.name = src.name;
        c.kdfAlgorithm = src.kdfAlgorithm;
        c.kdfIterations = src.kdfIterations;
        c.passwordSalt = src.passwordSalt;
        c.wrappedKeyByPassword = src.wrappedKeyByPassword;
        c.recoverySalt = src.recoverySalt;
        c.wrappedKeyByRecovery = src.wrappedKeyByRecovery;
        c.recoveryKeyVerifier = src.recoveryKeyVerifier;
        c.manifestNonce = src.manifestNonce;
        c.encryptedManifest = src.encryptedManifest;
        c.manifestVersion = src.manifestVersion;
        c.createdAtEpochMs = src.createdAtEpochMs;
        c.updatedAtEpochMs = src.updatedAtEpochMs;
        return c;
    }

    private static void encryptManifestInto(VaultHeader header, byte[] mvk, List<VaultEntry> entries) throws IOException {
        ManifestPayload payload = new ManifestPayload();
        for (VaultEntry e : entries) {
            ManifestEntry me = new ManifestEntry();
            me.id = e.id();
            me.blobId = e.blobId();
            me.relativePath = e.relativePath();
            me.displayName = e.displayName();
            me.directory = e.directory();
            me.originalSize = e.originalSize();
            me.encryptedSize = e.encryptedSize();
            me.sha256Hex = e.sha256Hex();
            me.addedAtEpochMs = e.addedAt() != null ? e.addedAt().toEpochMilli() : 0;
            me.originalModifiedAtEpochMs = e.originalModifiedAt() != null ? e.originalModifiedAt().toEpochMilli() : 0;
            payload.entries.add(me);
        }
        byte[] json = MAPPER.writeValueAsBytes(payload);
        byte[] nonce = CryptoUtils.generateNonce();
        byte[] ct = CryptoUtils.encryptGcm(mvk, nonce, json, aad("manifest", header.vaultId));
        SensitiveData.wipe(json);

        header.manifestNonce = Base64.getEncoder().encodeToString(nonce);
        header.encryptedManifest = Base64.getEncoder().encodeToString(ct);
    }

    private static List<VaultEntry> decryptManifest(VaultHeader header, byte[] mvk) throws IOException {
        byte[] nonce = decodeBase64Strict(header.manifestNonce, "manifestNonce");
        byte[] ct = decodeBase64Strict(header.encryptedManifest, "encryptedManifest");
        if (nonce.length != CryptoUtils.NONCE_BYTES) {
            throw new VaultCryptoException("Invalid manifest nonce length: " + nonce.length);
        }
        byte[] json = CryptoUtils.decryptGcm(mvk, nonce, ct, aad("manifest", header.vaultId));
        try {
            ManifestPayload payload = MAPPER.readValue(json, ManifestPayload.class);
            List<VaultEntry> out = new ArrayList<>();
            if (payload.entries != null) {
                for (ManifestEntry me : payload.entries) {
                    out.add(new VaultEntry(
                            me.id, me.blobId, me.relativePath, me.displayName, me.directory,
                            me.originalSize, me.encryptedSize, me.sha256Hex,
                            me.addedAtEpochMs > 0 ? Instant.ofEpochMilli(me.addedAtEpochMs) : null,
                            me.originalModifiedAtEpochMs > 0 ? Instant.ofEpochMilli(me.originalModifiedAtEpochMs) : null
                    ));
                }
            }
            return out;
        } finally {
            SensitiveData.wipe(json);
        }
    }

    private static void writeHeaderAtomically(Path vaultDir, VaultHeader header) throws IOException {
        Files.createDirectories(vaultDir);
        Path meta = vaultDir.resolve(META_FILE);
        Path backup = vaultDir.resolve(META_BACKUP_FILE);
        Path temp = vaultDir.resolve(META_FILE + ".tmp." + UUID.randomUUID());
        try {
            byte[] bytes = MAPPER.writeValueAsBytes(header);
            Files.write(temp, bytes);
            ChunkedStreamCipher.syncFileDurably(temp);

            // Validate staged bytes before replacing primary
            parseAndValidateHeader(temp);
            ChunkedStreamCipher.atomicMove(temp, meta);
        } finally {
            Files.deleteIfExists(temp);
        }

        // Synchronize vault.flmeta.bak with the newly validated latest committed header
        // so fallback recovery never reverts to a stale pre-import manifest!
        Path bakTemp = vaultDir.resolve(META_BACKUP_FILE + ".tmp." + UUID.randomUUID());
        try {
            Files.copy(meta, bakTemp, StandardCopyOption.REPLACE_EXISTING);
            ChunkedStreamCipher.syncFileDurably(bakTemp);
            ChunkedStreamCipher.atomicMove(bakTemp, backup);
        } finally {
            Files.deleteIfExists(bakTemp);
        }
    }

    private static byte[] decodeBase64Strict(String encoded, String fieldName) {
        try {
            return Base64.getDecoder().decode(encoded);
        } catch (IllegalArgumentException e) {
            throw new VaultCryptoException("Malformed Base64 encoding in vault header field: " + fieldName, e);
        }
    }

    private static byte[] aad(String purpose, String vaultId) {
        return ("flvault:v1:" + purpose + ":" + vaultId).getBytes(StandardCharsets.UTF_8);
    }
}
