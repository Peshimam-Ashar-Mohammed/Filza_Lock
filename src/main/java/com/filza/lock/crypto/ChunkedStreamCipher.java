package com.filza.lock.crypto;

import com.filza.lock.security.SensitiveData;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.LongConsumer;

/**
 * Streaming chunked AES-256-GCM file cipher (.flblob format).
 *
 * Binary layout:
 *   Header (37 bytes):
 *     Magic "FLB1" (4 bytes)
 *     Version 1 (1 byte)
 *     ChunkSize (4 bytes, int big-endian, default 65536)
 *     FileId UUID (16 bytes)
 *     BaseNonce (12 bytes random)
 *   Repeated chunks:
 *     CiphertextLength (4 bytes, int big-endian, includes 16-byte GCM tag)
 *     IsFinal (1 byte: 0 or 1)
 *     Ciphertext+Tag (CiphertextLength bytes)
 *
 * Each chunk uses nonce = deriveChunkNonce(BaseNonce, chunkIndex)
 * and AAD = Magic(4) || Version(1) || FileId(16) || ChunkIndex(8) || IsFinal(1).
 */
public final class ChunkedStreamCipher {
    public static final byte[] MAGIC = "FLB1".getBytes(StandardCharsets.US_ASCII);
    public static final byte FORMAT_VERSION = 1;
    public static final int DEFAULT_CHUNK_SIZE = 64 * 1024;
    private static final int HEADER_SIZE = 4 + 1 + 4 + 16 + CryptoUtils.NONCE_BYTES;

    private ChunkedStreamCipher() {}

    public record EncryptResult(long originalBytes, long encryptedBytes, String sha256Hex) {}

    public record DecryptResult(long decryptedBytes, String sha256Hex) {}

    public static EncryptResult encryptFile(
            Path sourceFile,
            Path targetBlob,
            byte[] masterVaultKey,
            UUID fileId,
            AtomicBoolean cancelled,
            LongConsumer progressBytes
    ) throws IOException {
        Files.createDirectories(targetBlob.getParent());
        Path tempFile = targetBlob.resolveSibling(targetBlob.getFileName() + ".tmp." + UUID.randomUUID());

        byte[] baseNonce = CryptoUtils.generateNonce();
        byte[] fileIdBytes = uuidToBytes(fileId);
        MessageDigest sha256 = CryptoUtils.newSha256();
        long totalPlain = 0;
        long totalEncrypted = HEADER_SIZE;
        byte[] buffer = new byte[DEFAULT_CHUNK_SIZE];

        try {
            try (InputStream in = new BufferedInputStream(Files.newInputStream(sourceFile), DEFAULT_CHUNK_SIZE);
                 DataOutputStream out = new DataOutputStream(new BufferedOutputStream(Files.newOutputStream(tempFile), DEFAULT_CHUNK_SIZE))) {

                out.write(MAGIC);
                out.writeByte(FORMAT_VERSION);
                out.writeInt(DEFAULT_CHUNK_SIZE);
                out.write(fileIdBytes);
                out.write(baseNonce);

                long chunkIndex = 0;
                int bytesRead = readFullyUpTo(in, buffer);

                if (bytesRead == 0) {
                    // Empty file: emit one final zero-length authenticated chunk
                    byte[] aad = buildChunkAad(fileIdBytes, 0, true);
                    byte[] nonce = CryptoUtils.deriveChunkNonce(baseNonce, 0);
                    byte[] ct = CryptoUtils.encryptGcm(masterVaultKey, nonce, new byte[0], aad);
                    out.writeInt(ct.length);
                    out.writeByte(1);
                    out.write(ct);
                    totalEncrypted += 5L + ct.length;
                } else {
                    byte[] lookahead = new byte[DEFAULT_CHUNK_SIZE];
                    while (bytesRead > 0) {
                        if (cancelled != null && cancelled.get()) {
                            throw new IOException("Operation cancelled by user");
                        }
                        int nextRead = readFullyUpTo(in, lookahead);
                        boolean isFinal = (nextRead == 0);

                        byte[] plainChunk = (bytesRead == buffer.length) ? buffer : Arrays.copyOf(buffer, bytesRead);
                        sha256.update(plainChunk);
                        totalPlain += bytesRead;

                        byte[] aad = buildChunkAad(fileIdBytes, chunkIndex, isFinal);
                        byte[] nonce = CryptoUtils.deriveChunkNonce(baseNonce, chunkIndex);
                        byte[] ct = CryptoUtils.encryptGcm(masterVaultKey, nonce, plainChunk, aad);

                        out.writeInt(ct.length);
                        out.writeByte(isFinal ? 1 : 0);
                        out.write(ct);
                        totalEncrypted += 5L + ct.length;

                        if (plainChunk != buffer) {
                            SensitiveData.wipe(plainChunk);
                        }
                        if (progressBytes != null) {
                            progressBytes.accept(bytesRead);
                        }

                        byte[] swap = buffer;
                        buffer = lookahead;
                        lookahead = swap;
                        bytesRead = nextRead;
                        chunkIndex++;
                    }
                    SensitiveData.wipe(lookahead);
                }
                out.flush();
            }

            syncFileDurably(tempFile);
            atomicMove(tempFile, targetBlob);
            return new EncryptResult(totalPlain, totalEncrypted, CryptoUtils.toHex(sha256.digest()));
        } catch (Throwable t) {
            Files.deleteIfExists(tempFile);
            if (t instanceof IOException io) throw io;
            if (t instanceof RuntimeException re) throw re;
            throw new IOException("Encryption failed", t);
        } finally {
            SensitiveData.wipe(buffer);
            SensitiveData.wipe(baseNonce);
        }
    }

    public static DecryptResult decryptFile(
            Path sourceBlob,
            Path targetFile,
            byte[] masterVaultKey,
            UUID expectedFileId,
            String expectedSha256Hex,
            AtomicBoolean cancelled,
            LongConsumer progressBytes
    ) throws IOException {
        if (targetFile != null && Files.exists(targetFile)) {
            throw new IOException("Refusing to overwrite existing destination file: " + targetFile);
        }
        Path tempFile = targetFile != null
                ? targetFile.resolveSibling(targetFile.getFileName() + ".tmp." + UUID.randomUUID())
                : null;
        if (tempFile != null && tempFile.getParent() != null) {
            Files.createDirectories(tempFile.getParent());
        }

        MessageDigest sha256 = CryptoUtils.newSha256();
        long totalDecrypted = 0;

        try {
            try (DataInputStream in = new DataInputStream(new BufferedInputStream(Files.newInputStream(sourceBlob), DEFAULT_CHUNK_SIZE));
                 OutputStream out = tempFile != null
                         ? new BufferedOutputStream(Files.newOutputStream(tempFile), DEFAULT_CHUNK_SIZE)
                         : OutputStream.nullOutputStream()) {

                byte[] magic = new byte[4];
                byte version;
                int chunkSize;
                byte[] fileIdBytes = new byte[16];
                byte[] baseNonce = new byte[CryptoUtils.NONCE_BYTES];
                try {
                    in.readFully(magic);
                    if (!Arrays.equals(MAGIC, magic)) {
                        throw new VaultCryptoException("Invalid encrypted blob header magic");
                    }
                    version = in.readByte();
                    if (version != FORMAT_VERSION) {
                        throw new VaultCryptoException("Unsupported blob format version: " + version);
                    }
                    chunkSize = in.readInt();
                    if (chunkSize <= 0 || chunkSize > 16 * 1024 * 1024) {
                        throw new VaultCryptoException("Invalid chunk size in blob header: " + chunkSize);
                    }
                    in.readFully(fileIdBytes);
                    if (expectedFileId != null && !Arrays.equals(uuidToBytes(expectedFileId), fileIdBytes)) {
                        throw new VaultCryptoException("Blob file ID does not match expected vault entry (possible swap/tampering)");
                    }
                    in.readFully(baseNonce);
                } catch (EOFException e) {
                    throw new VaultCryptoException("Encrypted blob header is truncated", e);
                }

                try {
                    long chunkIndex = 0;
                    boolean sawFinal = false;

                    while (!sawFinal) {
                        if (cancelled != null && cancelled.get()) {
                            throw new IOException("Operation cancelled by user");
                        }
                        if (chunkIndex >= CryptoUtils.MAX_CHUNKS_PER_FILE) {
                            throw new VaultCryptoException("Encrypted blob exceeds maximum supported chunk count");
                        }
                        int ctLen;
                        try {
                            ctLen = in.readInt();
                        } catch (EOFException e) {
                            throw new VaultCryptoException("Encrypted blob is truncated (missing final chunk)");
                        }
                        if (ctLen < CryptoUtils.TAG_BYTES || ctLen > chunkSize + CryptoUtils.TAG_BYTES) {
                            throw new VaultCryptoException("Invalid ciphertext chunk length: " + ctLen);
                        }
                        byte finalFlag;
                        try {
                            finalFlag = in.readByte();
                        } catch (EOFException e) {
                            throw new VaultCryptoException("Encrypted blob is truncated before chunk final flag");
                        }
                        if (finalFlag != 0 && finalFlag != 1) {
                            throw new VaultCryptoException("Invalid chunk final flag: " + finalFlag);
                        }
                        boolean isFinal = (finalFlag == 1);

                        byte[] ct = new byte[ctLen];
                        try {
                            in.readFully(ct);
                        } catch (EOFException e) {
                            throw new VaultCryptoException("Encrypted blob is truncated mid-chunk");
                        }

                        byte[] aad = buildChunkAad(fileIdBytes, chunkIndex, isFinal);
                        byte[] nonce = CryptoUtils.deriveChunkNonce(baseNonce, chunkIndex);
                        byte[] plain = CryptoUtils.decryptGcm(masterVaultKey, nonce, ct, aad);

                        try {
                            sha256.update(plain);
                            out.write(plain);
                            totalDecrypted += plain.length;
                            if (progressBytes != null) {
                                progressBytes.accept(plain.length);
                            }
                        } finally {
                            SensitiveData.wipe(plain);
                            SensitiveData.wipe(ct);
                        }

                        sawFinal = isFinal;
                        chunkIndex++;
                    }
                } finally {
                    SensitiveData.wipe(baseNonce);
                }

                // Ensure no unexpected trailing garbage was appended
                if (in.read() != -1) {
                    throw new VaultCryptoException("Unexpected trailing bytes after final authenticated chunk");
                }
                out.flush();
            }

            String actualHash = CryptoUtils.toHex(sha256.digest());
            if (expectedSha256Hex != null && !expectedSha256Hex.isBlank()
                    && !expectedSha256Hex.equalsIgnoreCase(actualHash)) {
                throw new VaultCryptoException("SHA-256 content verification failed");
            }

            if (tempFile != null && targetFile != null) {
                syncFileDurably(tempFile);
                atomicMoveNoReplace(tempFile, targetFile);
            }
            return new DecryptResult(totalDecrypted, actualHash);
        } catch (Throwable t) {
            if (tempFile != null) {
                Files.deleteIfExists(tempFile);
            }
            if (t instanceof IOException io) throw io;
            if (t instanceof RuntimeException re) throw re;
            throw new IOException("Decryption failed", t);
        }
    }

    public static DecryptResult verifyBlob(Path sourceBlob, byte[] masterVaultKey, UUID expectedFileId, String expectedSha256Hex)
            throws IOException {
        return decryptFile(sourceBlob, null, masterVaultKey, expectedFileId, expectedSha256Hex, null, null);
    }

    private static int readFullyUpTo(InputStream in, byte[] buf) throws IOException {
        int total = 0;
        while (total < buf.length) {
            int n = in.read(buf, total, buf.length - total);
            if (n < 0) break;
            total += n;
        }
        return total;
    }

    private static byte[] buildChunkAad(byte[] fileIdBytes, long chunkIndex, boolean isFinal) {
        ByteBuffer buf = ByteBuffer.allocate(4 + 1 + 16 + 8 + 1);
        buf.put(MAGIC);
        buf.put(FORMAT_VERSION);
        buf.put(fileIdBytes);
        buf.putLong(chunkIndex);
        buf.put((byte) (isFinal ? 1 : 0));
        return buf.array();
    }

    private static byte[] uuidToBytes(UUID uuid) {
        ByteBuffer buf = ByteBuffer.allocate(16);
        buf.putLong(uuid.getMostSignificantBits());
        buf.putLong(uuid.getLeastSignificantBits());
        return buf.array();
    }

    public static void syncFileDurably(Path path) {
        if (path == null || !Files.exists(path)) return;
        try (java.nio.channels.FileChannel ch = java.nio.channels.FileChannel.open(
                path, java.nio.file.StandardOpenOption.WRITE)) {
            ch.force(true);
        } catch (IOException | UnsupportedOperationException ignored) {
            // Some virtual filesystems do not support fsync; atomic rename still proceeds safely.
        }
    }

    static void atomicMove(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    /**
     * Moves a newly decrypted export without ever replacing an existing destination (closes TOCTOU overwrite race).
     */
    static void atomicMoveNoReplace(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(source, target);
        }
    }
}
