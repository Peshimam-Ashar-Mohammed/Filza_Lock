package com.filza.lock.crypto;

import com.filza.lock.security.SensitiveData;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Low-level AES-256-GCM cryptographic primitives with nonce uniqueness tracking.
 */
public final class CryptoUtils {
    public static final String CIPHER_TRANSFORMATION = "AES/GCM/NoPadding";
    public static final int KEY_BYTES = 32; // 256-bit AES
    public static final int NONCE_BYTES = 12; // 96-bit GCM nonce
    public static final int TAG_BITS = 128;
    public static final int TAG_BYTES = 16;

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Set<String> RECENT_NONCES = ConcurrentHashMap.newKeySet();

    private CryptoUtils() {}

    public static byte[] randomBytes(int length) {
        byte[] out = new byte[length];
        RANDOM.nextBytes(out);
        return out;
    }

    public static byte[] generateNonce() {
        for (int attempt = 0; attempt < 10; attempt++) {
            byte[] nonce = randomBytes(NONCE_BYTES);
            String marker = Base64.getEncoder().encodeToString(nonce);
            if (RECENT_NONCES.add(marker)) {
                if (RECENT_NONCES.size() > 100_000) {
                    RECENT_NONCES.clear();
                }
                return nonce;
            }
        }
        throw new IllegalStateException("Unable to generate a unique GCM nonce");
    }

    /**
     * Derives a deterministic, strictly unique per-chunk nonce by XORing the 64-bit chunk index
     * into the trailing 8 bytes of the random file base nonce.
     */
    public static byte[] deriveChunkNonce(byte[] baseNonce, long chunkIndex) {
        if (baseNonce == null || baseNonce.length != NONCE_BYTES) {
            throw new IllegalArgumentException("Base nonce must be " + NONCE_BYTES + " bytes");
        }
        if (chunkIndex < 0) {
            throw new IllegalArgumentException("Chunk index must be non-negative");
        }
        byte[] out = Arrays.copyOf(baseNonce, NONCE_BYTES);
        ByteBuffer idxBuf = ByteBuffer.allocate(8).putLong(chunkIndex);
        byte[] idxBytes = idxBuf.array();
        for (int i = 0; i < 8; i++) {
            out[4 + i] ^= idxBytes[i];
        }
        return out;
    }

    public static byte[] encryptGcm(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad) {
        validateKeyNonce(key, nonce);
        try {
            Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(plaintext);
        } catch (GeneralSecurityException e) {
            throw new VaultCryptoException("AES-256-GCM encryption failed", e);
        }
    }

    public static byte[] decryptGcm(byte[] key, byte[] nonce, byte[] ciphertextWithTag, byte[] aad) {
        validateKeyNonce(key, nonce);
        try {
            Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(ciphertextWithTag);
        } catch (GeneralSecurityException e) {
            throw new VaultCryptoException("Authentication failed or data corrupted/tampered", e);
        }
    }

    /**
     * Wraps a secret byte array (e.g., MVK) with AES-256-GCM, returning nonce||ciphertext||tag Base64 encoded.
     */
    public static String wrapKey(byte[] wrappingKey, byte[] secretToWrap, byte[] aad) {
        byte[] nonce = generateNonce();
        byte[] encrypted = encryptGcm(wrappingKey, nonce, secretToWrap, aad);
        byte[] combined = new byte[nonce.length + encrypted.length];
        System.arraycopy(nonce, 0, combined, 0, nonce.length);
        System.arraycopy(encrypted, 0, combined, nonce.length, encrypted.length);
        SensitiveData.wipe(encrypted);
        return Base64.getEncoder().encodeToString(combined);
    }

    public static byte[] unwrapKey(byte[] wrappingKey, String wrappedBase64, byte[] aad) {
        byte[] combined;
        try {
            combined = Base64.getDecoder().decode(wrappedBase64);
        } catch (IllegalArgumentException e) {
            throw new VaultCryptoException("Malformed wrapped key encoding", e);
        }
        if (combined.length < NONCE_BYTES + TAG_BYTES) {
            throw new VaultCryptoException("Wrapped key payload is truncated");
        }
        byte[] nonce = Arrays.copyOfRange(combined, 0, NONCE_BYTES);
        byte[] ciphertext = Arrays.copyOfRange(combined, NONCE_BYTES, combined.length);
        try {
            return decryptGcm(wrappingKey, nonce, ciphertext, aad);
        } finally {
            SensitiveData.wipe(combined);
            SensitiveData.wipe(ciphertext);
        }
    }

    public static String toHex(byte[] bytes) {
        return HexFormat.of().formatHex(bytes);
    }

    public static MessageDigest newSha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static void validateKeyNonce(byte[] key, byte[] nonce) {
        if (key == null || key.length != KEY_BYTES) {
            throw new IllegalArgumentException("AES-256 key must be " + KEY_BYTES + " bytes");
        }
        if (nonce == null || nonce.length != NONCE_BYTES) {
            throw new IllegalArgumentException("GCM nonce must be " + NONCE_BYTES + " bytes");
        }
    }
}
