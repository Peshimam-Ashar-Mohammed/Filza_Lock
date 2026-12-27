package com.filza.lock.security;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * PBKDF2WithHmacSHA256 password hashing and constant-time verification.
 * Format: pbkdf2-sha256$<iterations>$<saltBase64>$<hashBase64>
 */
public final class PasswordHasher {
    public static final String ALGORITHM = "PBKDF2WithHmacSHA256";
    public static final String FORMAT_PREFIX = "pbkdf2-sha256";
    public static final int DEFAULT_ITERATIONS = 310_000;
    public static final int SALT_BYTES = 32;
    public static final int KEY_BITS = 256;

    private static final SecureRandom RANDOM = new SecureRandom();

    private final int iterations;

    public PasswordHasher() {
        this(DEFAULT_ITERATIONS);
    }

    public PasswordHasher(int iterations) {
        if (iterations < 10_000) {
            throw new IllegalArgumentException("KDF iterations too low for security: " + iterations);
        }
        this.iterations = iterations;
    }

    public int getIterations() {
        return iterations;
    }

    public String hash(char[] password) {
        if (password == null || password.length == 0) {
            throw new IllegalArgumentException("Password must not be empty");
        }
        byte[] salt = new byte[SALT_BYTES];
        RANDOM.nextBytes(salt);
        byte[] derived = deriveKey(password, salt, iterations, KEY_BITS);
        try {
            return FORMAT_PREFIX + "$" + iterations + "$"
                    + Base64.getEncoder().encodeToString(salt) + "$"
                    + Base64.getEncoder().encodeToString(derived);
        } finally {
            SensitiveData.wipe(derived);
        }
    }

    public boolean verify(char[] password, String storedVerifier) {
        if (password == null || password.length == 0 || storedVerifier == null || storedVerifier.isBlank()) {
            return false;
        }
        String[] parts = storedVerifier.split("\\$");
        if (parts.length != 4 || !FORMAT_PREFIX.equals(parts[0])) {
            return false;
        }
        int iter;
        byte[] salt;
        byte[] expected;
        try {
            iter = Integer.parseInt(parts[1]);
            if (iter < 1_000 || iter > 10_000_000) {
                return false;
            }
            salt = Base64.getDecoder().decode(parts[2]);
            expected = Base64.getDecoder().decode(parts[3]);
        } catch (IllegalArgumentException e) {
            return false;
        }

        byte[] actual = deriveKey(password, salt, iter, expected.length * 8);
        try {
            return MessageDigest.isEqual(expected, actual);
        } finally {
            SensitiveData.wipe(actual);
            SensitiveData.wipe(expected);
        }
    }

    public static byte[] deriveKey(char[] secret, byte[] salt, int iterations, int keyBits) {
        PBEKeySpec spec = new PBEKeySpec(secret, salt, iterations, keyBits);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(ALGORITHM);
            return factory.generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to derive key with " + ALGORITHM, e);
        } finally {
            spec.clearPassword();
        }
    }

    public static boolean needsRehash(String storedVerifier, int targetIterations) {
        if (storedVerifier == null) return true;
        String[] parts = storedVerifier.split("\\$");
        if (parts.length != 4 || !FORMAT_PREFIX.equals(parts[0])) return true;
        try {
            return Integer.parseInt(parts[1]) < targetIterations;
        } catch (NumberFormatException e) {
            return true;
        }
    }
}
