package com.filza.lock.recovery;

import com.filza.lock.security.PasswordHasher;
import com.filza.lock.security.SensitiveData;

import java.security.SecureRandom;
import java.util.Locale;

/**
 * Generates and validates cryptographically secure recovery keys.
 * Format: FLK-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX (24 base32 chars = 120 bits of entropy).
 */
public final class RecoveryKeyService {
    // Unambiguous Crockford-inspired 32-char alphabet (excludes I, L, O, U)
    private static final char[] ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ".toCharArray();
    private static final int GROUP_COUNT = 6;
    private static final int GROUP_SIZE = 4;
    private static final String PREFIX = "FLK";

    private static final SecureRandom RANDOM = new SecureRandom();

    private final PasswordHasher hasher;

    public RecoveryKeyService(PasswordHasher hasher) {
        this.hasher = hasher;
    }

    public String generateRecoveryKey() {
        StringBuilder sb = new StringBuilder(PREFIX);
        for (int g = 0; g < GROUP_COUNT; g++) {
            sb.append('-');
            for (int i = 0; i < GROUP_SIZE; i++) {
                sb.append(ALPHABET[RANDOM.nextInt(ALPHABET.length)]);
            }
        }
        return sb.toString();
    }

    public static char[] normalize(String rawKey) {
        if (rawKey == null) return new char[0];
        String cleaned = rawKey.toUpperCase(Locale.ROOT)
                .replaceAll("[\\s\\-_]", "");
        if (cleaned.startsWith(PREFIX) && cleaned.length() > GROUP_COUNT * GROUP_SIZE) {
            cleaned = cleaned.substring(PREFIX.length());
        }
        return cleaned.toCharArray();
    }

    public static boolean hasValidFormat(String rawKey) {
        char[] normalized = normalize(rawKey);
        try {
            if (normalized.length < 16) {
                return false;
            }
            for (char c : normalized) {
                if (!Character.isLetterOrDigit(c)) {
                    return false;
                }
            }
            return true;
        } finally {
            SensitiveData.wipe(normalized);
        }
    }

    public String hashRecoveryKey(String rawKey) {
        char[] normalized = normalize(rawKey);
        try {
            if (normalized.length < 16) {
                throw new IllegalArgumentException("Recovery key is too short or invalid");
            }
            return hasher.hash(normalized);
        } finally {
            SensitiveData.wipe(normalized);
        }
    }

    public boolean verifyRecoveryKey(String rawKey, String storedVerifier) {
        if (!hasValidFormat(rawKey) || storedVerifier == null || storedVerifier.isBlank()) {
            return false;
        }
        char[] normalized = normalize(rawKey);
        try {
            return hasher.verify(normalized, storedVerifier);
        } finally {
            SensitiveData.wipe(normalized);
        }
    }
}
