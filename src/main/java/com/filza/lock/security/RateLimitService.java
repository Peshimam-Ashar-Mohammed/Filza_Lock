package com.filza.lock.security;

import com.filza.lock.storage.RateLimitRepository;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/**
 * Persistent scoped rate limiter using exponential backoff backed by SQLite.
 * Shared across the main GUI, Explorer quick-auth launches, and recovery endpoints.
 */
public final class RateLimitService {
    public static final String SCOPE_MASTER_LOGIN = "master:login";
    public static final String SCOPE_MASTER_RECOVERY = "master:recovery";
    public static final String SCOPE_MASTER_VERIFY = "master:verify";

    public static String itemScope(String itemId) { return "item:" + itemId; }
    public static String itemRecoveryScope(String itemId) { return "item-recovery:" + itemId; }
    public static String vaultScope(String vaultId) { return "vault:" + vaultId; }
    public static String vaultRecoveryScope(String vaultId) { return "vault-recovery:" + vaultId; }

    private final RateLimitRepository repository;
    private final int maxAttempts;
    private final int baseLockoutSeconds;

    public RateLimitService(RateLimitRepository repository, int maxAttempts, int baseLockoutSeconds) {
        this.repository = repository;
        this.maxAttempts = Math.max(3, maxAttempts);
        this.baseLockoutSeconds = Math.max(5, baseLockoutSeconds);
    }

    public long remainingLockoutSeconds(String scope) {
        Optional<RateLimitRepository.RateLimitRecord> opt = repository.find(scope);
        if (opt.isEmpty() || opt.get().lockedUntil() == null) {
            return 0;
        }
        Instant until = opt.get().lockedUntil();
        Instant now = Instant.now();
        if (!now.isBefore(until)) {
            return 0;
        }
        long secs = Duration.between(now, until).toSeconds();
        return secs <= 0 ? 1 : secs;
    }

    public boolean isLockedOut(String scope) {
        return remainingLockoutSeconds(scope) > 0;
    }

    public int recordFailure(String scope) {
        int current = repository.find(scope).map(RateLimitRepository.RateLimitRecord::failedAttempts).orElse(0);
        int next = current + 1;
        Instant lockedUntil = null;
        if (next >= maxAttempts) {
            int multiplier = 1 << Math.min(5, (next - maxAttempts) / maxAttempts);
            long seconds = Math.min(1800L, (long) baseLockoutSeconds * multiplier);
            lockedUntil = Instant.now().plusSeconds(seconds);
        }
        repository.upsert(scope, next, lockedUntil);
        return next;
    }

    public void recordSuccess(String scope) {
        repository.clear(scope);
    }

    public String lockoutMessage(String scope) {
        long rem = remainingLockoutSeconds(scope);
        return "Too many failed attempts. Rate-limited for " + rem + " second(s).";
    }
}
