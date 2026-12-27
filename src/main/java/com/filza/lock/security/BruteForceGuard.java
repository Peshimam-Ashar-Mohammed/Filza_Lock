package com.filza.lock.security;

import java.time.Duration;
import java.time.Instant;

/**
 * Tracks consecutive failed authentication attempts and enforces temporary lockout backoff.
 */
public final class BruteForceGuard {
    private final int maxAttempts;
    private final int baseLockoutSeconds;
    private int failedAttempts;
    private Instant lockedUntil;

    public BruteForceGuard(int maxAttempts, int baseLockoutSeconds) {
        this.maxAttempts = Math.max(3, maxAttempts);
        this.baseLockoutSeconds = Math.max(5, baseLockoutSeconds);
    }

    public synchronized boolean isLockedOut() {
        return lockedUntil != null && Instant.now().isBefore(lockedUntil);
    }

    public synchronized long remainingLockoutSeconds() {
        if (lockedUntil == null) return 0;
        long sec = Duration.between(Instant.now(), lockedUntil).toSeconds();
        if (sec <= 0 && Instant.now().isBefore(lockedUntil)) return 1;
        return Math.max(0, sec);
    }

    public synchronized int getFailedAttempts() {
        return failedAttempts;
    }

    public synchronized Instant getLockedUntil() {
        return lockedUntil;
    }

    public synchronized void loadState(int failedAttempts, Instant lockedUntil) {
        this.failedAttempts = Math.max(0, failedAttempts);
        this.lockedUntil = lockedUntil;
    }

    public synchronized void recordFailure() {
        failedAttempts++;
        if (failedAttempts >= maxAttempts) {
            int multiplier = 1 << Math.min(4, (failedAttempts - maxAttempts) / maxAttempts);
            long seconds = Math.min(900L, (long) baseLockoutSeconds * multiplier);
            lockedUntil = Instant.now().plusSeconds(seconds);
        }
    }

    public synchronized void recordSuccess() {
        failedAttempts = 0;
        lockedUntil = null;
    }
}
