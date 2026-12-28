package com.filza.lock.service;

import com.filza.lock.model.ActivityEventType;
import com.filza.lock.recovery.RecoveryKeyService;
import com.filza.lock.security.BruteForceGuard;
import com.filza.lock.security.PasswordHasher;
import com.filza.lock.security.PasswordPolicy;
import com.filza.lock.security.SensitiveData;
import com.filza.lock.security.SessionManager;
import com.filza.lock.storage.MasterAuthRepository;

public final class AuthService {
    public record AuthResult(boolean success, String errorMessage, long lockoutRemainingSeconds) {
        public static AuthResult ok() { return new AuthResult(true, null, 0); }
        public static AuthResult fail(String msg) { return new AuthResult(false, msg, 0); }
        public static AuthResult lockedOut(long secs) {
            return new AuthResult(false, "Too many failed attempts. Try again in " + secs + " seconds.", secs);
        }
    }

    private final MasterAuthRepository repository;
    private final PasswordHasher hasher;
    private final RecoveryKeyService recoveryKeyService;
    private final BruteForceGuard bruteForceGuard;
    private final SessionManager sessionManager;
    private final ActivityLogService activityLog;
    private final com.filza.lock.security.RateLimitService rateLimiter;

    public AuthService(
            MasterAuthRepository repository,
            PasswordHasher hasher,
            RecoveryKeyService recoveryKeyService,
            BruteForceGuard bruteForceGuard,
            SessionManager sessionManager,
            ActivityLogService activityLog
    ) {
        this(repository, hasher, recoveryKeyService, bruteForceGuard, sessionManager, activityLog, null);
    }

    public AuthService(
            MasterAuthRepository repository,
            PasswordHasher hasher,
            RecoveryKeyService recoveryKeyService,
            BruteForceGuard bruteForceGuard,
            SessionManager sessionManager,
            ActivityLogService activityLog,
            com.filza.lock.security.RateLimitService rateLimiter
    ) {
        this.repository = repository;
        this.hasher = hasher;
        this.recoveryKeyService = recoveryKeyService;
        this.bruteForceGuard = bruteForceGuard;
        this.sessionManager = sessionManager;
        this.activityLog = activityLog;
        this.rateLimiter = rateLimiter;

        repository.find().ifPresent(r ->
                bruteForceGuard.loadState(r.failedAttempts(), r.lockedUntil()));
    }

    public boolean isSetupComplete() {
        return repository.isConfigured();
    }

    public String generateNewRecoveryKey() {
        return recoveryKeyService.generateRecoveryKey();
    }

    public AuthResult completeOnboarding(char[] password, char[] confirmation, String recoveryKey) {
        try {
            if (isSetupComplete()) {
                return AuthResult.fail("FilzaLock is already configured.");
            }
            String validationError = PasswordPolicy.validate(password, confirmation);
            if (validationError != null) {
                return AuthResult.fail(validationError);
            }
            if (!RecoveryKeyService.hasValidFormat(recoveryKey)) {
                return AuthResult.fail("Generated recovery key is invalid.");
            }
            String pwVerifier = hasher.hash(password);
            String recVerifier = recoveryKeyService.hashRecoveryKey(recoveryKey);
            repository.create(pwVerifier, recVerifier);
            bruteForceGuard.recordSuccess();
            sessionManager.markAuthenticated();
            activityLog.record(ActivityEventType.SETUP_COMPLETED, "FilzaLock", "", "SUCCESS",
                    "Master password and recovery key configured.");
            return AuthResult.ok();
        } finally {
            SensitiveData.wipe(password);
            SensitiveData.wipe(confirmation);
        }
    }

    public AuthResult login(char[] password) {
        try {
            if (bruteForceGuard.isLockedOut()) {
                long rem = bruteForceGuard.remainingLockoutSeconds();
                return AuthResult.lockedOut(rem);
            }
            var opt = repository.find();
            if (opt.isEmpty()) {
                return AuthResult.fail("Initial setup has not been completed.");
            }
            boolean valid = hasher.verify(password, opt.get().passwordVerifier());
            if (!valid) {
                bruteForceGuard.recordFailure();
                repository.updateLockoutState(bruteForceGuard.getFailedAttempts(), bruteForceGuard.getLockedUntil());
                activityLog.record(ActivityEventType.LOGIN_FAILED, "Master Login", "", "DENIED",
                        "Failed attempt #" + bruteForceGuard.getFailedAttempts());
                if (bruteForceGuard.isLockedOut()) {
                    return AuthResult.lockedOut(bruteForceGuard.remainingLockoutSeconds());
                }
                return AuthResult.fail("Incorrect master password.");
            }

            bruteForceGuard.recordSuccess();
            repository.updateLockoutState(0, null);
            if (PasswordHasher.needsRehash(opt.get().passwordVerifier(), hasher.getIterations())) {
                repository.updatePassword(hasher.hash(password));
            }
            sessionManager.markAuthenticated();
            activityLog.record(ActivityEventType.LOGIN_SUCCESS, "Master Login", "", "SUCCESS", "Authenticated.");
            return AuthResult.ok();
        } finally {
            SensitiveData.wipe(password);
        }
    }

    public boolean verifyMasterPassword(char[] password) {
        try {
            var opt = repository.find();
            return opt.isPresent() && hasher.verify(password, opt.get().passwordVerifier());
        } finally {
            SensitiveData.wipe(password);
        }
    }

    public AuthResult changeMasterPassword(char[] currentPassword, char[] newPassword, char[] confirmation) {
        try {
            var opt = repository.find();
            if (opt.isEmpty()) return AuthResult.fail("FilzaLock is not configured.");
            if (!hasher.verify(currentPassword, opt.get().passwordVerifier())) {
                activityLog.record(ActivityEventType.LOGIN_FAILED, "Password Change", "", "DENIED",
                        "Current master password verification failed.");
                return AuthResult.fail("Current master password is incorrect.");
            }
            String err = PasswordPolicy.validate(newPassword, confirmation);
            if (err != null) return AuthResult.fail(err);

            repository.updatePassword(hasher.hash(newPassword));
            bruteForceGuard.recordSuccess();
            activityLog.record(ActivityEventType.MASTER_PASSWORD_CHANGED, "Master Password", "", "SUCCESS",
                    "Master password updated.");
            return AuthResult.ok();
        } finally {
            SensitiveData.wipe(currentPassword);
            SensitiveData.wipe(newPassword);
            SensitiveData.wipe(confirmation);
        }
    }

    public boolean verifyMasterRecoveryKey(String rawKey) {
        var opt = repository.find();
        return opt.isPresent() && recoveryKeyService.verifyRecoveryKey(rawKey, opt.get().recoveryKeyVerifier());
    }

    public AuthResult resetMasterPasswordWithRecoveryKey(String rawKey, char[] newPassword, char[] confirmation) {
        try {
            if (rateLimiter != null && rateLimiter.isLockedOut(com.filza.lock.security.RateLimitService.SCOPE_MASTER_RECOVERY)) {
                long rem = rateLimiter.remainingLockoutSeconds(com.filza.lock.security.RateLimitService.SCOPE_MASTER_RECOVERY);
                return AuthResult.lockedOut(rem);
            }
            var opt = repository.find();
            if (opt.isEmpty()) return AuthResult.fail("FilzaLock is not configured.");
            if (!recoveryKeyService.verifyRecoveryKey(rawKey, opt.get().recoveryKeyVerifier())) {
                if (rateLimiter != null) {
                    rateLimiter.recordFailure(com.filza.lock.security.RateLimitService.SCOPE_MASTER_RECOVERY);
                }
                activityLog.record(ActivityEventType.LOGIN_FAILED, "Master Recovery", "", "DENIED",
                        "Invalid recovery key submitted.");
                if (rateLimiter != null && rateLimiter.isLockedOut(com.filza.lock.security.RateLimitService.SCOPE_MASTER_RECOVERY)) {
                    return AuthResult.lockedOut(rateLimiter.remainingLockoutSeconds(com.filza.lock.security.RateLimitService.SCOPE_MASTER_RECOVERY));
                }
                return AuthResult.fail("Invalid recovery key.");
            }
            String err = PasswordPolicy.validate(newPassword, confirmation);
            if (err != null) return AuthResult.fail(err);

            repository.updatePassword(hasher.hash(newPassword));
            bruteForceGuard.recordSuccess();
            if (rateLimiter != null) {
                rateLimiter.recordSuccess(com.filza.lock.security.RateLimitService.SCOPE_MASTER_RECOVERY);
                rateLimiter.recordSuccess(com.filza.lock.security.RateLimitService.SCOPE_MASTER_LOGIN);
            }
            sessionManager.markAuthenticated();
            activityLog.record(ActivityEventType.MASTER_RECOVERY_USED, "Master Password", "", "SUCCESS",
                    "Master password reset using valid recovery key.");
            return AuthResult.ok();
        } finally {
            SensitiveData.wipe(newPassword);
            SensitiveData.wipe(confirmation);
        }
    }

    public String rotateMasterRecoveryKey(char[] currentPassword) {
        try {
            var opt = repository.find();
            if (opt.isEmpty() || !hasher.verify(currentPassword, opt.get().passwordVerifier())) {
                throw new IllegalArgumentException("Current master password is incorrect.");
            }
            String newKey = recoveryKeyService.generateRecoveryKey();
            repository.updateRecoveryKey(recoveryKeyService.hashRecoveryKey(newKey));
            activityLog.record(ActivityEventType.RECOVERY_KEY_ROTATED, "Master Recovery Key", "", "SUCCESS",
                    "Previous master recovery key invalidated.");
            return newKey;
        } finally {
            SensitiveData.wipe(currentPassword);
        }
    }

    public void lockSession(boolean dueToAutoLock) {
        if (sessionManager.isAuthenticated()) {
            sessionManager.lockSession();
            activityLog.record(
                    dueToAutoLock ? ActivityEventType.AUTO_LOCK_TRIGGERED : ActivityEventType.SESSION_LOCKED,
                    "Session", "", "SUCCESS",
                    dueToAutoLock ? "Session locked after inactivity timeout." : "Session locked by user."
            );
        }
    }
}
