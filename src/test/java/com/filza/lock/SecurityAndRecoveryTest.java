package com.filza.lock;

import com.filza.lock.recovery.RecoveryKeyService;
import com.filza.lock.security.BruteForceGuard;
import com.filza.lock.security.PasswordHasher;
import com.filza.lock.security.PasswordPolicy;
import com.filza.lock.service.ActivityLogService;
import com.filza.lock.service.AuthService;
import com.filza.lock.security.SessionManager;
import com.filza.lock.storage.ActivityLogRepository;
import com.filza.lock.storage.DatabaseManager;
import com.filza.lock.storage.MasterAuthRepository;
import com.filza.lock.util.AppPaths;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class SecurityAndRecoveryTest {

    @Test
    void passwordHashingAndVerification() {
        PasswordHasher hasher = new PasswordHasher(20_000);
        String verifier = hasher.hash("CorrectHorse!99".toCharArray());

        assertTrue(verifier.startsWith("pbkdf2-sha256$20000$"));
        assertFalse(verifier.contains("CorrectHorse"));
        assertTrue(hasher.verify("CorrectHorse!99".toCharArray(), verifier));
        assertFalse(hasher.verify("WrongPassword!99".toCharArray(), verifier));
        assertFalse(hasher.verify(new char[0], verifier));
        assertFalse(hasher.verify("CorrectHorse!99".toCharArray(), "malformed"));
    }

    @Test
    void passwordPolicyStrength() {
        assertNotNull(PasswordPolicy.validate("12345".toCharArray(), "12345".toCharArray()));
        assertNull(PasswordPolicy.validate("123456".toCharArray(), "123456".toCharArray()));
        assertNotNull(PasswordPolicy.validate("Valid1".toCharArray(), "Mismat".toCharArray()));
        assertNull(PasswordPolicy.validate("ValidPass1!".toCharArray(), "ValidPass1!".toCharArray()));

        assertEquals(PasswordPolicy.Strength.WEAK, PasswordPolicy.evaluateStrength("12345".toCharArray()));
        assertEquals(PasswordPolicy.Strength.STRONG, PasswordPolicy.evaluateStrength("Str0ng!P@ssphrase#2026".toCharArray()));
    }

    @Test
    void cliArgsPreservesDoubleSpacesInExplorerPaths() {
        var args = com.filza.lock.app.CliArgs.parse(new String[]{
                "--action=view",
                "--path=\"C:\\Users\\HP\\Desktop\\ALL SUBJECTS\\.Random  Certificates.flzdata\""
        });
        assertTrue(args.isExplorerAction());
        assertEquals("view", args.action());
        assertEquals("C:\\Users\\HP\\Desktop\\ALL SUBJECTS\\.Random  Certificates.flzdata",
                args.targetPath().toString());
    }

    @Test
    void recoveryKeyUniquenessNormalizationAndRotation() {
        PasswordHasher hasher = new PasswordHasher(20_000);
        RecoveryKeyService rks = new RecoveryKeyService(hasher);

        Set<String> seen = new HashSet<>();
        for (int i = 0; i < 20; i++) {
            String key = rks.generateRecoveryKey();
            assertTrue(key.startsWith("FLK-"));
            assertTrue(RecoveryKeyService.hasValidFormat(key));
            assertTrue(seen.add(key), "Recovery keys must be unique");
        }

        String original = rks.generateRecoveryKey();
        String verifier = rks.hashRecoveryKey(original);
        assertTrue(rks.verifyRecoveryKey(original, verifier));
        assertTrue(rks.verifyRecoveryKey(original.toLowerCase().replace("-", " "), verifier));
        assertFalse(rks.verifyRecoveryKey(rks.generateRecoveryKey(), verifier));
    }

    @Test
    void bruteForceGuardEnforcesLockout() {
        BruteForceGuard guard = new BruteForceGuard(3, 15);
        assertFalse(guard.isLockedOut());
        guard.recordFailure();
        guard.recordFailure();
        assertFalse(guard.isLockedOut());
        guard.recordFailure();
        assertTrue(guard.isLockedOut());
        assertTrue(guard.remainingLockoutSeconds() > 0);
        guard.recordSuccess();
        assertFalse(guard.isLockedOut());
        assertEquals(0, guard.getFailedAttempts());
    }

    @Test
    void masterAuthLifecycleAndRecoveryDoesNotLogSecrets(@TempDir Path tempDir) {
        AppPaths paths = new AppPaths(tempDir);
        try (DatabaseManager db = new DatabaseManager(paths);
             SessionManager session = new SessionManager()) {
            PasswordHasher hasher = new PasswordHasher(20_000);
            RecoveryKeyService rks = new RecoveryKeyService(hasher);
            ActivityLogService logs = new ActivityLogService(new ActivityLogRepository(db));
            AuthService auth = new AuthService(
                    new MasterAuthRepository(db), hasher, rks, new BruteForceGuard(3, 10), session, logs);

            assertFalse(auth.isSetupComplete());
            String recKey = auth.generateNewRecoveryKey();
            String masterPw = "S3cureMaster!Pass";
            assertTrue(auth.completeOnboarding(masterPw.toCharArray(), masterPw.toCharArray(), recKey).success());
            assertTrue(auth.isSetupComplete());
            assertTrue(session.isAuthenticated());

            auth.lockSession(false);
            assertFalse(session.isAuthenticated());

            // Wrong password
            assertFalse(auth.login("WrongMaster!Pass".toCharArray()).success());
            assertFalse(session.isAuthenticated());

            // Correct password
            assertTrue(auth.login(masterPw.toCharArray()).success());
            assertTrue(session.isAuthenticated());

            // Reset via recovery key
            String newPw = "N3wMaster!Password";
            assertFalse(auth.resetMasterPasswordWithRecoveryKey("FLK-0000-0000-0000-0000-0000-0000",
                    newPw.toCharArray(), newPw.toCharArray()).success());
            assertTrue(auth.resetMasterPasswordWithRecoveryKey(recKey,
                    newPw.toCharArray(), newPw.toCharArray()).success());
            assertTrue(auth.verifyMasterPassword(newPw.toCharArray()));
            assertFalse(auth.verifyMasterPassword(masterPw.toCharArray()));

            // Rotate recovery key invalidates old key
            String rotatedKey = auth.rotateMasterRecoveryKey(newPw.toCharArray());
            assertFalse(auth.verifyMasterRecoveryKey(recKey));
            assertTrue(auth.verifyMasterRecoveryKey(rotatedKey));

            // Ensure no plaintext secrets exist in activity logs
            var entries = logs.getRecent(100);
            for (var e : entries) {
                String blob = e.targetName() + "|" + e.targetPath() + "|" + e.details();
                assertFalse(blob.contains(masterPw));
                assertFalse(blob.contains(newPw));
                assertFalse(blob.contains(recKey));
                assertFalse(blob.contains(rotatedKey));
            }
        }
    }
}
