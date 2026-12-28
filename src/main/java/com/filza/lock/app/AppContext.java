package com.filza.lock.app;

import com.filza.lock.integration.ExplorerIntegrationService;
import com.filza.lock.integration.WindowsExplorerIntegrationService;
import com.filza.lock.ipc.NamedPipeProtectionServiceClient;
import com.filza.lock.ipc.ProtectionServiceClient;
import com.filza.lock.ipc.ServiceStatus;
import com.filza.lock.model.AppSettings;
import com.filza.lock.recovery.RecoveryKeyService;
import com.filza.lock.security.BruteForceGuard;
import com.filza.lock.security.PasswordHasher;
import com.filza.lock.security.SessionManager;
import com.filza.lock.service.ActivityLogService;
import com.filza.lock.service.AuthService;
import com.filza.lock.service.LockService;
import com.filza.lock.service.SettingsService;
import com.filza.lock.service.SystemTrayService;
import com.filza.lock.service.UninstallPrepService;
import com.filza.lock.service.VaultService;
import com.filza.lock.storage.ActivityLogRepository;
import com.filza.lock.storage.DatabaseManager;
import com.filza.lock.storage.MasterAuthRepository;
import com.filza.lock.storage.ProtectedItemRepository;
import com.filza.lock.storage.SettingsRepository;
import com.filza.lock.storage.VaultRepository;
import com.filza.lock.util.AppPaths;
import com.filza.lock.windows.FileProtectionProvider;
import com.filza.lock.windows.WindowsAclService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Application composition root: wires storage, security, native Windows integration, and services.
 */
public final class AppContext implements AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(AppContext.class);

    public static final String APP_VERSION = "1.1.0";

    private final AppPaths paths;
    private final DatabaseManager database;
    private final SessionManager sessionManager;
    private final PasswordHasher passwordHasher;
    private final RecoveryKeyService recoveryKeyService;
    private final FileProtectionProvider protectionProvider;
    private final ExplorerIntegrationService explorerService;
    private final ProtectionServiceClient serviceClient;
    private final ActivityLogService activityLogService;
    private final SettingsService settingsService;
    private final AuthService authService;
    private final LockService lockService;
    private final VaultService vaultService;
    private final UninstallPrepService uninstallPrepService;
    private final SystemTrayService systemTrayService;
    private final ExecutorService backgroundExecutor;

    public AppContext(AppPaths paths) {
        this.paths = paths;
        this.database = new DatabaseManager(paths);
        this.sessionManager = new SessionManager();

        SettingsRepository settingsRepo = new SettingsRepository(database);
        AppSettings initialSettings = settingsRepo.load();

        this.passwordHasher = new PasswordHasher(initialSettings.kdfIterations());
        this.recoveryKeyService = new RecoveryKeyService(passwordHasher);
        this.protectionProvider = new WindowsAclService();
        this.explorerService = new WindowsExplorerIntegrationService();
        this.serviceClient = new NamedPipeProtectionServiceClient();
        this.activityLogService = new ActivityLogService(new ActivityLogRepository(database));
        this.settingsService = new SettingsService(settingsRepo, sessionManager, explorerService, activityLogService);

        BruteForceGuard guard = new BruteForceGuard(
                initialSettings.maxFailedAttempts(), initialSettings.lockoutSeconds());
        com.filza.lock.security.RateLimitService rateLimiter = new com.filza.lock.security.RateLimitService(
                new com.filza.lock.storage.RateLimitRepository(database),
                initialSettings.maxFailedAttempts(),
                initialSettings.lockoutSeconds()
        );
        this.authService = new AuthService(
                new MasterAuthRepository(database),
                passwordHasher,
                recoveryKeyService,
                guard,
                sessionManager,
                activityLogService,
                rateLimiter
        );
        this.lockService = new LockService(
                new ProtectedItemRepository(database),
                protectionProvider,
                passwordHasher,
                recoveryKeyService,
                activityLogService,
                rateLimiter
        );
        this.lockService.setServiceClient(this.serviceClient);
        this.vaultService = new VaultService(
                new VaultRepository(database),
                paths,
                recoveryKeyService,
                activityLogService,
                initialSettings.kdfIterations(),
                rateLimiter
        );
        this.uninstallPrepService = new UninstallPrepService(
                authService, lockService, vaultService, explorerService, activityLogService
        );
        this.systemTrayService = new SystemTrayService();
        this.backgroundExecutor = Executors.newFixedThreadPool(2, r -> {
            Thread t = new Thread(r, "filzalock-worker");
            t.setDaemon(true);
            return t;
        });

        // Clear unlocked vault keys from memory whenever the session locks
        this.sessionManager.addOnLockListener(vaultService::lockAllVaults);

        // Run crash recovery check on startup
        List<String> recoveryNotes = lockService.performCrashRecovery();
        if (!recoveryNotes.isEmpty()) {
            log.info("Crash recovery actions performed: {}", recoveryNotes);
        }
        // Best-effort non-blocking sync of non-sensitive item statuses to background protection service
        this.backgroundExecutor.submit(this.lockService::syncAllItemsToService);
    }

    public AppPaths getPaths() { return paths; }
    public SessionManager getSessionManager() { return sessionManager; }
    public FileProtectionProvider getProtectionProvider() { return protectionProvider; }
    public ExplorerIntegrationService getExplorerService() { return explorerService; }
    public ProtectionServiceClient getProtectionServiceClient() { return serviceClient; }
    public ServiceStatus queryProtectionServiceStatus() { return serviceClient.queryStatus(); }
    public boolean isDatabaseHealthy() { return database.verifyIntegrity(); }
    public ActivityLogService getActivityLogService() { return activityLogService; }
    public SettingsService getSettingsService() { return settingsService; }
    public AuthService getAuthService() { return authService; }
    public LockService getLockService() { return lockService; }
    public VaultService getVaultService() { return vaultService; }
    public UninstallPrepService getUninstallPrepService() { return uninstallPrepService; }
    public SystemTrayService getSystemTrayService() { return systemTrayService; }
    public ExecutorService getBackgroundExecutor() { return backgroundExecutor; }

    @Override
    public void close() {
        vaultService.lockAllVaults();
        sessionManager.close();
        systemTrayService.close();
        backgroundExecutor.shutdownNow();
        database.close();
    }
}
