package com.filza.lock.service;

import com.filza.lock.integration.ExplorerIntegrationService;
import com.filza.lock.model.ActivityEventType;
import com.filza.lock.model.AppSettings;
import com.filza.lock.security.SessionManager;
import com.filza.lock.storage.SettingsRepository;

public final class SettingsService {
    private final SettingsRepository repository;
    private final SessionManager sessionManager;
    private final ExplorerIntegrationService explorerService;
    private final ActivityLogService activityLog;

    private volatile AppSettings cached;

    public SettingsService(
            SettingsRepository repository,
            SessionManager sessionManager,
            ExplorerIntegrationService explorerService,
            ActivityLogService activityLog
    ) {
        this.repository = repository;
        this.sessionManager = sessionManager;
        this.explorerService = explorerService;
        this.activityLog = activityLog;
        this.cached = repository.load();
        sessionManager.setAutoLockMinutes(cached.autoLockMinutes());
    }

    public AppSettings getSettings() {
        return cached;
    }

    public void update(AppSettings newSettings) {
        AppSettings previous = this.cached;
        repository.save(newSettings);
        this.cached = newSettings;
        sessionManager.setAutoLockMinutes(newSettings.autoLockMinutes());

        if (explorerService.isAvailable()) {
            if (newSettings.startWithWindows() != previous.startWithWindows()) {
                explorerService.setStartupEnabled(newSettings.startWithWindows());
            }
            boolean menuChanged = newSettings.explorerIntegrationEnabled() != previous.explorerIntegrationEnabled();
            boolean labelChanged = newSettings.explorerIntegrationEnabled()
                    && !java.util.Objects.equals(newSettings.explorerMenuLabel(), previous.explorerMenuLabel());
            if (menuChanged || labelChanged) {
                if (newSettings.explorerIntegrationEnabled()) {
                    explorerService.registerContextMenu(newSettings.explorerMenuLabel());
                } else {
                    explorerService.unregisterContextMenu();
                }
                activityLog.record(ActivityEventType.EXPLORER_INTEGRATION_CHANGED,
                        "Windows File Explorer", "", "SUCCESS",
                        newSettings.explorerIntegrationEnabled()
                                ? "Cascading context menu registered (" + newSettings.explorerMenuLabel() + ")."
                                : "Context menu removed.");
            }
        }
        activityLog.record(ActivityEventType.SETTINGS_UPDATED, "Settings", "", "SUCCESS",
                "Application settings saved.");
    }
}
