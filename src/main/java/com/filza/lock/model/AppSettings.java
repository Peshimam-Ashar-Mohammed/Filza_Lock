package com.filza.lock.model;

public record AppSettings(
        boolean startWithWindows,
        boolean minimizeToTray,
        int autoLockMinutes,
        boolean notificationsEnabled,
        String theme,
        boolean explorerIntegrationEnabled,
        int maxFailedAttempts,
        int lockoutSeconds,
        int kdfIterations,
        String defaultBackupDirectory,
        boolean requirePasswordToExit,
        String explorerMenuLabel,
        boolean discreetPresentationEnabled,
        boolean showOriginalNamesWhenUnlocked,
        boolean startupConsentGiven
) {
    /** Backwards-compatible 10-arg constructor. */
    public AppSettings(
            boolean startWithWindows, boolean minimizeToTray, int autoLockMinutes,
            boolean notificationsEnabled, String theme, boolean explorerIntegrationEnabled,
            int maxFailedAttempts, int lockoutSeconds, int kdfIterations, String defaultBackupDirectory
    ) {
        this(startWithWindows, minimizeToTray, autoLockMinutes, notificationsEnabled, theme,
                explorerIntegrationEnabled, maxFailedAttempts, lockoutSeconds, kdfIterations,
                defaultBackupDirectory, true, "Privacy", false, true, false);
    }

    /** Backwards-compatible 11-arg constructor. */
    public AppSettings(
            boolean startWithWindows, boolean minimizeToTray, int autoLockMinutes,
            boolean notificationsEnabled, String theme, boolean explorerIntegrationEnabled,
            int maxFailedAttempts, int lockoutSeconds, int kdfIterations, String defaultBackupDirectory,
            boolean requirePasswordToExit
    ) {
        this(startWithWindows, minimizeToTray, autoLockMinutes, notificationsEnabled, theme,
                explorerIntegrationEnabled, maxFailedAttempts, lockoutSeconds, kdfIterations,
                defaultBackupDirectory, requirePasswordToExit, "Privacy", false, true, false);
    }

    public AppSettings withExplorerIntegration(boolean enabled, String label) {
        return new AppSettings(startWithWindows, minimizeToTray, autoLockMinutes, notificationsEnabled,
                theme, enabled, maxFailedAttempts, lockoutSeconds, kdfIterations, defaultBackupDirectory,
                requirePasswordToExit, label != null && !label.isBlank() ? label : explorerMenuLabel,
                discreetPresentationEnabled, showOriginalNamesWhenUnlocked, startupConsentGiven);
    }

    public AppSettings withStartup(boolean enabled, boolean consentGiven) {
        return new AppSettings(enabled, minimizeToTray, autoLockMinutes, notificationsEnabled,
                theme, explorerIntegrationEnabled, maxFailedAttempts, lockoutSeconds, kdfIterations,
                defaultBackupDirectory, requirePasswordToExit, explorerMenuLabel,
                discreetPresentationEnabled, showOriginalNamesWhenUnlocked, consentGiven);
    }

    public AppSettings withDiscreetPresentation(boolean enabled, boolean showOriginalWhenUnlocked, String menuLabel) {
        return new AppSettings(startWithWindows, minimizeToTray, autoLockMinutes, notificationsEnabled,
                theme, explorerIntegrationEnabled, maxFailedAttempts, lockoutSeconds, kdfIterations,
                defaultBackupDirectory, requirePasswordToExit,
                menuLabel != null && !menuLabel.isBlank() ? menuLabel : explorerMenuLabel,
                enabled, showOriginalWhenUnlocked, startupConsentGiven);
    }

    public static AppSettings defaults() {
        return new AppSettings(
                false,
                true,
                5,
                true,
                "obsidian-purple",
                false,
                5,
                30,
                310_000,
                "",
                true,
                "Privacy",
                false,
                true,
                false
        );
    }
}
