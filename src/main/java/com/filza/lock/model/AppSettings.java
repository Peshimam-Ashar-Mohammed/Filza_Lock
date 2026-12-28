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
        boolean requirePasswordToExit
) {
    /** Backwards-compatible constructor defaulting requirePasswordToExit to true. */
    public AppSettings(
            boolean startWithWindows, boolean minimizeToTray, int autoLockMinutes,
            boolean notificationsEnabled, String theme, boolean explorerIntegrationEnabled,
            int maxFailedAttempts, int lockoutSeconds, int kdfIterations, String defaultBackupDirectory
    ) {
        this(startWithWindows, minimizeToTray, autoLockMinutes, notificationsEnabled, theme,
                explorerIntegrationEnabled, maxFailedAttempts, lockoutSeconds, kdfIterations,
                defaultBackupDirectory, true);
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
                true
        );
    }
}
