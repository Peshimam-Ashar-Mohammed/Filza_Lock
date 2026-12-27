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
        String defaultBackupDirectory
) {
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
                ""
        );
    }
}
