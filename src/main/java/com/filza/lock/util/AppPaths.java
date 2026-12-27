package com.filza.lock.util;

import java.nio.file.Path;
import java.nio.file.Paths;

public final class AppPaths {
    private static final String APP_DIR_NAME = "FilzaLock";
    private final Path dataDir;

    public AppPaths(Path dataDir) {
        this.dataDir = dataDir.toAbsolutePath().normalize();
    }

    public static AppPaths defaultWindowsPaths() {
        String override = System.getProperty("filzalock.data.dir");
        if (override != null && !override.isBlank()) {
            return new AppPaths(Paths.get(override));
        }
        String localAppData = System.getenv("LOCALAPPDATA");
        if (localAppData != null && !localAppData.isBlank()) {
            return new AppPaths(Paths.get(localAppData, APP_DIR_NAME));
        }
        return new AppPaths(Paths.get(System.getProperty("user.home"), ".filzalock"));
    }

    public Path getDataDir() {
        return dataDir;
    }

    public Path getDatabasePath() {
        return dataDir.resolve("filzalock.db");
    }

    public Path getLogsDir() {
        return dataDir.resolve("logs");
    }

    public Path getVaultsDir() {
        return dataDir.resolve("vaults");
    }

    public Path getBackupsDir() {
        return dataDir.resolve("backups");
    }

    public Path getRecoveryDir() {
        return dataDir.resolve("recovery");
    }
}
