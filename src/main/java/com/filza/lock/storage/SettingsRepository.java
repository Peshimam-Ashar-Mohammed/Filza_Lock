package com.filza.lock.storage;

import com.filza.lock.model.AppSettings;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.HashMap;
import java.util.Map;

public final class SettingsRepository {
    private final DatabaseManager db;

    public SettingsRepository(DatabaseManager db) {
        this.db = db;
    }

    public AppSettings load() {
        Map<String, String> map = db.query(conn -> {
            Map<String, String> out = new HashMap<>();
            try (PreparedStatement ps = conn.prepareStatement("SELECT key, value FROM settings");
                 ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.put(rs.getString("key"), rs.getString("value"));
                }
            }
            return out;
        });

        AppSettings d = AppSettings.defaults();
        return new AppSettings(
                getBool(map, "start_with_windows", d.startWithWindows()),
                getBool(map, "minimize_to_tray", d.minimizeToTray()),
                getInt(map, "auto_lock_minutes", d.autoLockMinutes()),
                getBool(map, "notifications_enabled", d.notificationsEnabled()),
                map.getOrDefault("theme", d.theme()),
                getBool(map, "explorer_integration", d.explorerIntegrationEnabled()),
                getInt(map, "max_failed_attempts", d.maxFailedAttempts()),
                getInt(map, "lockout_seconds", d.lockoutSeconds()),
                getInt(map, "kdf_iterations", d.kdfIterations()),
                map.getOrDefault("default_backup_dir", d.defaultBackupDirectory()),
                getBool(map, "require_password_to_exit", d.requirePasswordToExit()),
                map.getOrDefault("explorer_menu_label", d.explorerMenuLabel()),
                getBool(map, "discreet_presentation", d.discreetPresentationEnabled()),
                getBool(map, "show_original_names_unlocked", d.showOriginalNamesWhenUnlocked()),
                getBool(map, "startup_consent_given", d.startupConsentGiven())
        );
    }

    public void save(AppSettings settings) {
        db.executeInTransaction(conn -> {
            put(conn, "start_with_windows", String.valueOf(settings.startWithWindows()));
            put(conn, "minimize_to_tray", String.valueOf(settings.minimizeToTray()));
            put(conn, "auto_lock_minutes", String.valueOf(settings.autoLockMinutes()));
            put(conn, "notifications_enabled", String.valueOf(settings.notificationsEnabled()));
            put(conn, "theme", settings.theme() != null ? settings.theme() : "obsidian-purple");
            put(conn, "explorer_integration", String.valueOf(settings.explorerIntegrationEnabled()));
            put(conn, "max_failed_attempts", String.valueOf(settings.maxFailedAttempts()));
            put(conn, "lockout_seconds", String.valueOf(settings.lockoutSeconds()));
            put(conn, "kdf_iterations", String.valueOf(settings.kdfIterations()));
            put(conn, "default_backup_dir", settings.defaultBackupDirectory() != null ? settings.defaultBackupDirectory() : "");
            put(conn, "require_password_to_exit", String.valueOf(settings.requirePasswordToExit()));
            put(conn, "explorer_menu_label", settings.explorerMenuLabel() != null ? settings.explorerMenuLabel() : "Privacy");
            put(conn, "discreet_presentation", String.valueOf(settings.discreetPresentationEnabled()));
            put(conn, "show_original_names_unlocked", String.valueOf(settings.showOriginalNamesWhenUnlocked()));
            put(conn, "startup_consent_given", String.valueOf(settings.startupConsentGiven()));
        });
    }

    private static void put(java.sql.Connection conn, String key, String value) throws java.sql.SQLException {
        try (PreparedStatement ps = conn.prepareStatement("""
                INSERT INTO settings (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """)) {
            ps.setString(1, key);
            ps.setString(2, value);
            ps.executeUpdate();
        }
    }

    private static boolean getBool(Map<String, String> map, String key, boolean fallback) {
        String v = map.get(key);
        return v == null ? fallback : Boolean.parseBoolean(v);
    }

    private static int getInt(Map<String, String> map, String key, int fallback) {
        String v = map.get(key);
        if (v == null) return fallback;
        try {
            return Integer.parseInt(v);
        } catch (NumberFormatException e) {
            return fallback;
        }
    }
}
