package com.filza.lock.storage;

import com.filza.lock.model.ActivityEventType;
import com.filza.lock.model.ActivityLogEntry;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

public final class ActivityLogRepository {
    private final DatabaseManager db;

    public ActivityLogRepository(DatabaseManager db) {
        this.db = db;
    }

    public void append(ActivityEventType eventType, String targetName, String targetPath, String outcome, String details) {
        long now = Instant.now().toEpochMilli();
        db.executeInTransaction(conn -> {
            try (PreparedStatement ps = conn.prepareStatement("""
                    INSERT INTO activity_logs (event_type, target_name, target_path, outcome, details, timestamp)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """)) {
                ps.setString(1, eventType.name());
                ps.setString(2, targetName);
                ps.setString(3, targetPath);
                ps.setString(4, outcome);
                ps.setString(5, details);
                ps.setLong(6, now);
                ps.executeUpdate();
            }
        });
    }

    public List<ActivityLogEntry> findRecent(int limit) {
        return db.query(conn -> {
            List<ActivityLogEntry> out = new ArrayList<>();
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT * FROM activity_logs ORDER BY timestamp DESC, id DESC LIMIT ?")) {
                ps.setInt(1, Math.max(1, limit));
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        out.add(map(rs));
                    }
                }
            }
            return out;
        });
    }

    public List<ActivityLogEntry> findFiltered(ActivityEventType typeFilter, String searchText, int limit) {
        return db.query(conn -> {
            StringBuilder sql = new StringBuilder("SELECT * FROM activity_logs WHERE 1=1");
            List<Object> params = new ArrayList<>();
            if (typeFilter != null) {
                sql.append(" AND event_type = ?");
                params.add(typeFilter.name());
            }
            if (searchText != null && !searchText.isBlank()) {
                sql.append(" AND (LOWER(COALESCE(target_name,'')) LIKE ? OR LOWER(COALESCE(target_path,'')) LIKE ? OR LOWER(COALESCE(details,'')) LIKE ? OR LOWER(outcome) LIKE ?)");
                String like = "%" + searchText.trim().toLowerCase() + "%";
                params.add(like);
                params.add(like);
                params.add(like);
                params.add(like);
            }
            sql.append(" ORDER BY timestamp DESC, id DESC LIMIT ?");
            params.add(Math.max(1, limit));

            List<ActivityLogEntry> out = new ArrayList<>();
            try (PreparedStatement ps = conn.prepareStatement(sql.toString())) {
                for (int i = 0; i < params.size(); i++) {
                    Object p = params.get(i);
                    if (p instanceof String s) ps.setString(i + 1, s);
                    else if (p instanceof Integer n) ps.setInt(i + 1, n);
                }
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        out.add(map(rs));
                    }
                }
            }
            return out;
        });
    }

    public void deleteAll() {
        db.executeInTransaction(conn -> {
            try (PreparedStatement ps = conn.prepareStatement("DELETE FROM activity_logs")) {
                ps.executeUpdate();
            }
        });
    }

    public long countFailedLoginsSince(Instant since) {
        return db.query(conn -> {
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT COUNT(*) FROM activity_logs WHERE event_type IN (?, ?, ?) AND timestamp >= ?")) {
                ps.setString(1, ActivityEventType.LOGIN_FAILED.name());
                ps.setString(2, ActivityEventType.ITEM_UNLOCK_FAILED.name());
                ps.setString(3, ActivityEventType.VAULT_AUTH_FAILED.name());
                ps.setLong(4, since.toEpochMilli());
                try (ResultSet rs = ps.executeQuery()) {
                    return rs.next() ? rs.getLong(1) : 0L;
                }
            }
        });
    }

    private static ActivityLogEntry map(ResultSet rs) throws SQLException {
        ActivityEventType type;
        try {
            type = ActivityEventType.valueOf(rs.getString("event_type"));
        } catch (IllegalArgumentException e) {
            type = ActivityEventType.SETTINGS_UPDATED;
        }
        return new ActivityLogEntry(
                rs.getLong("id"),
                type,
                rs.getString("target_name"),
                rs.getString("target_path"),
                rs.getString("outcome"),
                rs.getString("details"),
                Instant.ofEpochMilli(rs.getLong("timestamp"))
        );
    }
}
