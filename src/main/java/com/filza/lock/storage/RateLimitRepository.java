package com.filza.lock.storage;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Types;
import java.time.Instant;
import java.util.Optional;

/**
 * Persistent SQLite storage for authentication/recovery rate limits across restarts
 * and separate FilzaLock invocations (e.g., Explorer context-menu launches).
 */
public final class RateLimitRepository {
    public record RateLimitRecord(String scope, int failedAttempts, Instant lockedUntil, Instant updatedAt) {}

    private final DatabaseManager db;

    public RateLimitRepository(DatabaseManager db) {
        this.db = db;
    }

    public Optional<RateLimitRecord> find(String scope) {
        return db.query(conn -> {
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT scope, failed_attempts, locked_until, updated_at FROM rate_limits WHERE scope = ?")) {
                ps.setString(1, scope);
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) return Optional.empty();
                    long lockedMs = rs.getLong("locked_until");
                    Instant lockedUntil = rs.wasNull() ? null : Instant.ofEpochMilli(lockedMs);
                    return Optional.of(new RateLimitRecord(
                            rs.getString("scope"),
                            rs.getInt("failed_attempts"),
                            lockedUntil,
                            Instant.ofEpochMilli(rs.getLong("updated_at"))
                    ));
                }
            }
        });
    }

    public void upsert(String scope, int failedAttempts, Instant lockedUntil) {
        long now = Instant.now().toEpochMilli();
        db.executeInTransaction(conn -> {
            try (PreparedStatement ps = conn.prepareStatement("""
                    INSERT INTO rate_limits (scope, failed_attempts, locked_until, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(scope) DO UPDATE SET
                        failed_attempts = excluded.failed_attempts,
                        locked_until = excluded.locked_until,
                        updated_at = excluded.updated_at
                    """)) {
                ps.setString(1, scope);
                ps.setInt(2, failedAttempts);
                if (lockedUntil != null) ps.setLong(3, lockedUntil.toEpochMilli());
                else ps.setNull(3, Types.INTEGER);
                ps.setLong(4, now);
                ps.executeUpdate();
            }
        });
    }

    public void clear(String scope) {
        db.executeInTransaction(conn -> {
            try (PreparedStatement ps = conn.prepareStatement("DELETE FROM rate_limits WHERE scope = ?")) {
                ps.setString(1, scope);
                ps.executeUpdate();
            }
        });
    }
}
