package com.filza.lock.storage;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Types;
import java.time.Instant;
import java.util.Optional;

public final class MasterAuthRepository {
    public record MasterAuthRecord(
            String passwordVerifier,
            String recoveryKeyVerifier,
            int failedAttempts,
            Instant lockedUntil,
            Instant createdAt,
            Instant updatedAt
    ) {}

    private final DatabaseManager db;

    public MasterAuthRepository(DatabaseManager db) {
        this.db = db;
    }

    public boolean isConfigured() {
        return find().isPresent();
    }

    public Optional<MasterAuthRecord> find() {
        return db.query(conn -> {
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT password_verifier, recovery_key_verifier, failed_attempts, locked_until, created_at, updated_at "
                            + "FROM master_auth WHERE id = 1");
                 ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return Optional.empty();
                long lockedUntilMs = rs.getLong("locked_until");
                Instant lockedUntil = rs.wasNull() ? null : Instant.ofEpochMilli(lockedUntilMs);
                return Optional.of(new MasterAuthRecord(
                        rs.getString("password_verifier"),
                        rs.getString("recovery_key_verifier"),
                        rs.getInt("failed_attempts"),
                        lockedUntil,
                        Instant.ofEpochMilli(rs.getLong("created_at")),
                        Instant.ofEpochMilli(rs.getLong("updated_at"))
                ));
            }
        });
    }

    public void create(String passwordVerifier, String recoveryKeyVerifier) {
        long now = Instant.now().toEpochMilli();
        db.executeInTransaction(conn -> {
            try (PreparedStatement ps = conn.prepareStatement("""
                    INSERT INTO master_auth (id, password_verifier, recovery_key_verifier, failed_attempts, locked_until, created_at, updated_at)
                    VALUES (1, ?, ?, 0, NULL, ?, ?)
                    """)) {
                ps.setString(1, passwordVerifier);
                ps.setString(2, recoveryKeyVerifier);
                ps.setLong(3, now);
                ps.setLong(4, now);
                ps.executeUpdate();
            }
        });
    }

    public void updatePassword(String newPasswordVerifier) {
        long now = Instant.now().toEpochMilli();
        db.executeInTransaction(conn -> {
            try (PreparedStatement ps = conn.prepareStatement(
                    "UPDATE master_auth SET password_verifier = ?, failed_attempts = 0, locked_until = NULL, updated_at = ? WHERE id = 1")) {
                ps.setString(1, newPasswordVerifier);
                ps.setLong(2, now);
                ps.executeUpdate();
            }
        });
    }

    public void updateRecoveryKey(String newRecoveryKeyVerifier) {
        long now = Instant.now().toEpochMilli();
        db.executeInTransaction(conn -> {
            try (PreparedStatement ps = conn.prepareStatement(
                    "UPDATE master_auth SET recovery_key_verifier = ?, updated_at = ? WHERE id = 1")) {
                ps.setString(1, newRecoveryKeyVerifier);
                ps.setLong(2, now);
                ps.executeUpdate();
            }
        });
    }

    public void updateLockoutState(int failedAttempts, Instant lockedUntil) {
        long now = Instant.now().toEpochMilli();
        db.executeInTransaction(conn -> {
            try (PreparedStatement ps = conn.prepareStatement(
                    "UPDATE master_auth SET failed_attempts = ?, locked_until = ?, updated_at = ? WHERE id = 1")) {
                ps.setInt(1, failedAttempts);
                if (lockedUntil != null) {
                    ps.setLong(2, lockedUntil.toEpochMilli());
                } else {
                    ps.setNull(2, Types.INTEGER);
                }
                ps.setLong(3, now);
                ps.executeUpdate();
            }
        });
    }
}
