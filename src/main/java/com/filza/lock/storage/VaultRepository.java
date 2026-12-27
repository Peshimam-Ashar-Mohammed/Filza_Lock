package com.filza.lock.storage;

import com.filza.lock.model.EncryptedVault;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

public final class VaultRepository {
    private final DatabaseManager db;

    public VaultRepository(DatabaseManager db) {
        this.db = db;
    }

    public void insert(EncryptedVault vault) {
        db.executeInTransaction(conn -> {
            try (PreparedStatement ps = conn.prepareStatement("""
                    INSERT INTO encrypted_vaults (
                        id, name, vault_path, file_count, total_original_bytes, total_encrypted_bytes,
                        kdf_algorithm, kdf_iterations, last_backup_at, last_backup_path, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """)) {
                ps.setString(1, vault.id());
                ps.setString(2, vault.name());
                ps.setString(3, vault.vaultPath());
                ps.setInt(4, vault.fileCount());
                ps.setLong(5, vault.totalOriginalBytes());
                ps.setLong(6, vault.totalEncryptedBytes());
                ps.setString(7, vault.kdfAlgorithm());
                ps.setInt(8, vault.kdfIterations());
                if (vault.lastBackupAt() != null) ps.setLong(9, vault.lastBackupAt().toEpochMilli());
                else ps.setNull(9, Types.INTEGER);
                if (vault.lastBackupPath() != null) ps.setString(10, vault.lastBackupPath());
                else ps.setNull(10, Types.VARCHAR);
                ps.setLong(11, vault.createdAt().toEpochMilli());
                ps.setLong(12, vault.updatedAt().toEpochMilli());
                ps.executeUpdate();
            }
        });
    }

    public void updateStats(String id, int fileCount, long originalBytes, long encryptedBytes) {
        long now = Instant.now().toEpochMilli();
        db.executeInTransaction(conn -> {
            try (PreparedStatement ps = conn.prepareStatement("""
                    UPDATE encrypted_vaults
                    SET file_count = ?, total_original_bytes = ?, total_encrypted_bytes = ?, updated_at = ?
                    WHERE id = ?
                    """)) {
                ps.setInt(1, fileCount);
                ps.setLong(2, originalBytes);
                ps.setLong(3, encryptedBytes);
                ps.setLong(4, now);
                ps.setString(5, id);
                ps.executeUpdate();
            }
        });
    }

    public void updateBackup(String id, Instant backupAt, String backupPath) {
        long now = Instant.now().toEpochMilli();
        db.executeInTransaction(conn -> {
            try (PreparedStatement ps = conn.prepareStatement(
                    "UPDATE encrypted_vaults SET last_backup_at = ?, last_backup_path = ?, updated_at = ? WHERE id = ?")) {
                ps.setLong(1, backupAt.toEpochMilli());
                ps.setString(2, backupPath);
                ps.setLong(3, now);
                ps.setString(4, id);
                ps.executeUpdate();
            }
        });
    }

    public void updateKdfIterations(String id, int kdfIterations) {
        long now = Instant.now().toEpochMilli();
        db.executeInTransaction(conn -> {
            try (PreparedStatement ps = conn.prepareStatement(
                    "UPDATE encrypted_vaults SET kdf_iterations = ?, updated_at = ? WHERE id = ?")) {
                ps.setInt(1, kdfIterations);
                ps.setLong(2, now);
                ps.setString(3, id);
                ps.executeUpdate();
            }
        });
    }

    public void deleteById(String id) {
        db.executeInTransaction(conn -> {
            try (PreparedStatement ps = conn.prepareStatement("DELETE FROM encrypted_vaults WHERE id = ?")) {
                ps.setString(1, id);
                ps.executeUpdate();
            }
        });
    }

    public Optional<EncryptedVault> findById(String id) {
        return db.query(conn -> {
            try (PreparedStatement ps = conn.prepareStatement("SELECT * FROM encrypted_vaults WHERE id = ?")) {
                ps.setString(1, id);
                try (ResultSet rs = ps.executeQuery()) {
                    return rs.next() ? Optional.of(map(rs)) : Optional.empty();
                }
            }
        });
    }

    public List<EncryptedVault> findAll() {
        return db.query(conn -> {
            List<EncryptedVault> out = new ArrayList<>();
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT * FROM encrypted_vaults ORDER BY created_at DESC");
                 ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add(map(rs));
                }
            }
            return out;
        });
    }

    private static EncryptedVault map(ResultSet rs) throws SQLException {
        long backupMs = rs.getLong("last_backup_at");
        Instant backupAt = rs.wasNull() ? null : Instant.ofEpochMilli(backupMs);
        return new EncryptedVault(
                rs.getString("id"),
                rs.getString("name"),
                rs.getString("vault_path"),
                rs.getInt("file_count"),
                rs.getLong("total_original_bytes"),
                rs.getLong("total_encrypted_bytes"),
                rs.getString("kdf_algorithm"),
                rs.getInt("kdf_iterations"),
                backupAt,
                rs.getString("last_backup_path"),
                Instant.ofEpochMilli(rs.getLong("created_at")),
                Instant.ofEpochMilli(rs.getLong("updated_at"))
        );
    }
}
