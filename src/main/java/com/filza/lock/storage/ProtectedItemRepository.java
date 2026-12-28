package com.filza.lock.storage;

import com.filza.lock.model.ItemType;
import com.filza.lock.model.LockStatus;
import com.filza.lock.model.ProtectedItem;
import com.filza.lock.model.ProtectionMode;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

public final class ProtectedItemRepository {
    private final DatabaseManager db;

    public ProtectedItemRepository(DatabaseManager db) {
        this.db = db;
    }

    public void insert(ProtectedItem item) {
        db.executeInTransaction(conn -> {
            try (PreparedStatement ps = conn.prepareStatement("""
                    INSERT INTO protected_items (
                        id, name, path, item_type, protection_mode, status, size_bytes,
                        password_verifier, recovery_key_verifier, has_recovery_key,
                        original_sddl, owner_sid, inheritance_protected, user_sid, filesystem,
                        last_error, created_at, last_modified_at, last_status_changed_at,
                        original_path, launcher_path, display_alias, discreet_icon_path, discreet_hidden_attr
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """)) {
                bind(ps, item);
                ps.executeUpdate();
            }
        });
    }

    public void update(ProtectedItem item) {
        db.executeInTransaction(conn -> {
            try (PreparedStatement ps = conn.prepareStatement("""
                    UPDATE protected_items SET
                        name = ?, path = ?, item_type = ?, protection_mode = ?, status = ?, size_bytes = ?,
                        password_verifier = ?, recovery_key_verifier = ?, has_recovery_key = ?,
                        original_sddl = ?, owner_sid = ?, inheritance_protected = ?, user_sid = ?, filesystem = ?,
                        last_error = ?, created_at = ?, last_modified_at = ?, last_status_changed_at = ?,
                        original_path = ?, launcher_path = ?, display_alias = ?, discreet_icon_path = ?, discreet_hidden_attr = ?
                    WHERE id = ?
                    """)) {
                ps.setString(1, item.name());
                ps.setString(2, item.path());
                ps.setString(3, item.itemType().name());
                ps.setString(4, item.protectionMode().name());
                ps.setString(5, item.status().name());
                ps.setLong(6, item.sizeBytes());
                ps.setString(7, item.passwordVerifier());
                setNullableString(ps, 8, item.recoveryKeyVerifier());
                ps.setInt(9, item.hasRecoveryKey() ? 1 : 0);
                setNullableString(ps, 10, item.originalSddl());
                setNullableString(ps, 11, item.ownerSid());
                ps.setInt(12, item.inheritanceProtected() ? 1 : 0);
                setNullableString(ps, 13, item.userSid());
                setNullableString(ps, 14, item.filesystem());
                setNullableString(ps, 15, item.lastError());
                ps.setLong(16, item.createdAt().toEpochMilli());
                ps.setLong(17, item.lastModifiedAt().toEpochMilli());
                ps.setLong(18, item.lastStatusChangedAt().toEpochMilli());
                setNullableString(ps, 19, item.originalPath());
                setNullableString(ps, 20, item.launcherPath());
                setNullableString(ps, 21, item.displayAlias());
                setNullableString(ps, 22, item.discreetIconPath());
                ps.setInt(23, item.discreetHiddenAttr() ? 1 : 0);
                ps.setString(24, item.id());
                ps.executeUpdate();
            }
        });
    }

    public void deleteById(String id) {
        db.executeInTransaction(conn -> {
            try (PreparedStatement ps = conn.prepareStatement("DELETE FROM protected_items WHERE id = ?")) {
                ps.setString(1, id);
                ps.executeUpdate();
            }
        });
    }

    public Optional<ProtectedItem> findById(String id) {
        return db.query(conn -> {
            try (PreparedStatement ps = conn.prepareStatement("SELECT * FROM protected_items WHERE id = ?")) {
                ps.setString(1, id);
                try (ResultSet rs = ps.executeQuery()) {
                    return rs.next() ? Optional.of(map(rs)) : Optional.empty();
                }
            }
        });
    }

    public Optional<ProtectedItem> findByPathIgnoreCase(String path) {
        return db.query(conn -> {
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT * FROM protected_items WHERE LOWER(path) = LOWER(?) OR LOWER(COALESCE(original_path,'')) = LOWER(?) OR LOWER(COALESCE(launcher_path,'')) = LOWER(?)")) {
                ps.setString(1, path);
                ps.setString(2, path);
                ps.setString(3, path);
                try (ResultSet rs = ps.executeQuery()) {
                    return rs.next() ? Optional.of(map(rs)) : Optional.empty();
                }
            }
        });
    }

    public List<ProtectedItem> findAll() {
        return db.query(conn -> {
            List<ProtectedItem> list = new ArrayList<>();
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT * FROM protected_items ORDER BY created_at DESC");
                 ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    list.add(map(rs));
                }
            }
            return list;
        });
    }

    public List<ProtectedItem> findPendingOperations() {
        return db.query(conn -> {
            List<ProtectedItem> list = new ArrayList<>();
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT * FROM protected_items WHERE status IN (?, ?)")) {
                ps.setString(1, LockStatus.PENDING_LOCK.name());
                ps.setString(2, LockStatus.PENDING_UNLOCK.name());
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        list.add(map(rs));
                    }
                }
            }
            return list;
        });
    }

    private static void bind(PreparedStatement ps, ProtectedItem item) throws SQLException {
        ps.setString(1, item.id());
        ps.setString(2, item.name());
        ps.setString(3, item.path());
        ps.setString(4, item.itemType().name());
        ps.setString(5, item.protectionMode().name());
        ps.setString(6, item.status().name());
        ps.setLong(7, item.sizeBytes());
        ps.setString(8, item.passwordVerifier());
        setNullableString(ps, 9, item.recoveryKeyVerifier());
        ps.setInt(10, item.hasRecoveryKey() ? 1 : 0);
        setNullableString(ps, 11, item.originalSddl());
        setNullableString(ps, 12, item.ownerSid());
        ps.setInt(13, item.inheritanceProtected() ? 1 : 0);
        setNullableString(ps, 14, item.userSid());
        setNullableString(ps, 15, item.filesystem());
        setNullableString(ps, 16, item.lastError());
        ps.setLong(17, item.createdAt().toEpochMilli());
        ps.setLong(18, item.lastModifiedAt().toEpochMilli());
        ps.setLong(19, item.lastStatusChangedAt().toEpochMilli());
        setNullableString(ps, 20, item.originalPath());
        setNullableString(ps, 21, item.launcherPath());
        setNullableString(ps, 22, item.displayAlias());
        setNullableString(ps, 23, item.discreetIconPath());
        ps.setInt(24, item.discreetHiddenAttr() ? 1 : 0);
    }

    private static ProtectedItem map(ResultSet rs) throws SQLException {
        return new ProtectedItem(
                rs.getString("id"),
                rs.getString("name"),
                rs.getString("path"),
                ItemType.valueOf(rs.getString("item_type")),
                ProtectionMode.valueOf(rs.getString("protection_mode")),
                LockStatus.valueOf(rs.getString("status")),
                rs.getLong("size_bytes"),
                rs.getString("password_verifier"),
                rs.getString("recovery_key_verifier"),
                rs.getInt("has_recovery_key") == 1,
                rs.getString("original_sddl"),
                rs.getString("owner_sid"),
                rs.getInt("inheritance_protected") == 1,
                rs.getString("user_sid"),
                rs.getString("filesystem"),
                rs.getString("last_error"),
                Instant.ofEpochMilli(rs.getLong("created_at")),
                Instant.ofEpochMilli(rs.getLong("last_modified_at")),
                Instant.ofEpochMilli(rs.getLong("last_status_changed_at")),
                rs.getString("original_path"),
                rs.getString("launcher_path"),
                rs.getString("display_alias"),
                rs.getString("discreet_icon_path"),
                rs.getInt("discreet_hidden_attr") == 1
        );
    }

    private static void setNullableString(PreparedStatement ps, int index, String val) throws SQLException {
        if (val == null) ps.setNull(index, Types.VARCHAR);
        else ps.setString(index, val);
    }
}
