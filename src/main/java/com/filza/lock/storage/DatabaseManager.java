package com.filza.lock.storage;

import com.filza.lock.util.AppPaths;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.List;

/**
 * Manages SQLite embedded storage with WAL mode, foreign keys, transactions, and versioned migrations.
 */
public final class DatabaseManager implements AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(DatabaseManager.class);

    private final AppPaths paths;
    private final String jdbcUrl;
    private final Object lock = new Object();

    public DatabaseManager(AppPaths paths) {
        this.paths = paths;
        try {
            Files.createDirectories(paths.getDataDir());
            Files.createDirectories(paths.getLogsDir());
            Files.createDirectories(paths.getVaultsDir());
            Files.createDirectories(paths.getBackupsDir());
        } catch (IOException e) {
            throw new IllegalStateException("Unable to initialize FilzaLock data directories at " + paths.getDataDir(), e);
        }
        this.jdbcUrl = "jdbc:sqlite:" + paths.getDatabasePath().toAbsolutePath();
        initializeSchema();
    }

    public Connection openConnection() throws SQLException {
        Connection conn = DriverManager.getConnection(jdbcUrl);
        try (Statement st = conn.createStatement()) {
            st.execute("PRAGMA journal_mode = WAL");
            st.execute("PRAGMA foreign_keys = ON");
            st.execute("PRAGMA busy_timeout = 5000");
            st.execute("PRAGMA synchronous = FULL");
        }
        return conn;
    }

    @FunctionalInterface
    public interface SqlFunction<T> {
        T apply(Connection conn) throws SQLException;
    }

    @FunctionalInterface
    public interface SqlConsumer {
        void accept(Connection conn) throws SQLException;
    }

    public <T> T query(SqlFunction<T> fn) {
        synchronized (lock) {
            try (Connection conn = openConnection()) {
                return fn.apply(conn);
            } catch (SQLException e) {
                throw new StorageException("Database query failed", e);
            }
        }
    }

    public <T> T inTransaction(SqlFunction<T> fn) {
        synchronized (lock) {
            try (Connection conn = openConnection()) {
                conn.setAutoCommit(false);
                try {
                    T result = fn.apply(conn);
                    conn.commit();
                    return result;
                } catch (Throwable t) {
                    try {
                        conn.rollback();
                    } catch (SQLException rollbackEx) {
                        t.addSuppressed(rollbackEx);
                    }
                    if (t instanceof SQLException se) {
                        throw new StorageException("Database transaction failed", se);
                    }
                    if (t instanceof RuntimeException re) {
                        throw re;
                    }
                    throw new StorageException("Database transaction failed", t);
                } finally {
                    try {
                        conn.setAutoCommit(true);
                    } catch (SQLException ignored) {}
                }
            } catch (SQLException e) {
                throw new StorageException("Failed to open database transaction", e);
            }
        }
    }

    public void executeInTransaction(SqlConsumer consumer) {
        inTransaction(conn -> {
            consumer.accept(conn);
            return null;
        });
    }

    private void initializeSchema() {
        inTransaction(conn -> {
            try (Statement st = conn.createStatement()) {
                st.execute("""
                        CREATE TABLE IF NOT EXISTS schema_migrations (
                            version INTEGER PRIMARY KEY,
                            description TEXT NOT NULL,
                            applied_at INTEGER NOT NULL
                        )
                        """);
            }

            List<Migration> migrations = List.of(
                    new Migration(1, "Initial FilzaLock schema", DatabaseManager::migrationV1),
                    new Migration(2, "Add double-click launcher columns", DatabaseManager::migrationV2),
                    new Migration(3, "Add persistent scoped rate_limits table", DatabaseManager::migrationV3),
                    new Migration(4, "Add discreet presentation metadata columns", DatabaseManager::migrationV4)
            );

            for (Migration m : migrations) {
                if (!isMigrationApplied(conn, m.version())) {
                    // Create a safety backup of an existing non-empty DB before applying migrations
                    backupDatabaseBeforeMigration(m.version());
                    log.info("Applying database migration v{}: {}", m.version(), m.description());
                    m.action().accept(conn);
                    try (PreparedStatement ps = conn.prepareStatement(
                            "INSERT INTO schema_migrations (version, description, applied_at) VALUES (?, ?, ?)")) {
                        ps.setInt(1, m.version());
                        ps.setString(2, m.description());
                        ps.setLong(3, Instant.now().toEpochMilli());
                        ps.executeUpdate();
                    }
                }
            }
            return null;
        });
    }

    private void backupDatabaseBeforeMigration(int targetVersion) {
        try {
            var dbFile = paths.getDatabasePath();
            if (!Files.exists(dbFile) || Files.size(dbFile) == 0) {
                return;
            }
            var backupDir = paths.getBackupsDir();
            Files.createDirectories(backupDir);
            var backupFile = backupDir.resolve("filzalock.db.pre-v" + targetVersion + ".bak");
            if (Files.exists(backupFile)) {
                return;
            }
            // Flush WAL pages to main database file before copying backup
            try (Connection c = DriverManager.getConnection(jdbcUrl);
                 Statement st = c.createStatement()) {
                st.execute("PRAGMA wal_checkpoint(PASSIVE)");
            } catch (SQLException walEx) {
                log.debug("WAL checkpoint skipped before migration backup: {}", walEx.getMessage());
            }
            var tmpBackup = backupDir.resolve("filzalock.db.pre-v" + targetVersion + ".tmp");
            try {
                Files.copy(dbFile, tmpBackup, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                if (!verifySqliteFile(tmpBackup)) {
                    log.warn("Pre-migration backup failed PRAGMA integrity_check before v{}", targetVersion);
                    Files.deleteIfExists(tmpBackup);
                    return;
                }
                Files.move(tmpBackup, backupFile, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                log.info("Created and verified pre-migration database backup at {}", backupFile);
            } finally {
                Files.deleteIfExists(tmpBackup);
            }
        } catch (IOException e) {
            log.warn("Could not create pre-migration DB backup before v{}: {}", targetVersion, e.getMessage());
        }
    }

    /**
     * Runs SQLite PRAGMA integrity_check on the active database.
     */
    public boolean verifyIntegrity() {
        return verifySqliteFile(paths.getDatabasePath());
    }

    public static boolean verifySqliteFile(java.nio.file.Path dbFile) {
        if (dbFile == null || !Files.exists(dbFile)) {
            return false;
        }
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + dbFile.toAbsolutePath());
             Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("PRAGMA quick_check")) {
            return rs.next() && "ok".equalsIgnoreCase(rs.getString(1));
        } catch (SQLException e) {
            log.warn("SQLite integrity check failed for {}: {}", dbFile, e.getMessage());
            return false;
        }
    }

    private boolean isMigrationApplied(Connection conn, int version) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("SELECT 1 FROM schema_migrations WHERE version = ?")) {
            ps.setInt(1, version);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    private static void migrationV1(Connection conn) throws SQLException {
        try (Statement st = conn.createStatement()) {
            st.execute("""
                    CREATE TABLE IF NOT EXISTS master_auth (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        password_verifier TEXT NOT NULL,
                        recovery_key_verifier TEXT NOT NULL,
                        failed_attempts INTEGER NOT NULL DEFAULT 0,
                        locked_until INTEGER,
                        created_at INTEGER NOT NULL,
                        updated_at INTEGER NOT NULL
                    )
                    """);

            st.execute("""
                    CREATE TABLE IF NOT EXISTS protected_items (
                        id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        path TEXT NOT NULL UNIQUE,
                        item_type TEXT NOT NULL,
                        protection_mode TEXT NOT NULL,
                        status TEXT NOT NULL,
                        size_bytes INTEGER NOT NULL DEFAULT 0,
                        password_verifier TEXT NOT NULL,
                        recovery_key_verifier TEXT,
                        has_recovery_key INTEGER NOT NULL DEFAULT 0,
                        original_sddl TEXT,
                        owner_sid TEXT,
                        inheritance_protected INTEGER NOT NULL DEFAULT 0,
                        user_sid TEXT,
                        filesystem TEXT,
                        last_error TEXT,
                        created_at INTEGER NOT NULL,
                        last_modified_at INTEGER NOT NULL,
                        last_status_changed_at INTEGER NOT NULL
                    )
                    """);

            st.execute("CREATE INDEX IF NOT EXISTS idx_items_path ON protected_items(path)");
            st.execute("CREATE INDEX IF NOT EXISTS idx_items_status ON protected_items(status)");

            st.execute("""
                    CREATE TABLE IF NOT EXISTS encrypted_vaults (
                        id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        vault_path TEXT NOT NULL UNIQUE,
                        file_count INTEGER NOT NULL DEFAULT 0,
                        total_original_bytes INTEGER NOT NULL DEFAULT 0,
                        total_encrypted_bytes INTEGER NOT NULL DEFAULT 0,
                        kdf_algorithm TEXT NOT NULL,
                        kdf_iterations INTEGER NOT NULL,
                        last_backup_at INTEGER,
                        last_backup_path TEXT,
                        created_at INTEGER NOT NULL,
                        updated_at INTEGER NOT NULL
                    )
                    """);

            st.execute("""
                    CREATE TABLE IF NOT EXISTS activity_logs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        event_type TEXT NOT NULL,
                        target_name TEXT,
                        target_path TEXT,
                        outcome TEXT NOT NULL,
                        details TEXT,
                        timestamp INTEGER NOT NULL
                    )
                    """);

            st.execute("CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON activity_logs(timestamp DESC)");
            st.execute("CREATE INDEX IF NOT EXISTS idx_logs_event_type ON activity_logs(event_type)");

            st.execute("""
                    CREATE TABLE IF NOT EXISTS settings (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    )
                    """);
        }
    }

    private static void migrationV2(Connection conn) throws SQLException {
        try (Statement st = conn.createStatement()) {
            st.execute("ALTER TABLE protected_items ADD COLUMN original_path TEXT");
            st.execute("ALTER TABLE protected_items ADD COLUMN launcher_path TEXT");
            st.execute("CREATE INDEX IF NOT EXISTS idx_items_original_path ON protected_items(original_path)");
        }
    }

    private static void migrationV3(Connection conn) throws SQLException {
        try (Statement st = conn.createStatement()) {
            st.execute("""
                    CREATE TABLE IF NOT EXISTS rate_limits (
                        scope TEXT PRIMARY KEY,
                        failed_attempts INTEGER NOT NULL DEFAULT 0,
                        locked_until INTEGER,
                        updated_at INTEGER NOT NULL
                    )
                    """);
        }
    }

    private static void migrationV4(Connection conn) throws SQLException {
        try (Statement st = conn.createStatement()) {
            st.execute("ALTER TABLE protected_items ADD COLUMN display_alias TEXT");
            st.execute("ALTER TABLE protected_items ADD COLUMN discreet_icon_path TEXT");
            st.execute("ALTER TABLE protected_items ADD COLUMN discreet_hidden_attr INTEGER NOT NULL DEFAULT 0");
        }
    }

    public AppPaths getPaths() {
        return paths;
    }

    @Override
    public void close() {
        // Connections are opened per-operation with WAL mode for safe cross-thread & CLI access.
    }

    private record Migration(int version, String description, SqlConsumer action) {}
}
