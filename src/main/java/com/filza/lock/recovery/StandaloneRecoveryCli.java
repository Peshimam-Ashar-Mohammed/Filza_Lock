package com.filza.lock.recovery;

import com.filza.lock.model.AclSnapshot;
import com.filza.lock.model.ItemType;
import com.filza.lock.model.LockStatus;
import com.filza.lock.model.ProtectedItem;
import com.filza.lock.storage.DatabaseManager;
import com.filza.lock.storage.ProtectedItemRepository;
import com.filza.lock.util.AppPaths;
import com.filza.lock.util.FormatUtils;
import com.filza.lock.windows.FileProtectionProvider;
import com.filza.lock.windows.WindowsAclService;
import com.filza.lock.windows.WindowsShortcutService;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Independent, zero-JavaFX command-line restoration utility for FilzaLock.
 *
 * Works even when the main JavaFX application cannot start or has been removed.
 * Reads saved SQLite restoration metadata, restores original NTFS ACL snapshots,
 * restores Double-Click PIN Launcher backing paths (.flzdata -> original name),
 * verifies accessibility, NEVER deletes user data, and produces a clear report.
 *
 * Usage:
 *   java -cp <classpath> com.filza.lock.recovery.StandaloneRecoveryCli [options]
 * Options:
 *   --db <path>          Path to filzalock.db (defaults to %LOCALAPPDATA%\FilzaLock\filzalock.db)
 *   --list               List all managed items and their current status (default)
 *   --dry-run            Simulate restoration without modifying any ACLs or files
 *   --restore-all        Restore original ACLs and paths for all managed items
 *   --restore-id <id>    Restore a single item by its ID
 *   --report <path>      Write a non-sensitive recovery report file
 */
public final class StandaloneRecoveryCli {

    public record ItemRecoveryOutcome(
            String id,
            String name,
            String displayPath,
            boolean restored,
            boolean verified,
            String message
    ) {}

    public record RecoveryRunResult(
            boolean dryRun,
            int totalExamined,
            int succeeded,
            int failed,
            List<ItemRecoveryOutcome> outcomes,
            String reportText
    ) {
        public boolean allOk() { return failed == 0; }
    }

    private StandaloneRecoveryCli() {}

    public static void main(String[] args) {
        Path dbPath = AppPaths.defaultWindowsPaths().getDatabasePath();
        boolean dryRun = false;
        boolean restoreAll = false;
        String restoreId = null;
        Path reportPath = null;

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--db" -> { if (i + 1 < args.length) dbPath = Paths.get(args[++i]); }
                case "--dry-run" -> dryRun = true;
                case "--restore-all" -> restoreAll = true;
                case "--restore-id" -> { if (i + 1 < args.length) restoreId = args[++i]; }
                case "--report" -> { if (i + 1 < args.length) reportPath = Paths.get(args[++i]); }
                case "--list" -> { /* default */ }
                case "--help", "-h" -> {
                    printUsage();
                    return;
                }
                default -> System.err.println("Unknown option: " + args[i]);
            }
        }

        if (!Files.exists(dbPath)) {
            System.err.println("ERROR: Database not found at " + dbPath);
            System.exit(2);
        }

        try {
            AppPaths paths = new AppPaths(dbPath.toAbsolutePath().normalize().getParent());
            FileProtectionProvider provider = new WindowsAclService();
            RecoveryRunResult result = run(paths, provider, dryRun || (!restoreAll && restoreId == null), restoreId);
            System.out.println(result.reportText());
            if (reportPath != null) {
                Files.writeString(reportPath, result.reportText(), StandardCharsets.UTF_8);
                System.out.println("Recovery report written to: " + reportPath.toAbsolutePath());
            }
            System.exit(result.allOk() ? 0 : 1);
        } catch (Exception e) {
            System.err.println("FATAL: Recovery utility failed: " + e.getMessage());
            System.exit(3);
        }
    }

    public static RecoveryRunResult run(
            AppPaths paths,
            FileProtectionProvider provider,
            boolean dryRun,
            String singleItemId
    ) {
        List<ItemRecoveryOutcome> outcomes = new ArrayList<>();
        int ok = 0;
        int fail = 0;

        try (DatabaseManager db = new DatabaseManager(paths)) {
            ProtectedItemRepository repo = new ProtectedItemRepository(db);
            List<ProtectedItem> items = repo.findAll();

            for (ProtectedItem item : items) {
                if (singleItemId != null && !singleItemId.equals(item.id())) {
                    continue;
                }
                ItemRecoveryOutcome outcome = restoreSingleItem(repo, provider, item, dryRun);
                outcomes.add(outcome);
                if (outcome.restored() && outcome.verified()) ok++;
                else fail++;
            }
        }

        StringBuilder report = new StringBuilder();
        report.append("================================================================\n");
        report.append("  FILZALOCK STANDALONE RECOVERY REPORT\n");
        report.append("  Generated: ").append(FormatUtils.formatTimestamp(Instant.now())).append("\n");
        report.append("  Mode: ").append(dryRun ? "DRY-RUN (no changes made)" : "RESTORE").append("\n");
        report.append("  Database: ").append(paths.getDatabasePath()).append("\n");
        report.append("================================================================\n\n");
        report.append("Items examined: ").append(outcomes.size())
                .append(" | OK: ").append(ok)
                .append(" | Needs Attention: ").append(fail).append("\n\n");

        for (ItemRecoveryOutcome o : outcomes) {
            report.append("[").append(o.restored() && o.verified() ? "OK" : "ATTENTION").append("] ")
                    .append(o.name()).append(" (id=").append(o.id()).append(")\n");
            report.append("  Path   : ").append(o.displayPath()).append("\n");
            report.append("  Result : ").append(o.message()).append("\n\n");
        }
        report.append("NOTE: This report contains NO passwords, NO recovery keys, and NO encryption keys.\n");
        report.append("      FilzaLock Standalone Recovery NEVER deletes user files.\n");

        return new RecoveryRunResult(dryRun, outcomes.size(), ok, fail, outcomes, report.toString());
    }

    private static ItemRecoveryOutcome restoreSingleItem(
            ProtectedItemRepository repo,
            FileProtectionProvider provider,
            ProtectedItem item,
            boolean dryRun
    ) {
        Path backingPath = Paths.get(item.path()).toAbsolutePath().normalize();
        boolean isDir = item.itemType() == ItemType.FOLDER;

        if (!Files.exists(backingPath, LinkOption.NOFOLLOW_LINKS)) {
            if (item.hasDoubleClickLauncher() && Files.exists(Paths.get(item.originalPath()), LinkOption.NOFOLLOW_LINKS)) {
                return new ItemRecoveryOutcome(item.id(), item.name(), item.displayPath(), true, true,
                        "Original path already exists; no restoration needed.");
            }
            return new ItemRecoveryOutcome(item.id(), item.name(), item.displayPath(), false, false,
                    "Backing path is missing or drive disconnected: " + backingPath);
        }

        if (dryRun) {
            String note = "Would restore ACL snapshot"
                    + (item.hasDoubleClickLauncher() ? ", clear Hidden/System, delete .lnk, and rename back to " + item.originalPath() : "")
                    + " (current status=" + item.status().getDisplayName() + ").";
            return new ItemRecoveryOutcome(item.id(), item.name(), item.displayPath(), true, true, note);
        }

        if (item.originalSddl() == null || item.originalSddl().isBlank()) {
            return new ItemRecoveryOutcome(item.id(), item.name(), item.displayPath(), false, false,
                    "Saved SDDL snapshot is missing or empty.");
        }

        try {
            AclSnapshot snap = new AclSnapshot(
                    item.originalSddl(),
                    item.ownerSid(),
                    item.inheritanceProtected(),
                    item.userSid(),
                    item.filesystem(),
                    item.createdAt()
            );
            provider.restoreSnapshot(backingPath, snap);
            boolean accessible = provider.verifyAccessible(backingPath, isDir);
            if (!accessible) {
                return new ItemRecoveryOutcome(item.id(), item.name(), item.displayPath(), true, false,
                        "ACL restored, but accessibility check failed. Inspect permissions manually.");
            }

            if (item.hasDoubleClickLauncher()) {
                Path origPath = Paths.get(item.originalPath()).toAbsolutePath().normalize();
                Path launcherPath = Paths.get(item.launcherPath()).toAbsolutePath().normalize();
                WindowsShortcutService.setHiddenSystem(backingPath, false);
                if (!Files.exists(origPath, LinkOption.NOFOLLOW_LINKS)) {
                    Files.move(backingPath, origPath);
                } else {
                    return new ItemRecoveryOutcome(item.id(), item.name(), item.displayPath(), true, false,
                            "ACL restored on backing path, but cannot rename because original path already exists: " + origPath);
                }
                WindowsShortcutService.deleteLauncherQuietly(launcherPath);
                if (!provider.verifyAccessible(origPath, isDir)) {
                    return new ItemRecoveryOutcome(item.id(), item.name(), item.displayPath(), true, false,
                            "Restored original path, but verification failed.");
                }
                repo.update(item.withLauncher(origPath.toString(), null, null, Instant.now())
                        .withStatus(LockStatus.UNLOCKED, null, Instant.now()));
                return new ItemRecoveryOutcome(item.id(), item.name(), item.displayPath(), true, true,
                        "ACL restored, .lnk removed, original folder/file name restored, and accessibility verified.");
            } else {
                repo.update(item.withStatus(LockStatus.UNLOCKED, null, Instant.now()));
                return new ItemRecoveryOutcome(item.id(), item.name(), item.displayPath(), true, true,
                        "Original NTFS ACL restored and verified accessible.");
            }
        } catch (IOException | RuntimeException ex) {
            return new ItemRecoveryOutcome(item.id(), item.name(), item.displayPath(), false, false,
                    "Restoration failed: " + ex.getMessage());
        }
    }

    private static void printUsage() {
        System.out.println("""
                FilzaLock Standalone Recovery CLI (zero JavaFX dependency)
                Usage:
                  java -cp <classpath> com.filza.lock.recovery.StandaloneRecoveryCli [options]
                Options:
                  --db <path>          Path to filzalock.db
                  --list               List items (dry-run mode)
                  --dry-run            Preview restoration without modifying files or ACLs
                  --restore-all        Restore all managed Standard Lock items
                  --restore-id <id>    Restore a single item by ID
                  --report <path>      Save recovery report to file
                """);
    }
}
