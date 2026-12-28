package com.filza.lock.view;

import com.filza.lock.app.AppContext;
import com.filza.lock.model.ActivityLogEntry;
import com.filza.lock.model.AppSettings;
import com.filza.lock.model.EncryptedVault;
import com.filza.lock.model.ItemType;
import com.filza.lock.model.LockStatus;
import com.filza.lock.model.ProtectedItem;
import com.filza.lock.util.FormatUtils;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.layout.ColumnConstraints;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

/**
 * Dashboard populated exclusively from live SQLite records, with direct Android App Lock-style
 * View (PIN), Relock, and Permanent Unlock controls.
 */
public final class DashboardView extends ScrollPane {
    private final AppContext ctx;
    private final Runnable onOpenLockDialog;
    private final Runnable onNavigateMyLocks;
    private final Runnable onNavigateVaults;
    private final Runnable onOpenCreateVault;
    private final VBox content = new VBox(20);

    public DashboardView(
            AppContext ctx,
            Runnable onOpenLockDialog,
            Runnable onNavigateMyLocks,
            Runnable onNavigateVaults,
            Runnable onOpenCreateVault
    ) {
        this.ctx = ctx;
        this.onOpenLockDialog = onOpenLockDialog;
        this.onNavigateMyLocks = onNavigateMyLocks;
        this.onNavigateVaults = onNavigateVaults;
        this.onOpenCreateVault = onOpenCreateVault;

        setFitToWidth(true);
        content.setPadding(new Insets(24, 28, 28, 28));
        content.setStyle("-fx-background-color: #100D16;");
        setContent(content);
        refresh();
    }

    public void refresh() {
        content.getChildren().clear();

        List<ProtectedItem> items = ctx.getLockService().getAllItems();
        List<EncryptedVault> vaults = ctx.getVaultService().getAllVaults();
        List<ActivityLogEntry> recentLogs = ctx.getActivityLogService().getRecent(7);
        long failures24h = ctx.getActivityLogService().countRecentFailures(Instant.now().minus(24, ChronoUnit.HOURS));

        long lockedCount = items.stream().filter(i -> i.status() == LockStatus.LOCKED).count();
        long unlockedCount = items.stream().filter(i -> i.status() == LockStatus.UNLOCKED).count();
        long errorCount = items.stream().filter(i -> i.status() == LockStatus.ERROR || i.status() == LockStatus.MISSING).count();

        // Header
        HBox header = new HBox(12);
        header.setAlignment(Pos.CENTER_LEFT);
        VBox titleCol = new VBox(3);
        Label title = new Label("Dashboard");
        title.getStyleClass().add("page-title");
        Label subtitle = new Label("View protected items with your PIN, relock them, or manage vaults.");
        subtitle.getStyleClass().add("page-subtitle");
        titleCol.getChildren().addAll(title, subtitle);

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        Button refreshBtn = new Button("Refresh");
        refreshBtn.getStyleClass().add("btn-secondary");
        refreshBtn.setGraphic(Icons.fill(Icons.REFRESH, 14, Icons.LAVENDER));
        refreshBtn.setOnAction(e -> refresh());

        Button lockBtn = new Button("Lock File / Folder");
        lockBtn.getStyleClass().add("btn-primary");
        lockBtn.setGraphic(Icons.fill(Icons.PLUS, 14, "#100D16"));
        lockBtn.setOnAction(e -> onOpenLockDialog.run());

        header.getChildren().addAll(titleCol, spacer, refreshBtn, lockBtn);

        // Stat cards grid (4 live DB metrics)
        GridPane stats = new GridPane();
        stats.setHgap(14);
        stats.setVgap(14);
        for (int i = 0; i < 4; i++) {
            ColumnConstraints cc = new ColumnConstraints();
            cc.setPercentWidth(25);
            cc.setHgrow(Priority.ALWAYS);
            stats.getColumnConstraints().add(cc);
        }
        stats.add(statCard(Icons.FOLDER, Icons.PURPLE, String.valueOf(items.size()), "Total Protected"), 0, 0);
        stats.add(statCard(Icons.LOCK, Icons.DANGER, String.valueOf(lockedCount), "Locked Items"), 1, 0);
        stats.add(statCard(Icons.EYE, Icons.SUCCESS, String.valueOf(unlockedCount), "Viewing (Unlocked)"), 2, 0);
        stats.add(statCard(Icons.VAULT, Icons.LAVENDER, String.valueOf(vaults.size()), "Encrypted Vaults"), 3, 0);

        // Dedicated Protection Status card (never shows green if service unavailable or verification failed)
        var svcStatus = ctx.queryProtectionServiceStatus();
        boolean dbHealthy = ctx.isDatabaseHealthy();
        boolean startupEnabled = ctx.getExplorerService().isAvailable() && ctx.getExplorerService().isStartupEnabled();
        String lastBackupText = vaults.stream()
                .map(EncryptedVault::lastBackupAt)
                .filter(java.util.Objects::nonNull)
                .max(Instant::compareTo)
                .map(FormatUtils::formatTimestamp)
                .orElse("No backups yet");
        boolean allSnapshotsPresent = items.stream()
                .allMatch(i -> i.originalSddl() != null && !i.originalSddl().isBlank());
        String recoveryReadyText = !dbHealthy ? "Check DB Integrity"
                : (allSnapshotsPresent ? "Ready (Snapshots Saved)" : "Incomplete Snapshot");

        VBox statusCard = new VBox(10);
        statusCard.getStyleClass().add("surface-card");
        HBox stHeader = new HBox(10);
        stHeader.setAlignment(Pos.CENTER_LEFT);
        Label stTitle = new Label("Protection Status");
        stTitle.getStyleClass().add("section-title");
        Region stSp = new Region();
        HBox.setHgrow(stSp, Priority.ALWAYS);
        Label overallBadge = new Label(svcStatus.isFullyHealthy() && dbHealthy && errorCount == 0
                ? "● Service Active"
                : (dbHealthy ? "▲ Standalone Mode" : "● Attention Required"));
        overallBadge.getStyleClass().addAll("badge",
                svcStatus.isFullyHealthy() && dbHealthy && errorCount == 0 ? "badge-unlocked"
                        : (dbHealthy ? "badge-warning" : "badge-locked"));
        stHeader.getChildren().addAll(stTitle, stSp, overallBadge);

        GridPane statusGrid = new GridPane();
        statusGrid.setHgap(18);
        statusGrid.setVgap(8);
        for (int i = 0; i < 4; i++) {
            ColumnConstraints sc = new ColumnConstraints();
            sc.setPercentWidth(25);
            statusGrid.getColumnConstraints().add(sc);
        }
        statusGrid.add(statusCell("Protection Service", svcStatus.summaryLabel(),
                svcStatus.isFullyHealthy() ? Icons.SUCCESS : Icons.WARNING), 0, 0);
        statusGrid.add(statusCell("GUI Status", "Running · Tray Ready", Icons.SUCCESS), 1, 0);
        statusGrid.add(statusCell("Windows Startup", startupEnabled ? "Enabled (Minimized)" : "Disabled",
                startupEnabled ? Icons.SUCCESS : Icons.MUTED), 2, 0);
        statusGrid.add(statusCell("Protected / Locked", items.size() + " / " + lockedCount, Icons.LAVENDER), 3, 0);
        statusGrid.add(statusCell("Encrypted Vaults", vaults.size() + " configured", Icons.LAVENDER), 0, 1);
        statusGrid.add(statusCell("Last Vault Backup", lastBackupText,
                "No backups yet".equals(lastBackupText) ? Icons.WARNING : Icons.SUCCESS), 1, 1);
        statusGrid.add(statusCell("Recovery Readiness", recoveryReadyText,
                dbHealthy && allSnapshotsPresent ? Icons.SUCCESS : Icons.WARNING), 2, 1);
        statusGrid.add(statusCell("Explorer Menu",
                ctx.getExplorerService().isAvailable() && ctx.getExplorerService().isContextMenuRegistered()
                        ? "Cascading: " + ctx.getExplorerService().getRegisteredMenuLabel()
                        : "Not Registered",
                ctx.getExplorerService().isAvailable() && ctx.getExplorerService().isContextMenuRegistered()
                        ? Icons.SUCCESS : Icons.MUTED), 3, 1);
        statusCard.getChildren().addAll(stHeader, statusGrid);

        // Security / Explorer integration banner
        HBox secBanner;
        boolean menuRegistered = ctx.getExplorerService().isAvailable() && ctx.getExplorerService().isContextMenuRegistered();
        if (!dbHealthy) {
            secBanner = Controls.infoBanner(
                    "SQLite integrity check failed! Do not ignore this warning — run StandaloneRecoveryCli --dry-run and inspect backups.",
                    "banner-warning", Icons.ALERT, Icons.DANGER
            );
        } else if (errorCount > 0) {
            secBanner = Controls.infoBanner(
                    errorCount + " item(s) need attention (missing path or ACL status error). Open My Locks to inspect.",
                    "banner-warning", Icons.ALERT, Icons.WARNING
            );
        } else if (failures24h >= 3) {
            secBanner = Controls.infoBanner(
                    failures24h + " failed authentication attempts recorded in the last 24 hours. Review Activity Logs.",
                    "banner-warning", Icons.ALERT, Icons.WARNING
            );
        } else if (!svcStatus.isFullyHealthy()) {
            secBanner = Controls.infoBanner(
                    "Background protection service is unavailable (" + svcStatus.diagnostic() + "). "
                            + "Existing NTFS locks remain in place when the GUI closes, but persistent service monitoring is inactive.",
                    "banner-warning", Icons.ALERT, Icons.WARNING
            );
        } else if (ctx.getExplorerService().isAvailable() && !menuRegistered) {
            secBanner = Controls.infoBanner(
                    "Enable clean cascading Windows Explorer menu ('"
                            + ctx.getSettingsService().getSettings().explorerMenuLabel() + "').",
                    "banner-info", Icons.INFO, Icons.LAVENDER
            );
            Button enableBtn = new Button("Enable Menu");
            enableBtn.getStyleClass().add("btn-primary");
            enableBtn.setMinWidth(Region.USE_PREF_SIZE);
            enableBtn.setPadding(new Insets(5, 14, 5, 14));
            enableBtn.setOnAction(e -> {
                try {
                    AppSettings s = ctx.getSettingsService().getSettings();
                    ctx.getSettingsService().update(s.withExplorerIntegration(true, s.explorerMenuLabel()));
                    refresh();
                } catch (Exception ex) {
                    Controls.showError(getScene().getWindow(), "Integration Failed", ex.getMessage());
                }
            });
            secBanner.getChildren().add(enableBtn);
        } else {
            String autoLockText = ctx.getSettingsService().getSettings().autoLockMinutes() > 0
                    ? "Auto-lock active (" + ctx.getSettingsService().getSettings().autoLockMinutes() + " min)."
                    : "Auto-lock disabled.";
            secBanner = Controls.infoBanner(
                    "Protection service healthy & verified. Explorer menu: "
                            + (menuRegistered ? ctx.getExplorerService().getRegisteredMenuLabel() : "Unavailable")
                            + " · " + autoLockText,
                    "banner-success", Icons.SHIELD, Icons.SUCCESS
            );
        }

        // Protected Items panel directly on Dashboard (View with PIN / Relock / Permanent Unlock)
        VBox protectedCard = new VBox(10);
        protectedCard.getStyleClass().add("surface-card");
        HBox pcHeader = new HBox(10);
        pcHeader.setAlignment(Pos.CENTER_LEFT);
        Label pcTitle = new Label("Protected Items — Quick View");
        pcTitle.getStyleClass().add("section-title");
        Region pcSp = new Region();
        HBox.setHgrow(pcSp, Priority.ALWAYS);
        if (unlockedCount > 0) {
            Button relockAllBtn = new Button("Relock All Viewing (" + unlockedCount + ")");
            relockAllBtn.getStyleClass().add("btn-secondary");
            relockAllBtn.setGraphic(Icons.fill(Icons.LOCK, 13, Icons.LAVENDER));
            relockAllBtn.setOnAction(e -> ctx.getBackgroundExecutor().submit(() -> {
                ctx.getLockService().relockAllUnlocked();
                Platform.runLater(this::refresh);
            }));
            pcHeader.getChildren().add(relockAllBtn);
        }
        Button manageAllBtn = new Button("View All →");
        manageAllBtn.getStyleClass().add("accent-link");
        manageAllBtn.setOnAction(e -> onNavigateMyLocks.run());
        pcHeader.getChildren().addAll(pcTitle, pcSp, manageAllBtn);
        protectedCard.getChildren().add(pcHeader);

        if (items.isEmpty()) {
            Label empty = new Label("No protected items yet. Click 'Lock File / Folder' to protect a file with a 6+ char PIN or password.");
            empty.getStyleClass().add("muted-text");
            protectedCard.getChildren().add(empty);
        } else {
            int limit = Math.min(items.size(), 6);
            for (int i = 0; i < limit; i++) {
                ProtectedItem item = items.get(i);
                HBox row = new HBox(10);
                row.setAlignment(Pos.CENTER_LEFT);
                row.setPadding(new Insets(9, 12, 9, 12));
                row.setStyle("-fx-background-color: #171220; -fx-background-radius: 6; -fx-border-color: #2B1F38; -fx-border-radius: 6;");

                boolean isDir = item.itemType() == ItemType.FOLDER;
                AppSettings appSettings = ctx.getSettingsService().getSettings();
                String itemLabel = item.effectiveDisplayName(
                        appSettings.discreetPresentationEnabled(),
                        appSettings.showOriginalNamesWhenUnlocked());
                String subPath = (appSettings.discreetPresentationEnabled() && !appSettings.showOriginalNamesWhenUnlocked() && item.hasDisplayAlias())
                        ? "Protected location hidden (toggle in Settings to reveal)"
                        : FormatUtils.truncateMiddle(item.displayPath(), 40);
                VBox meta = new VBox(2);
                meta.setMinWidth(140);
                Label nm = new Label(itemLabel);
                nm.setStyle("-fx-text-fill: #F2EDF8; -fx-font-weight: bold; -fx-font-size: 13px;");
                nm.setTextOverrun(javafx.scene.control.OverrunStyle.CENTER_ELLIPSIS);
                Label pth = new Label(subPath);
                pth.getStyleClass().add("mono");
                pth.setStyle("-fx-text-fill: #8E8398; -fx-font-size: 11px;");
                meta.getChildren().addAll(nm, pth);
                HBox.setHgrow(meta, Priority.ALWAYS);

                Label badge = Controls.statusBadge(item.status());
                badge.setMinWidth(Region.USE_PREF_SIZE);
                if (item.status() == LockStatus.UNLOCKED) badge.setText("● Viewing");

                HBox btnGroup = new HBox(6);
                btnGroup.setAlignment(Pos.CENTER_RIGHT);
                btnGroup.setMinWidth(Region.USE_PREF_SIZE);

                if (!item.hasDoubleClickLauncher() && ctx.getExplorerService().isAvailable()) {
                    Button setupPinBtn = new Button("Enable PIN Shortcut");
                    setupPinBtn.getStyleClass().add("btn-secondary");
                    setupPinBtn.setMinWidth(Region.USE_PREF_SIZE);
                    setupPinBtn.setPadding(new Insets(5, 10, 5, 10));
                    setupPinBtn.setStyle("-fx-border-color: #A970E8; -fx-text-fill: #C9A8F5;");
                    setupPinBtn.setOnAction(e -> MyLocksView.showEnableLauncherDialog(ctx, getScene().getWindow(), item, this::refresh));
                    btnGroup.getChildren().add(setupPinBtn);
                }

                Button viewBtn = new Button("View");
                viewBtn.getStyleClass().add("btn-primary");
                viewBtn.setMinWidth(Region.USE_PREF_SIZE);
                viewBtn.setPadding(new Insets(5, 11, 5, 11));
                viewBtn.setOnAction(e -> MyLocksView.showViewDialog(ctx, getScene().getWindow(), item, this::refresh));
                btnGroup.getChildren().add(viewBtn);

                if (item.status() == LockStatus.UNLOCKED) {
                    Button relockBtn = new Button("Relock");
                    relockBtn.getStyleClass().add("btn-secondary");
                    relockBtn.setMinWidth(Region.USE_PREF_SIZE);
                    relockBtn.setPadding(new Insets(5, 10, 5, 10));
                    relockBtn.setOnAction(e -> ctx.getBackgroundExecutor().submit(() -> {
                        var res = ctx.getLockService().relockItem(item.id());
                        Platform.runLater(() -> {
                            refresh();
                            if (!res.success() && getScene() != null) {
                                Controls.showError(getScene().getWindow(), "Relock Failed",
                                        res.message() + "\nClose the viewer app first if it holds the file open.");
                            }
                        });
                    }));
                    btnGroup.getChildren().add(relockBtn);
                }

                Button permBtn = new Button("Remove");
                permBtn.getStyleClass().add("btn-icon");
                permBtn.setMinWidth(Region.USE_PREF_SIZE);
                permBtn.setTooltip(new javafx.scene.control.Tooltip("Permanent Unlock (Remove Protection)"));
                permBtn.setStyle("-fx-text-fill: #F4A6B4; -fx-font-size: 11.5px;");
                permBtn.setOnAction(e -> MyLocksView.showPermanentUnlockDialog(ctx, getScene().getWindow(), item, this::refresh));
                btnGroup.getChildren().add(permBtn);

                row.getChildren().addAll(
                        Icons.fill(isDir ? Icons.FOLDER : Icons.FILE, 18, isDir ? Icons.WARNING : Icons.LAVENDER),
                        meta, badge, btnGroup
                );

                protectedCard.getChildren().add(row);
            }
        }

        // Quick Actions
        Label qaTitle = new Label("Quick Actions");
        qaTitle.getStyleClass().add("section-title");

        GridPane qaGrid = new GridPane();
        qaGrid.setHgap(14);
        qaGrid.setVgap(14);
        for (int i = 0; i < 4; i++) {
            ColumnConstraints cc = new ColumnConstraints();
            cc.setPercentWidth(25);
            cc.setHgrow(Priority.ALWAYS);
            qaGrid.getColumnConstraints().add(cc);
        }
        qaGrid.add(quickActionCard(Icons.PLUS, "Lock File / Folder", "Protect with 6+ char PIN", onOpenLockDialog), 0, 0);
        qaGrid.add(quickActionCard(Icons.EYE, "My Locks", "View, relock & unlock", onNavigateMyLocks), 1, 0);
        qaGrid.add(quickActionCard(Icons.VAULT, "Create Encrypted Vault", "AES-256-GCM container", onOpenCreateVault), 2, 0);
        qaGrid.add(quickActionCard(Icons.SHIELD, "Encrypted Vaults", "Manage encrypted data", onNavigateVaults), 3, 0);

        // Recent Activity card
        VBox activityCard = new VBox(12);
        activityCard.getStyleClass().add("surface-card");
        HBox actHeader = new HBox(8);
        actHeader.setAlignment(Pos.CENTER_LEFT);
        Label actTitle = new Label("Recent Activity");
        actTitle.getStyleClass().add("section-title");
        Region actSp = new Region();
        HBox.setHgrow(actSp, Priority.ALWAYS);
        Label actMeta = new Label(recentLogs.size() + " recent event(s)");
        actMeta.getStyleClass().add("muted-text");
        actHeader.getChildren().addAll(actTitle, actSp, actMeta);
        activityCard.getChildren().add(actHeader);

        if (recentLogs.isEmpty()) {
            Label empty = new Label("No activity recorded yet. Protect a file or create an encrypted vault to get started.");
            empty.getStyleClass().add("muted-text");
            activityCard.getChildren().add(empty);
        } else {
            for (ActivityLogEntry entry : recentLogs) {
                HBox row = new HBox(12);
                row.setAlignment(Pos.CENTER_LEFT);
                row.setPadding(new Insets(7, 10, 7, 10));
                row.setStyle("-fx-background-color: #171220; -fx-background-radius: 5; -fx-border-color: #2B1F38; -fx-border-radius: 5;");

                Label time = new Label(FormatUtils.formatTimestamp(entry.timestamp()));
                time.getStyleClass().add("mono");
                time.setStyle("-fx-text-fill: #7F7487; -fx-font-size: 11px;");
                time.setMinWidth(135);

                Label ev = new Label(entry.eventType().getDisplayName());
                ev.setStyle("-fx-text-fill: #F2EDF8; -fx-font-weight: bold; -fx-font-size: 12.5px;");
                ev.setMinWidth(180);

                Label target = new Label(entry.targetName() != null && !entry.targetName().isBlank() ? entry.targetName() : "—");
                target.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 12.5px;");
                HBox.setHgrow(target, Priority.ALWAYS);

                Label outcome = new Label(entry.outcome());
                outcome.getStyleClass().add("badge");
                if ("SUCCESS".equalsIgnoreCase(entry.outcome())) outcome.getStyleClass().add("badge-unlocked");
                else if ("DENIED".equalsIgnoreCase(entry.outcome()) || "ERROR".equalsIgnoreCase(entry.outcome()))
                    outcome.getStyleClass().add("badge-locked");
                else outcome.getStyleClass().add("badge-warning");

                row.getChildren().addAll(time, ev, target, outcome);
                activityCard.getChildren().add(row);
            }
        }

        content.getChildren().addAll(header, stats, statusCard, secBanner, protectedCard, qaTitle, qaGrid, activityCard);
    }

    private VBox statusCell(String label, String value, String colorHex) {
        VBox box = new VBox(2);
        Label l = new Label(label);
        l.setStyle("-fx-font-size: 10.5px; -fx-text-fill: #8E8398;");
        Label v = new Label(value);
        v.setWrapText(true);
        v.setStyle("-fx-font-size: 12px; -fx-font-weight: bold; -fx-text-fill: " + colorHex + ";");
        box.getChildren().addAll(l, v);
        return box;
    }

    private VBox statCard(String icon, String color, String value, String label) {
        VBox card = new VBox(8);
        card.getStyleClass().add("surface-card");
        HBox top = new HBox(10);
        top.setAlignment(Pos.CENTER_LEFT);
        Label val = new Label(value);
        val.getStyleClass().add("stat-value");
        top.getChildren().addAll(Icons.fill(icon, 22, color), val);
        Label lbl = new Label(label);
        lbl.getStyleClass().add("stat-label");
        card.getChildren().addAll(top, lbl);
        return card;
    }

    private VBox quickActionCard(String icon, String title, String subtitle, Runnable action) {
        VBox card = new VBox(6);
        card.getStyleClass().add("surface-card-clickable");
        card.setOnMouseClicked(e -> action.run());
        HBox row = new HBox(10);
        row.setAlignment(Pos.CENTER_LEFT);
        VBox text = new VBox(2);
        Label t = new Label(title);
        t.setStyle("-fx-font-weight: bold; -fx-font-size: 13px; -fx-text-fill: #F2EDF8;");
        Label s = new Label(subtitle);
        s.setStyle("-fx-font-size: 11.5px; -fx-text-fill: #A69BAD;");
        text.getChildren().addAll(t, s);
        row.getChildren().addAll(Icons.fill(icon, 20, Icons.PURPLE), text);
        card.getChildren().add(row);
        return card;
    }
}
