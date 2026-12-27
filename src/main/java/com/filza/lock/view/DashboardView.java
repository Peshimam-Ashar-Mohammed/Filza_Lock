package com.filza.lock.view;

import com.filza.lock.app.AppContext;
import com.filza.lock.model.ActivityLogEntry;
import com.filza.lock.model.EncryptedVault;
import com.filza.lock.model.LockStatus;
import com.filza.lock.model.ProtectedItem;
import com.filza.lock.util.FormatUtils;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

/**
 * Dashboard populated exclusively from live SQLite records (zero hardcoded demo metrics).
 */
public final class DashboardView extends ScrollPane {
    private final AppContext ctx;
    private final Runnable onOpenLockDialog;
    private final Runnable onNavigateMyLocks;
    private final Runnable onNavigateVaults;
    private final Runnable onOpenCreateVault;
    private final VBox content = new VBox(22);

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
        content.setPadding(new Insets(26, 30, 30, 30));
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
        Label subtitle = new Label("Overview of your protected files, encrypted vaults, and recent security activity.");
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
            javafx.scene.layout.ColumnConstraints cc = new javafx.scene.layout.ColumnConstraints();
            cc.setPercentWidth(25);
            cc.setHgrow(Priority.ALWAYS);
            stats.getColumnConstraints().add(cc);
        }
        stats.add(statCard(Icons.FOLDER, Icons.PURPLE, String.valueOf(items.size()), "Total Protected"), 0, 0);
        stats.add(statCard(Icons.LOCK, Icons.DANGER, String.valueOf(lockedCount), "Locked Items"), 1, 0);
        stats.add(statCard(Icons.UNLOCK, Icons.SUCCESS, String.valueOf(unlockedCount), "Unlocked Items"), 2, 0);
        stats.add(statCard(Icons.VAULT, Icons.LAVENDER, String.valueOf(vaults.size()), "Encrypted Vaults"), 3, 0);

        // Security status banner
        HBox secBanner;
        if (errorCount > 0) {
            secBanner = Controls.infoBanner(
                    errorCount + " item(s) need attention (missing path or ACL status error). Open My Locks to inspect.",
                    "banner-warning", Icons.ALERT, Icons.WARNING
            );
        } else if (failures24h >= 3) {
            secBanner = Controls.infoBanner(
                    failures24h + " failed authentication attempts recorded in the last 24 hours. Review Activity Logs.",
                    "banner-warning", Icons.ALERT, Icons.WARNING
            );
        } else {
            String autoLockText = ctx.getSettingsService().getSettings().autoLockMinutes() > 0
                    ? "Auto-lock active (" + ctx.getSettingsService().getSettings().autoLockMinutes() + " min)."
                    : "Auto-lock disabled.";
            secBanner = Controls.infoBanner(
                    "Security status nominal. Explorer integration: "
                            + (ctx.getExplorerService().isContextMenuRegistered() ? "Enabled" : "Disabled")
                            + " · " + autoLockText,
                    "banner-success", Icons.SHIELD, Icons.SUCCESS
            );
        }

        // Quick Actions
        Label qaTitle = new Label("Quick Actions");
        qaTitle.getStyleClass().add("section-title");

        GridPane qaGrid = new GridPane();
        qaGrid.setHgap(14);
        qaGrid.setVgap(14);
        for (int i = 0; i < 4; i++) {
            javafx.scene.layout.ColumnConstraints cc = new javafx.scene.layout.ColumnConstraints();
            cc.setPercentWidth(25);
            cc.setHgrow(Priority.ALWAYS);
            qaGrid.getColumnConstraints().add(cc);
        }
        qaGrid.add(quickActionCard(Icons.PLUS, "Lock File / Folder", "Protect with Standard Lock", onOpenLockDialog), 0, 0);
        qaGrid.add(quickActionCard(Icons.UNLOCK, "Unlock Item", "Open My Locks to unlock", onNavigateMyLocks), 1, 0);
        qaGrid.add(quickActionCard(Icons.VAULT, "Create Encrypted Vault", "AES-256-GCM container", onOpenCreateVault), 2, 0);
        qaGrid.add(quickActionCard(Icons.FOLDER, "View My Locks", "Search & manage items", onNavigateMyLocks), 3, 0);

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

        content.getChildren().addAll(header, stats, secBanner, qaTitle, qaGrid, activityCard);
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
