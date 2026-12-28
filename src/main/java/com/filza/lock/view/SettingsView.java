package com.filza.lock.view;

import com.filza.lock.app.AppContext;
import com.filza.lock.model.AppSettings;
import com.filza.lock.model.UninstallCheckItem;
import com.filza.lock.service.AuthService;
import com.filza.lock.service.UninstallPrepService;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.Separator;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.DirectoryChooser;
import javafx.stage.FileChooser;

import java.io.File;
import java.util.List;

/**
 * Tabbed Settings screen (General, Security, Encryption, Integration, Uninstall & Safety).
 * Every control is backed by live persistence and real Windows services.
 */
public final class SettingsView extends BorderPane {
    private final AppContext ctx;
    private final Runnable onSessionRefresh;
    private final VBox body = new VBox(16);
    private final HBox tabBar = new HBox(4);
    private String activeTab = "General";

    public SettingsView(AppContext ctx, Runnable onSessionRefresh) {
        this.ctx = ctx;
        this.onSessionRefresh = onSessionRefresh;
        setPadding(new Insets(26, 30, 26, 30));
        setStyle("-fx-background-color: #100D16;");

        VBox top = new VBox(14);
        Label title = new Label("Settings");
        title.getStyleClass().add("page-title");
        Label sub = new Label("Configure behavior, authentication policy, encryption parameters, Windows integration, and safe uninstall.");
        sub.getStyleClass().add("page-subtitle");

        tabBar.setStyle("-fx-border-color: transparent transparent #382847 transparent; -fx-border-width: 0 0 1 0;");
        top.getChildren().addAll(title, sub, tabBar);
        BorderPane.setMargin(top, new Insets(0, 0, 18, 0));
        setTop(top);

        ScrollPane scroll = new ScrollPane(body);
        scroll.setFitToWidth(true);
        body.setStyle("-fx-background-color: #100D16;");
        body.setMaxWidth(760);
        setCenter(scroll);

        renderTabs();
        renderActiveTab();
    }

    public void refresh() {
        renderActiveTab();
    }

    private void renderTabs() {
        tabBar.getChildren().clear();
        for (String name : List.of("General", "Security", "Encryption", "Integration", "Uninstall & Safety")) {
            Button b = new Button(name);
            b.getStyleClass().add("tab-btn");
            if (name.equals(activeTab)) b.getStyleClass().add("tab-btn-active");
            b.setOnAction(e -> {
                activeTab = name;
                renderTabs();
                renderActiveTab();
            });
            tabBar.getChildren().add(b);
        }
    }

    private void renderActiveTab() {
        body.getChildren().clear();
        switch (activeTab) {
            case "General" -> buildGeneralTab();
            case "Security" -> buildSecurityTab();
            case "Encryption" -> buildEncryptionTab();
            case "Integration" -> buildIntegrationTab();
            case "Uninstall & Safety" -> buildUninstallTab();
        }
    }

    private void buildGeneralTab() {
        AppSettings s = ctx.getSettingsService().getSettings();
        VBox card = new VBox(16);
        card.getStyleClass().add("surface-card");

        ComboBox<String> autoLockBox = new ComboBox<>();
        autoLockBox.getItems().addAll("Disabled", "1 Minute", "5 Minutes", "10 Minutes", "15 Minutes", "30 Minutes");
        autoLockBox.setValue(switch (s.autoLockMinutes()) {
            case 0 -> "Disabled";
            case 1 -> "1 Minute";
            case 5 -> "5 Minutes";
            case 10 -> "10 Minutes";
            case 15 -> "15 Minutes";
            case 30 -> "30 Minutes";
            default -> "5 Minutes";
        });

        Controls.ToggleSwitch trayToggle = new Controls.ToggleSwitch(s.minimizeToTray());
        Controls.ToggleSwitch notifToggle = new Controls.ToggleSwitch(s.notificationsEnabled());
        Controls.ToggleSwitch startupToggle = new Controls.ToggleSwitch(
                ctx.getExplorerService().isAvailable() ? ctx.getExplorerService().isStartupEnabled() : s.startWithWindows());
        startupToggle.setDisable(!ctx.getExplorerService().isAvailable());

        Button saveBtn = new Button("Save General Settings");
        saveBtn.getStyleClass().add("btn-primary");
        saveBtn.setOnAction(e -> {
            int mins = switch (autoLockBox.getValue()) {
                case "1 Minute" -> 1;
                case "5 Minutes" -> 5;
                case "10 Minutes" -> 10;
                case "15 Minutes" -> 15;
                case "30 Minutes" -> 30;
                default -> 0;
            };
            AppSettings updated = new AppSettings(
                    startupToggle.isSelected(),
                    trayToggle.isSelected(),
                    mins,
                    notifToggle.isSelected(),
                    s.theme(),
                    s.explorerIntegrationEnabled(),
                    s.maxFailedAttempts(),
                    s.lockoutSeconds(),
                    s.kdfIterations(),
                    s.defaultBackupDirectory(),
                    s.requirePasswordToExit(),
                    s.explorerMenuLabel(),
                    s.discreetPresentationEnabled(),
                    s.showOriginalNamesWhenUnlocked(),
                    startupToggle.isSelected() || s.startupConsentGiven()
            );
            try {
                ctx.getSettingsService().update(updated);
                if (onSessionRefresh != null) onSessionRefresh.run();
                Controls.showInfo(getScene().getWindow(), "Saved", "General Settings Saved",
                        "Your preferences have been persisted.");
            } catch (Exception ex) {
                Controls.showError(getScene().getWindow(), "Save Failed", ex.getMessage());
            }
        });

        card.getChildren().addAll(
                settingRow("Auto-Lock Timeout", "Lock active FilzaLock session and clear vault keys after inactivity.", autoLockBox),
                new Separator(),
                settingRow("Minimize to System Tray", "Keep FilzaLock accessible in the Windows notification area.", trayToggle),
                new Separator(),
                settingRow("Desktop Notifications", "Show tray notifications for auto-lock and security events.", notifToggle),
                new Separator(),
                settingRow("Start with Windows", "Launch FilzaLock minimized at user sign-in (HKCU Run key).", startupToggle),
                new Separator(),
                settingRow("Theme", "Obsidian Purple (Linux-inspired dark theme active).", badge("Obsidian Purple")),
                new HBox(saveBtn) {{ setAlignment(Pos.CENTER_RIGHT); }}
        );

        body.getChildren().addAll(card, Controls.infoBanner(
                "Note: Auto-lock closes active FilzaLock sessions and clears in-memory vault keys, but cannot revoke handles already opened by external programs on unlocked Standard Lock items.",
                "banner-info", Icons.INFO, Icons.LAVENDER
        ));
    }

    private void buildSecurityTab() {
        VBox pwCard = new VBox(12);
        pwCard.getStyleClass().add("surface-card");
        Label t1 = new Label("Change Master Password");
        t1.getStyleClass().add("section-title");
        Controls.SecretInput cur = new Controls.SecretInput("Current master password");
        Controls.SecretInput np = new Controls.SecretInput("New master PIN / password (min. 6 characters)");
        Controls.SecretInput cp = new Controls.SecretInput("Confirm new master password");
        Button updatePw = new Button("Update Master Password");
        updatePw.getStyleClass().add("btn-primary");
        updatePw.setOnAction(e -> {
            char[] a = cur.getChars(), b = np.getChars(), c = cp.getChars();
            AuthService.AuthResult res = ctx.getAuthService().changeMasterPassword(a, b, c);
            if (res.success()) {
                cur.clear(); np.clear(); cp.clear();
                Controls.showInfo(getScene().getWindow(), "Updated", "Master Password Updated",
                        "Your new PBKDF2-SHA256 verifier is now active.");
            } else {
                Controls.showError(getScene().getWindow(), "Change Failed", res.errorMessage());
            }
        });
        pwCard.getChildren().addAll(t1, cur, np, cp, updatePw);

        VBox recCard = new VBox(12);
        recCard.getStyleClass().add("surface-card");
        Label t2 = new Label("Master Recovery Key Rotation");
        t2.getStyleClass().add("section-title");
        Label d2 = new Label("Generate a new master recovery key and immediately invalidate the previous one.");
        d2.setWrapText(true);
        d2.getStyleClass().add("muted-text");
        Controls.SecretInput curForRot = new Controls.SecretInput("Enter current master password to authorize rotation");
        Button rotBtn = new Button("Rotate Master Recovery Key");
        rotBtn.getStyleClass().add("btn-secondary");
        rotBtn.setOnAction(e -> {
            try {
                String newKey = ctx.getAuthService().rotateMasterRecoveryKey(curForRot.getChars());
                curForRot.clear();
                Controls.copyToClipboard(newKey);
                Controls.showInfo(getScene().getWindow(), "Recovery Key Rotated",
                        "Save Your New Recovery Key (Copied)",
                        "The old recovery key is now invalid.\n\nNew Key:\n" + newKey);
            } catch (Exception ex) {
                Controls.showError(getScene().getWindow(), "Rotation Failed", ex.getMessage());
            }
        });
        recCard.getChildren().addAll(t2, d2, curForRot, rotBtn);

        AppSettings s = ctx.getSettingsService().getSettings();
        VBox bfCard = new VBox(12);
        bfCard.getStyleClass().add("surface-card");
        Label t3 = new Label("Exit Protection, Brute-Force Guard & Session");
        t3.getStyleClass().add("section-title");
        Controls.ToggleSwitch exitPwToggle = new Controls.ToggleSwitch(s.requirePasswordToExit());
        exitPwToggle.selectedProperty().addListener((obs, o, n) -> {
            AppSettings curSettings = ctx.getSettingsService().getSettings();
            ctx.getSettingsService().update(new AppSettings(
                    curSettings.startWithWindows(), curSettings.minimizeToTray(), curSettings.autoLockMinutes(),
                    curSettings.notificationsEnabled(), curSettings.theme(), curSettings.explorerIntegrationEnabled(),
                    curSettings.maxFailedAttempts(), curSettings.lockoutSeconds(), curSettings.kdfIterations(),
                    curSettings.defaultBackupDirectory(), n, curSettings.explorerMenuLabel(),
                    curSettings.discreetPresentationEnabled(), curSettings.showOriginalNamesWhenUnlocked(),
                    curSettings.startupConsentGiven()
            ));
        });
        Label exitNote = new Label("Note: Prevents casual quitting from the tray or window close button. Task Manager can still terminate any standard Windows user-mode process.");
        exitNote.setWrapText(true);
        exitNote.setStyle("-fx-text-fill: #8E8398; -fx-font-size: 11px;");
        Label bfInfo = new Label("Brute-force lockout triggers after " + s.maxFailedAttempts()
                + " consecutive failed attempts (base cooldown " + s.lockoutSeconds() + "s, exponential backoff).");
        bfInfo.setWrapText(true);
        bfInfo.getStyleClass().add("muted-text");
        Button lockNow = new Button("Lock Session Now");
        lockNow.getStyleClass().add("btn-secondary");
        lockNow.setOnAction(e -> ctx.getAuthService().lockSession(false));
        bfCard.getChildren().addAll(
                t3,
                settingRow("Require Master PIN / Password to Exit",
                        "Prompts for your master PIN/password before shutting down FilzaLock.",
                        exitPwToggle),
                exitNote,
                new Separator(),
                bfInfo,
                lockNow
        );

        body.getChildren().addAll(pwCard, recCard, bfCard);
    }

    private void buildEncryptionTab() {
        AppSettings s = ctx.getSettingsService().getSettings();
        VBox card = new VBox(14);
        card.getStyleClass().add("surface-card");
        Label t = new Label("Encryption Architecture");
        t.getStyleClass().add("section-title");
        Label details = new Label(
                "Cipher: AES-256-GCM (Authenticated Encryption with Associated Data)\n"
                        + "Chunking: 64 KiB streaming chunks with unique per-chunk nonces\n"
                        + "KDF: PBKDF2WithHmacSHA256 (" + s.kdfIterations() + " iterations, 256-bit salt)\n"
                        + "Key Wrapping: Random 256-bit Master Vault Key wrapped independently by password and recovery key\n"
                        + "Integrity: 128-bit GCM auth tags + chunk index/final AAD + SHA-256 content verification\n"
                        + "Virtual Drive Mounting: Not bundled (requires third-party kernel driver like WinFsp/Dokany)"
        );
        details.getStyleClass().add("mono");
        details.setStyle("-fx-font-size: 12px; -fx-text-fill: #C9A8F5;");
        details.setWrapText(true);

        Button backupDirBtn = new Button("Configure Default Backup Folder");
        backupDirBtn.getStyleClass().add("btn-secondary");
        Label backupLbl = new Label("Current: " + (s.defaultBackupDirectory().isBlank()
                ? ctx.getPaths().getBackupsDir().toString() : s.defaultBackupDirectory()));
        backupLbl.getStyleClass().add("mono");
        backupLbl.setStyle("-fx-font-size: 11px; -fx-text-fill: #A69BAD;");
        backupDirBtn.setOnAction(e -> {
            DirectoryChooser dc = new DirectoryChooser();
            dc.setTitle("Select Default Vault Backup Folder");
            File f = dc.showDialog(getScene().getWindow());
            if (f != null) {
                AppSettings u = new AppSettings(s.startWithWindows(), s.minimizeToTray(), s.autoLockMinutes(),
                        s.notificationsEnabled(), s.theme(), s.explorerIntegrationEnabled(),
                        s.maxFailedAttempts(), s.lockoutSeconds(), s.kdfIterations(), f.getAbsolutePath(),
                        s.requirePasswordToExit(), s.explorerMenuLabel(),
                        s.discreetPresentationEnabled(), s.showOriginalNamesWhenUnlocked(),
                        s.startupConsentGiven());
                ctx.getSettingsService().update(u);
                backupLbl.setText("Current: " + f.getAbsolutePath());
            }
        });

        card.getChildren().addAll(t, details, new Separator(), backupLbl, backupDirBtn);
        body.getChildren().add(card);
    }

    private void buildIntegrationTab() {
        VBox card = new VBox(16);
        card.getStyleClass().add("surface-card");
        AppSettings initial = ctx.getSettingsService().getSettings();
        boolean supported = ctx.getExplorerService().isAvailable();
        boolean registered = supported && ctx.getExplorerService().isContextMenuRegistered();

        Controls.ToggleSwitch menuToggle = new Controls.ToggleSwitch(registered);
        menuToggle.setDisable(!supported);

        ComboBox<String> labelBox = new ComboBox<>();
        labelBox.getItems().addAll(com.filza.lock.integration.ExplorerIntegrationService.RECOMMENDED_NEUTRAL_LABELS);
        labelBox.setEditable(true);
        labelBox.setValue(initial.explorerMenuLabel());
        labelBox.setDisable(!supported);

        Label statusLbl = new Label(ctx.getExplorerService().getStatusSummary());
        statusLbl.getStyleClass().add("mono");
        statusLbl.setStyle("-fx-text-fill: #C9A8F5; -fx-font-size: 12px;");

        Button applyMenuBtn = new Button("Apply Explorer Menu");
        applyMenuBtn.getStyleClass().add("btn-primary");
        applyMenuBtn.setDisable(!supported);
        applyMenuBtn.setOnAction(e -> {
            try {
                AppSettings s = ctx.getSettingsService().getSettings();
                String safeLabel = com.filza.lock.integration.WindowsExplorerIntegrationService
                        .sanitizeMenuLabel(labelBox.getEditor().getText());
                labelBox.setValue(safeLabel);
                ctx.getSettingsService().update(s.withExplorerIntegration(menuToggle.isSelected(), safeLabel));
                statusLbl.setText(ctx.getExplorerService().getStatusSummary());
                Controls.showInfo(getScene().getWindow(), "Updated", "Explorer Menu Updated",
                        menuToggle.isSelected()
                                ? "Registered clean cascading menu '" + safeLabel + "' under HKCU."
                                : "Removed FilzaLock Explorer context-menu entries.");
            } catch (Exception ex) {
                Controls.showError(getScene().getWindow(), "Integration Error", ex.getMessage());
            }
        });

        Controls.ToggleSwitch discreetToggle = new Controls.ToggleSwitch(initial.discreetPresentationEnabled());
        Controls.ToggleSwitch showOrigToggle = new Controls.ToggleSwitch(initial.showOriginalNamesWhenUnlocked());
        discreetToggle.selectedProperty().addListener((obs, o, n) -> {
            AppSettings s = ctx.getSettingsService().getSettings();
            ctx.getSettingsService().update(s.withDiscreetPresentation(n, showOrigToggle.isSelected(), s.explorerMenuLabel()));
        });
        showOrigToggle.selectedProperty().addListener((obs, o, n) -> {
            AppSettings s = ctx.getSettingsService().getSettings();
            ctx.getSettingsService().update(s.withDiscreetPresentation(discreetToggle.isSelected(), n, s.explorerMenuLabel()));
        });

        Label cmdLbl = new Label("Registered Command: " + ctx.getExplorerService().getLaunchCommandDescription());
        cmdLbl.getStyleClass().add("mono");
        cmdLbl.setWrapText(true);
        cmdLbl.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 11px;");

        card.getChildren().addAll(
                settingRow("Cascading Explorer Context Menu",
                        "Registers a single clean submenu (Open securely / Protect / Restore access / Manage protection) under HKCU (no admin required).",
                        menuToggle),
                new Separator(),
                settingRow("Parent Menu Label",
                        "Neutral user-controlled label (e.g., Privacy, Secure Access, Protected Items). System impersonation labels are rejected.",
                        labelBox),
                new HBox(applyMenuBtn) {{ setAlignment(Pos.CENTER_RIGHT); }},
                new Separator(),
                settingRow("Discreet Presentation",
                        "Display user-defined aliases (e.g., 'Personal Archive') in the dashboard instead of raw file names.",
                        discreetToggle),
                settingRow("Show Original Names & Paths Inside App",
                        "When authenticated inside FilzaLock, reveal real file names and paths alongside aliases.",
                        showOrigToggle),
                new Separator(),
                statusLbl,
                cmdLbl
        );

        body.getChildren().addAll(card, Controls.infoBanner(
                "Discreet Presentation is a user-controlled privacy organization feature — it does not hide FilzaLock's installation, service registration, or startup entry, and never relies on Hidden attributes as a security boundary.",
                "banner-info", Icons.INFO, Icons.LAVENDER
        ));
    }

    private void buildUninstallTab() {
        VBox card = new VBox(14);
        card.getStyleClass().add("surface-card");
        Label t = new Label("Safe Uninstall Preparation & Emergency Recovery");
        t.getStyleClass().add("section-title");
        Label desc = new Label("Before uninstalling FilzaLock, restore all Standard Lock NTFS permissions and verify your Encrypted Vaults are exported or backed up. FilzaLock never deletes your files or destroys vaults.");
        desc.setWrapText(true);
        desc.getStyleClass().add("muted-text");

        VBox itemsBox = new VBox(8);
        List<UninstallCheckItem> items = ctx.getUninstallPrepService().inspectManagedItems();
        if (items.isEmpty()) {
            itemsBox.getChildren().add(new Label("No protected items or vaults found. Safe to uninstall."));
        } else {
            for (UninstallCheckItem item : items) {
                HBox row = new HBox(10);
                row.setAlignment(Pos.CENTER_LEFT);
                row.setPadding(new Insets(8, 10, 8, 10));
                row.setStyle("-fx-background-color: #171220; -fx-border-color: #382847; -fx-border-radius: 5; -fx-background-radius: 5;");
                VBox col = new VBox(2);
                Label nm = new Label(item.name() + "  [" + item.mode().getDisplayName() + "]");
                nm.setStyle("-fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
                Label msg = new Label(item.message());
                msg.setWrapText(true);
                msg.setStyle("-fx-font-size: 11.5px; -fx-text-fill: #A69BAD;");
                col.getChildren().addAll(nm, msg);
                HBox.setHgrow(col, Priority.ALWAYS);
                row.getChildren().addAll(col, Controls.statusBadge(item.status()));
                itemsBox.getChildren().add(row);
            }
        }

        Controls.SecretInput masterPw = new Controls.SecretInput("Enter master password to restore all Standard Lock ACLs");
        Button restoreAllBtn = new Button("Restore All Standard Locks & Clean Explorer Menu");
        restoreAllBtn.getStyleClass().add("btn-primary");
        restoreAllBtn.setOnAction(e -> {
            char[] c = masterPw.getChars();
            restoreAllBtn.setDisable(true);
            ctx.getBackgroundExecutor().submit(() -> {
                UninstallPrepService.UninstallReport report = ctx.getUninstallPrepService().restoreAllStandardLocks(c);
                Platform.runLater(() -> {
                    restoreAllBtn.setDisable(false);
                    masterPw.clear();
                    renderActiveTab();
                    if (report.readyToUninstall()) {
                        Controls.showInfo(getScene().getWindow(), "Uninstall Ready",
                                "Restoration Complete", report.summary());
                    } else {
                        Controls.showError(getScene().getWindow(), "Action Required", report.summary());
                    }
                });
            });
        });

        Button guideBtn = new Button("Export Emergency Recovery Guide (.txt)");
        guideBtn.getStyleClass().add("btn-secondary");
        guideBtn.setOnAction(e -> {
            FileChooser fc = new FileChooser();
            fc.setTitle("Save Emergency Recovery Guide");
            fc.setInitialFileName("FilzaLock-Emergency-Recovery-Guide.txt");
            fc.getExtensionFilters().add(new FileChooser.ExtensionFilter("Text Files", "*.txt"));
            File f = fc.showSaveDialog(getScene().getWindow());
            if (f != null) {
                try {
                    ctx.getUninstallPrepService().exportEmergencyRecoveryGuide(f.toPath());
                    Controls.showInfo(getScene().getWindow(), "Exported", "Emergency Guide Saved",
                            "Saved to: " + f.getAbsolutePath() + "\n(Contains NO passwords or keys.)");
                } catch (Exception ex) {
                    Controls.showError(getScene().getWindow(), "Export Failed", ex.getMessage());
                }
            }
        });

        HBox btnRow = new HBox(10, restoreAllBtn, guideBtn);
        card.getChildren().addAll(t, desc, itemsBox, masterPw, btnRow);
        body.getChildren().add(card);
    }

    private HBox settingRow(String title, String subtitle, javafx.scene.Node control) {
        HBox row = new HBox(16);
        row.setAlignment(Pos.CENTER_LEFT);
        VBox col = new VBox(2);
        Label t = new Label(title);
        t.setStyle("-fx-font-weight: bold; -fx-font-size: 13px; -fx-text-fill: #F2EDF8;");
        Label s = new Label(subtitle);
        s.setWrapText(true);
        s.setStyle("-fx-font-size: 12px; -fx-text-fill: #A69BAD;");
        col.getChildren().addAll(t, s);
        HBox.setHgrow(col, Priority.ALWAYS);
        Region sp = new Region();
        HBox.setHgrow(sp, Priority.NEVER);
        row.getChildren().addAll(col, sp, control);
        return row;
    }

    private static Label badge(String text) {
        Label l = new Label(text);
        l.getStyleClass().addAll("badge", "badge-standard");
        return l;
    }
}
