package com.filza.lock.view;

import com.filza.lock.app.AppContext;
import com.filza.lock.model.FilesystemInfo;
import com.filza.lock.model.ProtectionMode;
import com.filza.lock.security.PasswordPolicy;
import com.filza.lock.security.SensitiveData;
import com.filza.lock.service.LockService;
import com.filza.lock.util.FormatUtils;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.DirectoryChooser;
import javafx.stage.FileChooser;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.Window;

import java.io.File;
import java.nio.file.Path;

/**
 * Clean modal wizard for protecting a new file or folder with Standard Lock (default)
 * or routing directly to Encrypted Vault creation.
 */
public final class LockItemDialog {
    private final AppContext ctx;
    private final Window owner;
    private final Runnable onItemAdded;
    private final Runnable onOpenVaultCreate;

    private Stage stage;
    private VBox root;
    private Path selectedPath;
    private ProtectionMode selectedMode = ProtectionMode.STANDARD_LOCK;

    public LockItemDialog(AppContext ctx, Window owner, Runnable onItemAdded, Runnable onOpenVaultCreate) {
        this.ctx = ctx;
        this.owner = owner;
        this.onItemAdded = onItemAdded;
        this.onOpenVaultCreate = onOpenVaultCreate;
    }

    public void show() {
        stage = new Stage();
        stage.initOwner(owner);
        stage.initModality(Modality.WINDOW_MODAL);
        stage.setTitle("FilzaLock — Lock File / Folder");
        stage.setResizable(false);

        root = new VBox(16);
        root.getStyleClass().add("app-root");
        root.setPadding(new Insets(24, 26, 22, 26));

        renderStepModeAndPath();

        Scene scene = new Scene(root, 660, 520);
        if (Controls.stylesheetUrl() != null) scene.getStylesheets().add(Controls.stylesheetUrl());
        stage.setScene(scene);
        stage.show();
    }

    private void renderStepModeAndPath() {
        root.getChildren().clear();

        HBox header = new HBox(12);
        header.setAlignment(Pos.CENTER_LEFT);
        VBox titleCol = new VBox(3);
        Label title = new Label("Lock File / Folder");
        title.setStyle("-fx-font-size: 19px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label sub = new Label("Choose a protection mode and select the target file or folder.");
        sub.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 12.5px;");
        titleCol.getChildren().addAll(title, sub);
        header.getChildren().addAll(Icons.fill(Icons.LOCK, 26, Icons.PURPLE), titleCol);

        // Two mode cards side-by-side matching mockup
        HBox modeRow = new HBox(14);
        VBox stdCard = buildModeCard(
                ProtectionMode.STANDARD_LOCK,
                Icons.FOLDER,
                "Standard Lock",
                "Recommended · Default",
                new String[]{
                        "• Password-based access control",
                        "• Fast & keeps original location",
                        "• No file encryption or moving",
                        "• NTFS ACL backed on Windows"
                }
        );
        VBox encCard = buildModeCard(
                ProtectionMode.ENCRYPTED_VAULT,
                Icons.SHIELD,
                "Encrypted Vault",
                "Optional · Stronger Confidentiality",
                new String[]{
                        "• Real AES-256-GCM encryption",
                        "• Protects data offline & outside app",
                        "• Unique GCM nonce per chunk",
                        "• Recovery key unwraps vault key"
                }
        );
        HBox.setHgrow(stdCard, Priority.ALWAYS);
        HBox.setHgrow(encCard, Priority.ALWAYS);
        modeRow.getChildren().addAll(stdCard, encCard);

        // Picker section (for Standard Lock)
        VBox pickerBox = new VBox(8);
        pickerBox.getStyleClass().add("surface-panel");
        Label pickTitle = new Label("Target File or Folder");
        pickTitle.setStyle("-fx-font-weight: bold; -fx-font-size: 12.5px; -fx-text-fill: #F2EDF8;");

        Label pathLabel = new Label(selectedPath != null ? selectedPath.toString() : "No item selected yet.");
        pathLabel.getStyleClass().add("mono");
        pathLabel.setWrapText(true);
        pathLabel.setStyle("-fx-text-fill: " + (selectedPath != null ? "#C9A8F5" : "#7B7082") + "; -fx-font-size: 11.5px;");

        Label fsStatusLabel = new Label();
        fsStatusLabel.setWrapText(true);
        fsStatusLabel.setStyle("-fx-font-size: 11.5px;");
        updateFsLabel(fsStatusLabel);

        HBox pickButtons = new HBox(10);
        Button pickFile = new Button("Select File...");
        pickFile.getStyleClass().add("btn-secondary");
        pickFile.setGraphic(Icons.fill(Icons.FILE, 14, Icons.LAVENDER));
        pickFile.setOnAction(e -> {
            FileChooser fc = new FileChooser();
            fc.setTitle("Select File to Protect");
            File f = fc.showOpenDialog(stage);
            if (f != null) {
                selectedPath = f.toPath().toAbsolutePath().normalize();
                pathLabel.setText(selectedPath.toString());
                pathLabel.setStyle("-fx-text-fill: #C9A8F5; -fx-font-size: 11.5px;");
                updateFsLabel(fsStatusLabel);
            }
        });

        Button pickFolder = new Button("Select Folder...");
        pickFolder.getStyleClass().add("btn-secondary");
        pickFolder.setGraphic(Icons.fill(Icons.FOLDER, 14, Icons.LAVENDER));
        pickFolder.setOnAction(e -> {
            DirectoryChooser dc = new DirectoryChooser();
            dc.setTitle("Select Folder to Protect");
            File d = dc.showDialog(stage);
            if (d != null) {
                selectedPath = d.toPath().toAbsolutePath().normalize();
                pathLabel.setText(selectedPath.toString());
                pathLabel.setStyle("-fx-text-fill: #C9A8F5; -fx-font-size: 11.5px;");
                updateFsLabel(fsStatusLabel);
            }
        });
        pickButtons.getChildren().addAll(pickFile, pickFolder);
        pickerBox.getChildren().addAll(pickTitle, pickButtons, pathLabel, fsStatusLabel);

        pickerBox.setVisible(selectedMode == ProtectionMode.STANDARD_LOCK);
        pickerBox.setManaged(selectedMode == ProtectionMode.STANDARD_LOCK);

        HBox footer = new HBox(10);
        footer.setAlignment(Pos.CENTER_RIGHT);
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        Button cancelBtn = new Button("Cancel");
        cancelBtn.getStyleClass().add("btn-secondary");
        cancelBtn.setOnAction(e -> stage.close());

        Button continueBtn = new Button("Continue  →");
        continueBtn.getStyleClass().add("btn-primary");
        continueBtn.setOnAction(e -> {
            if (selectedMode == ProtectionMode.ENCRYPTED_VAULT) {
                stage.close();
                if (onOpenVaultCreate != null) onOpenVaultCreate.run();
                return;
            }
            if (selectedPath == null) {
                Controls.showError(stage, "Select Target", "Please select a file or folder to protect.");
                return;
            }
            if (ctx.getProtectionProvider().isReparsePointOrSymlink(selectedPath)) {
                Controls.showError(stage, "Unsupported Target",
                        "Symbolic links, junctions, and reparse points cannot be protected with Standard Lock.");
                return;
            }
            var existingOpt = ctx.getLockService().findByPath(selectedPath);
            if (existingOpt.isPresent()) {
                var existing = existingOpt.get();
                stage.close();
                if (!existing.hasDoubleClickLauncher() && com.filza.lock.windows.WindowsFilesystemUtil.isWindows()) {
                    MyLocksView.showEnableLauncherDialog(ctx, owner, existing, onItemAdded);
                } else {
                    Controls.showInfo(owner, "Already Protected", "Item Already Managed",
                            "\"" + existing.name() + "\" is already locked with a Double-Click PIN Launcher.\nDouble-click it in Windows Explorer to enter your PIN.");
                }
                return;
            }
            FilesystemInfo fs = ctx.getLockService().inspectPath(selectedPath);
            if (!fs.supportsNtfsAcls()) {
                Controls.showError(stage, "Unsupported Filesystem", fs.reason());
                return;
            }
            renderStepCredentials();
        });
        footer.getChildren().addAll(spacer, cancelBtn, continueBtn);

        Region vgap = new Region();
        VBox.setVgrow(vgap, Priority.ALWAYS);

        root.getChildren().addAll(header, modeRow, pickerBox, vgap, footer);
    }

    private VBox buildModeCard(ProtectionMode mode, String icon, String title, String subtitle, String[] bullets) {
        VBox card = new VBox(8);
        boolean selected = (selectedMode == mode);
        card.getStyleClass().add(selected ? "mode-card-selected" : "mode-card");
        card.setOnMouseClicked(e -> {
            selectedMode = mode;
            renderStepModeAndPath();
        });

        HBox top = new HBox(8);
        top.setAlignment(Pos.CENTER_LEFT);
        VBox tc = new VBox(1);
        Label t = new Label(title);
        t.setStyle("-fx-font-weight: bold; -fx-font-size: 14px; -fx-text-fill: #F2EDF8;");
        Label s = new Label(subtitle);
        s.setStyle("-fx-font-size: 11px; -fx-text-fill: " + (selected ? "#C9A8F5" : "#A69BAD") + ";");
        tc.getChildren().addAll(t, s);
        top.getChildren().addAll(Icons.fill(icon, 20, selected ? Icons.PURPLE : Icons.MUTED), tc);

        VBox list = new VBox(4);
        for (String b : bullets) {
            Label l = new Label(b);
            l.setStyle("-fx-font-size: 12px; -fx-text-fill: #A69BAD;");
            list.getChildren().add(l);
        }
        card.getChildren().addAll(top, list);
        return card;
    }

    private void renderStepCredentials() {
        root.getChildren().clear();

        Label title = new Label("Configure Standard Lock");
        title.setStyle("-fx-font-size: 18px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label pathLbl = new Label(FormatUtils.truncateMiddle(selectedPath.toString(), 68));
        pathLbl.getStyleClass().add("mono");
        pathLbl.setStyle("-fx-text-fill: #C9A8F5; -fx-font-size: 11.5px;");

        Controls.SecretInput pw1 = new Controls.SecretInput("Item PIN or password (min. 6 characters)");
        Controls.SecretInput pw2 = new Controls.SecretInput("Confirm item PIN or password");
        Controls.PasswordStrengthMeter meter = new Controls.PasswordStrengthMeter();
        pw1.textProperty().addListener((obs, o, n) -> {
            char[] c = n == null ? new char[0] : n.toCharArray();
            meter.update(c);
            SensitiveData.wipe(c);
        });

        CheckBox launcherCheck = new CheckBox("Enable Double-Click PIN Prompt (recommended on Windows)");
        launcherCheck.setSelected(com.filza.lock.windows.WindowsFilesystemUtil.isWindows());
        launcherCheck.setVisible(com.filza.lock.windows.WindowsFilesystemUtil.isWindows());
        launcherCheck.setManaged(com.filza.lock.windows.WindowsFilesystemUtil.isWindows());

        Label launcherHint = new Label(
                "Creates a FilzaLock padlock shortcut so double-clicking opens the PIN prompt instead of Windows 'Access Denied'. "
                        + "The real folder stays on the same drive with NTFS ACLs and is restored atomically on Permanent Unlock."
        );
        launcherHint.setWrapText(true);
        launcherHint.setMinHeight(Region.USE_PREF_SIZE);
        launcherHint.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 11.2px;");
        launcherHint.visibleProperty().bind(launcherCheck.selectedProperty());
        launcherHint.managedProperty().bind(launcherCheck.selectedProperty());

        String itemRecoveryKey = ctx.getAuthService().generateNewRecoveryKey();
        CheckBox recCheck = new CheckBox("Generate and attach an item-specific recovery key");
        recCheck.setSelected(true);

        HBox recBox = new HBox(8);
        recBox.setAlignment(Pos.CENTER_LEFT);
        Label recLbl = new Label(itemRecoveryKey);
        recLbl.getStyleClass().add("mono");
        recLbl.setStyle("-fx-text-fill: #C9A8F5; -fx-background-color: #171220; -fx-padding: 7 12; -fx-border-color: #382847; -fx-border-radius: 5; -fx-background-radius: 5;");
        HBox.setHgrow(recLbl, Priority.ALWAYS);
        recLbl.setMaxWidth(Double.MAX_VALUE);
        Button copyBtn = new Button("Copy");
        copyBtn.getStyleClass().add("btn-secondary");
        copyBtn.setOnAction(e -> {
            Controls.copyToClipboard(itemRecoveryKey);
            copyBtn.setText("Copied!");
        });
        recBox.getChildren().addAll(recLbl, copyBtn);
        recBox.visibleProperty().bind(recCheck.selectedProperty());
        recBox.managedProperty().bind(recCheck.selectedProperty());

        HBox notice = Controls.infoBanner(
                "Note: Standard Lock uses NTFS ACLs (not encryption). Administrators, owners using icacls/takeown, or offline disk access may bypass it.",
                "banner-info", Icons.INFO, Icons.LAVENDER
        );

        Label errLbl = new Label();
        errLbl.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");
        errLbl.setVisible(false);
        errLbl.setManaged(false);

        HBox footer = new HBox(10);
        Button backBtn = new Button("← Back");
        backBtn.getStyleClass().add("btn-secondary");
        backBtn.setOnAction(e -> renderStepModeAndPath());

        Region sp = new Region();
        HBox.setHgrow(sp, Priority.ALWAYS);

        Button lockBtn = new Button("Apply Standard Lock");
        lockBtn.getStyleClass().add("btn-primary");
        lockBtn.setOnAction(e -> {
            char[] a = pw1.getChars();
            char[] b = pw2.getChars();
            String err = PasswordPolicy.validate(a, b);
            if (err != null) {
                errLbl.setText(err);
                errLbl.setVisible(true);
                errLbl.setManaged(true);
                SensitiveData.wipe(a);
                SensitiveData.wipe(b);
                return;
            }
            String rk = recCheck.isSelected() ? itemRecoveryKey : null;
            boolean useLauncher = launcherCheck.isSelected();
            lockBtn.setDisable(true);
            lockBtn.setText("Applying Lock...");
            ctx.getBackgroundExecutor().submit(() -> {
                try {
                    LockService.OperationResult res = ctx.getLockService()
                            .lockNewItem(selectedPath, a, b, rk, useLauncher);
                    Platform.runLater(() -> {
                        if (res.success()) {
                            if (onItemAdded != null) onItemAdded.run();
                            stage.close();
                            String msg = res.message();
                            if (rk != null) {
                                msg += "\n\nSave your item recovery key offline:\n" + rk;
                            }
                            Controls.showInfo(owner, "Protection Applied", "Standard Lock Active", msg);
                        } else {
                            lockBtn.setDisable(false);
                            lockBtn.setText("Apply Standard Lock");
                            errLbl.setText(res.message());
                            errLbl.setVisible(true);
                            errLbl.setManaged(true);
                        }
                    });
                } catch (Throwable t) {
                    Platform.runLater(() -> {
                        lockBtn.setDisable(false);
                        lockBtn.setText("Apply Standard Lock");
                        errLbl.setText("Unexpected error: " + (t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName()));
                        errLbl.setVisible(true);
                        errLbl.setManaged(true);
                    });
                }
            });
        });

        footer.getChildren().addAll(backBtn, sp, lockBtn);
        root.getChildren().addAll(title, pathLbl, pw1, pw2, meter, launcherCheck, launcherHint, recCheck, recBox, notice, errLbl, footer);
        stage.setHeight(640);
        Platform.runLater(pw1::focusInput);
    }

    private void updateFsLabel(Label lbl) {
        if (selectedPath == null) {
            lbl.setText("");
            return;
        }
        FilesystemInfo info = ctx.getLockService().inspectPath(selectedPath);
        if (info.supportsNtfsAcls()) {
            lbl.setText("✓ " + info.reason());
            lbl.setStyle("-fx-text-fill: #78CFA0; -fx-font-size: 11.5px;");
        } else {
            lbl.setText("⚠ " + info.reason());
            lbl.setStyle("-fx-text-fill: #E6BC63; -fx-font-size: 11.5px;");
        }
    }
}
