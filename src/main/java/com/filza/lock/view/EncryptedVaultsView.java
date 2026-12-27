package com.filza.lock.view;

import com.filza.lock.app.AppContext;
import com.filza.lock.crypto.VaultContainer;
import com.filza.lock.model.EncryptedVault;
import com.filza.lock.model.VaultEntry;
import com.filza.lock.security.PasswordPolicy;
import com.filza.lock.security.SensitiveData;
import com.filza.lock.service.VaultService;
import com.filza.lock.util.FormatUtils;
import javafx.application.Platform;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.DirectoryChooser;
import javafx.stage.FileChooser;
import javafx.stage.Modality;
import javafx.stage.Stage;

import java.io.File;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Optional AES-256-GCM Encrypted Vault management screen.
 */
public final class EncryptedVaultsView extends ScrollPane {
    private final AppContext ctx;
    private final VBox content = new VBox(18);

    public EncryptedVaultsView(AppContext ctx) {
        this.ctx = ctx;
        setFitToWidth(true);
        content.setPadding(new Insets(26, 30, 30, 30));
        content.setStyle("-fx-background-color: #100D16;");
        setContent(content);
        refresh();
    }

    public void refresh() {
        content.getChildren().clear();

        HBox header = new HBox(12);
        header.setAlignment(Pos.CENTER_LEFT);
        VBox titleCol = new VBox(3);
        Label title = new Label("Encrypted Vaults");
        title.getStyleClass().add("page-title");
        Label subtitle = new Label("Optional AES-256-GCM encrypted containers with authenticated metadata and real key recovery.");
        subtitle.getStyleClass().add("page-subtitle");
        titleCol.getChildren().addAll(title, subtitle);

        Region sp = new Region();
        HBox.setHgrow(sp, Priority.ALWAYS);

        Button createBtn = new Button("+ Create Encrypted Vault");
        createBtn.getStyleClass().add("btn-primary");
        createBtn.setOnAction(e -> showCreateVaultDialog());
        header.getChildren().addAll(titleCol, sp, createBtn);

        HBox info = Controls.infoBanner(
                "Encrypted Vault uses streaming chunked AES-256-GCM with unique nonces per chunk and PBKDF2-HMAC-SHA256 key wrapping. Original imported files are never deleted automatically. Virtual drive mounting is not bundled (requires external WinFsp/Dokany driver).",
                "banner-info", Icons.SHIELD, Icons.LAVENDER
        );

        content.getChildren().addAll(header, info);

        List<EncryptedVault> vaults = ctx.getVaultService().getAllVaults();
        if (vaults.isEmpty()) {
            Button cta = new Button("Create Your First Vault");
            cta.getStyleClass().add("btn-primary");
            cta.setOnAction(e -> showCreateVaultDialog());
            content.getChildren().add(Controls.emptyState(
                    Icons.VAULT,
                    "No Encrypted Vaults Yet",
                    "Encrypted Vaults are optional. Create one when you need true cryptographic confidentiality beyond NTFS ACL access control.",
                    cta
            ));
            return;
        }

        for (EncryptedVault v : vaults) {
            content.getChildren().add(buildVaultCard(v));
        }
    }

    private VBox buildVaultCard(EncryptedVault v) {
        boolean unlocked = ctx.getVaultService().isUnlocked(v.id());
        VBox card = new VBox(12);
        card.getStyleClass().add("surface-card");

        HBox top = new HBox(12);
        top.setAlignment(Pos.CENTER_LEFT);
        VBox titleBox = new VBox(3);
        HBox nameRow = new HBox(10);
        nameRow.setAlignment(Pos.CENTER_LEFT);
        Label name = new Label(v.name());
        name.setStyle("-fx-font-size: 16px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label statusBadge = new Label(unlocked ? "● Unlocked" : "● Locked");
        statusBadge.getStyleClass().addAll("badge", unlocked ? "badge-unlocked" : "badge-locked");
        Label algoBadge = new Label("AES-256-GCM");
        algoBadge.getStyleClass().addAll("badge", "badge-encrypted");
        nameRow.getChildren().addAll(name, statusBadge, algoBadge);

        Label path = new Label(v.vaultPath());
        path.getStyleClass().add("mono");
        path.setStyle("-fx-font-size: 11px; -fx-text-fill: #A69BAD;");
        titleBox.getChildren().addAll(nameRow, path);

        Region sp = new Region();
        HBox.setHgrow(sp, Priority.ALWAYS);

        Button openBtn = new Button(unlocked ? "Manage Vault" : "Unlock Vault");
        openBtn.getStyleClass().add("btn-primary");
        openBtn.setOnAction(e -> {
            if (unlocked) showManageVaultDialog(v);
            else showUnlockVaultDialog(v);
        });

        Button backupBtn = new Button("Backup");
        backupBtn.getStyleClass().add("btn-secondary");
        backupBtn.setOnAction(e -> handleBackup(v));

        top.getChildren().addAll(Icons.fill(Icons.VAULT, 24, Icons.PURPLE), titleBox, sp, backupBtn, openBtn);

        HBox stats = new HBox(24);
        stats.getChildren().addAll(
                metaItem("Files", String.valueOf(v.fileCount())),
                metaItem("Original Size", FormatUtils.formatBytes(v.totalOriginalBytes())),
                metaItem("Encrypted Size", FormatUtils.formatBytes(v.totalEncryptedBytes())),
                metaItem("KDF Iterations", String.valueOf(v.kdfIterations())),
                metaItem("Last Backup", v.lastBackupAt() != null ? FormatUtils.formatDate(v.lastBackupAt()) : "Never")
        );

        HBox actions = new HBox(10);
        if (unlocked) {
            Button lockBtn = new Button("Lock Vault Now");
            lockBtn.getStyleClass().add("btn-secondary");
            lockBtn.setOnAction(e -> {
                ctx.getVaultService().lockVault(v.id());
                refresh();
            });
            actions.getChildren().add(lockBtn);
        }
        Button recoverBtn = new Button("Recover via Key");
        recoverBtn.getStyleClass().add("btn-secondary");
        recoverBtn.setOnAction(e -> showRecoverVaultDialog(v));

        Button changePwBtn = new Button("Change Password");
        changePwBtn.getStyleClass().add("btn-secondary");
        changePwBtn.setOnAction(e -> showChangeVaultPasswordDialog(v));

        Button unregBtn = new Button("Unregister");
        unregBtn.getStyleClass().add("btn-icon");
        unregBtn.setStyle("-fx-text-fill: #A69BAD;");
        unregBtn.setOnAction(e -> {
            if (Controls.confirm(getScene().getWindow(), "Unregister Vault",
                    "Remove \"" + v.name() + "\" from FilzaLock dashboard?",
                    "The encrypted .flvault folder on disk will NOT be deleted.",
                    "Unregister", true)) {
                ctx.getVaultService().unregisterVaultOnly(v.id());
                refresh();
            }
        });
        Region sp2 = new Region();
        HBox.setHgrow(sp2, Priority.ALWAYS);
        actions.getChildren().addAll(recoverBtn, changePwBtn, sp2, unregBtn);

        card.getChildren().addAll(top, stats, actions);
        return card;
    }

    private VBox metaItem(String label, String value) {
        VBox box = new VBox(2);
        Label l = new Label(label);
        l.setStyle("-fx-font-size: 11px; -fx-text-fill: #A69BAD;");
        Label v = new Label(value);
        v.setStyle("-fx-font-size: 12.5px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        box.getChildren().addAll(l, v);
        return box;
    }

    public void showCreateVaultDialog() {
        Stage d = modal("Create Encrypted Vault", 540, 520);
        VBox box = new VBox(12);
        box.getStyleClass().add("app-root");
        box.setPadding(new Insets(24));

        Label title = new Label("Create AES-256-GCM Encrypted Vault");
        title.setStyle("-fx-font-size: 18px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");

        TextField nameField = new TextField();
        nameField.setPromptText("e.g., Personal Documents");

        Controls.SecretInput pw1 = new Controls.SecretInput("Vault PIN / password (min. 6 characters)");
        Controls.SecretInput pw2 = new Controls.SecretInput("Confirm vault password");
        Controls.PasswordStrengthMeter meter = new Controls.PasswordStrengthMeter();
        pw1.textProperty().addListener((obs, o, n) -> {
            char[] c = n == null ? new char[0] : n.toCharArray();
            meter.update(c);
            SensitiveData.wipe(c);
        });

        String recKey = ctx.getVaultService().generateRecoveryKey();
        HBox recRow = new HBox(8);
        Label recLbl = new Label(recKey);
        recLbl.getStyleClass().add("recovery-key-box");
        recLbl.setStyle("-fx-font-size: 13px; -fx-padding: 9 12;");
        recLbl.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(recLbl, Priority.ALWAYS);
        Button copyBtn = new Button("Copy");
        copyBtn.getStyleClass().add("btn-secondary");
        copyBtn.setOnAction(e -> {
            Controls.copyToClipboard(recKey);
            copyBtn.setText("Copied!");
        });
        recRow.getChildren().addAll(recLbl, copyBtn);

        CheckBox savedCheck = new CheckBox("I have backed up this vault recovery key offline.");
        Label err = new Label();
        err.setWrapText(true);
        err.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");

        final Path[] customDir = {null};
        Button dirBtn = new Button("Location: Default (%LOCALAPPDATA%\\FilzaLock\\vaults)");
        dirBtn.getStyleClass().add("btn-secondary");
        dirBtn.setOnAction(e -> {
            DirectoryChooser dc = new DirectoryChooser();
            dc.setTitle("Choose Parent Directory for Encrypted Vault");
            File f = dc.showDialog(d);
            if (f != null) {
                customDir[0] = f.toPath();
                dirBtn.setText("Location: " + FormatUtils.truncateMiddle(f.getAbsolutePath(), 46));
            }
        });

        HBox btns = new HBox(10);
        btns.setAlignment(Pos.CENTER_RIGHT);
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("btn-secondary");
        cancel.setOnAction(e -> d.close());
        Button create = new Button("Create Vault");
        create.getStyleClass().add("btn-primary");
        create.disableProperty().bind(savedCheck.selectedProperty().not());
        create.setOnAction(e -> {
            String nm = nameField.getText();
            char[] a = pw1.getChars(), b = pw2.getChars();
            String ve = PasswordPolicy.validate(a, b);
            if (nm == null || nm.isBlank()) {
                err.setText("Please enter a vault name.");
                SensitiveData.wipe(a);
                SensitiveData.wipe(b);
                return;
            }
            if (ve != null) {
                err.setText(ve);
                SensitiveData.wipe(a);
                SensitiveData.wipe(b);
                return;
            }
            create.setDisable(true);
            create.setText("Creating...");
            ctx.getBackgroundExecutor().submit(() -> {
                try {
                    EncryptedVault v = ctx.getVaultService().createVault(nm, customDir[0], a, b, recKey);
                    Platform.runLater(() -> {
                        d.close();
                        refresh();
                        showManageVaultDialog(v);
                    });
                } catch (Exception ex) {
                    Platform.runLater(() -> {
                        create.setText("Create Vault");
                        err.setText(ex.getMessage());
                    });
                }
            });
        });
        btns.getChildren().addAll(cancel, create);

        box.getChildren().addAll(title, new Label("Vault Name"), nameField, dirBtn, pw1, pw2, meter,
                new Label("Vault Recovery Key (recovers the actual encryption key)"), recRow, savedCheck, err, btns);
        d.setScene(styledScene(box, 540, 540));
        d.show();
    }

    private void showUnlockVaultDialog(EncryptedVault v) {
        Stage d = modal("Unlock Vault — " + v.name(), 440, 270);
        VBox box = new VBox(14);
        box.getStyleClass().add("app-root");
        box.setPadding(new Insets(24));
        box.setAlignment(Pos.CENTER);

        Label title = new Label("Unlock \"" + v.name() + "\"");
        title.setStyle("-fx-font-size: 18px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Controls.SecretInput pw = new Controls.SecretInput("Vault password");
        Label err = new Label();
        err.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");

        HBox btns = new HBox(10);
        btns.setAlignment(Pos.CENTER);
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("btn-secondary");
        cancel.setOnAction(e -> d.close());
        Button unlock = new Button("Unlock");
        unlock.getStyleClass().add("btn-primary");
        Runnable run = () -> {
            char[] c = pw.getChars();
            unlock.setDisable(true);
            unlock.setText("Deriving key...");
            ctx.getBackgroundExecutor().submit(() -> {
                try {
                    ctx.getVaultService().unlockVault(v.id(), c);
                    Platform.runLater(() -> {
                        d.close();
                        refresh();
                        showManageVaultDialog(v);
                    });
                } catch (Exception ex) {
                    Platform.runLater(() -> {
                        unlock.setDisable(false);
                        unlock.setText("Unlock");
                        err.setText("Incorrect password or corrupted vault metadata.");
                        pw.clear();
                    });
                }
            });
        };
        unlock.setOnAction(e -> run.run());
        pw.setOnAction(e -> run.run());
        btns.getChildren().addAll(cancel, unlock);
        box.getChildren().addAll(Icons.fill(Icons.VAULT, 30, Icons.PURPLE), title, pw, err, btns);
        d.setScene(styledScene(box, 440, 270));
        d.show();
    }

    private void showManageVaultDialog(EncryptedVault v) {
        VaultContainer.UnlockedVault uv = ctx.getVaultService().getUnlockedVault(v.id());
        if (uv == null) {
            showUnlockVaultDialog(v);
            return;
        }
        Stage d = modal("Vault — " + v.name(), 780, 520);
        d.setResizable(true);
        BorderPane root = new BorderPane();
        root.getStyleClass().add("app-root");
        root.setPadding(new Insets(20));

        ObservableList<VaultEntry> entryList = FXCollections.observableArrayList(uv.getEntries());
        TableView<VaultEntry> tv = new TableView<>(entryList);
        tv.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        tv.setPlaceholder(Controls.emptyState(Icons.VAULT, "Vault is Empty",
                "Import files or folders to encrypt them with AES-256-GCM. Originals remain untouched until you confirm.", null));

        TableColumn<VaultEntry, String> cName = new TableColumn<>("Path inside Vault");
        cName.setCellValueFactory(cd -> new SimpleStringProperty(cd.getValue().relativePath()));
        TableColumn<VaultEntry, String> cType = new TableColumn<>("Type");
        cType.setMaxWidth(85);
        cType.setCellValueFactory(cd -> new SimpleStringProperty(cd.getValue().directory() ? "Folder" : "File"));
        TableColumn<VaultEntry, String> cOrig = new TableColumn<>("Original");
        cOrig.setMaxWidth(95);
        cOrig.setCellValueFactory(cd -> new SimpleStringProperty(FormatUtils.formatBytes(cd.getValue().originalSize())));
        TableColumn<VaultEntry, String> cEnc = new TableColumn<>("Encrypted");
        cEnc.setMaxWidth(95);
        cEnc.setCellValueFactory(cd -> new SimpleStringProperty(FormatUtils.formatBytes(cd.getValue().encryptedSize())));
        TableColumn<VaultEntry, String> cHash = new TableColumn<>("SHA-256 (Prefix)");
        cHash.setMaxWidth(150);
        cHash.setCellValueFactory(cd -> {
            String h = cd.getValue().sha256Hex();
            return new SimpleStringProperty(h != null && h.length() >= 12 ? h.substring(0, 12) + "…" : "—");
        });
        tv.getColumns().setAll(List.of(cName, cType, cOrig, cEnc, cHash));

        Label statusLabel = new Label("Vault unlocked in memory. Originals are preserved on import.");
        statusLabel.getStyleClass().add("muted-text");
        ProgressBar progress = new ProgressBar(0);
        progress.setMaxWidth(Double.MAX_VALUE);
        progress.setVisible(false);
        progress.setManaged(false);
        AtomicBoolean cancelled = new AtomicBoolean(false);

        HBox topBar = new HBox(10);
        topBar.setAlignment(Pos.CENTER_LEFT);
        Label t = new Label(v.name());
        t.setStyle("-fx-font-size: 18px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Region sp = new Region();
        HBox.setHgrow(sp, Priority.ALWAYS);

        Button impFile = new Button("Import File");
        impFile.getStyleClass().add("btn-primary");
        impFile.setOnAction(e -> {
            FileChooser fc = new FileChooser();
            fc.setTitle("Import File into Encrypted Vault");
            File f = fc.showOpenDialog(d);
            if (f != null) runImport(v, f.toPath(), entryList, statusLabel, progress, cancelled);
        });

        Button impDir = new Button("Import Folder");
        impDir.getStyleClass().add("btn-secondary");
        impDir.setOnAction(e -> {
            DirectoryChooser dc = new DirectoryChooser();
            dc.setTitle("Import Folder into Encrypted Vault");
            File f = dc.showDialog(d);
            if (f != null) runImport(v, f.toPath(), entryList, statusLabel, progress, cancelled);
        });

        Button verifyBtn = new Button("Verify Integrity");
        verifyBtn.getStyleClass().add("btn-secondary");
        verifyBtn.setOnAction(e -> {
            statusLabel.setText("Verifying GCM authentication tags and SHA-256 digests...");
            ctx.getBackgroundExecutor().submit(() -> {
                try {
                    VaultService.VaultVerifyReport rep = ctx.getVaultService().verifyVaultIntegrity(v.id());
                    Platform.runLater(() -> {
                        if (rep.allHealthy()) {
                            statusLabel.setText("✓ Verified " + rep.verifiedFiles() + "/" + rep.totalFiles() + " encrypted files.");
                        } else {
                            statusLabel.setText("⚠ Integrity issues detected: " + rep.failures().size());
                            Controls.showError(d, "Integrity Issues", String.join("\n", rep.failures()));
                        }
                    });
                } catch (Exception ex) {
                    Platform.runLater(() -> Controls.showError(d, "Verify Failed", ex.getMessage()));
                }
            });
        });

        Button exportAll = new Button("Export All");
        exportAll.getStyleClass().add("btn-secondary");
        exportAll.setOnAction(e -> {
            DirectoryChooser dc = new DirectoryChooser();
            dc.setTitle("Choose Destination Folder to Decrypt & Export");
            File dest = dc.showDialog(d);
            if (dest != null) {
                statusLabel.setText("Decrypting and verifying...");
                ctx.getBackgroundExecutor().submit(() -> {
                    try {
                        int count = ctx.getVaultService().exportAll(v.id(), dest.toPath(), cancelled);
                        Platform.runLater(() -> {
                            statusLabel.setText("✓ Exported and verified " + count + " item(s) to " + dest.getAbsolutePath());
                            Controls.showInfo(d, "Export Complete", "Decrypted Successfully",
                                    "Exported " + count + " item(s) to:\n" + dest.getAbsolutePath());
                        });
                    } catch (Exception ex) {
                        Platform.runLater(() -> Controls.showError(d, "Export Failed", ex.getMessage()));
                    }
                });
            }
        });

        topBar.getChildren().addAll(Icons.fill(Icons.VAULT, 22, Icons.PURPLE), t, sp, impFile, impDir, verifyBtn, exportAll);
        BorderPane.setMargin(topBar, new Insets(0, 0, 12, 0));

        VBox bottom = new VBox(8);
        HBox bRow = new HBox(10);
        bRow.setAlignment(Pos.CENTER_LEFT);
        Button lockClose = new Button("Lock & Close Vault");
        lockClose.getStyleClass().add("btn-secondary");
        lockClose.setOnAction(e -> {
            ctx.getVaultService().lockVault(v.id());
            d.close();
            refresh();
        });
        Region bsp = new Region();
        HBox.setHgrow(bsp, Priority.ALWAYS);
        Button rotateRec = new Button("Rotate Recovery Key");
        rotateRec.getStyleClass().add("btn-secondary");
        rotateRec.setOnAction(e -> showRotateVaultRecoveryDialog(d, v));
        bRow.getChildren().addAll(statusLabel, bsp, rotateRec, lockClose);
        bottom.getChildren().addAll(progress, bRow);
        BorderPane.setMargin(bottom, new Insets(12, 0, 0, 0));

        root.setTop(topBar);
        root.setCenter(tv);
        root.setBottom(bottom);

        d.setScene(styledScene(root, 800, 520));
        d.show();
    }

    private void runImport(EncryptedVault v, Path source, ObservableList<VaultEntry> entryList,
                           Label statusLabel, ProgressBar progress, AtomicBoolean cancelled) {
        cancelled.set(false);
        progress.setVisible(true);
        progress.setManaged(true);
        progress.setProgress(-1);
        statusLabel.setText("Encrypting with AES-256-GCM...");
        ctx.getBackgroundExecutor().submit(() -> {
            try {
                ctx.getVaultService().importPath(v.id(), source, cancelled, p ->
                        Platform.runLater(() -> statusLabel.setText(
                                "Encrypting (" + p.currentFileIndex() + "/" + p.totalFiles() + "): "
                                        + p.currentFileName() + " · " + FormatUtils.formatBytes(p.bytesProcessed()))));
                Platform.runLater(() -> {
                    progress.setVisible(false);
                    progress.setManaged(false);
                    VaultContainer.UnlockedVault uv = ctx.getVaultService().getUnlockedVault(v.id());
                    if (uv != null) entryList.setAll(uv.getEntries());
                    statusLabel.setText("✓ Encrypted & verified. Original files were preserved at source.");
                    refresh();
                });
            } catch (Exception ex) {
                Platform.runLater(() -> {
                    progress.setVisible(false);
                    progress.setManaged(false);
                    statusLabel.setText("Import failed: " + ex.getMessage());
                    Controls.showError(getScene().getWindow(), "Import Failed", ex.getMessage());
                });
            }
        });
    }

    private void handleBackup(EncryptedVault v) {
        DirectoryChooser dc = new DirectoryChooser();
        dc.setTitle("Choose Destination Folder for Vault Backup");
        File dest = dc.showDialog(getScene().getWindow());
        if (dest == null) return;
        ctx.getBackgroundExecutor().submit(() -> {
            try {
                Path backupPath = ctx.getVaultService().backupVault(v.id(), dest.toPath());
                Platform.runLater(() -> {
                    refresh();
                    Controls.showInfo(getScene().getWindow(), "Backup Created", "Vault Backup Complete",
                            "Encrypted backup saved to:\n" + backupPath);
                });
            } catch (Exception ex) {
                Platform.runLater(() -> Controls.showError(getScene().getWindow(), "Backup Failed", ex.getMessage()));
            }
        });
    }

    private void showChangeVaultPasswordDialog(EncryptedVault v) {
        Stage d = modal("Change Vault Password — " + v.name(), 440, 310);
        VBox box = new VBox(12);
        box.getStyleClass().add("app-root");
        box.setPadding(new Insets(24));
        Label title = new Label("Change Password: " + v.name());
        title.setStyle("-fx-font-size: 16px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Controls.SecretInput cur = new Controls.SecretInput("Current vault password");
        Controls.SecretInput np = new Controls.SecretInput("New vault password");
        Controls.SecretInput cp = new Controls.SecretInput("Confirm new password");
        Label err = new Label();
        err.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");
        Button ok = new Button("Re-wrap Vault Key");
        ok.getStyleClass().add("btn-primary");
        ok.setOnAction(e -> {
            ok.setDisable(true);
            ctx.getBackgroundExecutor().submit(() -> {
                try {
                    ctx.getVaultService().changeVaultPassword(v.id(), cur.getChars(), np.getChars(), cp.getChars());
                    Platform.runLater(() -> {
                        d.close();
                        Controls.showInfo(getScene().getWindow(), "Success", "Vault Password Changed",
                                "The Master Vault Key has been re-wrapped under your new password.");
                    });
                } catch (Exception ex) {
                    Platform.runLater(() -> {
                        ok.setDisable(false);
                        err.setText(ex.getMessage());
                    });
                }
            });
        });
        box.getChildren().addAll(title, cur, np, cp, err, ok);
        d.setScene(styledScene(box, 440, 320));
        d.show();
    }

    private void showRecoverVaultDialog(EncryptedVault v) {
        Stage d = modal("Recover Vault — " + v.name(), 460, 340);
        VBox box = new VBox(12);
        box.getStyleClass().add("app-root");
        box.setPadding(new Insets(24));
        Label title = new Label("Recover Vault via Recovery Key");
        title.setStyle("-fx-font-size: 16px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label note = new Label("Unwraps the real AES-256 Master Vault Key and re-wraps it under your replacement password.");
        note.setWrapText(true);
        note.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 12px;");
        TextField rk = new TextField();
        rk.setPromptText("FLK-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX");
        rk.getStyleClass().add("mono");
        Controls.SecretInput np = new Controls.SecretInput("New vault password");
        Controls.SecretInput cp = new Controls.SecretInput("Confirm new password");
        Label err = new Label();
        err.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");
        Button ok = new Button("Recover & Reset Password");
        ok.getStyleClass().add("btn-primary");
        ok.setOnAction(e -> {
            ok.setDisable(true);
            ctx.getBackgroundExecutor().submit(() -> {
                try {
                    ctx.getVaultService().recoverVaultWithRecoveryKey(v.id(), rk.getText(), np.getChars(), cp.getChars());
                    Platform.runLater(() -> {
                        d.close();
                        refresh();
                        Controls.showInfo(getScene().getWindow(), "Vault Recovered", "Key Recovered Successfully",
                                "Vault key unwrapped via recovery key and re-wrapped under your new password.");
                    });
                } catch (Exception ex) {
                    Platform.runLater(() -> {
                        ok.setDisable(false);
                        err.setText("Invalid recovery key or corrupted vault.");
                    });
                }
            });
        });
        box.getChildren().addAll(title, note, rk, np, cp, err, ok);
        d.setScene(styledScene(box, 460, 360));
        d.show();
    }

    private void showRotateVaultRecoveryDialog(Stage owner, EncryptedVault v) {
        Stage d = new Stage();
        d.initOwner(owner);
        d.initModality(Modality.WINDOW_MODAL);
        d.setTitle("Rotate Vault Recovery Key");
        VBox box = new VBox(12);
        box.getStyleClass().add("app-root");
        box.setPadding(new Insets(24));
        Label title = new Label("Confirm Vault Password");
        title.setStyle("-fx-font-size: 16px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Controls.SecretInput pw = new Controls.SecretInput("Current vault password");
        Label err = new Label();
        err.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");
        Button ok = new Button("Generate New Recovery Key");
        ok.getStyleClass().add("btn-primary");
        ok.setOnAction(e -> {
            ctx.getBackgroundExecutor().submit(() -> {
                try {
                    String newKey = ctx.getVaultService().rotateVaultRecoveryKey(v.id(), pw.getChars());
                    Platform.runLater(() -> {
                        d.close();
                        Controls.copyToClipboard(newKey);
                        Controls.showInfo(owner, "Recovery Key Rotated", "New Key (Copied to Clipboard)",
                                "Save this key offline. The previous recovery key is now invalidated:\n\n" + newKey);
                    });
                } catch (Exception ex) {
                    Platform.runLater(() -> err.setText("Incorrect password."));
                }
            });
        });
        box.getChildren().addAll(title, pw, err, ok);
        d.setScene(styledScene(box, 420, 230));
        d.show();
    }

    private Stage modal(String title, double w, double h) {
        Stage d = new Stage();
        d.initOwner(getScene().getWindow());
        d.initModality(Modality.WINDOW_MODAL);
        d.setTitle(title);
        return d;
    }

    private static Scene styledScene(javafx.scene.Parent root, double w, double h) {
        Scene s = new Scene(root, w, h);
        if (Controls.stylesheetUrl() != null) s.getStylesheets().add(Controls.stylesheetUrl());
        return s;
    }
}
