package com.filza.lock.view;

import com.filza.lock.app.AppContext;
import com.filza.lock.model.LockStatus;
import com.filza.lock.model.ProtectedItem;
import com.filza.lock.security.PasswordPolicy;
import com.filza.lock.security.SensitiveData;
import com.filza.lock.service.LockService;
import com.filza.lock.util.FormatUtils;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;

import java.nio.file.Path;
import java.util.Optional;

/**
 * Compact dedicated dialog launched from Windows File Explorer's right-click context menu:
 *   --action=lock --path="..."
 *   --action=unlock --path="..."
 */
public final class ExplorerAuthView extends BorderPane {
    private final AppContext ctx;
    private final String action;
    private final Path targetPath;
    private final Runnable onClose;
    private final VBox card = new VBox(14);

    public ExplorerAuthView(AppContext ctx, String action, Path targetPath, Runnable onClose) {
        this.ctx = ctx;
        this.action = action;
        this.targetPath = targetPath.toAbsolutePath().normalize();
        this.onClose = onClose;

        getStyleClass().add("app-root");

        HBox topBar = new HBox(8);
        topBar.getStyleClass().add("welcome-bar");
        topBar.setAlignment(Pos.CENTER_LEFT);
        Label header = new Label("FilzaLock — Explorer " + ("unlock".equals(action) ? "Unlock" : "Lock"));
        header.getStyleClass().add("mono");
        header.setStyle("-fx-text-fill: #C9A8F5; -fx-font-size: 12px;");
        topBar.getChildren().add(header);
        setTop(topBar);

        card.getStyleClass().add("surface-card");
        card.setMaxWidth(480);
        card.setPadding(new Insets(24, 28, 22, 28));
        card.setAlignment(Pos.CENTER);

        setCenter(new StackPane(card));

        if (!ctx.getAuthService().isSetupComplete()) {
            showSimpleMessage(Icons.ALERT, Icons.WARNING, "Setup Required",
                    "Please open FilzaLock and complete first-time setup before using Explorer integration.");
            return;
        }

        Optional<ProtectedItem> existing = ctx.getLockService().findByPath(this.targetPath);
        if ("unlock".equals(action)) {
            if (existing.isEmpty()) {
                showSimpleMessage(Icons.INFO, Icons.LAVENDER, "Not Protected",
                        "This item is not currently managed by FilzaLock:\n" + this.targetPath);
            } else {
                showUnlockForm(existing.get());
            }
        } else {
            if (existing.isPresent()) {
                ProtectedItem item = existing.get();
                if (item.status() == LockStatus.UNLOCKED) {
                    showRelockConfirm(item);
                } else {
                    showSimpleMessage(Icons.LOCK, Icons.SUCCESS, "Already Locked",
                            "\"" + item.name() + "\" is already locked in FilzaLock.");
                }
            } else {
                showLockForm();
            }
        }
    }

    private void showUnlockForm(ProtectedItem item) {
        card.getChildren().clear();
        Label title = new Label("Unlock \"" + item.name() + "\"");
        title.setStyle("-fx-font-size: 18px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label pathLbl = new Label(FormatUtils.truncateMiddle(item.path(), 56));
        pathLbl.getStyleClass().add("mono");
        pathLbl.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 11px;");

        Controls.SecretInput pwInput = new Controls.SecretInput("Enter item password");
        Label statusLbl = new Label();
        statusLbl.setWrapText(true);
        statusLbl.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");
        statusLbl.setVisible(false);
        statusLbl.setManaged(false);

        HBox buttons = new HBox(10);
        buttons.setAlignment(Pos.CENTER_RIGHT);
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("btn-secondary");
        cancel.setOnAction(e -> onClose.run());

        Button unlock = new Button("Unlock");
        unlock.getStyleClass().add("btn-primary");
        Runnable run = () -> {
            char[] pw = pwInput.getChars();
            unlock.setDisable(true);
            unlock.setText("Unlocking...");
            ctx.getBackgroundExecutor().submit(() -> {
                LockService.OperationResult res = ctx.getLockService().unlockItem(item.id(), pw);
                Platform.runLater(() -> {
                    if (res.success()) {
                        showSimpleMessage(Icons.UNLOCK, Icons.SUCCESS, "Unlocked",
                                "\"" + item.name() + "\" is now unlocked and accessible.");
                    } else {
                        unlock.setDisable(false);
                        unlock.setText("Unlock");
                        statusLbl.setText(res.message());
                        statusLbl.setVisible(true);
                        statusLbl.setManaged(true);
                        pwInput.clear();
                    }
                });
            });
        };
        unlock.setOnAction(e -> run.run());
        pwInput.setOnAction(e -> run.run());
        buttons.getChildren().addAll(cancel, unlock);

        Label note = new Label("Note: Temporary ACL restoration makes the item accessible until you relock it.");
        note.setWrapText(true);
        note.setStyle("-fx-text-fill: #7F7487; -fx-font-size: 11px;");

        card.getChildren().addAll(Icons.fill(Icons.LOCK, 32, Icons.PURPLE), title, pathLbl, pwInput, statusLbl, buttons, note);
        Platform.runLater(pwInput::focusInput);
    }

    private void showRelockConfirm(ProtectedItem item) {
        card.getChildren().clear();
        Label title = new Label("Relock \"" + item.name() + "\"?");
        title.setStyle("-fx-font-size: 18px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label desc = new Label("Reapply restrictive NTFS permissions using the existing item password.");
        desc.setWrapText(true);
        desc.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 12.5px; -fx-text-alignment: center;");

        HBox buttons = new HBox(10);
        buttons.setAlignment(Pos.CENTER);
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("btn-secondary");
        cancel.setOnAction(e -> onClose.run());

        Button lock = new Button("Relock Now");
        lock.getStyleClass().add("btn-primary");
        lock.setOnAction(e -> {
            lock.setDisable(true);
            ctx.getBackgroundExecutor().submit(() -> {
                LockService.OperationResult res = ctx.getLockService().relockItem(item.id());
                Platform.runLater(() -> showSimpleMessage(
                        res.success() ? Icons.LOCK : Icons.ALERT,
                        res.success() ? Icons.SUCCESS : Icons.DANGER,
                        res.success() ? "Relocked" : "Relock Failed",
                        res.message()
                ));
            });
        });
        buttons.getChildren().addAll(cancel, lock);
        card.getChildren().addAll(Icons.fill(Icons.LOCK, 32, Icons.PURPLE), title, desc, buttons);
    }

    private void showLockForm() {
        card.getChildren().clear();
        String name = targetPath.getFileName() != null ? targetPath.getFileName().toString() : targetPath.toString();
        Label title = new Label("Lock \"" + name + "\"");
        title.setStyle("-fx-font-size: 18px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label pathLbl = new Label(FormatUtils.truncateMiddle(targetPath.toString(), 56));
        pathLbl.getStyleClass().add("mono");
        pathLbl.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 11px;");

        Controls.SecretInput pw1 = new Controls.SecretInput("Set password (min. 8 characters)");
        Controls.SecretInput pw2 = new Controls.SecretInput("Confirm password");
        CheckBox genRec = new CheckBox("Generate an item-specific recovery key");
        Label statusLbl = new Label();
        statusLbl.setWrapText(true);
        statusLbl.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");
        statusLbl.setVisible(false);
        statusLbl.setManaged(false);

        HBox buttons = new HBox(10);
        buttons.setAlignment(Pos.CENTER_RIGHT);
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("btn-secondary");
        cancel.setOnAction(e -> onClose.run());

        Button lockBtn = new Button("Lock Item");
        lockBtn.getStyleClass().add("btn-primary");
        lockBtn.setOnAction(e -> {
            char[] a = pw1.getChars();
            char[] b = pw2.getChars();
            String err = PasswordPolicy.validate(a, b);
            if (err != null) {
                statusLbl.setText(err);
                statusLbl.setVisible(true);
                statusLbl.setManaged(true);
                SensitiveData.wipe(a);
                SensitiveData.wipe(b);
                return;
            }
            String rk = genRec.isSelected() ? ctx.getAuthService().generateNewRecoveryKey() : null;
            lockBtn.setDisable(true);
            lockBtn.setText("Locking...");
            ctx.getBackgroundExecutor().submit(() -> {
                LockService.OperationResult res = ctx.getLockService().lockNewItem(targetPath, a, b, rk);
                Platform.runLater(() -> {
                    if (res.success()) {
                        String msg = res.message();
                        if (rk != null) {
                            Controls.copyToClipboard(rk);
                            msg += "\n\nItem Recovery Key (copied to clipboard — save offline):\n" + rk;
                        }
                        showSimpleMessage(Icons.LOCK, Icons.SUCCESS, "Item Locked", msg);
                    } else {
                        lockBtn.setDisable(false);
                        lockBtn.setText("Lock Item");
                        statusLbl.setText(res.message());
                        statusLbl.setVisible(true);
                        statusLbl.setManaged(true);
                    }
                });
            });
        });
        buttons.getChildren().addAll(cancel, lockBtn);

        card.getChildren().addAll(Icons.fill(Icons.LOCK, 32, Icons.PURPLE), title, pathLbl, pw1, pw2, genRec, statusLbl, buttons);
    }

    private void showSimpleMessage(String icon, String color, String title, String msg) {
        card.getChildren().clear();
        Label t = new Label(title);
        t.setStyle("-fx-font-size: 18px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label m = new Label(msg);
        m.setWrapText(true);
        m.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 12.5px; -fx-text-alignment: center;");
        Region sp = new Region();
        VBox.setVgrow(sp, Priority.NEVER);
        Button ok = new Button("Close");
        ok.getStyleClass().add("btn-primary");
        ok.setOnAction(e -> onClose.run());
        card.getChildren().addAll(Icons.fill(icon, 34, color), t, m, sp, ok);
    }
}
