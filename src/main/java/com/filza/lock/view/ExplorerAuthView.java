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
 *   --action=view --path="..."    (Android App Lock-style temporary view & open, with Relock button)
 *   --action=unlock --path="..."  (Choose temporary view or permanent unlock)
 *   --action=lock --path="..."    (Lock or relock)
 */
public final class ExplorerAuthView extends BorderPane {
    private final AppContext ctx;
    private final Path targetPath;
    private final Runnable onClose;
    private final VBox card = new VBox(14);

    public ExplorerAuthView(AppContext ctx, String action, Path targetPath, Runnable onClose) {
        this.ctx = ctx;
        this.targetPath = targetPath.toAbsolutePath().normalize();
        this.onClose = onClose;

        getStyleClass().add("app-root");

        HBox topBar = new HBox(8);
        topBar.getStyleClass().add("welcome-bar");
        topBar.setAlignment(Pos.CENTER_LEFT);
        String modeLabel = switch (action) {
            case "view" -> "View (PIN)";
            case "unlock" -> "Unlock";
            default -> "Lock";
        };
        Label header = new Label("FilzaLock — Explorer " + modeLabel);
        header.getStyleClass().add("mono");
        header.setStyle("-fx-text-fill: #C9A8F5; -fx-font-size: 12px;");
        topBar.getChildren().add(header);
        setTop(topBar);

        card.getStyleClass().add("surface-card");
        card.setMaxWidth(490);
        card.setPadding(new Insets(24, 28, 22, 28));
        card.setAlignment(Pos.CENTER);

        setCenter(new StackPane(card));

        if (!ctx.getAuthService().isSetupComplete()) {
            showSimpleMessage(Icons.ALERT, Icons.WARNING, "Setup Required",
                    "Please open FilzaLock and complete first-time setup before using Explorer integration.");
            return;
        }

        Optional<ProtectedItem> existing = ctx.getLockService().findByPath(this.targetPath);
        if ("view".equals(action) || "unlock".equals(action)) {
            if (existing.isEmpty()) {
                // Not protected yet — offer to open directly or lock it!
                if ("view".equals(action)) {
                    showNotProtectedViewPrompt();
                } else {
                    showSimpleMessage(Icons.INFO, Icons.LAVENDER, "Not Protected",
                            "This item is not currently managed by FilzaLock:\n" + this.targetPath);
                }
            } else {
                showUnlockOrViewForm(existing.get(), "view".equals(action));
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

    private void showNotProtectedViewPrompt() {
        card.getChildren().clear();
        String name = targetPath.getFileName() != null ? targetPath.getFileName().toString() : targetPath.toString();
        Label title = new Label("\"" + name + "\" is Not Locked");
        title.setWrapText(true);
        title.setStyle("-fx-font-size: 17px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label desc = new Label("You can open it normally or protect it with a FilzaLock PIN / password.");
        desc.setWrapText(true);
        desc.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 12.5px; -fx-text-alignment: center;");

        HBox btns = new HBox(10);
        btns.setAlignment(Pos.CENTER);
        Button lockBtn = new Button("Lock This Item");
        lockBtn.getStyleClass().add("btn-secondary");
        lockBtn.setOnAction(e -> showLockForm());

        Button openBtn = new Button("Open Normally");
        openBtn.getStyleClass().add("btn-primary");
        openBtn.setOnAction(e -> {
            try {
                new ProcessBuilder("explorer.exe", targetPath.toString()).start();
            } catch (Exception ignored) {}
            onClose.run();
        });
        btns.getChildren().addAll(lockBtn, openBtn);
        card.getChildren().addAll(Icons.fill(Icons.INFO, 32, Icons.LAVENDER), title, desc, btns);
    }

    private void showUnlockOrViewForm(ProtectedItem item, boolean preferView) {
        card.getChildren().clear();
        Label title = new Label((preferView ? "View \"" : "Unlock \"") + item.name() + "\"");
        title.setWrapText(true);
        title.setStyle("-fx-font-size: 17px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8; -fx-text-alignment: center;");
        Label pathLbl = new Label(FormatUtils.truncateMiddle(item.path(), 56));
        pathLbl.getStyleClass().add("mono");
        pathLbl.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 11px;");

        Controls.SecretInput pwInput = new Controls.SecretInput("Enter PIN or password");
        Label statusLbl = new Label();
        statusLbl.setWrapText(true);
        statusLbl.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");
        statusLbl.setVisible(false);
        statusLbl.setManaged(false);

        HBox buttons = new HBox(10);
        buttons.setAlignment(Pos.CENTER);
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("btn-secondary");
        cancel.setOnAction(e -> onClose.run());

        Button permUnlockBtn = new Button("Permanent Unlock");
        permUnlockBtn.getStyleClass().add("btn-danger");

        Button viewOpenBtn = new Button("View & Open");
        viewOpenBtn.getStyleClass().add("btn-primary");

        Runnable doView = () -> {
            char[] pw = pwInput.getChars();
            if (pw.length == 0) {
                showErr(statusLbl, "Please enter your PIN or password.");
                return;
            }
            viewOpenBtn.setDisable(true);
            permUnlockBtn.setDisable(true);
            viewOpenBtn.setText("Opening...");
            ctx.getBackgroundExecutor().submit(() -> {
                try {
                    LockService.OperationResult res = ctx.getLockService().unlockAndView(item.id(), pw);
                    Platform.runLater(() -> {
                        if (res.success()) {
                            showViewingRelockPanel(res.item() != null ? res.item() : item, res.message());
                        } else {
                            viewOpenBtn.setDisable(false);
                            permUnlockBtn.setDisable(false);
                            viewOpenBtn.setText("View & Open");
                            showErr(statusLbl, res.message());
                            pwInput.clear();
                            pwInput.focusInput();
                        }
                    });
                } catch (Throwable t) {
                    Platform.runLater(() -> {
                        viewOpenBtn.setDisable(false);
                        permUnlockBtn.setDisable(false);
                        viewOpenBtn.setText("View & Open");
                        showErr(statusLbl, "Error: " + (t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName()));
                    });
                }
            });
        };

        Runnable doPermanentUnlock = () -> {
            char[] pw = pwInput.getChars();
            if (pw.length == 0) {
                showErr(statusLbl, "Please enter your PIN or password.");
                return;
            }
            viewOpenBtn.setDisable(true);
            permUnlockBtn.setDisable(true);
            permUnlockBtn.setText("Removing...");
            ctx.getBackgroundExecutor().submit(() -> {
                try {
                    LockService.OperationResult res = ctx.getLockService().removeProtection(item.id(), pw);
                    Platform.runLater(() -> {
                        if (res.success()) {
                            showSimpleMessage(Icons.UNLOCK, Icons.SUCCESS, "Permanently Unlocked",
                                    res.message() + "\nThis item is no longer protected by FilzaLock.");
                        } else {
                            viewOpenBtn.setDisable(false);
                            permUnlockBtn.setDisable(false);
                            permUnlockBtn.setText("Permanent Unlock");
                            showErr(statusLbl, res.message());
                            pwInput.clear();
                            pwInput.focusInput();
                        }
                    });
                } catch (Throwable t) {
                    Platform.runLater(() -> {
                        viewOpenBtn.setDisable(false);
                        permUnlockBtn.setDisable(false);
                        permUnlockBtn.setText("Permanent Unlock");
                        showErr(statusLbl, "Error: " + (t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName()));
                    });
                }
            });
        };

        viewOpenBtn.setOnAction(e -> doView.run());
        permUnlockBtn.setOnAction(e -> doPermanentUnlock.run());
        pwInput.setOnAction(e -> doView.run());

        buttons.getChildren().addAll(cancel, permUnlockBtn, viewOpenBtn);

        Label note = new Label("View & Open unlocks temporarily so you can read the file, then relock with one click. Permanent Unlock removes FilzaLock protection.");
        note.setWrapText(true);
        note.setStyle("-fx-text-fill: #8E8398; -fx-font-size: 11px; -fx-text-alignment: center;");

        card.getChildren().addAll(Icons.fill(Icons.LOCK, 32, Icons.PURPLE), title, pathLbl, pwInput, statusLbl, buttons, note);
        Platform.runLater(pwInput::focusInput);
    }

    private void showViewingRelockPanel(ProtectedItem item, String message) {
        card.getChildren().clear();
        Label title = new Label("Viewing \"" + item.name() + "\"");
        title.setWrapText(true);
        title.setStyle("-fx-font-size: 17px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label desc = new Label(message + "\n\nWhen you finish reading/editing, close the viewer and click Relock Now.");
        desc.setWrapText(true);
        desc.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 12.5px; -fx-text-alignment: center;");

        HBox btns = new HBox(10);
        btns.setAlignment(Pos.CENTER);
        Button keepOpen = new Button("Leave Open");
        keepOpen.getStyleClass().add("btn-secondary");
        keepOpen.setOnAction(e -> onClose.run());

        Button relockNow = new Button("Done Viewing — Relock Now");
        relockNow.getStyleClass().add("btn-primary");
        relockNow.setOnAction(e -> {
            relockNow.setDisable(true);
            relockNow.setText("Relocking...");
            ctx.getBackgroundExecutor().submit(() -> {
                try {
                    LockService.OperationResult res = ctx.getLockService().relockItem(item.id());
                    Platform.runLater(() -> showSimpleMessage(
                            res.success() ? Icons.LOCK : Icons.ALERT,
                            res.success() ? Icons.SUCCESS : Icons.DANGER,
                            res.success() ? "Relocked" : "Relock Failed",
                            res.message()
                    ));
                } catch (Throwable t) {
                    Platform.runLater(() -> showSimpleMessage(Icons.ALERT, Icons.DANGER, "Relock Error",
                            t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName()));
                }
            });
        });

        btns.getChildren().addAll(keepOpen, relockNow);
        card.getChildren().addAll(Icons.fill(Icons.UNLOCK, 34, Icons.SUCCESS), title, desc, btns);
    }

    private void showRelockConfirm(ProtectedItem item) {
        card.getChildren().clear();
        Label title = new Label("Relock \"" + item.name() + "\"?");
        title.setStyle("-fx-font-size: 18px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label desc = new Label("Reapply restrictive NTFS permissions using the existing PIN / password.");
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
                try {
                    LockService.OperationResult res = ctx.getLockService().relockItem(item.id());
                    Platform.runLater(() -> showSimpleMessage(
                            res.success() ? Icons.LOCK : Icons.ALERT,
                            res.success() ? Icons.SUCCESS : Icons.DANGER,
                            res.success() ? "Relocked" : "Relock Failed",
                            res.message()
                    ));
                } catch (Throwable t) {
                    Platform.runLater(() -> showSimpleMessage(Icons.ALERT, Icons.DANGER, "Relock Error",
                            t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName()));
                }
            });
        });
        buttons.getChildren().addAll(cancel, lock);
        card.getChildren().addAll(Icons.fill(Icons.LOCK, 32, Icons.PURPLE), title, desc, buttons);
    }

    private void showLockForm() {
        card.getChildren().clear();
        String name = targetPath.getFileName() != null ? targetPath.getFileName().toString() : targetPath.toString();
        Label title = new Label("Lock \"" + name + "\"");
        title.setWrapText(true);
        title.setStyle("-fx-font-size: 17px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label pathLbl = new Label(FormatUtils.truncateMiddle(targetPath.toString(), 56));
        pathLbl.getStyleClass().add("mono");
        pathLbl.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 11px;");

        Controls.SecretInput pw1 = new Controls.SecretInput("Set PIN or password (min. 6 characters)");
        Controls.SecretInput pw2 = new Controls.SecretInput("Confirm PIN or password");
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
                showErr(statusLbl, err);
                SensitiveData.wipe(a);
                SensitiveData.wipe(b);
                return;
            }
            String rk = genRec.isSelected() ? ctx.getAuthService().generateNewRecoveryKey() : null;
            lockBtn.setDisable(true);
            lockBtn.setText("Locking...");
            ctx.getBackgroundExecutor().submit(() -> {
                try {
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
                            showErr(statusLbl, res.message());
                        }
                    });
                } catch (Throwable t) {
                    Platform.runLater(() -> {
                        lockBtn.setDisable(false);
                        lockBtn.setText("Lock Item");
                        showErr(statusLbl, "Lock error: " + (t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName()));
                    });
                }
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

    private static void showErr(Label lbl, String msg) {
        lbl.setText(msg);
        lbl.setVisible(true);
        lbl.setManaged(true);
    }
}
