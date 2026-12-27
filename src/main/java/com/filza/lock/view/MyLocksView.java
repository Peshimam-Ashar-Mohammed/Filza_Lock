package com.filza.lock.view;

import com.filza.lock.app.AppContext;
import com.filza.lock.model.ItemType;
import com.filza.lock.model.LockStatus;
import com.filza.lock.model.ProtectedItem;
import com.filza.lock.security.PasswordPolicy;
import com.filza.lock.security.SensitiveData;
import com.filza.lock.service.LockService;
import com.filza.lock.util.FormatUtils;
import javafx.application.Platform;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.ContextMenu;
import javafx.scene.control.Label;
import javafx.scene.control.MenuItem;
import javafx.scene.control.SeparatorMenuItem;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.Modality;
import javafx.stage.Stage;

import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/**
 * Full item management view with search, filtering, sorting, lock/unlock, password change,
 * recovery reset, inspection details, safe protection removal, and non-destructive list removal.
 */
public final class MyLocksView extends BorderPane {
    private final AppContext ctx;
    private final Runnable onOpenLockDialog;
    private final TableView<ProtectedItem> table = new TableView<>();
    private final ObservableList<ProtectedItem> rows = FXCollections.observableArrayList();
    private final TextField searchField = new TextField();
    private final ComboBox<String> statusFilter = new ComboBox<>();
    private final ComboBox<String> sortBox = new ComboBox<>();
    private final Label countLabel = new Label();

    public MyLocksView(AppContext ctx, Runnable onOpenLockDialog) {
        this.ctx = ctx;
        this.onOpenLockDialog = onOpenLockDialog;

        setPadding(new Insets(26, 30, 26, 30));
        setStyle("-fx-background-color: #100D16;");

        VBox top = new VBox(14);
        HBox header = new HBox(12);
        header.setAlignment(Pos.CENTER_LEFT);
        VBox titleCol = new VBox(3);
        Label title = new Label("My Locks");
        title.getStyleClass().add("page-title");
        Label subtitle = new Label("Manage your Standard Lock files and folders. Original paths are preserved.");
        subtitle.getStyleClass().add("page-subtitle");
        titleCol.getChildren().addAll(title, subtitle);

        Region sp = new Region();
        HBox.setHgrow(sp, Priority.ALWAYS);

        Button addBtn = new Button("+ Lock File / Folder");
        addBtn.getStyleClass().add("btn-primary");
        addBtn.setOnAction(e -> onOpenLockDialog.run());
        header.getChildren().addAll(titleCol, sp, addBtn);

        // Toolbar: search + filter + sort
        HBox toolbar = new HBox(10);
        toolbar.setAlignment(Pos.CENTER_LEFT);
        searchField.setPromptText("Search by name or path...");
        searchField.setPrefWidth(270);
        searchField.textProperty().addListener((obs, o, n) -> applyFilters());

        statusFilter.getItems().addAll("All Statuses", "Locked", "Unlocked", "Missing / Error");
        statusFilter.getSelectionModel().selectFirst();
        statusFilter.setOnAction(e -> applyFilters());

        sortBox.getItems().addAll("Newest First", "Name (A–Z)", "Size (Largest)", "Status");
        sortBox.getSelectionModel().selectFirst();
        sortBox.setOnAction(e -> applyFilters());

        Region tsp = new Region();
        HBox.setHgrow(tsp, Priority.ALWAYS);
        countLabel.getStyleClass().add("muted-text");

        Button refreshBtn = new Button();
        refreshBtn.getStyleClass().add("btn-secondary");
        refreshBtn.setGraphic(Icons.fill(Icons.REFRESH, 14, Icons.LAVENDER));
        refreshBtn.setOnAction(e -> refresh());

        toolbar.getChildren().addAll(searchField, statusFilter, sortBox, tsp, countLabel, refreshBtn);
        top.getChildren().addAll(header, toolbar);
        BorderPane.setMargin(top, new Insets(0, 0, 14, 0));
        setTop(top);

        configureTable();
        setCenter(table);

        refresh();
    }

    private void configureTable() {
        table.setItems(rows);
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);

        Button emptyBtn = new Button("Lock First File / Folder");
        emptyBtn.getStyleClass().add("btn-primary");
        emptyBtn.setOnAction(e -> onOpenLockDialog.run());
        table.setPlaceholder(Controls.emptyState(
                Icons.LOCK,
                "No Protected Items Yet",
                "Use Standard Lock to password-protect individual files or folders without encrypting or moving them.",
                emptyBtn
        ));

        TableColumn<ProtectedItem, ProtectedItem> nameCol = new TableColumn<>("Name");
        nameCol.setMinWidth(170);
        nameCol.setCellValueFactory(cd -> new javafx.beans.property.SimpleObjectProperty<>(cd.getValue()));
        nameCol.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(ProtectedItem item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setGraphic(null);
                    setText(null);
                } else {
                    HBox h = new HBox(9);
                    h.setAlignment(Pos.CENTER_LEFT);
                    boolean isDir = item.itemType() == ItemType.FOLDER;
                    Label l = new Label(item.name());
                    l.setStyle("-fx-text-fill: #F2EDF8; -fx-font-weight: bold;");
                    h.getChildren().addAll(Icons.fill(isDir ? Icons.FOLDER : Icons.FILE, 15,
                            isDir ? Icons.WARNING : Icons.LAVENDER), l);
                    setGraphic(h);
                }
            }
        });

        TableColumn<ProtectedItem, String> typeCol = new TableColumn<>("Type");
        typeCol.setMinWidth(70);
        typeCol.setMaxWidth(85);
        typeCol.setCellValueFactory(cd -> new SimpleStringProperty(cd.getValue().itemType().getDisplayName()));

        TableColumn<ProtectedItem, String> pathCol = new TableColumn<>("Location");
        pathCol.setMinWidth(200);
        pathCol.setCellValueFactory(cd -> new SimpleStringProperty(FormatUtils.truncateMiddle(cd.getValue().path(), 44)));
        pathCol.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(String text, boolean empty) {
                super.updateItem(text, empty);
                if (empty || text == null) {
                    setText(null);
                } else {
                    setText(text);
                    setStyle("-fx-font-family: 'Consolas', monospace; -fx-font-size: 11.5px; -fx-text-fill: #A69BAD;");
                }
            }
        });

        TableColumn<ProtectedItem, ProtectedItem> modeCol = new TableColumn<>("Mode");
        modeCol.setMinWidth(95);
        modeCol.setMaxWidth(115);
        modeCol.setCellValueFactory(cd -> new javafx.beans.property.SimpleObjectProperty<>(cd.getValue()));
        modeCol.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(ProtectedItem item, boolean empty) {
                super.updateItem(item, empty);
                setGraphic(empty || item == null ? null : Controls.modeBadge(item.protectionMode()));
            }
        });

        TableColumn<ProtectedItem, String> sizeCol = new TableColumn<>("Size");
        sizeCol.setMinWidth(80);
        sizeCol.setMaxWidth(95);
        sizeCol.setCellValueFactory(cd -> new SimpleStringProperty(FormatUtils.formatBytes(cd.getValue().sizeBytes())));

        TableColumn<ProtectedItem, ProtectedItem> statusCol = new TableColumn<>("Status");
        statusCol.setMinWidth(105);
        statusCol.setMaxWidth(120);
        statusCol.setCellValueFactory(cd -> new javafx.beans.property.SimpleObjectProperty<>(cd.getValue()));
        statusCol.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(ProtectedItem item, boolean empty) {
                super.updateItem(item, empty);
                setGraphic(empty || item == null ? null : Controls.statusBadge(item.status()));
            }
        });

        TableColumn<ProtectedItem, String> modCol = new TableColumn<>("Modified");
        modCol.setMinWidth(125);
        modCol.setMaxWidth(140);
        modCol.setCellValueFactory(cd -> new SimpleStringProperty(FormatUtils.formatDate(cd.getValue().lastModifiedAt())));

        TableColumn<ProtectedItem, ProtectedItem> actionCol = new TableColumn<>("Actions");
        actionCol.setMinWidth(125);
        actionCol.setMaxWidth(145);
        actionCol.setCellValueFactory(cd -> new javafx.beans.property.SimpleObjectProperty<>(cd.getValue()));
        actionCol.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(ProtectedItem item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setGraphic(null);
                    return;
                }
                HBox box = new HBox(6);
                box.setAlignment(Pos.CENTER_LEFT);
                Button primary = new Button(item.status() == LockStatus.UNLOCKED ? "Lock" : "Unlock");
                primary.getStyleClass().add("btn-secondary");
                primary.setPadding(new Insets(4, 10, 4, 10));
                primary.setOnAction(e -> {
                    if (item.status() == LockStatus.UNLOCKED) handleRelock(item);
                    else showUnlockDialog(item);
                });

                Button more = new Button();
                more.getStyleClass().add("btn-icon");
                more.setGraphic(Icons.fill(Icons.MORE, 15, Icons.MUTED));
                more.setOnAction(e -> showItemMenu(item, more));

                box.getChildren().addAll(primary, more);
                setGraphic(box);
            }
        });

        table.getColumns().setAll(List.of(nameCol, typeCol, pathCol, modeCol, sizeCol, statusCol, modCol, actionCol));
    }

    private void showItemMenu(ProtectedItem item, Button anchor) {
        ContextMenu menu = new ContextMenu();
        MenuItem toggle = new MenuItem(item.status() == LockStatus.UNLOCKED ? "Relock Item" : "Unlock Item");
        toggle.setOnAction(e -> {
            if (item.status() == LockStatus.UNLOCKED) handleRelock(item);
            else showUnlockDialog(item);
        });
        MenuItem details = new MenuItem("View Details & ACL Info");
        details.setOnAction(e -> showDetailsDialog(item));

        MenuItem changePw = new MenuItem("Change Password");
        changePw.setOnAction(e -> showChangePasswordDialog(item));

        MenuItem recover = new MenuItem("Reset Password via Recovery Key");
        recover.setDisable(!item.hasRecoveryKey());
        recover.setOnAction(e -> showRecoverDialog(item));

        MenuItem removeProt = new MenuItem("Remove Protection (Restore ACL)");
        removeProt.setOnAction(e -> showRemoveProtectionDialog(item));

        MenuItem removeList = new MenuItem("Remove From Management Only");
        removeList.setOnAction(e -> {
            if (Controls.confirm(getScene().getWindow(), "Remove From Management",
                    "Stop managing \"" + item.name() + "\"?",
                    "This will NOT delete your files. If the item is currently locked, you will need the saved SDDL or icacls to restore access manually.",
                    "Remove Record", true)) {
                ctx.getLockService().removeFromManagementOnly(item.id());
                refresh();
            }
        });

        menu.getItems().addAll(toggle, details, changePw, recover, new SeparatorMenuItem(), removeProt, removeList);
        menu.show(anchor, javafx.geometry.Side.BOTTOM, 0, 4);
    }

    public void refresh() {
        applyFilters();
    }

    private void applyFilters() {
        List<ProtectedItem> all = ctx.getLockService().getAllItems();
        String q = searchField.getText() == null ? "" : searchField.getText().trim().toLowerCase(Locale.ROOT);
        String sf = statusFilter.getValue();

        List<ProtectedItem> filtered = all.stream().filter(item -> {
            if (!q.isEmpty()) {
                boolean match = item.name().toLowerCase(Locale.ROOT).contains(q)
                        || item.path().toLowerCase(Locale.ROOT).contains(q);
                if (!match) return false;
            }
            if ("Locked".equals(sf)) return item.status() == LockStatus.LOCKED;
            if ("Unlocked".equals(sf)) return item.status() == LockStatus.UNLOCKED;
            if ("Missing / Error".equals(sf))
                return item.status() == LockStatus.MISSING || item.status() == LockStatus.ERROR;
            return true;
        }).toList();

        Comparator<ProtectedItem> cmp = switch (sortBox.getValue() == null ? "" : sortBox.getValue()) {
            case "Name (A–Z)" -> Comparator.comparing(ProtectedItem::name, String.CASE_INSENSITIVE_ORDER);
            case "Size (Largest)" -> Comparator.comparingLong(ProtectedItem::sizeBytes).reversed();
            case "Status" -> Comparator.comparing(i -> i.status().name());
            default -> Comparator.comparing(ProtectedItem::createdAt).reversed();
        };

        rows.setAll(filtered.stream().sorted(cmp).toList());
        countLabel.setText(rows.size() + " of " + all.size() + " item(s)");
    }

    private void handleRelock(ProtectedItem item) {
        ctx.getBackgroundExecutor().submit(() -> {
            LockService.OperationResult res = ctx.getLockService().relockItem(item.id());
            Platform.runLater(() -> {
                refresh();
                if (!res.success()) Controls.showError(getScene().getWindow(), "Relock Failed", res.message());
            });
        });
    }

    private void showUnlockDialog(ProtectedItem item) {
        Stage d = modalStage("Unlock — " + item.name(), 440, 290);
        VBox box = new VBox(14);
        box.getStyleClass().add("app-root");
        box.setPadding(new Insets(24));
        box.setAlignment(Pos.CENTER);

        Label title = new Label("Unlock \"" + item.name() + "\"");
        title.setStyle("-fx-font-size: 18px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label sub = new Label("Enter the item password to restore its original NTFS permissions.");
        sub.setWrapText(true);
        sub.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 12.5px; -fx-text-alignment: center;");

        Controls.SecretInput pw = new Controls.SecretInput("Item password");
        Label err = new Label();
        err.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");
        err.setVisible(false);
        err.setManaged(false);

        Button forgot = new Button("Forgot password? Use recovery key");
        forgot.getStyleClass().add("accent-link");
        forgot.setDisable(!item.hasRecoveryKey());
        forgot.setOnAction(e -> {
            d.close();
            showRecoverDialog(item);
        });

        HBox btns = new HBox(10);
        btns.setAlignment(Pos.CENTER);
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("btn-secondary");
        cancel.setOnAction(e -> d.close());
        Button ok = new Button("Unlock");
        ok.getStyleClass().add("btn-primary");
        Runnable run = () -> {
            char[] c = pw.getChars();
            ok.setDisable(true);
            ok.setText("Unlocking...");
            ctx.getBackgroundExecutor().submit(() -> {
                LockService.OperationResult res = ctx.getLockService().unlockItem(item.id(), c);
                Platform.runLater(() -> {
                    if (res.success()) {
                        d.close();
                        refresh();
                    } else {
                        ok.setDisable(false);
                        ok.setText("Unlock");
                        err.setText(res.message());
                        err.setVisible(true);
                        err.setManaged(true);
                        pw.clear();
                    }
                });
            });
        };
        ok.setOnAction(e -> run.run());
        pw.setOnAction(e -> run.run());
        btns.getChildren().addAll(cancel, ok);

        box.getChildren().addAll(Icons.fill(Icons.LOCK, 30, Icons.PURPLE), title, sub, pw, err, forgot, btns);
        d.setScene(styledScene(box, 440, 310));
        d.show();
    }

    private void showChangePasswordDialog(ProtectedItem item) {
        Stage d = modalStage("Change Password — " + item.name(), 440, 320);
        VBox box = new VBox(12);
        box.getStyleClass().add("app-root");
        box.setPadding(new Insets(24));

        Label title = new Label("Change Password: " + item.name());
        title.setStyle("-fx-font-size: 16px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Controls.SecretInput cur = new Controls.SecretInput("Current password");
        Controls.SecretInput np = new Controls.SecretInput("New password (min. 8 characters)");
        Controls.SecretInput cp = new Controls.SecretInput("Confirm new password");
        Label err = new Label();
        err.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");

        HBox btns = new HBox(10);
        btns.setAlignment(Pos.CENTER_RIGHT);
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("btn-secondary");
        cancel.setOnAction(e -> d.close());
        Button save = new Button("Update Password");
        save.getStyleClass().add("btn-primary");
        save.setOnAction(e -> {
            char[] a = cur.getChars(), b = np.getChars(), c = cp.getChars();
            LockService.OperationResult res = ctx.getLockService().changeItemPassword(item.id(), a, b, c);
            if (res.success()) {
                d.close();
                Controls.showInfo(getScene().getWindow(), "Updated", "Password Changed", res.message());
            } else {
                err.setText(res.message());
            }
        });
        btns.getChildren().addAll(cancel, save);
        box.getChildren().addAll(title, cur, np, cp, err, btns);
        d.setScene(styledScene(box, 440, 320));
        d.show();
    }

    private void showRecoverDialog(ProtectedItem item) {
        Stage d = modalStage("Recover Password — " + item.name(), 460, 330);
        VBox box = new VBox(12);
        box.getStyleClass().add("app-root");
        box.setPadding(new Insets(24));

        Label title = new Label("Reset Password via Item Recovery Key");
        title.setStyle("-fx-font-size: 16px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        TextField keyField = new TextField();
        keyField.setPromptText("FLK-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX");
        keyField.getStyleClass().add("mono");
        Controls.SecretInput np = new Controls.SecretInput("New item password (min. 8 characters)");
        Controls.SecretInput cp = new Controls.SecretInput("Confirm new item password");
        Label err = new Label();
        err.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");

        HBox btns = new HBox(10);
        btns.setAlignment(Pos.CENTER_RIGHT);
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("btn-secondary");
        cancel.setOnAction(e -> d.close());
        Button ok = new Button("Reset Password");
        ok.getStyleClass().add("btn-primary");
        ok.setOnAction(e -> {
            char[] a = np.getChars(), b = cp.getChars();
            String ve = PasswordPolicy.validate(a, b);
            if (ve != null) {
                err.setText(ve);
                SensitiveData.wipe(a);
                SensitiveData.wipe(b);
                return;
            }
            LockService.OperationResult res = ctx.getLockService()
                    .resetItemPasswordWithRecoveryKey(item.id(), keyField.getText(), a, b);
            if (res.success()) {
                d.close();
                refresh();
                Controls.showInfo(getScene().getWindow(), "Recovered", "Password Reset", res.message());
            } else {
                err.setText(res.message());
            }
        });
        btns.getChildren().addAll(cancel, ok);
        box.getChildren().addAll(title, new Label("Item Recovery Key"), keyField, np, cp, err, btns);
        d.setScene(styledScene(box, 460, 350));
        d.show();
    }

    private void showRemoveProtectionDialog(ProtectedItem item) {
        Stage d = modalStage("Remove Protection — " + item.name(), 450, 270);
        VBox box = new VBox(12);
        box.getStyleClass().add("app-root");
        box.setPadding(new Insets(24));

        Label title = new Label("Remove Protection from \"" + item.name() + "\"?");
        title.setStyle("-fx-font-size: 16px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label desc = new Label("Original NTFS permissions will be restored and verified. Your files will NOT be deleted.");
        desc.setWrapText(true);
        desc.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 12.5px;");
        Controls.SecretInput pw = new Controls.SecretInput("Enter item password to confirm");
        Label err = new Label();
        err.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");

        HBox btns = new HBox(10);
        btns.setAlignment(Pos.CENTER_RIGHT);
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("btn-secondary");
        cancel.setOnAction(e -> d.close());
        Button remove = new Button("Restore & Remove");
        remove.getStyleClass().add("btn-danger");
        remove.setOnAction(e -> {
            char[] c = pw.getChars();
            LockService.OperationResult res = ctx.getLockService().removeProtection(item.id(), c);
            if (res.success()) {
                d.close();
                refresh();
                Controls.showInfo(getScene().getWindow(), "Protection Removed", "Complete", res.message());
            } else {
                err.setText(res.message());
            }
        });
        btns.getChildren().addAll(cancel, remove);
        box.getChildren().addAll(title, desc, pw, err, btns);
        d.setScene(styledScene(box, 450, 270));
        d.show();
    }

    private void showDetailsDialog(ProtectedItem item) {
        Stage d = modalStage("Item Details — " + item.name(), 540, 400);
        VBox box = new VBox(12);
        box.getStyleClass().add("app-root");
        box.setPadding(new Insets(24));

        Label title = new Label(item.name());
        title.setStyle("-fx-font-size: 18px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");

        TextArea info = new TextArea(
                "Type: " + item.itemType().getDisplayName() + "\n"
                        + "Protection Mode: " + item.protectionMode().getDisplayName() + "\n"
                        + "Status: " + item.status().getDisplayName() + "\n"
                        + "Path: " + item.path() + "\n"
                        + "Size: " + FormatUtils.formatBytes(item.sizeBytes()) + "\n"
                        + "Filesystem: " + (item.filesystem() != null ? item.filesystem() : "Unknown") + "\n"
                        + "Owner SID: " + (item.ownerSid() != null ? item.ownerSid() : "Unknown") + "\n"
                        + "Inheritance Protected: " + item.inheritanceProtected() + "\n"
                        + "Recovery Key Configured: " + (item.hasRecoveryKey() ? "Yes" : "No") + "\n"
                        + "Created: " + FormatUtils.formatTimestamp(item.createdAt()) + "\n"
                        + "Last Status Change: " + FormatUtils.formatTimestamp(item.lastStatusChangedAt()) + "\n"
                        + (item.lastError() != null ? "Last Error: " + item.lastError() + "\n" : "")
                        + "\nSaved Original SDDL Snapshot:\n"
                        + (item.originalSddl() != null ? item.originalSddl() : "None")
        );
        info.setEditable(false);
        info.setWrapText(true);
        info.getStyleClass().add("mono");
        info.setStyle("-fx-font-size: 11.5px;");
        VBox.setVgrow(info, Priority.ALWAYS);

        HBox btns = new HBox(10);
        btns.setAlignment(Pos.CENTER_RIGHT);
        Button close = new Button("Close");
        close.getStyleClass().add("btn-primary");
        close.setOnAction(e -> d.close());
        btns.getChildren().add(close);

        box.getChildren().addAll(title, info, btns);
        d.setScene(styledScene(box, 540, 420));
        d.show();
    }

    private Stage modalStage(String title, double w, double h) {
        Stage d = new Stage();
        d.initOwner(getScene().getWindow());
        d.initModality(Modality.WINDOW_MODAL);
        d.setTitle(title);
        d.setResizable(false);
        return d;
    }

    private static Scene styledScene(javafx.scene.Parent root, double w, double h) {
        Scene s = new Scene(root, w, h);
        if (Controls.stylesheetUrl() != null) s.getStylesheets().add(Controls.stylesheetUrl());
        return s;
    }
}
