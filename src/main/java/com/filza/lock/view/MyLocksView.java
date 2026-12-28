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
import javafx.scene.control.OverrunStyle;
import javafx.scene.control.SeparatorMenuItem;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableRow;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.Tooltip;
import javafx.scene.input.MouseButton;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.Modality;
import javafx.stage.Stage;
import javafx.stage.Window;

import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/**
 * Full item management view separating Android App Lock-style temporary View (PIN)
 * from Permanent Unlock (Remove Protection).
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

    private final Button viewSelectedBtn = new Button("View (PIN)");
    private final Button relockSelectedBtn = new Button("Relock");
    private final Button permUnlockSelectedBtn = new Button("Permanent Unlock");
    private final Button detailsSelectedBtn = new Button("Details");

    public MyLocksView(AppContext ctx, Runnable onOpenLockDialog) {
        this.ctx = ctx;
        this.onOpenLockDialog = onOpenLockDialog;

        setPadding(new Insets(22, 24, 22, 24));
        setStyle("-fx-background-color: #100D16;");

        VBox top = new VBox(12);
        HBox header = new HBox(12);
        header.setAlignment(Pos.CENTER_LEFT);
        VBox titleCol = new VBox(3);
        Label title = new Label("My Locks");
        title.getStyleClass().add("page-title");
        Label subtitle = new Label("Double-click any item or click View (PIN) to open it temporarily, then Relock when done.");
        subtitle.getStyleClass().add("page-subtitle");
        titleCol.getChildren().addAll(title, subtitle);

        Region sp = new Region();
        HBox.setHgrow(sp, Priority.ALWAYS);

        Button addBtn = new Button("+ Lock File / Folder");
        addBtn.getStyleClass().add("btn-primary");
        addBtn.setOnAction(e -> onOpenLockDialog.run());
        header.getChildren().addAll(titleCol, sp, addBtn);

        HBox toolbar = new HBox(10);
        toolbar.setAlignment(Pos.CENTER_LEFT);
        searchField.setPromptText("Search by name or path...");
        searchField.setPrefWidth(220);
        searchField.textProperty().addListener((obs, o, n) -> applyFilters());

        statusFilter.getItems().addAll("All Statuses", "Locked", "Unlocked (Viewing)", "Missing / Error");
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

        // Selection bar clearly separating View (PIN) vs Relock vs Permanent Unlock
        HBox selectionBar = new HBox(10);
        selectionBar.setAlignment(Pos.CENTER_LEFT);
        viewSelectedBtn.getStyleClass().add("btn-primary");
        viewSelectedBtn.setGraphic(Icons.fill(Icons.EYE, 14, "#100D16"));
        viewSelectedBtn.setDisable(true);
        viewSelectedBtn.setOnAction(e -> {
            ProtectedItem sel = table.getSelectionModel().getSelectedItem();
            if (sel != null) showViewDialog(ctx, getScene().getWindow(), sel, this::refresh);
        });

        relockSelectedBtn.getStyleClass().add("btn-secondary");
        relockSelectedBtn.setGraphic(Icons.fill(Icons.LOCK, 14, Icons.LAVENDER));
        relockSelectedBtn.setDisable(true);
        relockSelectedBtn.setOnAction(e -> {
            ProtectedItem sel = table.getSelectionModel().getSelectedItem();
            if (sel != null) handleRelock(sel);
        });

        permUnlockSelectedBtn.getStyleClass().add("btn-danger");
        permUnlockSelectedBtn.setGraphic(Icons.fill(Icons.UNLOCK, 14, "#F4A6B4"));
        permUnlockSelectedBtn.setDisable(true);
        permUnlockSelectedBtn.setOnAction(e -> {
            ProtectedItem sel = table.getSelectionModel().getSelectedItem();
            if (sel != null) showPermanentUnlockDialog(ctx, getScene().getWindow(), sel, this::refresh);
        });

        detailsSelectedBtn.getStyleClass().add("btn-secondary");
        detailsSelectedBtn.setDisable(true);
        detailsSelectedBtn.setOnAction(e -> {
            ProtectedItem sel = table.getSelectionModel().getSelectedItem();
            if (sel != null) showDetailsDialog(sel);
        });

        selectionBar.getChildren().addAll(viewSelectedBtn, relockSelectedBtn, permUnlockSelectedBtn, detailsSelectedBtn);

        top.getChildren().addAll(header, toolbar, selectionBar);
        BorderPane.setMargin(top, new Insets(0, 0, 12, 0));
        setTop(top);

        configureTable();
        setCenter(table);

        refresh();
    }

    private void configureTable() {
        table.setItems(rows);
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);

        table.getSelectionModel().selectedItemProperty().addListener((obs, oldItem, sel) -> updateSelectionButtons(sel));

        // Double-click any row: always prompt PIN/password to View & Open (Android App Lock style!)
        table.setRowFactory(tv -> {
            TableRow<ProtectedItem> row = new TableRow<>();
            row.setOnMouseClicked(event -> {
                if (!row.isEmpty() && event.getClickCount() == 2 && event.getButton() == MouseButton.PRIMARY) {
                    ProtectedItem item = row.getItem();
                    showViewDialog(ctx, getScene().getWindow(), item, this::refresh);
                }
            });
            return row;
        });

        Button emptyBtn = new Button("Lock First File / Folder");
        emptyBtn.getStyleClass().add("btn-primary");
        emptyBtn.setOnAction(e -> onOpenLockDialog.run());
        table.setPlaceholder(Controls.emptyState(
                Icons.LOCK,
                "No Protected Items Yet",
                "Use Standard Lock to protect files or folders with a 6+ character PIN or password.",
                emptyBtn
        ));

        TableColumn<ProtectedItem, ProtectedItem> nameCol = new TableColumn<>("Name");
        nameCol.setMinWidth(140);
        nameCol.setPrefWidth(210);
        nameCol.setCellValueFactory(cd -> new javafx.beans.property.SimpleObjectProperty<>(cd.getValue()));
        nameCol.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(ProtectedItem item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setGraphic(null);
                    setText(null);
                } else {
                    HBox h = new HBox(8);
                    h.setAlignment(Pos.CENTER_LEFT);
                    boolean isDir = item.itemType() == ItemType.FOLDER;
                    var appSettings = ctx.getSettingsService().getSettings();
                    String shown = item.effectiveDisplayName(
                            appSettings.discreetPresentationEnabled(),
                            appSettings.showOriginalNamesWhenUnlocked());
                    Label l = new Label(shown);
                    l.setStyle("-fx-text-fill: #F2EDF8; -fx-font-weight: bold;");
                    l.setTextOverrun(OverrunStyle.CENTER_ELLIPSIS);
                    h.getChildren().addAll(Icons.fill(isDir ? Icons.FOLDER : Icons.FILE, 15,
                            isDir ? Icons.WARNING : Icons.LAVENDER), l);
                    setTooltip(new Tooltip(appSettings.showOriginalNamesWhenUnlocked() ? item.path() : shown));
                    setGraphic(h);
                }
            }
        });

        TableColumn<ProtectedItem, String> typeCol = new TableColumn<>("Type");
        typeCol.setMinWidth(52);
        typeCol.setPrefWidth(62);
        typeCol.setMaxWidth(72);
        typeCol.setCellValueFactory(cd -> new SimpleStringProperty(cd.getValue().itemType().getDisplayName()));

        TableColumn<ProtectedItem, ProtectedItem> modeCol = new TableColumn<>("Mode");
        modeCol.setMinWidth(82);
        modeCol.setPrefWidth(92);
        modeCol.setMaxWidth(105);
        modeCol.setCellValueFactory(cd -> new javafx.beans.property.SimpleObjectProperty<>(cd.getValue()));
        modeCol.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(ProtectedItem item, boolean empty) {
                super.updateItem(item, empty);
                setGraphic(empty || item == null ? null : Controls.modeBadge(item.protectionMode()));
            }
        });

        TableColumn<ProtectedItem, String> sizeCol = new TableColumn<>("Size");
        sizeCol.setMinWidth(68);
        sizeCol.setPrefWidth(78);
        sizeCol.setMaxWidth(90);
        sizeCol.setCellValueFactory(cd -> new SimpleStringProperty(FormatUtils.formatBytes(cd.getValue().sizeBytes())));

        TableColumn<ProtectedItem, ProtectedItem> statusCol = new TableColumn<>("Status");
        statusCol.setMinWidth(98);
        statusCol.setPrefWidth(108);
        statusCol.setMaxWidth(122);
        statusCol.setCellValueFactory(cd -> new javafx.beans.property.SimpleObjectProperty<>(cd.getValue()));
        statusCol.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(ProtectedItem item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setGraphic(null);
                } else {
                    Label badge = Controls.statusBadge(item.status());
                    if (item.status() == LockStatus.UNLOCKED) badge.setText("● Viewing");
                    setGraphic(badge);
                }
            }
        });

        TableColumn<ProtectedItem, String> pathCol = new TableColumn<>("Location");
        pathCol.setMinWidth(110);
        pathCol.setPrefWidth(160);
        pathCol.setCellValueFactory(cd -> new SimpleStringProperty(FormatUtils.truncateMiddle(cd.getValue().displayPath(), 32)));
        pathCol.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(String text, boolean empty) {
                super.updateItem(text, empty);
                if (empty || text == null) {
                    setText(null);
                    setTooltip(null);
                } else {
                    setText(text);
                    setStyle("-fx-font-family: 'Consolas', monospace; -fx-font-size: 11px; -fx-text-fill: #A69BAD;");
                    ProtectedItem rowItem = getTableRow() != null ? getTableRow().getItem() : null;
                    if (rowItem != null) {
                        setTooltip(new Tooltip(rowItem.displayPath()));
                    }
                }
            }
        });

        TableColumn<ProtectedItem, ProtectedItem> actionCol = new TableColumn<>("Actions");
        actionCol.setMinWidth(124);
        actionCol.setPrefWidth(134);
        actionCol.setMaxWidth(144);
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
                boolean isUnlocked = item.status() == LockStatus.UNLOCKED;
                Button primary = new Button(isUnlocked ? "Relock" : "View");
                primary.getStyleClass().add(isUnlocked ? "btn-secondary" : "btn-primary");
                primary.setPadding(new Insets(4, 10, 4, 10));
                primary.setOnAction(e -> {
                    if (isUnlocked) handleRelock(item);
                    else showViewDialog(ctx, getScene().getWindow(), item, MyLocksView.this::refresh);
                });

                Button more = new Button();
                more.getStyleClass().add("btn-icon");
                more.setGraphic(Icons.fill(Icons.MORE, 15, Icons.MUTED));
                more.setOnAction(e -> showItemMenu(item, more));

                box.getChildren().addAll(primary, more);
                setGraphic(box);
            }
        });

        table.getColumns().setAll(List.of(nameCol, typeCol, modeCol, sizeCol, statusCol, pathCol, actionCol));
    }

    private void updateSelectionButtons(ProtectedItem sel) {
        if (sel == null) {
            viewSelectedBtn.setDisable(true);
            relockSelectedBtn.setDisable(true);
            permUnlockSelectedBtn.setDisable(true);
            detailsSelectedBtn.setDisable(true);
        } else {
            boolean unlocked = sel.status() == LockStatus.UNLOCKED;
            viewSelectedBtn.setDisable(false);
            relockSelectedBtn.setDisable(!unlocked);
            permUnlockSelectedBtn.setDisable(false);
            detailsSelectedBtn.setDisable(false);
        }
    }

    private void showItemMenu(ProtectedItem item, Button anchor) {
        ContextMenu menu = new ContextMenu();
        MenuItem viewItem = new MenuItem("View & Open (Temporary — PIN)");
        viewItem.setOnAction(e -> showViewDialog(ctx, getScene().getWindow(), item, this::refresh));

        MenuItem toggle = new MenuItem(item.status() == LockStatus.UNLOCKED ? "Relock Now" : "Unlock (Keep in List)");
        toggle.setOnAction(e -> {
            if (item.status() == LockStatus.UNLOCKED) handleRelock(item);
            else showUnlockOnlyDialog(ctx, getScene().getWindow(), item, this::refresh);
        });

        MenuItem details = new MenuItem("View Details & ACL Info");
        details.setOnAction(e -> showDetailsDialog(item));

        MenuItem editAlias = new MenuItem("Edit Display Alias (Discreet)...");
        editAlias.setOnAction(e -> showEditAliasDialog(item));

        MenuItem changePw = new MenuItem("Change PIN / Password");
        changePw.setOnAction(e -> showChangePasswordDialog(item));

        MenuItem recover = new MenuItem("Reset PIN / Password via Recovery Key");
        recover.setDisable(!item.hasRecoveryKey());
        recover.setOnAction(e -> showRecoverDialog(ctx, getScene().getWindow(), item, this::refresh));

        MenuItem enableLauncher = new MenuItem(item.hasDoubleClickLauncher()
                ? "Double-Click PIN Prompt: Active"
                : "Enable Double-Click PIN Prompt (.lnk)");
        enableLauncher.setDisable(item.hasDoubleClickLauncher());
        enableLauncher.setOnAction(e -> showEnableLauncherDialog(ctx, getScene().getWindow(), item, this::refresh));

        MenuItem permUnlock = new MenuItem("Permanent Unlock (Remove Protection)");
        permUnlock.setOnAction(e -> showPermanentUnlockDialog(ctx, getScene().getWindow(), item, this::refresh));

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

        menu.getItems().addAll(viewItem, toggle, enableLauncher, details, editAlias, changePw, recover, new SeparatorMenuItem(), permUnlock, removeList);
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
                        || item.displayPath().toLowerCase(Locale.ROOT).contains(q)
                        || item.path().toLowerCase(Locale.ROOT).contains(q);
                if (!match) return false;
            }
            if ("Locked".equals(sf)) return item.status() == LockStatus.LOCKED;
            if ("Unlocked (Viewing)".equals(sf)) return item.status() == LockStatus.UNLOCKED;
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
        updateSelectionButtons(table.getSelectionModel().getSelectedItem());
    }

    private void handleRelock(ProtectedItem item) {
        ctx.getBackgroundExecutor().submit(() -> {
            try {
                LockService.OperationResult res = ctx.getLockService().relockItem(item.id());
                Platform.runLater(() -> {
                    refresh();
                    if (!res.success() && getScene() != null) {
                        Controls.showError(getScene().getWindow(), "Relock Failed",
                                res.message() + "\n\nTip: Close the file in any viewer app first, then click Relock again.");
                    }
                });
            } catch (Throwable t) {
                Platform.runLater(() -> {
                    refresh();
                    if (getScene() != null) {
                        Controls.showError(getScene().getWindow(), "Relock Error",
                                t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName());
                    }
                });
            }
        });
    }

    /**
     * Android App Lock-style View dialog: prompts PIN/password, temporarily restores access,
     * opens the file/folder in its default Windows app, and offers one-click Relock afterward.
     */
    public static void showViewDialog(AppContext ctx, Window owner, ProtectedItem item, Runnable onDone) {
        Stage d = new Stage();
        if (owner != null) d.initOwner(owner);
        d.initModality(Modality.WINDOW_MODAL);
        d.setTitle("View — " + item.name());
        d.setResizable(false);

        VBox box = new VBox(14);
        box.getStyleClass().add("app-root");
        box.setPadding(new Insets(24));
        box.setAlignment(Pos.CENTER);

        Label title = new Label("View \"" + item.name() + "\"");
        title.setWrapText(true);
        title.setStyle("-fx-font-size: 16px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8; -fx-text-alignment: center;");
        Label sub = new Label("Enter your PIN or password to open this item temporarily. Protection remains managed so you can relock when done.");
        sub.setWrapText(true);
        sub.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 12px; -fx-text-alignment: center;");

        Controls.SecretInput pw = new Controls.SecretInput("Enter PIN or password");
        Label err = new Label();
        err.setWrapText(true);
        err.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");
        err.setVisible(false);
        err.setManaged(false);

        Button forgot = new Button("Forgot PIN/password? Use recovery key");
        forgot.getStyleClass().add("accent-link");
        forgot.setDisable(!item.hasRecoveryKey());
        forgot.setOnAction(e -> {
            d.close();
            showRecoverDialog(ctx, owner, item, onDone);
        });

        HBox btns = new HBox(10);
        btns.setAlignment(Pos.CENTER);
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("btn-secondary");
        cancel.setOnAction(e -> d.close());
        Button openBtn = new Button("View & Open");
        openBtn.getStyleClass().add("btn-primary");

        Runnable run = () -> {
            char[] c = pw.getChars();
            if (c.length == 0) {
                err.setText("Please enter your PIN or password.");
                err.setVisible(true);
                err.setManaged(true);
                return;
            }
            openBtn.setDisable(true);
            openBtn.setText("Opening...");
            err.setVisible(false);
            err.setManaged(false);
            ctx.getBackgroundExecutor().submit(() -> {
                try {
                    LockService.OperationResult res = ctx.getLockService().unlockAndView(item.id(), c);
                    Platform.runLater(() -> {
                        if (res.success()) {
                            if (onDone != null) onDone.run();
                            box.getChildren().clear();
                            Label vt = new Label("Viewing \"" + item.name() + "\"");
                            vt.setWrapText(true);
                            vt.setStyle("-fx-font-size: 16px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
                            Label vd = new Label(res.message() + "\nClose the viewer app when finished, then click Relock Now.");
                            vd.setWrapText(true);
                            vd.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 12px; -fx-text-alignment: center;");
                            HBox row = new HBox(10);
                            row.setAlignment(Pos.CENTER);
                            Button leave = new Button("Keep Viewing");
                            leave.getStyleClass().add("btn-secondary");
                            leave.setOnAction(ev -> d.close());
                            Button relock = new Button("Relock Now");
                            relock.getStyleClass().add("btn-primary");
                            relock.setOnAction(ev -> {
                                relock.setDisable(true);
                                relock.setText("Relocking...");
                                ctx.getBackgroundExecutor().submit(() -> {
                                    LockService.OperationResult rr = ctx.getLockService().relockItem(item.id());
                                    Platform.runLater(() -> {
                                        if (onDone != null) onDone.run();
                                        d.close();
                                        if (!rr.success() && owner != null) {
                                            Controls.showError(owner, "Relock Failed", rr.message());
                                        }
                                    });
                                });
                            });
                            row.getChildren().addAll(leave, relock);
                            box.getChildren().addAll(Icons.fill(Icons.UNLOCK, 30, Icons.SUCCESS), vt, vd, row);
                        } else {
                            openBtn.setDisable(false);
                            openBtn.setText("View & Open");
                            err.setText(res.message());
                            err.setVisible(true);
                            err.setManaged(true);
                            pw.clear();
                            pw.focusInput();
                        }
                    });
                } catch (Throwable t) {
                    Platform.runLater(() -> {
                        openBtn.setDisable(false);
                        openBtn.setText("View & Open");
                        err.setText("Error: " + (t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName()));
                        err.setVisible(true);
                        err.setManaged(true);
                    });
                }
            });
        };
        openBtn.setOnAction(e -> run.run());
        pw.setOnAction(e -> run.run());
        btns.getChildren().addAll(cancel, openBtn);

        box.getChildren().addAll(Icons.fill(Icons.EYE, 30, Icons.PURPLE), title, sub, pw, err, forgot, btns);
        d.setScene(styledScene(box, 470, 340));
        d.show();
        Platform.runLater(pw::focusInput);
    }

    public static void showUnlockOnlyDialog(AppContext ctx, Window owner, ProtectedItem item, Runnable onDone) {
        Stage d = new Stage();
        if (owner != null) d.initOwner(owner);
        d.initModality(Modality.WINDOW_MODAL);
        d.setTitle("Unlock — " + item.name());
        d.setResizable(false);

        VBox box = new VBox(14);
        box.getStyleClass().add("app-root");
        box.setPadding(new Insets(24));
        box.setAlignment(Pos.CENTER);

        Label title = new Label("Unlock \"" + item.name() + "\"");
        title.setWrapText(true);
        title.setStyle("-fx-font-size: 16px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label sub = new Label("Temporarily restores NTFS access without removing it from My Locks.");
        sub.setWrapText(true);
        sub.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 12px; -fx-text-alignment: center;");
        Controls.SecretInput pw = new Controls.SecretInput("Enter PIN or password");
        Label err = new Label();
        err.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");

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
            ctx.getBackgroundExecutor().submit(() -> {
                try {
                    LockService.OperationResult res = ctx.getLockService().unlockItem(item.id(), c);
                    Platform.runLater(() -> {
                        if (res.success()) {
                            d.close();
                            if (onDone != null) onDone.run();
                        } else {
                            ok.setDisable(false);
                            err.setText(res.message());
                            pw.clear();
                        }
                    });
                } catch (Throwable t) {
                    Platform.runLater(() -> {
                        ok.setDisable(false);
                        err.setText("Error: " + (t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName()));
                    });
                }
            });
        };
        ok.setOnAction(e -> run.run());
        pw.setOnAction(e -> run.run());
        btns.getChildren().addAll(cancel, ok);
        box.getChildren().addAll(Icons.fill(Icons.UNLOCK, 30, Icons.PURPLE), title, sub, pw, err, btns);
        d.setScene(styledScene(box, 440, 290));
        d.show();
    }

    /**
     * Distinct Permanent Unlock action: restores original NTFS ACLs permanently and removes protection.
     */
    public static void showPermanentUnlockDialog(AppContext ctx, Window owner, ProtectedItem item, Runnable onDone) {
        Stage d = new Stage();
        if (owner != null) d.initOwner(owner);
        d.initModality(Modality.WINDOW_MODAL);
        d.setTitle("Permanent Unlock — " + item.name());
        d.setResizable(false);

        VBox box = new VBox(12);
        box.getStyleClass().add("app-root");
        box.setPadding(new Insets(24));

        Label title = new Label("Permanently Unlock \"" + item.name() + "\"?");
        title.setWrapText(true);
        title.setStyle("-fx-font-size: 16px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label desc = new Label("Unlike temporary View, Permanent Unlock restores original NTFS permissions permanently and removes this item from FilzaLock protection. Your files will NOT be deleted.");
        desc.setWrapText(true);
        desc.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 12.5px;");
        Controls.SecretInput pw = new Controls.SecretInput("Enter item PIN or password to confirm");
        Label err = new Label();
        err.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");

        HBox btns = new HBox(10);
        btns.setAlignment(Pos.CENTER_RIGHT);
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("btn-secondary");
        cancel.setOnAction(e -> d.close());
        Button remove = new Button("Permanent Unlock");
        remove.getStyleClass().add("btn-danger");
        Runnable run = () -> {
            char[] c = pw.getChars();
            remove.setDisable(true);
            ctx.getBackgroundExecutor().submit(() -> {
                try {
                    LockService.OperationResult res = ctx.getLockService().removeProtection(item.id(), c);
                    Platform.runLater(() -> {
                        if (res.success()) {
                            d.close();
                            if (onDone != null) onDone.run();
                            if (owner != null) {
                                Controls.showInfo(owner, "Permanent Unlock Complete", "Protection Removed", res.message());
                            }
                        } else {
                            remove.setDisable(false);
                            err.setText(res.message());
                            pw.clear();
                        }
                    });
                } catch (Throwable t) {
                    Platform.runLater(() -> {
                        remove.setDisable(false);
                        err.setText("Error: " + (t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName()));
                    });
                }
            });
        };
        remove.setOnAction(e -> run.run());
        pw.setOnAction(e -> run.run());
        btns.getChildren().addAll(cancel, remove);
        box.getChildren().addAll(title, desc, pw, err, btns);
        d.setScene(styledScene(box, 470, 290));
        d.show();
        Platform.runLater(pw::focusInput);
    }

    private void showEditAliasDialog(ProtectedItem item) {
        Stage d = modalStage("Discreet Presentation — " + item.name(), 460, 290);
        VBox box = new VBox(12);
        box.getStyleClass().add("app-root");
        box.setPadding(new Insets(24));

        Label title = new Label("Edit Display Alias");
        title.setStyle("-fx-font-size: 16px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label desc = new Label("Set a neutral dashboard alias (e.g., \"Personal Archive\"). The real filesystem path and recovery record remain intact.");
        desc.setWrapText(true);
        desc.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 12px;");

        TextField aliasField = new TextField(item.displayAlias() != null ? item.displayAlias() : "");
        aliasField.setPromptText("Leave blank to show original name");

        javafx.scene.control.CheckBox hiddenCheck = new javafx.scene.control.CheckBox(
                "Mark item Hidden attribute (optional, reversible; NOT a security boundary)");
        hiddenCheck.setSelected(item.discreetHiddenAttr());
        hiddenCheck.setDisable(item.hasDoubleClickLauncher());

        HBox btns = new HBox(10);
        btns.setAlignment(Pos.CENTER_RIGHT);
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("btn-secondary");
        cancel.setOnAction(e -> d.close());
        Button save = new Button("Save Alias");
        save.getStyleClass().add("btn-primary");
        save.setOnAction(e -> {
            ctx.getLockService().updateDiscreetPresentation(
                    item.id(), aliasField.getText(), item.discreetIconPath(), hiddenCheck.isSelected());
            d.close();
            refresh();
        });
        btns.getChildren().addAll(cancel, save);
        box.getChildren().addAll(title, desc, aliasField, hiddenCheck, btns);
        d.setScene(styledScene(box, 460, 290));
        d.show();
    }

    private void showChangePasswordDialog(ProtectedItem item) {
        Stage d = modalStage("Change PIN / Password — " + item.name(), 440, 320);
        VBox box = new VBox(12);
        box.getStyleClass().add("app-root");
        box.setPadding(new Insets(24));

        Label title = new Label("Change PIN / Password: " + item.name());
        title.setStyle("-fx-font-size: 16px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Controls.SecretInput cur = new Controls.SecretInput("Current PIN / password");
        Controls.SecretInput np = new Controls.SecretInput("New PIN / password (min. 6 characters)");
        Controls.SecretInput cp = new Controls.SecretInput("Confirm new PIN / password");
        Label err = new Label();
        err.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");

        HBox btns = new HBox(10);
        btns.setAlignment(Pos.CENTER_RIGHT);
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("btn-secondary");
        cancel.setOnAction(e -> d.close());
        Button save = new Button("Update");
        save.getStyleClass().add("btn-primary");
        save.setOnAction(e -> {
            char[] a = cur.getChars(), b = np.getChars(), c = cp.getChars();
            LockService.OperationResult res = ctx.getLockService().changeItemPassword(item.id(), a, b, c);
            if (res.success()) {
                d.close();
                Controls.showInfo(getScene().getWindow(), "Updated", "PIN / Password Changed", res.message());
            } else {
                err.setText(res.message());
            }
        });
        btns.getChildren().addAll(cancel, save);
        box.getChildren().addAll(title, cur, np, cp, err, btns);
        d.setScene(styledScene(box, 440, 320));
        d.show();
    }

    public static void showRecoverDialog(AppContext ctx, Window owner, ProtectedItem item, Runnable onDone) {
        Stage d = new Stage();
        if (owner != null) d.initOwner(owner);
        d.initModality(Modality.WINDOW_MODAL);
        d.setTitle("Recover PIN / Password — " + item.name());
        d.setResizable(false);

        VBox box = new VBox(12);
        box.getStyleClass().add("app-root");
        box.setPadding(new Insets(24));

        Label title = new Label("Reset PIN / Password via Recovery Key");
        title.setStyle("-fx-font-size: 16px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        TextField keyField = new TextField();
        keyField.setPromptText("FLK-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX");
        keyField.getStyleClass().add("mono");
        Controls.SecretInput np = new Controls.SecretInput("New PIN / password (min. 6 characters)");
        Controls.SecretInput cp = new Controls.SecretInput("Confirm new PIN / password");
        Label err = new Label();
        err.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");

        HBox btns = new HBox(10);
        btns.setAlignment(Pos.CENTER_RIGHT);
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("btn-secondary");
        cancel.setOnAction(e -> d.close());
        Button ok = new Button("Reset");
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
                if (onDone != null) onDone.run();
                if (owner != null) {
                    Controls.showInfo(owner, "Recovered", "PIN / Password Reset", res.message());
                }
            } else {
                err.setText(res.message());
            }
        });
        btns.getChildren().addAll(cancel, ok);
        box.getChildren().addAll(title, new Label("Item Recovery Key"), keyField, np, cp, err, btns);
        d.setScene(styledScene(box, 460, 350));
        d.show();
    }

    public static void showEnableLauncherDialog(AppContext ctx, Window owner, ProtectedItem item, Runnable onDone) {
        Stage d = new Stage();
        if (owner != null) d.initOwner(owner);
        d.initModality(Modality.WINDOW_MODAL);
        d.setTitle("Enable Double-Click PIN — " + item.name());
        d.setResizable(false);
        VBox box = new VBox(12);
        box.getStyleClass().add("app-root");
        box.setPadding(new Insets(24));

        Label title = new Label("Enable Double-Click PIN Prompt");
        title.setStyle("-fx-font-size: 16px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label desc = new Label(
                "Replaces Windows 'Access Denied' when double-clicking \"" + item.name() + "\" with a FilzaLock padlock shortcut that prompts for your PIN, opens the item, and relocks when done.\n\nClose any open windows inside this folder before proceeding."
        );
        desc.setWrapText(true);
        desc.setMinHeight(Region.USE_PREF_SIZE);
        desc.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 12px;");

        Controls.SecretInput pw = new Controls.SecretInput("Enter item PIN or password to confirm");
        Label err = new Label();
        err.setWrapText(true);
        err.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");

        HBox btns = new HBox(10);
        btns.setAlignment(Pos.CENTER_RIGHT);
        Button cancel = new Button("Cancel");
        cancel.getStyleClass().add("btn-secondary");
        cancel.setOnAction(e -> d.close());
        Button enable = new Button("Enable PIN Launcher");
        enable.getStyleClass().add("btn-primary");
        Runnable run = () -> {
            char[] c = pw.getChars();
            enable.setDisable(true);
            enable.setText("Setting up...");
            ctx.getBackgroundExecutor().submit(() -> {
                try {
                    LockService.OperationResult res = ctx.getLockService().enableDoubleClickLauncher(item.id(), c);
                    Platform.runLater(() -> {
                        if (res.success()) {
                            d.close();
                            if (onDone != null) onDone.run();
                            if (owner != null) {
                                Controls.showInfo(owner, "Enabled", "Double-Click PIN Active", res.message());
                            }
                        } else {
                            enable.setDisable(false);
                            enable.setText("Enable PIN Launcher");
                            err.setText(res.message());
                            pw.clear();
                            pw.focusInput();
                        }
                    });
                } catch (Throwable t) {
                    Platform.runLater(() -> {
                        enable.setDisable(false);
                        enable.setText("Enable PIN Launcher");
                        err.setText("Error: " + (t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName()));
                    });
                }
            });
        };
        enable.setOnAction(e -> run.run());
        pw.setOnAction(e -> run.run());
        btns.getChildren().addAll(cancel, enable);
        box.getChildren().addAll(title, desc, pw, err, btns);
        d.setScene(styledScene(box, 500, 320));
        d.show();
        Platform.runLater(pw::focusInput);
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
                        + "Status: " + (item.status() == LockStatus.UNLOCKED ? "Unlocked (Viewing)" : item.status().getDisplayName()) + "\n"
                        + "Display Path: " + item.displayPath() + "\n"
                        + "Backing Path: " + item.path() + "\n"
                        + "Double-Click PIN Launcher: " + (item.hasDoubleClickLauncher() ? "Active (" + item.launcherPath() + ")" : "Not enabled") + "\n"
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
