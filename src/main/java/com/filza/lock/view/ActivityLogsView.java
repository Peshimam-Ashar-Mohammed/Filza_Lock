package com.filza.lock.view;

import com.filza.lock.app.AppContext;
import com.filza.lock.model.ActivityEventType;
import com.filza.lock.model.ActivityLogEntry;
import com.filza.lock.util.FormatUtils;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;

import java.io.File;
import java.io.IOException;
import java.util.List;

/**
 * Filterable security activity audit log view. Never displays or records passwords or keys.
 */
public final class ActivityLogsView extends BorderPane {
    private final AppContext ctx;
    private final TableView<ActivityLogEntry> table = new TableView<>();
    private final ObservableList<ActivityLogEntry> rows = FXCollections.observableArrayList();
    private final TextField searchField = new TextField();
    private final ComboBox<String> typeFilter = new ComboBox<>();
    private final Label countLabel = new Label();

    public ActivityLogsView(AppContext ctx) {
        this.ctx = ctx;
        setPadding(new Insets(26, 30, 26, 30));
        setStyle("-fx-background-color: #100D16;");

        VBox top = new VBox(14);
        HBox header = new HBox(12);
        header.setAlignment(Pos.CENTER_LEFT);
        VBox titleCol = new VBox(3);
        Label title = new Label("Activity Logs");
        title.getStyleClass().add("page-title");
        Label sub = new Label("Timestamped audit records. Passwords, recovery keys, and file contents are never logged.");
        sub.getStyleClass().add("page-subtitle");
        titleCol.getChildren().addAll(title, sub);

        Region sp = new Region();
        HBox.setHgrow(sp, Priority.ALWAYS);

        Button exportBtn = new Button("Export CSV");
        exportBtn.getStyleClass().add("btn-secondary");
        exportBtn.setGraphic(Icons.stroke(Icons.DOWNLOAD, 14, Icons.LAVENDER, 2));
        exportBtn.setOnAction(e -> handleExport());

        Button clearBtn = new Button("Clear Logs");
        clearBtn.getStyleClass().add("btn-secondary");
        clearBtn.setGraphic(Icons.fill(Icons.TRASH, 14, Icons.MUTED));
        clearBtn.setOnAction(e -> {
            if (Controls.confirm(getScene().getWindow(), "Clear Activity Logs",
                    "Clear all recorded activity logs?",
                    "This only removes log history. Protected files and vaults are unaffected.",
                    "Clear Logs", true)) {
                ctx.getActivityLogService().clearLogs();
                refresh();
            }
        });
        header.getChildren().addAll(titleCol, sp, exportBtn, clearBtn);

        HBox toolbar = new HBox(10);
        toolbar.setAlignment(Pos.CENTER_LEFT);
        searchField.setPromptText("Search events, targets, or details...");
        searchField.setPrefWidth(280);
        searchField.textProperty().addListener((obs, o, n) -> refresh());

        typeFilter.getItems().add("All Events");
        for (ActivityEventType t : ActivityEventType.values()) {
            typeFilter.getItems().add(t.getDisplayName());
        }
        typeFilter.getSelectionModel().selectFirst();
        typeFilter.setOnAction(e -> refresh());

        Region tsp = new Region();
        HBox.setHgrow(tsp, Priority.ALWAYS);
        countLabel.getStyleClass().add("muted-text");

        Button refreshBtn = new Button();
        refreshBtn.getStyleClass().add("btn-secondary");
        refreshBtn.setGraphic(Icons.fill(Icons.REFRESH, 14, Icons.LAVENDER));
        refreshBtn.setOnAction(e -> refresh());

        toolbar.getChildren().addAll(searchField, typeFilter, tsp, countLabel, refreshBtn);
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
        table.setPlaceholder(Controls.emptyState(Icons.HISTORY, "No Matching Log Events",
                "Security events such as locks, unlocks, vault operations, and auth failures appear here.", null));

        TableColumn<ActivityLogEntry, String> timeCol = new TableColumn<>("Timestamp");
        timeCol.setMinWidth(145);
        timeCol.setMaxWidth(160);
        timeCol.setCellValueFactory(cd -> new SimpleStringProperty(FormatUtils.formatTimestamp(cd.getValue().timestamp())));
        timeCol.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(String text, boolean empty) {
                super.updateItem(text, empty);
                if (empty || text == null) setText(null);
                else {
                    setText(text);
                    setStyle("-fx-font-family: 'Consolas', monospace; -fx-font-size: 11.5px; -fx-text-fill: #A69BAD;");
                }
            }
        });

        TableColumn<ActivityLogEntry, String> evCol = new TableColumn<>("Event");
        evCol.setMinWidth(175);
        evCol.setCellValueFactory(cd -> new SimpleStringProperty(cd.getValue().eventType().getDisplayName()));

        TableColumn<ActivityLogEntry, String> outCol = new TableColumn<>("Outcome");
        outCol.setMinWidth(85);
        outCol.setMaxWidth(100);
        outCol.setCellValueFactory(cd -> new SimpleStringProperty(cd.getValue().outcome()));
        outCol.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(String val, boolean empty) {
                super.updateItem(val, empty);
                if (empty || val == null) {
                    setGraphic(null);
                } else {
                    Label b = new Label(val);
                    b.getStyleClass().add("badge");
                    if ("SUCCESS".equalsIgnoreCase(val)) b.getStyleClass().add("badge-unlocked");
                    else if ("DENIED".equalsIgnoreCase(val) || "ERROR".equalsIgnoreCase(val)) b.getStyleClass().add("badge-locked");
                    else b.getStyleClass().add("badge-warning");
                    setGraphic(b);
                }
            }
        });

        TableColumn<ActivityLogEntry, String> targetCol = new TableColumn<>("Target");
        targetCol.setMinWidth(140);
        targetCol.setCellValueFactory(cd -> new SimpleStringProperty(cd.getValue().targetName()));

        TableColumn<ActivityLogEntry, String> detailCol = new TableColumn<>("Details");
        detailCol.setMinWidth(220);
        detailCol.setCellValueFactory(cd -> new SimpleStringProperty(cd.getValue().details()));

        table.getColumns().setAll(List.of(timeCol, evCol, outCol, targetCol, detailCol));
    }

    public void refresh() {
        ActivityEventType filter = null;
        String sel = typeFilter.getValue();
        if (sel != null && !"All Events".equals(sel)) {
            for (ActivityEventType t : ActivityEventType.values()) {
                if (t.getDisplayName().equals(sel)) {
                    filter = t;
                    break;
                }
            }
        }
        List<ActivityLogEntry> entries = ctx.getActivityLogService().search(filter, searchField.getText(), 500);
        rows.setAll(entries);
        countLabel.setText(entries.size() + " event(s)");
    }

    private void handleExport() {
        FileChooser fc = new FileChooser();
        fc.setTitle("Export Activity Logs (CSV)");
        fc.setInitialFileName("filzalock-activity-logs.csv");
        fc.getExtensionFilters().add(new FileChooser.ExtensionFilter("CSV Files", "*.csv"));
        File f = fc.showSaveDialog(getScene().getWindow());
        if (f != null) {
            try {
                ctx.getActivityLogService().exportCsv(f.toPath(), rows);
                Controls.showInfo(getScene().getWindow(), "Exported", "Logs Exported",
                        "Saved " + rows.size() + " event(s) to:\n" + f.getAbsolutePath());
            } catch (IOException ex) {
                Controls.showError(getScene().getWindow(), "Export Failed", ex.getMessage());
            }
        }
    }
}
