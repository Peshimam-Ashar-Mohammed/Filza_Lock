package com.filza.lock.view;

import com.filza.lock.app.AppContext;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.shape.Circle;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Primary authenticated application shell with persistent sidebar matching FilzaLock's design system.
 */
public final class MainShellView extends BorderPane {
    private final AppContext ctx;
    private final StackPane contentArea = new StackPane();
    private final Map<String, Button> navButtons = new LinkedHashMap<>();

    private final DashboardView dashboardView;
    private final MyLocksView myLocksView;
    private final EncryptedVaultsView vaultsView;
    private final ActivityLogsView activityLogsView;
    private final SettingsView settingsView;
    private final AboutView aboutView;

    public MainShellView(AppContext ctx) {
        this.ctx = ctx;
        getStyleClass().add("app-root");

        this.vaultsView = new EncryptedVaultsView(ctx);
        this.myLocksView = new MyLocksView(ctx, this::openLockDialog);
        this.activityLogsView = new ActivityLogsView(ctx);
        this.settingsView = new SettingsView(ctx, this::refreshAll);
        this.aboutView = new AboutView(ctx, null);
        this.dashboardView = new DashboardView(
                ctx,
                this::openLockDialog,
                () -> navigate("My Locks"),
                () -> navigate("Encrypted Vaults"),
                () -> {
                    navigate("Encrypted Vaults");
                    vaultsView.showCreateVaultDialog();
                }
        );

        setLeft(buildSidebar());
        setCenter(contentArea);

        navigate("Dashboard");
    }

    private VBox buildSidebar() {
        VBox sidebar = new VBox(6);
        sidebar.getStyleClass().add("sidebar");
        sidebar.setMinWidth(220);
        sidebar.setPrefWidth(226);
        sidebar.setMaxWidth(240);

        // Brand Header
        HBox brand = new HBox(10);
        brand.setAlignment(Pos.CENTER_LEFT);
        brand.setPadding(new Insets(2, 8, 18, 8));
        VBox brandText = new VBox(1);
        Label name = new Label("FilzaLock");
        name.getStyleClass().add("brand-title");
        Label tag = new Label("Lock · Protect · Control");
        tag.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 10.5px;");
        brandText.getChildren().addAll(name, tag);
        brand.getChildren().addAll(Icons.fill(Icons.LOCK, 22, Icons.PURPLE), brandText);
        sidebar.getChildren().add(brand);

        addNav(sidebar, "Dashboard", Icons.DASHBOARD);
        addNav(sidebar, "My Locks", Icons.LOCK);
        addNav(sidebar, "Encrypted Vaults", Icons.VAULT);
        addNav(sidebar, "Activity Logs", Icons.HISTORY);
        addNav(sidebar, "Settings", Icons.SETTINGS);
        addNav(sidebar, "About FilzaLock", Icons.INFO);

        Region spacer = new Region();
        VBox.setVgrow(spacer, Priority.ALWAYS);
        sidebar.getChildren().add(spacer);

        // Lock Session button
        Button lockBtn = new Button("Lock Session");
        lockBtn.getStyleClass().add("nav-btn");
        lockBtn.setMaxWidth(Double.MAX_VALUE);
        lockBtn.setGraphic(Icons.fill(Icons.LOGOUT, 15, Icons.MUTED));
        lockBtn.setOnAction(e -> ctx.getAuthService().lockSession(false));
        sidebar.getChildren().add(lockBtn);

        // Footer version pill
        HBox verRow = new HBox(8);
        verRow.setAlignment(Pos.CENTER_LEFT);
        verRow.setPadding(new Insets(10, 12, 2, 12));
        Circle dot = new Circle(4, Color.web(Icons.SUCCESS));
        Label ver = new Label("v" + AppContext.APP_VERSION + "  ·  NTFS Ready");
        ver.getStyleClass().add("brand-version");
        verRow.getChildren().addAll(dot, ver);
        sidebar.getChildren().add(verRow);

        return sidebar;
    }

    private void addNav(VBox sidebar, String label, String iconPath) {
        Button b = new Button(label);
        b.getStyleClass().add("nav-btn");
        b.setMaxWidth(Double.MAX_VALUE);
        b.setGraphic(Icons.fill(iconPath, 16, Icons.MUTED));
        b.setOnAction(e -> navigate(label));
        navButtons.put(label, b);
        sidebar.getChildren().add(b);
    }

    public void navigate(String section) {
        for (Map.Entry<String, Button> e : navButtons.entrySet()) {
            Button b = e.getValue();
            boolean active = e.getKey().equals(section);
            if (active) {
                if (!b.getStyleClass().contains("nav-btn-active")) {
                    b.getStyleClass().add("nav-btn-active");
                }
            } else {
                b.getStyleClass().remove("nav-btn-active");
            }
        }

        Node view = switch (section) {
            case "My Locks" -> {
                myLocksView.refresh();
                yield myLocksView;
            }
            case "Encrypted Vaults" -> {
                vaultsView.refresh();
                yield vaultsView;
            }
            case "Activity Logs" -> {
                activityLogsView.refresh();
                yield activityLogsView;
            }
            case "Settings" -> {
                settingsView.refresh();
                yield settingsView;
            }
            case "About FilzaLock" -> aboutView;
            default -> {
                dashboardView.refresh();
                yield dashboardView;
            }
        };
        contentArea.getChildren().setAll(view);
    }

    public void openLockDialog() {
        LockItemDialog dialog = new LockItemDialog(
                ctx,
                getScene().getWindow(),
                this::refreshAll,
                () -> {
                    navigate("Encrypted Vaults");
                    vaultsView.showCreateVaultDialog();
                }
        );
        dialog.show();
    }

    public void refreshAll() {
        dashboardView.refresh();
        myLocksView.refresh();
        vaultsView.refresh();
        activityLogsView.refresh();
    }
}
