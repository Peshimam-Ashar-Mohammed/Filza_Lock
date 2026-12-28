package com.filza.lock.app;

import com.filza.lock.util.AppPaths;
import com.filza.lock.view.AboutView;
import com.filza.lock.view.Controls;
import com.filza.lock.view.ExplorerAuthView;
import com.filza.lock.view.LoginView;
import com.filza.lock.view.MainShellView;
import com.filza.lock.view.OnboardingView;
import com.filza.lock.view.WelcomeView;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.image.Image;
import javafx.scene.input.KeyEvent;
import javafx.scene.input.MouseEvent;
import javafx.stage.Stage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.awt.TrayIcon;
import java.io.InputStream;

/**
 * Main JavaFX application lifecycle manager for FilzaLock.
 */
public final class FilzaLockApp extends Application {
    private static final Logger log = LoggerFactory.getLogger(FilzaLockApp.class);

    private static String[] launchArgs = new String[0];
    private AppContext ctx;
    private Stage primaryStage;
    private CliArgs cliArgs;
    private Stage activeExitStage;
    private final java.util.concurrent.atomic.AtomicBoolean shuttingDown = new java.util.concurrent.atomic.AtomicBoolean(false);

    public static void launchApp(String[] args) {
        launchArgs = args != null ? args : new String[0];
        launch(args);
    }

    @Override
    public void start(Stage stage) {
        this.primaryStage = stage;
        this.cliArgs = CliArgs.parse(launchArgs);
        this.ctx = new AppContext(AppPaths.defaultWindowsPaths());

        stage.setTitle("FilzaLock — Lock. Protect. Control.");
        loadWindowIcon(stage);

        // Explorer context-menu quick-action mode (--action=view|lock|unlock --path=...)
        if (cliArgs.isExplorerAction()) {
            ExplorerAuthView explorerView = new ExplorerAuthView(
                    ctx, cliArgs.action(), cliArgs.targetPath(), () -> {
                        shutdown();
                        Platform.exit();
                    });
            Scene s = createStyledScene(explorerView, 560, 440);
            stage.setResizable(false);
            stage.setScene(s);
            stage.show();
            return;
        }

        stage.setMinWidth(980);
        stage.setMinHeight(640);

        // System tray setup
        Platform.setImplicitExit(false);
        ctx.getSystemTrayService().install(
                () -> Platform.runLater(() -> {
                    stage.show();
                    stage.toFront();
                }),
                () -> Platform.runLater(() -> ctx.getAuthService().lockSession(false)),
                () -> Platform.runLater(this::requestAuthorizedExit)
        );

        stage.setOnCloseRequest(event -> {
            boolean minToTray = ctx.getSettingsService().getSettings().minimizeToTray()
                    && ctx.getSystemTrayService().isSupported();
            if (minToTray) {
                event.consume();
                stage.hide();
                if (ctx.getSettingsService().getSettings().notificationsEnabled()) {
                    ctx.getSystemTrayService().notifyUser("FilzaLock",
                            "FilzaLock is running in the system tray.", TrayIcon.MessageType.INFO);
                }
            } else {
                event.consume();
                requestAuthorizedExit();
            }
        });

        // Return to Login view automatically when session locks (manual or inactivity auto-lock)
        ctx.getSessionManager().addOnLockListener(() -> Platform.runLater(() -> {
            if (ctx.getSettingsService().getSettings().notificationsEnabled()
                    && ctx.getSystemTrayService().isSupported()) {
                ctx.getSystemTrayService().notifyUser("FilzaLock Session Locked",
                        "Active access closed and in-memory vault keys cleared.", TrayIcon.MessageType.INFO);
            }
            if (ctx.getAuthService().isSetupComplete()) {
                showLogin(false);
            }
        }));

        if (ctx.getAuthService().isSetupComplete()) {
            showLogin(false);
        } else {
            showWelcome();
        }

        if (!cliArgs.minimized()) {
            stage.show();
        }
        log.info("FilzaLock v{} started", AppContext.APP_VERSION);
    }

    private void showWelcome() {
        WelcomeView view = new WelcomeView(
                this::showOnboarding,
                () -> {
                    if (ctx.getAuthService().isSetupComplete()) showLogin(true);
                    else Controls.showInfo(primaryStage, "No Existing Setup",
                            "First-Time Setup Required",
                            "No existing FilzaLock database was found at:\n" + ctx.getPaths().getDatabasePath()
                                    + "\n\nClick 'Get Started' to create your master password.");
                },
                () -> setRoot(new AboutView(ctx, this::showWelcome))
        );
        setRoot(view);
    }

    private void showOnboarding() {
        setRoot(new OnboardingView(ctx.getAuthService(), this::showWelcome, this::showMainShell));
    }

    private void showLogin(boolean recoveryMode) {
        setRoot(new LoginView(ctx.getAuthService(), this::showMainShell, recoveryMode));
    }

    private void showMainShell() {
        MainShellView shell = new MainShellView(ctx);
        setRoot(shell);
    }

    private void setRoot(Parent root) {
        Scene current = primaryStage.getScene();
        if (current == null) {
            Scene scene = createStyledScene(root, 1140, 720);
            scene.addEventFilter(MouseEvent.ANY, e -> ctx.getSessionManager().recordActivity());
            scene.addEventFilter(KeyEvent.ANY, e -> ctx.getSessionManager().recordActivity());
            primaryStage.setScene(scene);
        } else {
            current.setRoot(root);
        }
    }

    private static Scene createStyledScene(Parent root, double w, double h) {
        Scene scene = new Scene(root, w, h);
        if (Controls.stylesheetUrl() != null) {
            scene.getStylesheets().add(Controls.stylesheetUrl());
        }
        return scene;
    }

    private static void loadWindowIcon(Stage stage) {
        try (InputStream is = FilzaLockApp.class.getResourceAsStream("/icons/filzalock.png")) {
            if (is != null) {
                stage.getIcons().add(new Image(is));
            }
        } catch (Exception ignored) {}
    }

    private void requestAuthorizedExit() {
        if (shuttingDown.get()) {
            return;
        }
        boolean needAuth = ctx.getAuthService().isSetupComplete()
                && ctx.getSettingsService().getSettings().requirePasswordToExit();
        if (!needAuth) {
            shutdown();
            Platform.exit();
            System.exit(0);
            return;
        }

        // Prevent multiple concurrent exit authorization dialogs
        if (activeExitStage != null && activeExitStage.isShowing()) {
            activeExitStage.toFront();
            activeExitStage.requestFocus();
            return;
        }

        Stage exitStage = new Stage();
        activeExitStage = exitStage;
        exitStage.initModality(javafx.stage.Modality.APPLICATION_MODAL);
        exitStage.setTitle("FilzaLock — Authorize Shutdown");
        exitStage.setResizable(false);
        loadWindowIcon(exitStage);
        exitStage.setAlwaysOnTop(true);

        javafx.scene.layout.VBox box = new javafx.scene.layout.VBox(14);
        box.getStyleClass().add("app-root");
        box.setPadding(new javafx.geometry.Insets(24));
        box.setAlignment(javafx.geometry.Pos.CENTER);

        javafx.scene.control.Label title = new javafx.scene.control.Label("Exit FilzaLock?");
        title.setStyle("-fx-font-size: 18px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        javafx.scene.control.Label desc = new javafx.scene.control.Label(
                "Enter your master PIN or password to shut down FilzaLock.\n(Protects normal shutdown; does not stop Task Manager or administrators.)");
        desc.setWrapText(true);
        desc.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 12px; -fx-text-alignment: center;");

        Controls.SecretInput pw = new Controls.SecretInput("Master PIN or password");
        javafx.scene.control.Label err = new javafx.scene.control.Label();
        err.setWrapText(true);
        err.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");
        err.setVisible(false);
        err.setManaged(false);

        javafx.scene.layout.HBox btns = new javafx.scene.layout.HBox(10);
        btns.setAlignment(javafx.geometry.Pos.CENTER);
        javafx.scene.control.Button cancel = new javafx.scene.control.Button("Cancel");
        cancel.getStyleClass().add("btn-secondary");
        cancel.setOnAction(e -> {
            pw.clear();
            exitStage.close();
        });
        exitStage.setOnHidden(e -> {
            pw.clear();
            activeExitStage = null;
        });

        javafx.scene.control.Button exitBtn = new javafx.scene.control.Button("Authorize & Exit");
        exitBtn.getStyleClass().add("btn-danger");

        Runnable verifyAndExit = () -> {
            if (shuttingDown.get()) {
                return;
            }
            char[] chars = pw.getChars();
            if (chars.length == 0) {
                err.setText("Please enter your master PIN or password.");
                err.setVisible(true);
                err.setManaged(true);
                return;
            }
            pw.clear();
            exitBtn.setDisable(true);
            exitBtn.setText("Verifying...");
            try {
                ctx.getBackgroundExecutor().submit(() -> {
                    com.filza.lock.service.AuthService.AuthResult result;
                    try {
                        result = ctx.getAuthService().verifyMasterPasswordRateLimited(chars, "App Exit");
                    } catch (Throwable t) {
                        com.filza.lock.security.SensitiveData.wipe(chars);
                        result = com.filza.lock.service.AuthService.AuthResult.fail(
                                "Verification error: " + (t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName()));
                    }
                    final var finalRes = result;
                    Platform.runLater(() -> {
                        if (finalRes.success()) {
                            exitStage.close();
                            shutdown();
                            Platform.exit();
                            System.exit(0);
                        } else {
                            exitBtn.setDisable(false);
                            exitBtn.setText("Authorize & Exit");
                            err.setText(finalRes.errorMessage());
                            err.setVisible(true);
                            err.setManaged(true);
                            pw.focusInput();
                        }
                    });
                });
            } catch (java.util.concurrent.RejectedExecutionException rex) {
                com.filza.lock.security.SensitiveData.wipe(chars);
                exitBtn.setDisable(false);
                exitBtn.setText("Authorize & Exit");
                err.setText("Shutdown executor unavailable.");
                err.setVisible(true);
                err.setManaged(true);
            }
        };
        exitBtn.setOnAction(e -> verifyAndExit.run());
        pw.setOnAction(e -> verifyAndExit.run());
        btns.getChildren().addAll(cancel, exitBtn);

        box.getChildren().addAll(
                com.filza.lock.view.Icons.fill(com.filza.lock.view.Icons.LOCK, 32, com.filza.lock.view.Icons.PURPLE),
                title, desc, pw, err, btns
        );
        exitStage.setScene(createStyledScene(box, 460, 310));
        exitStage.show();
        Platform.runLater(pw::focusInput);
    }

    private void shutdown() {
        if (shuttingDown.compareAndSet(false, true) && ctx != null) {
            ctx.close();
        }
    }

    @Override
    public void stop() {
        shutdown();
    }
}
