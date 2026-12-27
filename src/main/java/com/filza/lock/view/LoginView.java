package com.filza.lock.view;

import com.filza.lock.app.AppContext;
import com.filza.lock.security.PasswordPolicy;
import com.filza.lock.security.SensitiveData;
import com.filza.lock.service.AuthService;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;

/**
 * Master password login and master recovery-key reset view.
 */
public final class LoginView extends BorderPane {
    private final AuthService authService;
    private final Runnable onAuthenticated;
    private final VBox card = new VBox(16);

    public LoginView(AuthService authService, Runnable onAuthenticated, boolean startInRecoveryMode) {
        this.authService = authService;
        this.onAuthenticated = onAuthenticated;
        getStyleClass().add("app-root");

        HBox topBar = new HBox(8);
        topBar.getStyleClass().add("welcome-bar");
        topBar.setAlignment(Pos.CENTER_LEFT);
        Label header = new Label("FilzaLock — Authentication");
        header.getStyleClass().add("mono");
        header.setStyle("-fx-text-fill: #C9A8F5; -fx-font-size: 12px;");
        Region sp = new Region();
        HBox.setHgrow(sp, Priority.ALWAYS);
        Label ver = new Label("v" + AppContext.APP_VERSION);
        ver.getStyleClass().add("mono");
        ver.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 11px;");
        topBar.getChildren().addAll(header, sp, ver);
        setTop(topBar);

        card.getStyleClass().add("surface-card");
        card.setMaxWidth(440);
        card.setPadding(new Insets(30, 32, 28, 32));
        card.setAlignment(Pos.CENTER);

        setCenter(new StackPane(card));

        if (startInRecoveryMode) showRecoveryForm();
        else showLoginForm();
    }

    private void showLoginForm() {
        card.getChildren().clear();

        Label title = new Label("Unlock FilzaLock");
        title.setStyle("-fx-font-size: 20px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label subtitle = new Label("Enter your master password to access your protected items and vaults.");
        subtitle.setWrapText(true);
        subtitle.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 12.5px; -fx-text-alignment: center;");

        Controls.SecretInput pwInput = new Controls.SecretInput("Master password");
        Label errLabel = new Label();
        errLabel.setWrapText(true);
        errLabel.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");
        errLabel.setVisible(false);
        errLabel.setManaged(false);

        Button unlockBtn = new Button("Unlock");
        unlockBtn.getStyleClass().add("btn-primary");
        unlockBtn.setMaxWidth(Double.MAX_VALUE);

        Runnable doLogin = () -> {
            char[] pw = pwInput.getChars();
            if (pw.length == 0) {
                errLabel.setText("Please enter your master password.");
                errLabel.setVisible(true);
                errLabel.setManaged(true);
                return;
            }
            unlockBtn.setDisable(true);
            unlockBtn.setText("Verifying...");
            new Thread(() -> {
                AuthService.AuthResult res = authService.login(pw);
                Platform.runLater(() -> {
                    unlockBtn.setDisable(false);
                    unlockBtn.setText("Unlock");
                    if (res.success()) {
                        pwInput.clear();
                        onAuthenticated.run();
                    } else {
                        errLabel.setText(res.errorMessage());
                        errLabel.setVisible(true);
                        errLabel.setManaged(true);
                        pwInput.clear();
                        pwInput.focusInput();
                    }
                });
            }, "filzalock-auth").start();
        };

        unlockBtn.setOnAction(e -> doLogin.run());
        pwInput.setOnAction(e -> doLogin.run());

        Button forgotLink = new Button("Forgot password? Use recovery key");
        forgotLink.getStyleClass().add("accent-link");
        forgotLink.setOnAction(e -> showRecoveryForm());

        card.getChildren().addAll(
                Icons.fill(Icons.LOCK, 34, Icons.PURPLE),
                title, subtitle, pwInput, errLabel, unlockBtn, forgotLink
        );
        Platform.runLater(pwInput::focusInput);
    }

    private void showRecoveryForm() {
        card.getChildren().clear();

        Label title = new Label("Master Password Recovery");
        title.setStyle("-fx-font-size: 19px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label subtitle = new Label("Enter your saved master recovery key to set a new master password.");
        subtitle.setWrapText(true);
        subtitle.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 12.5px; -fx-text-alignment: center;");

        TextField keyField = new TextField();
        keyField.setPromptText("FLK-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX");
        keyField.getStyleClass().add("mono");

        Controls.SecretInput newPw = new Controls.SecretInput("New master PIN / password (min. 6 characters)");
        Controls.SecretInput confirmPw = new Controls.SecretInput("Confirm new master password");

        Label errLabel = new Label();
        errLabel.setWrapText(true);
        errLabel.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");
        errLabel.setVisible(false);
        errLabel.setManaged(false);

        Button resetBtn = new Button("Reset Master Password");
        resetBtn.getStyleClass().add("btn-primary");
        resetBtn.setMaxWidth(Double.MAX_VALUE);

        resetBtn.setOnAction(e -> {
            char[] np = newPw.getChars();
            char[] cp = confirmPw.getChars();
            String valErr = PasswordPolicy.validate(np, cp);
            if (valErr != null) {
                errLabel.setText(valErr);
                errLabel.setVisible(true);
                errLabel.setManaged(true);
                SensitiveData.wipe(np);
                SensitiveData.wipe(cp);
                return;
            }
            String rk = keyField.getText();
            resetBtn.setDisable(true);
            resetBtn.setText("Recovering...");
            new Thread(() -> {
                AuthService.AuthResult res = authService.resetMasterPasswordWithRecoveryKey(rk, np, cp);
                Platform.runLater(() -> {
                    resetBtn.setDisable(false);
                    resetBtn.setText("Reset Master Password");
                    if (res.success()) {
                        onAuthenticated.run();
                    } else {
                        errLabel.setText(res.errorMessage());
                        errLabel.setVisible(true);
                        errLabel.setManaged(true);
                    }
                });
            }, "filzalock-recovery").start();
        });

        Button backLink = new Button("← Back to Login");
        backLink.getStyleClass().add("accent-link");
        backLink.setOnAction(e -> showLoginForm());

        card.getChildren().addAll(
                Icons.fill(Icons.KEY, 32, Icons.PURPLE),
                title, subtitle, keyField, newPw, confirmPw, errLabel, resetBtn, backLink
        );
    }
}
