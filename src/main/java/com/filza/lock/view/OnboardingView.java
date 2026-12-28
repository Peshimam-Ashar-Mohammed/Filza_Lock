package com.filza.lock.view;

import com.filza.lock.app.AppContext;
import com.filza.lock.model.AppSettings;
import com.filza.lock.security.PasswordPolicy;
import com.filza.lock.security.SensitiveData;
import com.filza.lock.service.AuthService;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.print.PrinterJob;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.text.Text;
import javafx.scene.text.TextFlow;
import javafx.stage.FileChooser;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Instant;
import java.util.Arrays;

/**
 * 3-step first-time setup wizard matching FilzaLock's onboarding requirements and mockup.
 */
public final class OnboardingView extends BorderPane {
    private final AppContext ctx;
    private final AuthService authService;
    private final Runnable onBackToWelcome;
    private final Runnable onComplete;

    private int step = 1;
    private char[] stagedPassword = new char[0];
    private char[] stagedConfirm = new char[0];
    private String generatedRecoveryKey;

    private final VBox cardContent = new VBox(16);
    private final HBox stepperBox = new HBox(10);

    public OnboardingView(AppContext ctx, Runnable onBackToWelcome, Runnable onComplete) {
        this.ctx = ctx;
        this.authService = ctx.getAuthService();
        this.onBackToWelcome = onBackToWelcome;
        this.onComplete = onComplete;
        this.generatedRecoveryKey = authService.generateNewRecoveryKey();

        getStyleClass().add("app-root");

        HBox topBar = new HBox(8);
        topBar.getStyleClass().add("welcome-bar");
        topBar.setAlignment(Pos.CENTER_LEFT);
        Label header = new Label("FilzaLock — Setup");
        header.getStyleClass().add("mono");
        header.setStyle("-fx-text-fill: #C9A8F5; -fx-font-size: 12px;");
        topBar.getChildren().add(header);
        setTop(topBar);

        VBox shell = new VBox(20);
        shell.setAlignment(Pos.CENTER);
        shell.setPadding(new Insets(28, 36, 36, 36));
        shell.setMaxWidth(640);

        stepperBox.setAlignment(Pos.CENTER);

        cardContent.getStyleClass().add("surface-card");
        cardContent.setPadding(new Insets(28, 32, 26, 32));
        cardContent.setMaxWidth(600);

        shell.getChildren().addAll(stepperBox, cardContent);
        setCenter(new StackPane(shell));

        renderStep();
    }

    private void renderStep() {
        stepperBox.getChildren().setAll(
                buildStepNode(1, "Master Password", step == 1, step > 1),
                stepConnector(step > 1),
                buildStepNode(2, "Recovery Key", step == 2, step > 2),
                stepConnector(step > 2),
                buildStepNode(3, "Finish", step == 3, false)
        );
        cardContent.getChildren().clear();
        switch (step) {
            case 1 -> buildStepPassword();
            case 2 -> buildStepRecoveryKey();
            case 3 -> buildStepFinish();
        }
    }

    private HBox buildStepNode(int num, String label, boolean active, boolean done) {
        HBox box = new HBox(8);
        box.setAlignment(Pos.CENTER);
        Label circle = new Label(done ? "✓" : String.valueOf(num));
        circle.getStyleClass().add("step-circle");
        if (active) circle.getStyleClass().add("step-circle-active");
        else if (done) circle.getStyleClass().add("step-circle-done");

        Label lbl = new Label(label);
        lbl.setStyle("-fx-font-size: 12.5px; -fx-text-fill: " + (active ? "#F2EDF8" : "#A69BAD") + ";"
                + (active ? " -fx-font-weight: bold;" : ""));
        box.getChildren().addAll(circle, lbl);
        return box;
    }

    private Region stepConnector(boolean done) {
        Region line = new Region();
        line.setMinSize(44, 2);
        line.setMaxSize(44, 2);
        line.setStyle("-fx-background-color: " + (done ? "#A970E8" : "#382847") + ";");
        return line;
    }

    private void buildStepPassword() {
        VBox titleBlock = new VBox(6);
        titleBlock.setAlignment(Pos.CENTER);
        Label title = new Label("Create Master Password");
        title.setStyle("-fx-font-size: 20px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label subtitle = new Label("This password secures access to FilzaLock and your lock dashboard. It is never stored in plaintext.");
        subtitle.setWrapText(true);
        subtitle.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 12.5px; -fx-text-alignment: center;");
        titleBlock.getChildren().addAll(Icons.fill(Icons.LOCK, 30, Icons.PURPLE), title, subtitle);

        Controls.SecretInput pwInput = new Controls.SecretInput("Enter master PIN or password (min. 6 characters)");
        Controls.SecretInput confirmInput = new Controls.SecretInput("Confirm master password");
        Controls.PasswordStrengthMeter meter = new Controls.PasswordStrengthMeter();
        Label errorLabel = new Label();
        errorLabel.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");
        errorLabel.setVisible(false);
        errorLabel.setManaged(false);

        pwInput.textProperty().addListener((obs, o, n) -> {
            char[] c = n == null ? new char[0] : n.toCharArray();
            meter.update(c);
            SensitiveData.wipe(c);
        });

        HBox footer = new HBox(12);
        footer.setAlignment(Pos.CENTER_LEFT);
        Button backBtn = new Button("← Back");
        backBtn.getStyleClass().add("btn-secondary");
        backBtn.setOnAction(e -> {
            SensitiveData.wipe(stagedPassword);
            SensitiveData.wipe(stagedConfirm);
            onBackToWelcome.run();
        });
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        Button nextBtn = new Button("Next  →");
        nextBtn.getStyleClass().add("btn-primary");
        Runnable proceed = () -> {
            char[] p = pwInput.getChars();
            char[] c = confirmInput.getChars();
            String err = PasswordPolicy.validate(p, c);
            if (err != null) {
                errorLabel.setText(err);
                errorLabel.setVisible(true);
                errorLabel.setManaged(true);
                SensitiveData.wipe(p);
                SensitiveData.wipe(c);
                return;
            }
            SensitiveData.wipe(stagedPassword);
            SensitiveData.wipe(stagedConfirm);
            stagedPassword = p;
            stagedConfirm = c;
            step = 2;
            renderStep();
        };
        nextBtn.setOnAction(e -> proceed.run());
        confirmInput.setOnAction(e -> proceed.run());
        footer.getChildren().addAll(backBtn, spacer, nextBtn);

        cardContent.getChildren().addAll(
                titleBlock,
                new Label("Master Password"), pwInput,
                new Label("Confirm Master Password"), confirmInput,
                meter,
                errorLabel,
                footer
        );
        Platform.runLater(pwInput::focusInput);
    }

    private void buildStepRecoveryKey() {
        VBox titleBlock = new VBox(6);
        titleBlock.setAlignment(Pos.CENTER);
        Label title = new Label("Save Your Recovery Key");
        title.setStyle("-fx-font-size: 20px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label subtitle = new Label("This cryptographically random key resets your master password if you ever forget it. Store it offline in a safe place.");
        subtitle.setWrapText(true);
        subtitle.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 12.5px; -fx-text-alignment: center;");
        titleBlock.getChildren().addAll(Icons.fill(Icons.KEY, 30, Icons.PURPLE), title, subtitle);

        HBox keyRow = new HBox(8);
        keyRow.setAlignment(Pos.CENTER);
        Label keyLabel = new Label(generatedRecoveryKey);
        keyLabel.getStyleClass().add("recovery-key-box");
        keyLabel.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(keyLabel, Priority.ALWAYS);
        keyLabel.setAlignment(Pos.CENTER);

        Button copyBtn = new Button("Copy");
        copyBtn.getStyleClass().add("btn-secondary");
        copyBtn.setGraphic(Icons.fill(Icons.COPY, 14, Icons.LAVENDER));
        copyBtn.setOnAction(e -> {
            Controls.copyToClipboard(generatedRecoveryKey);
            copyBtn.setText("Copied!");
        });
        keyRow.getChildren().addAll(keyLabel, copyBtn);

        HBox utilRow = new HBox(12);
        utilRow.setAlignment(Pos.CENTER);
        Button saveBtn = new Button("Save Key to File");
        saveBtn.getStyleClass().add("btn-secondary");
        saveBtn.setGraphic(Icons.stroke(Icons.DOWNLOAD, 14, Icons.LAVENDER, 2));
        saveBtn.setOnAction(e -> saveRecoveryKeyToFile());

        Button printBtn = new Button("Print Key");
        printBtn.getStyleClass().add("btn-secondary");
        printBtn.setOnAction(e -> printRecoveryKey());
        utilRow.getChildren().addAll(saveBtn, printBtn);

        CheckBox confirmCheck = new CheckBox("I have saved my recovery key in a safe place.");
        confirmCheck.setStyle("-fx-padding: 6 0 2 0;");

        HBox warning = Controls.infoBanner(
                "FilzaLock has no backdoor. If you lose both your master password and recovery key, you will not be able to unlock the app.",
                "banner-warning", Icons.ALERT, Icons.WARNING
        );

        HBox footer = new HBox(12);
        footer.setAlignment(Pos.CENTER_LEFT);
        Button backBtn = new Button("← Back");
        backBtn.getStyleClass().add("btn-secondary");
        backBtn.setOnAction(e -> {
            step = 1;
            renderStep();
        });
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        Button nextBtn = new Button("Next  →");
        nextBtn.getStyleClass().add("btn-primary");
        nextBtn.disableProperty().bind(confirmCheck.selectedProperty().not());
        nextBtn.setOnAction(e -> {
            step = 3;
            renderStep();
        });
        footer.getChildren().addAll(backBtn, spacer, nextBtn);

        cardContent.getChildren().addAll(titleBlock, keyRow, utilRow, warning, confirmCheck, footer);
    }

    private void buildStepFinish() {
        VBox titleBlock = new VBox(8);
        titleBlock.setAlignment(Pos.CENTER);
        titleBlock.getChildren().add(Icons.fill(Icons.SHIELD, 38, Icons.SUCCESS));
        Label title = new Label("Ready to Complete Setup");
        title.setStyle("-fx-font-size: 20px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label desc = new Label("FilzaLock will derive a salted PBKDF2-SHA256 verifier (310,000 iterations) for your master password and recovery key, then open your dashboard.");
        desc.setWrapText(true);
        desc.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 13px; -fx-text-alignment: center;");
        titleBlock.getChildren().addAll(title, desc);

        HBox summary = Controls.infoBanner(
                "Zero plaintext secrets are saved to disk or written to activity logs.",
                "banner-success", Icons.CHECK, Icons.SUCCESS
        );

        VBox startupBox = new VBox(6);
        startupBox.getStyleClass().add("surface-panel");
        Label startupInfo = new Label(
                "FilzaLock should start with Windows to maintain your protection state and remain available in the background.");
        startupInfo.setWrapText(true);
        startupInfo.setStyle("-fx-text-fill: #F2EDF8; -fx-font-size: 12px;");
        CheckBox startWithWinCheck = new CheckBox("Start FilzaLock minimized to tray when Windows starts (recommended)");
        startWithWinCheck.setSelected(ctx.getExplorerService().isAvailable());
        startWithWinCheck.setDisable(!ctx.getExplorerService().isAvailable());
        CheckBox pinExitCheck = new CheckBox("Require Master PIN/password to exit the GUI normally (recommended)");
        pinExitCheck.setSelected(true);
        startupBox.getChildren().addAll(startupInfo, startWithWinCheck, pinExitCheck);

        Label errLabel = new Label();
        errLabel.setStyle("-fx-text-fill: #E98B9C; -fx-font-size: 12px;");
        errLabel.setVisible(false);
        errLabel.setManaged(false);

        HBox footer = new HBox(12);
        footer.setAlignment(Pos.CENTER_LEFT);
        Button backBtn = new Button("← Back");
        backBtn.getStyleClass().add("btn-secondary");
        backBtn.setOnAction(e -> {
            step = 2;
            renderStep();
        });
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        Button finishBtn = new Button("Complete Setup");
        finishBtn.getStyleClass().add("btn-primary");
        finishBtn.setOnAction(e -> {
            finishBtn.setDisable(true);
            finishBtn.setText("Securing...");
            char[] pCopy = Arrays.copyOf(stagedPassword, stagedPassword.length);
            char[] cCopy = Arrays.copyOf(stagedConfirm, stagedConfirm.length);
            String rk = generatedRecoveryKey;
            boolean enableStartup = startWithWinCheck.isSelected();
            boolean enablePinExit = pinExitCheck.isSelected();

            new Thread(() -> {
                AuthService.AuthResult result = authService.completeOnboarding(pCopy, cCopy, rk);
                if (result.success()) {
                    try {
                        AppSettings cur = ctx.getSettingsService().getSettings();
                        ctx.getSettingsService().update(new AppSettings(
                                enableStartup, cur.minimizeToTray(), cur.autoLockMinutes(),
                                cur.notificationsEnabled(), cur.theme(), cur.explorerIntegrationEnabled(),
                                cur.maxFailedAttempts(), cur.lockoutSeconds(), cur.kdfIterations(),
                                cur.defaultBackupDirectory(), enablePinExit, cur.explorerMenuLabel(),
                                cur.discreetPresentationEnabled(), cur.showOriginalNamesWhenUnlocked(),
                                true
                        ));
                    } catch (Exception ignored) {}
                }
                Platform.runLater(() -> {
                    if (result.success()) {
                        SensitiveData.wipe(stagedPassword);
                        SensitiveData.wipe(stagedConfirm);
                        generatedRecoveryKey = null;
                        onComplete.run();
                    } else {
                        finishBtn.setDisable(false);
                        finishBtn.setText("Complete Setup");
                        errLabel.setText(result.errorMessage());
                        errLabel.setVisible(true);
                        errLabel.setManaged(true);
                    }
                });
            }, "filzalock-setup").start();
        });
        footer.getChildren().addAll(backBtn, spacer, finishBtn);

        cardContent.getChildren().addAll(titleBlock, summary, startupBox, errLabel, footer);
    }

    private void saveRecoveryKeyToFile() {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Save FilzaLock Master Recovery Key");
        chooser.setInitialFileName("FilzaLock-Master-Recovery-Key.txt");
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("Text Files", "*.txt"));
        File file = chooser.showSaveDialog(getScene().getWindow());
        if (file != null) {
            String content = "FILZALOCK MASTER RECOVERY KEY\n"
                    + "Generated: " + Instant.now() + "\n"
                    + "================================\n"
                    + generatedRecoveryKey + "\n"
                    + "================================\n"
                    + "Keep this key offline in a secure location.\n"
                    + "Do not share it with anyone.\n";
            try {
                Files.writeString(file.toPath(), content, StandardCharsets.UTF_8);
                Controls.showInfo(getScene().getWindow(), "Saved", "Recovery key saved",
                        "Saved to: " + file.getAbsolutePath());
            } catch (IOException ex) {
                Controls.showError(getScene().getWindow(), "Save Failed", ex.getMessage());
            }
        }
    }

    private void printRecoveryKey() {
        PrinterJob job = PrinterJob.createPrinterJob();
        if (job == null) {
            Controls.showError(getScene().getWindow(), "No Printer Available",
                    "No system printer was detected. Please save the recovery key to a file instead.");
            return;
        }
        if (job.showPrintDialog(getScene().getWindow())) {
            TextFlow content = new TextFlow(
                    new Text("FilzaLock Master Recovery Key\n\n"),
                    new Text(generatedRecoveryKey + "\n\n"),
                    new Text("Store this document securely offline. Generated: " + Instant.now())
            );
            if (job.printPage(content)) {
                job.endJob();
            }
        }
    }
}
