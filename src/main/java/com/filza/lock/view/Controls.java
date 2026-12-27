package com.filza.lock.view;

import com.filza.lock.model.LockStatus;
import com.filza.lock.model.ProtectionMode;
import com.filza.lock.security.PasswordPolicy;
import javafx.animation.TranslateTransition;
import javafx.beans.property.BooleanProperty;
import javafx.beans.property.SimpleBooleanProperty;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.DialogPane;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.shape.Circle;
import javafx.scene.shape.Rectangle;
import javafx.stage.Window;
import javafx.util.Duration;

import java.util.Optional;

/**
 * Reusable custom JavaFX components styled with FilzaLock's dark-purple design system.
 */
public final class Controls {
    private static final String CSS_PATH = Controls.class.getResource("/styles/filzalock.css") != null
            ? Controls.class.getResource("/styles/filzalock.css").toExternalForm()
            : null;

    private Controls() {}

    public static void applyStylesheet(DialogPane pane) {
        if (CSS_PATH != null && !pane.getStylesheets().contains(CSS_PATH)) {
            pane.getStylesheets().add(CSS_PATH);
        }
    }

    public static String stylesheetUrl() {
        return CSS_PATH;
    }

    /**
     * Password input field with an inline show/hide eye toggle button.
     */
    public static final class SecretInput extends StackPane {
        private final PasswordField passwordField = new PasswordField();
        private final TextField textField = new TextField();
        private final Button eyeBtn = new Button();
        private boolean revealed = false;

        public SecretInput(String promptText) {
            passwordField.setPromptText(promptText);
            textField.setPromptText(promptText);
            textField.textProperty().bindBidirectional(passwordField.textProperty());
            textField.setVisible(false);
            textField.setManaged(false);

            passwordField.setPadding(new Insets(9, 40, 9, 12));
            textField.setPadding(new Insets(9, 40, 9, 12));

            eyeBtn.getStyleClass().add("btn-icon");
            eyeBtn.setFocusTraversable(false);
            eyeBtn.setGraphic(Icons.fill(Icons.EYE, 16, Icons.MUTED));
            eyeBtn.setOnAction(e -> toggle());

            StackPane.setAlignment(eyeBtn, Pos.CENTER_RIGHT);
            StackPane.setMargin(eyeBtn, new Insets(0, 5, 0, 0));

            getChildren().addAll(passwordField, textField, eyeBtn);
        }

        private void toggle() {
            revealed = !revealed;
            passwordField.setVisible(!revealed);
            passwordField.setManaged(!revealed);
            textField.setVisible(revealed);
            textField.setManaged(revealed);
            eyeBtn.setGraphic(Icons.fill(revealed ? Icons.EYE_OFF : Icons.EYE, 16, Icons.LAVENDER));
            if (revealed) {
                textField.requestFocus();
                textField.positionCaret(textField.getText().length());
            } else {
                passwordField.requestFocus();
                passwordField.positionCaret(passwordField.getText().length());
            }
        }

        public char[] getChars() {
            String t = passwordField.getText();
            return t == null ? new char[0] : t.toCharArray();
        }

        public String getText() {
            return passwordField.getText() == null ? "" : passwordField.getText();
        }

        public void clear() {
            passwordField.clear();
            textField.clear();
        }

        public javafx.beans.property.StringProperty textProperty() {
            return passwordField.textProperty();
        }

        public void setOnAction(javafx.event.EventHandler<javafx.event.ActionEvent> handler) {
            passwordField.setOnAction(handler);
            textField.setOnAction(handler);
        }

        public void focusInput() {
            if (revealed) textField.requestFocus();
            else passwordField.requestFocus();
        }
    }

    /**
     * Segmented password strength indicator matching the FilzaLock reference mockup.
     */
    public static final class PasswordStrengthMeter extends HBox {
        private final Rectangle[] bars = new Rectangle[4];
        private final Label strengthLabel = new Label("Empty");

        public PasswordStrengthMeter() {
            super(6);
            setAlignment(Pos.CENTER_LEFT);
            Label prefix = new Label("Password Strength");
            prefix.getStyleClass().add("muted-text");
            getChildren().add(prefix);

            Region spacer = new Region();
            HBox.setHgrow(spacer, Priority.ALWAYS);
            getChildren().add(spacer);

            for (int i = 0; i < 4; i++) {
                Rectangle r = new Rectangle(34, 5);
                r.setArcWidth(4);
                r.setArcHeight(4);
                r.setFill(Color.web("#2E233A"));
                bars[i] = r;
                getChildren().add(r);
            }
            strengthLabel.setStyle("-fx-font-size: 12px; -fx-font-weight: bold; -fx-text-fill: #A69BAD;");
            strengthLabel.setMinWidth(52);
            strengthLabel.setAlignment(Pos.CENTER_RIGHT);
            getChildren().add(strengthLabel);
        }

        public void update(char[] password) {
            PasswordPolicy.Strength s = PasswordPolicy.evaluateStrength(password);
            String color = switch (s) {
                case EMPTY -> "#2E233A";
                case WEAK -> Icons.DANGER;
                case FAIR -> Icons.WARNING;
                case GOOD -> "#8AC97C";
                case STRONG -> Icons.SUCCESS;
            };
            for (int i = 0; i < 4; i++) {
                bars[i].setFill(Color.web(i < s.getScore() ? color : "#2E233A"));
            }
            strengthLabel.setText(s.getLabel());
            strengthLabel.setStyle("-fx-font-size: 12px; -fx-font-weight: bold; -fx-text-fill: "
                    + (s == PasswordPolicy.Strength.EMPTY ? Icons.MUTED : color) + ";");
        }
    }

    /**
     * Smooth pill toggle switch for Settings.
     */
    public static final class ToggleSwitch extends StackPane {
        private final BooleanProperty selected = new SimpleBooleanProperty(false);
        private final Circle thumb = new Circle(8);

        public ToggleSwitch(boolean initial) {
            setMinSize(42, 22);
            setMaxSize(42, 22);
            setPrefSize(42, 22);
            getStyleClass().add("toggle-track");

            thumb.getStyleClass().add("toggle-thumb");
            StackPane.setAlignment(thumb, Pos.CENTER_LEFT);
            StackPane.setMargin(thumb, new Insets(0, 3, 0, 3));
            getChildren().add(thumb);

            setOnMouseClicked(e -> {
                if (!isDisabled()) {
                    setSelected(!isSelected());
                }
            });

            selected.addListener((obs, o, n) -> animate(n));
            selected.set(initial);
            applyVisual(initial, false);
        }

        public boolean isSelected() { return selected.get(); }
        public void setSelected(boolean value) { selected.set(value); }
        public BooleanProperty selectedProperty() { return selected; }

        private void animate(boolean on) {
            applyVisual(on, true);
        }

        private void applyVisual(boolean on, boolean animate) {
            if (on) {
                if (!getStyleClass().contains("toggle-track-on")) {
                    getStyleClass().add("toggle-track-on");
                }
            } else {
                getStyleClass().remove("toggle-track-on");
            }
            double targetX = on ? 19 : 0;
            if (animate) {
                TranslateTransition tt = new TranslateTransition(Duration.millis(140), thumb);
                tt.setToX(targetX);
                tt.play();
            } else {
                thumb.setTranslateX(targetX);
            }
        }
    }

    public static Label statusBadge(LockStatus status) {
        Label badge = new Label("● " + status.getDisplayName());
        badge.getStyleClass().add("badge");
        switch (status) {
            case LOCKED -> badge.getStyleClass().add("badge-locked");
            case UNLOCKED -> badge.getStyleClass().add("badge-unlocked");
            case PENDING_LOCK, PENDING_UNLOCK, MISSING -> badge.getStyleClass().add("badge-warning");
            case ERROR -> badge.getStyleClass().add("badge-locked");
        }
        return badge;
    }

    public static Label modeBadge(ProtectionMode mode) {
        Label badge = new Label(mode == ProtectionMode.ENCRYPTED_VAULT ? "Encrypted" : "Standard");
        badge.getStyleClass().add("badge");
        badge.getStyleClass().add(mode == ProtectionMode.ENCRYPTED_VAULT ? "badge-encrypted" : "badge-standard");
        return badge;
    }

    public static HBox infoBanner(String text, String styleClass, String iconPath, String iconColor) {
        HBox box = new HBox(10);
        box.getStyleClass().add(styleClass);
        box.setAlignment(Pos.CENTER_LEFT);
        Label lbl = new Label(text);
        lbl.setWrapText(true);
        lbl.setStyle("-fx-text-fill: #F2EDF8; -fx-font-size: 12.5px;");
        HBox.setHgrow(lbl, Priority.ALWAYS);
        box.getChildren().addAll(Icons.fill(iconPath, 16, iconColor), lbl);
        return box;
    }

    public static VBox emptyState(String iconPath, String title, String message, Node action) {
        VBox box = new VBox(10);
        box.setAlignment(Pos.CENTER);
        box.setPadding(new Insets(48, 24, 48, 24));
        box.getChildren().add(Icons.fill(iconPath, 38, "#5A4473"));
        Label t = new Label(title);
        t.setStyle("-fx-font-size: 15px; -fx-font-weight: bold; -fx-text-fill: #F2EDF8;");
        Label m = new Label(message);
        m.setWrapText(true);
        m.setMaxWidth(420);
        m.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 12.5px; -fx-text-alignment: center;");
        box.getChildren().addAll(t, m);
        if (action != null) {
            VBox.setMargin(action, new Insets(8, 0, 0, 0));
            box.getChildren().add(action);
        }
        return box;
    }

    public static void copyToClipboard(String text) {
        ClipboardContent cc = new ClipboardContent();
        cc.putString(text);
        Clipboard.getSystemClipboard().setContent(cc);
    }

    public static boolean confirm(Window owner, String title, String header, String body, String confirmLabel, boolean danger) {
        Alert alert = new Alert(danger ? Alert.AlertType.WARNING : Alert.AlertType.CONFIRMATION);
        if (owner != null) alert.initOwner(owner);
        alert.setTitle(title);
        alert.setHeaderText(header);
        alert.setContentText(body);
        applyStylesheet(alert.getDialogPane());
        ButtonType yes = new ButtonType(confirmLabel, ButtonType.OK.getButtonData());
        alert.getButtonTypes().setAll(ButtonType.CANCEL, yes);
        if (danger) {
            Node btn = alert.getDialogPane().lookupButton(yes);
            if (btn != null) btn.getStyleClass().add("btn-danger");
        }
        Optional<ButtonType> result = alert.showAndWait();
        return result.isPresent() && result.get() == yes;
    }

    public static void showInfo(Window owner, String title, String header, String message) {
        Alert alert = new Alert(Alert.AlertType.INFORMATION);
        if (owner != null) alert.initOwner(owner);
        alert.setTitle(title);
        alert.setHeaderText(header);
        alert.setContentText(message);
        applyStylesheet(alert.getDialogPane());
        alert.showAndWait();
    }

    public static void showError(Window owner, String title, String message) {
        Alert alert = new Alert(Alert.AlertType.ERROR);
        if (owner != null) alert.initOwner(owner);
        alert.setTitle(title);
        alert.setHeaderText(title);
        alert.setContentText(message);
        applyStylesheet(alert.getDialogPane());
        alert.showAndWait();
    }
}
