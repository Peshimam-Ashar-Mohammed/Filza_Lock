package com.filza.lock.view;

import com.filza.lock.app.AppContext;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.canvas.Canvas;
import javafx.scene.canvas.GraphicsContext;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.text.Font;
import javafx.scene.text.FontWeight;

/**
 * First-launch welcome screen inspired by a restrained Linux terminal security utility.
 */
public final class WelcomeView extends BorderPane {

    public WelcomeView(Runnable onGetStarted, Runnable onRecovery, Runnable onAbout) {
        getStyleClass().add("app-root");

        // Terminal-style top header strip
        HBox topBar = new HBox(8);
        topBar.getStyleClass().add("welcome-bar");
        topBar.setAlignment(Pos.CENTER_LEFT);

        Label prompt = new Label("user@filzalock:~$");
        prompt.getStyleClass().add("mono");
        prompt.setStyle("-fx-text-fill: #C9A8F5; -fx-font-size: 12px;");

        Region cursor = new Region();
        cursor.setMinSize(7, 13);
        cursor.setMaxSize(7, 13);
        cursor.setStyle("-fx-background-color: #A970E8;");

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        Label versionBadge = new Label("v" + AppContext.APP_VERSION);
        versionBadge.getStyleClass().add("mono");
        versionBadge.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 11px;");

        topBar.getChildren().addAll(prompt, cursor, spacer, versionBadge);
        setTop(topBar);

        // Center hero content
        HBox hero = new HBox(56);
        hero.setAlignment(Pos.CENTER);
        hero.setPadding(new Insets(40, 60, 20, 60));

        // Left dotted-matrix padlock illustration (restrained, crisp, zero neon bloat)
        Canvas lockArt = buildPixelPadlockCanvas(190, 210);
        hero.getChildren().add(lockArt);

        // Right identity & actions
        VBox copy = new VBox(12);
        copy.setAlignment(Pos.CENTER_LEFT);
        copy.setMaxWidth(420);

        HBox titleRow = new HBox(12);
        titleRow.setAlignment(Pos.BASELINE_LEFT);
        Label title = new Label("FilzaLock");
        title.setStyle("-fx-text-fill: #C9A8F5; -fx-font-size: 38px; -fx-font-weight: bold; -fx-font-family: 'Cascadia Mono','Consolas',monospace;");
        Label ver = new Label("v" + AppContext.APP_VERSION);
        ver.getStyleClass().add("mono");
        ver.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 13px;");
        titleRow.getChildren().addAll(title, ver);

        Label tagline = new Label("Lock · Protect · Control");
        tagline.getStyleClass().add("mono");
        tagline.setStyle("-fx-text-fill: #F2EDF8; -fx-font-size: 14px;");

        Label desc = new Label(
                "Password-protect individual files and folders on Windows NTFS, "
                        + "or store sensitive data inside optional AES-256-GCM encrypted vaults."
        );
        desc.setWrapText(true);
        desc.setStyle("-fx-text-fill: #A69BAD; -fx-font-size: 13.5px; -fx-line-spacing: 3;");
        VBox.setMargin(desc, new Insets(4, 0, 12, 0));

        HBox actions = new HBox(14);
        actions.setAlignment(Pos.CENTER_LEFT);
        Button startBtn = new Button("Get Started  →");
        startBtn.getStyleClass().add("btn-primary");
        startBtn.setPadding(new Insets(10, 22, 10, 22));
        startBtn.setOnAction(e -> onGetStarted.run());

        Button recoveryBtn = new Button("Existing Setup / Recovery");
        recoveryBtn.getStyleClass().add("btn-secondary");
        recoveryBtn.setOnAction(e -> onRecovery.run());

        actions.getChildren().addAll(startBtn, recoveryBtn);

        Button aboutBtn = new Button("About FilzaLock & Security Model");
        aboutBtn.getStyleClass().add("accent-link");
        aboutBtn.setOnAction(e -> onAbout.run());
        VBox.setMargin(aboutBtn, new Insets(4, 0, 0, 0));

        copy.getChildren().addAll(titleRow, tagline, desc, actions, aboutBtn);
        hero.getChildren().add(copy);

        // Wrap hero + subtle mountain silhouette strip at bottom
        StackPane centerWrap = new StackPane(hero);
        setCenter(centerWrap);

        Canvas footerRidge = buildMinimalRidgeCanvas(1100, 96);
        StackPane footerWrap = new StackPane(footerRidge);
        footerWrap.setAlignment(Pos.BOTTOM_CENTER);
        footerWrap.setStyle("-fx-background-color: #100D16;");
        setBottom(footerWrap);

        widthProperty().addListener((obs, o, n) -> {
            if (n.doubleValue() > 200) {
                footerRidge.setWidth(n.doubleValue());
                drawMinimalRidge(footerRidge.getGraphicsContext2D(), n.doubleValue(), 96);
            }
        });
    }

    private static Canvas buildPixelPadlockCanvas(double w, double h) {
        Canvas canvas = new Canvas(w, h);
        GraphicsContext g = canvas.getGraphicsContext2D();
        String[] pattern = {
                "      ........      ",
                "    ..::::::::..    ",
                "   .::        ::.   ",
                "   ::          ::   ",
                "   ::          ::   ",
                "   ::          ::   ",
                "  .::          ::.  ",
                " .::::::::::::::::. ",
                " ::..          ..:: ",
                " ::  ..........  :: ",
                " ::  ..      ..  :: ",
                " ::  ..  ##  ..  :: ",
                " ::  .. #### ..  :: ",
                " ::  ..  ##  ..  :: ",
                " ::  ..  ##  ..  :: ",
                " ::  ..  ##  ..  :: ",
                " ::  ..........  :: ",
                " ::..          ..:: ",
                " .::::::::::::::::. "
        };
        double step = 8.5;
        double startX = (w - pattern[0].length() * step) / 2.0;
        double startY = (h - pattern.length * step) / 2.0;
        g.setFont(Font.font("Consolas", FontWeight.BOLD, 11));
        for (int r = 0; r < pattern.length; r++) {
            String row = pattern[r];
            for (int c = 0; c < row.length(); c++) {
                char ch = row.charAt(c);
                if (ch == ' ') continue;
                double x = startX + c * step;
                double y = startY + r * step;
                if (ch == '#') {
                    g.setFill(Color.web("#A970E8"));
                    g.fillRoundRect(x + 1, y - 6, 5.5, 5.5, 2, 2);
                } else if (ch == ':') {
                    g.setFill(Color.web("#C9A8F5", 0.9));
                    g.fillRoundRect(x + 1, y - 6, 5, 5, 1.5, 1.5);
                } else {
                    g.setFill(Color.web("#7B4EB0", 0.72));
                    g.fillRoundRect(x + 1.5, y - 5.5, 4, 4, 1.5, 1.5);
                }
            }
        }
        return canvas;
    }

    private static Canvas buildMinimalRidgeCanvas(double w, double h) {
        Canvas c = new Canvas(w, h);
        drawMinimalRidge(c.getGraphicsContext2D(), w, h);
        return c;
    }

    private static void drawMinimalRidge(GraphicsContext g, double w, double h) {
        g.clearRect(0, 0, w, h);
        // Subtle monochrome dotted-ridge silhouette honoring the Linux/terminal aesthetic
        double[] backPts = {0.0, 0.78, 0.14, 0.42, 0.28, 0.65, 0.44, 0.34, 0.58, 0.60, 0.74, 0.38, 0.88, 0.62, 1.0, 0.48};
        double[] bx = new double[backPts.length / 2 + 2];
        double[] by = new double[backPts.length / 2 + 2];
        for (int i = 0; i < backPts.length / 2; i++) {
            bx[i] = backPts[i * 2] * w;
            by[i] = backPts[i * 2 + 1] * h;
        }
        bx[bx.length - 2] = w;
        by[by.length - 2] = h;
        bx[bx.length - 1] = 0;
        by[by.length - 1] = h;
        g.setFill(Color.web("#1A1326"));
        g.fillPolygon(bx, by, bx.length);
        g.setStroke(Color.web("#382847"));
        g.setLineWidth(1.0);
        for (int i = 0; i < backPts.length / 2 - 1; i++) {
            g.strokeLine(bx[i], by[i], bx[i + 1], by[i + 1]);
        }

        // Foreground darker ridge
        double[] frontPts = {0.0, 0.88, 0.18, 0.62, 0.36, 0.82, 0.54, 0.56, 0.72, 0.78, 0.90, 0.58, 1.0, 0.76};
        double[] fx = new double[frontPts.length / 2 + 2];
        double[] fy = new double[frontPts.length / 2 + 2];
        for (int i = 0; i < frontPts.length / 2; i++) {
            fx[i] = frontPts[i * 2] * w;
            fy[i] = frontPts[i * 2 + 1] * h;
        }
        fx[fx.length - 2] = w;
        fy[fy.length - 2] = h;
        fx[fx.length - 1] = 0;
        fy[fy.length - 1] = h;
        g.setFill(Color.web("#140F1D"));
        g.fillPolygon(fx, fy, fx.length);
        g.setStroke(Color.web("#4D3566", 0.7));
        for (int i = 0; i < frontPts.length / 2 - 1; i++) {
            g.strokeLine(fx[i], fy[i], fx[i + 1], fy[i + 1]);
        }
    }
}
