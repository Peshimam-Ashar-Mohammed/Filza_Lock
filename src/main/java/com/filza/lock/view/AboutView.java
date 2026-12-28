package com.filza.lock.view;

import com.filza.lock.app.AppContext;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.Separator;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;

/**
 * About FilzaLock, honest security model documentation, integration status, and open-source notices.
 */
public final class AboutView extends ScrollPane {

    public AboutView(AppContext ctx, Runnable onBack) {
        setFitToWidth(true);
        VBox content = new VBox(18);
        content.setPadding(new Insets(28, 34, 34, 34));
        content.setStyle("-fx-background-color: #100D16;");
        content.setMaxWidth(820);

        HBox header = new HBox(14);
        header.setAlignment(Pos.CENTER_LEFT);
        VBox tc = new VBox(3);
        Label title = new Label("FilzaLock v" + AppContext.APP_VERSION);
        title.getStyleClass().add("page-title");
        Label sub = new Label("Lock. Protect. Control. — Windows Privacy and File Protection Software");
        sub.getStyleClass().add("page-subtitle");
        tc.getChildren().addAll(title, sub);
        header.getChildren().addAll(Icons.fill(Icons.SHIELD, 34, Icons.PURPLE), tc);

        VBox philosophy = new VBox(10);
        philosophy.getStyleClass().add("surface-card");
        Label pt = new Label("Security Architecture & Honest Limitations");
        pt.getStyleClass().add("section-title");
        Label pb = new Label(
                "1. Standard Lock (Default)\n"
                        + "   • Uses Windows NTFS Access Control Lists (DACL) without encrypting or moving files.\n"
                        + "   • Captures exact original SDDL security descriptors before applying restrictions.\n"
                        + "   • Honest limitation: Standard Lock is NOT encryption. Windows Administrators, file owners using\n"
                        + "     takeown/icacls, or offline disk access can bypass NTFS ACL permissions.\n\n"
                        + "2. Encrypted Vault (Optional)\n"
                        + "   • Streaming chunked AES-256-GCM authenticated encryption with unique nonces per chunk.\n"
                        + "   • Random 256-bit Master Vault Key wrapped independently by password and recovery key\n"
                        + "     using PBKDF2WithHmacSHA256 (310,000 iterations).\n"
                        + "   • Protects confidentiality even outside FilzaLock and against offline disk access.\n"
                        + "   • Note: Virtual drive mounting is not bundled (requires external WinFsp/Dokany driver).\n\n"
                        + "3. No Backdoors\n"
                        + "   • No plaintext passwords, recovery keys, or encryption keys are ever stored or logged.\n"
                        + "   • Losing both your vault password and recovery key permanently prevents decryption."
        );
        pb.getStyleClass().add("mono");
        pb.setWrapText(true);
        pb.setStyle("-fx-font-size: 11.8px; -fx-text-fill: #C9A8F5;");
        philosophy.getChildren().addAll(pt, pb);

        VBox envCard = new VBox(8);
        envCard.getStyleClass().add("surface-card");
        Label et = new Label("Runtime & Integration Status");
        et.getStyleClass().add("section-title");
        var svcStatus = ctx.queryProtectionServiceStatus();
        boolean dbOk = ctx.isDatabaseHealthy();
        Label eb = new Label(
                "Java Runtime: " + System.getProperty("java.version") + " (" + System.getProperty("os.arch") + ")\n"
                        + "OS: " + System.getProperty("os.name") + " " + System.getProperty("os.version") + "\n"
                        + "Data Directory: " + ctx.getPaths().getDataDir() + "\n"
                        + "Protection Service: " + svcStatus.summaryLabel() + "\n"
                        + "Database Integrity: " + (dbOk ? "OK (PRAGMA quick_check)" : "ATTENTION REQUIRED") + "\n"
                        + "Windows Integration: " + ctx.getExplorerService().getStatusSummary() + "\n"
                        + "System Tray: " + (ctx.getSystemTrayService().isSupported() ? "Supported" : "Unavailable")
        );
        eb.getStyleClass().add("mono");
        eb.setWrapText(true);
        eb.setStyle("-fx-font-size: 11.8px; -fx-text-fill: #A69BAD;");
        envCard.getChildren().addAll(et, eb);

        VBox licCard = new VBox(8);
        licCard.getStyleClass().add("surface-card");
        Label lt = new Label("Open-Source Components");
        lt.getStyleClass().add("section-title");
        Label lb = new Label(
                "• OpenJFX / JavaFX 21.0.5 (GPLv2 + Classpath Exception)\n"
                        + "• JNA & JNA-Platform 5.14.0 (Apache 2.0 / LGPL 2.1)\n"
                        + "• SQLite JDBC by Xerial 3.55.0.0 (Apache 2.0)\n"
                        + "• Jackson Databind 2.23.1 (Apache 2.0)\n"
                        + "• SLF4J 2.0.19 (MIT) & Logback 1.6.10 (EPL / LGPL)"
        );
        lb.setStyle("-fx-font-size: 12.5px; -fx-text-fill: #A69BAD;");
        licCard.getChildren().addAll(lt, lb);

        content.getChildren().addAll(header, philosophy, envCard, licCard);
        if (onBack != null) {
            Button back = new Button("← Back");
            back.getStyleClass().add("btn-secondary");
            back.setOnAction(e -> onBack.run());
            content.getChildren().addAll(new Separator(), back);
        }
        setContent(content);
    }
}
