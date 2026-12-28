package com.filza.lock.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.awt.AWTException;
import java.awt.Color;
import java.awt.Graphics2D;
import java.awt.MenuItem;
import java.awt.PopupMenu;
import java.awt.RenderingHints;
import java.awt.SystemTray;
import java.awt.TrayIcon;
import java.awt.image.BufferedImage;

/**
 * Windows System Tray integration (minimize to tray, live service & protection status,
 * restore dashboard, quick lock session, relock all viewing items, and PIN-protected exit).
 *
 * Clearly distinguishes:
 * - Minimize (hide window, stay running)
 * - Lock Session (clear vault keys & lock GUI session)
 * - Exit GUI (authorized shutdown; leaves protected files and protection service intact)
 */
public final class SystemTrayService implements AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(SystemTrayService.class);

    private TrayIcon trayIcon;
    private MenuItem statusItem;
    private MenuItem countItem;
    private MenuItem openItem;
    private MenuItem exitItem;
    private boolean supported;

    public void install(Runnable onOpen, Runnable onLockSession, Runnable onExit) {
        install(onOpen, onLockSession, null, onExit);
    }

    public void install(Runnable onOpen, Runnable onLockSession, Runnable onRelockAll, Runnable onExit) {
        try {
            if (!SystemTray.isSupported()) {
                supported = false;
                return;
            }
            SystemTray tray = SystemTray.getSystemTray();
            BufferedImage img = createTrayImage();
            PopupMenu popup = new PopupMenu();

            statusItem = new MenuItem("Service: Checking...");
            statusItem.setEnabled(false);
            popup.add(statusItem);

            countItem = new MenuItem("Protected Items: 0");
            countItem.setEnabled(false);
            popup.add(countItem);

            popup.addSeparator();

            openItem = new MenuItem("Open FilzaLock Dashboard");
            openItem.addActionListener(e -> onOpen.run());
            popup.add(openItem);

            MenuItem lockItem = new MenuItem("Lock Session");
            lockItem.addActionListener(e -> onLockSession.run());
            popup.add(lockItem);

            if (onRelockAll != null) {
                MenuItem relockItem = new MenuItem("Relock Viewing Items");
                relockItem.addActionListener(e -> onRelockAll.run());
                popup.add(relockItem);
            }

            popup.addSeparator();

            exitItem = new MenuItem("Exit GUI (Protection Stays Active)");
            exitItem.addActionListener(e -> onExit.run());
            popup.add(exitItem);

            trayIcon = new TrayIcon(img, "FilzaLock — Lock. Protect. Control.", popup);
            trayIcon.setImageAutoSize(true);
            trayIcon.addActionListener(e -> onOpen.run());
            tray.add(trayIcon);
            supported = true;
        } catch (AWTException | UnsupportedOperationException | SecurityException e) {
            log.warn("System tray unavailable: {}", e.getMessage());
            supported = false;
        }
    }

    public void updateStatus(String serviceSummary, int totalProtected, int lockedCount, boolean discreetMode) {
        if (!supported || trayIcon == null) {
            return;
        }
        try {
            String safeSummary = serviceSummary != null ? serviceSummary : "Unknown";
            if (statusItem != null) {
                statusItem.setLabel("Service: " + safeSummary);
            }
            if (countItem != null) {
                countItem.setLabel("Protected: " + totalProtected + " (" + lockedCount + " locked)");
            }
            if (openItem != null) {
                openItem.setLabel(discreetMode ? "Open Privacy Manager" : "Open FilzaLock Dashboard");
            }
            if (exitItem != null) {
                exitItem.setLabel("Exit GUI (Protection Stays Active)");
            }
            String appLabel = discreetMode ? "Privacy Manager" : "FilzaLock";
            trayIcon.setToolTip(appLabel + " — " + safeSummary + " | " + lockedCount + " locked");
        } catch (Exception ignored) {}
    }

    public boolean isSupported() {
        return supported;
    }

    public void notifyUser(String title, String message, TrayIcon.MessageType type) {
        if (supported && trayIcon != null) {
            try {
                trayIcon.displayMessage(title, message, type);
            } catch (Exception ignored) {}
        }
    }

    @Override
    public void close() {
        if (supported && trayIcon != null) {
            try {
                SystemTray.getSystemTray().remove(trayIcon);
            } catch (Exception ignored) {}
            trayIcon = null;
            supported = false;
        }
    }

    private static BufferedImage createTrayImage() {
        int s = 32;
        BufferedImage img = new BufferedImage(s, s, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = img.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setColor(new Color(0x17, 0x12, 0x20));
        g.fillRoundRect(0, 0, s, s, 8, 8);
        g.setColor(new Color(0xA9, 0x70, 0xE8));
        g.drawRoundRect(1, 1, s - 3, s - 3, 7, 7);
        // Simple padlock glyph
        g.drawArc(10, 6, 12, 12, 0, 180);
        g.fillRoundRect(8, 13, 16, 13, 4, 4);
        g.setColor(new Color(0x17, 0x12, 0x20));
        g.fillOval(14, 17, 4, 4);
        g.fillRect(15, 20, 2, 4);
        g.dispose();
        return img;
    }
}
