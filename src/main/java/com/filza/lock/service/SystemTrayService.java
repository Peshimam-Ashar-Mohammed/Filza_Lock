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
 * Windows System Tray integration (minimize to tray, restore, quick lock session, notifications).
 */
public final class SystemTrayService implements AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(SystemTrayService.class);

    private TrayIcon trayIcon;
    private boolean supported;

    public void install(Runnable onOpen, Runnable onLockSession, Runnable onExit) {
        try {
            if (!SystemTray.isSupported()) {
                supported = false;
                return;
            }
            SystemTray tray = SystemTray.getSystemTray();
            BufferedImage img = createTrayImage();
            PopupMenu popup = new PopupMenu();

            MenuItem openItem = new MenuItem("Open FilzaLock");
            openItem.addActionListener(e -> onOpen.run());
            popup.add(openItem);

            MenuItem lockItem = new MenuItem("Lock Session");
            lockItem.addActionListener(e -> onLockSession.run());
            popup.add(lockItem);

            popup.addSeparator();

            MenuItem exitItem = new MenuItem("Exit FilzaLock");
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
