package com.filza.lock.integration;

import com.filza.lock.windows.WindowsFilesystemUtil;
import com.sun.jna.platform.win32.Advapi32Util;
import com.sun.jna.platform.win32.WinReg;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Registers a single clean cascading Windows File Explorer context menu under HKCU
 * (per-user registry hive — no administrator elevation required).
 *
 * Redesign properties:
 * - Single parent menu with configurable neutral label ("Privacy", "Secure Access", "Protected Items")
 *   instead of cluttering Explorer with four top-level entries.
 * - Rejects Windows system / security-product impersonation labels.
 * - Uses GUI-only executables (FilzaLock.exe from jpackage, or javaw.exe in dev) — NEVER cmd.exe,
 *   PowerShell, or batch scripts as the registered Explorer command.
 * - Marks every created key with FilzaLockManaged=1 ownership marker and verifies ownership
 *   before deleting any key. Cleanly migrates away legacy v1 flat entries.
 */
public final class WindowsExplorerIntegrationService implements ExplorerIntegrationService {
    private static final Logger log = LoggerFactory.getLogger(WindowsExplorerIntegrationService.class);

    public static final String DEFAULT_MENU_LABEL = "Privacy";
    private static final String RUN_KEY = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    private static final String RUN_VALUE = "FilzaLock";
    private static final String OWNERSHIP_VALUE = "FilzaLockManaged";
    private static final String OWNERSHIP_MARKER = "1";

    private static final List<String> CASCADE_ROOTS = List.of(
            "Software\\Classes\\*\\shell\\FilzaLock.Menu",
            "Software\\Classes\\Directory\\shell\\FilzaLock.Menu",
            "Software\\Classes\\Directory\\Background\\shell\\FilzaLock.Menu"
    );

    private static final List<String> LEGACY_FLAT_KEYS = List.of(
            "Software\\Classes\\*\\shell\\FilzaLock.View",
            "Software\\Classes\\*\\shell\\FilzaLock.Lock",
            "Software\\Classes\\*\\shell\\FilzaLock.Unlock",
            "Software\\Classes\\*\\shell\\FilzaLock.Open",
            "Software\\Classes\\Directory\\shell\\FilzaLock.View",
            "Software\\Classes\\Directory\\shell\\FilzaLock.Lock",
            "Software\\Classes\\Directory\\shell\\FilzaLock.Unlock",
            "Software\\Classes\\Directory\\shell\\FilzaLock.Open",
            "Software\\Classes\\Directory\\Background\\shell\\FilzaLock.Open"
    );

    private static final Set<String> FORBIDDEN_IMPERSONATION_LABELS = Set.of(
            "open", "edit", "print", "cut", "copy", "paste", "delete", "rename", "properties",
            "send to", "share", "compress", "extract all", "run as administrator",
            "windows security", "microsoft defender", "defender", "bitlocker",
            "windows defender", "system", "explorer", "file explorer"
    );

    @Override
    public boolean isAvailable() {
        return WindowsFilesystemUtil.isWindows();
    }

    @Override
    public boolean isContextMenuRegistered() {
        if (!isAvailable()) return false;
        try {
            return Advapi32Util.registryKeyExists(WinReg.HKEY_CURRENT_USER,
                    "Software\\Classes\\*\\shell\\FilzaLock.Menu\\shell\\01.Open\\command");
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public String getRegisteredMenuLabel() {
        if (!isAvailable()) return DEFAULT_MENU_LABEL;
        try {
            String root = "Software\\Classes\\*\\shell\\FilzaLock.Menu";
            if (Advapi32Util.registryValueExists(WinReg.HKEY_CURRENT_USER, root, "MUIVerb")) {
                String v = Advapi32Util.registryGetStringValue(WinReg.HKEY_CURRENT_USER, root, "MUIVerb");
                if (v != null && !v.isBlank()) return v;
            }
        } catch (Exception ignored) {}
        return DEFAULT_MENU_LABEL;
    }

    @Override
    public void registerContextMenu() {
        registerContextMenu(DEFAULT_MENU_LABEL);
    }

    @Override
    public void registerContextMenu(String parentMenuLabel) {
        ensureWindows();
        String label = sanitizeMenuLabel(parentMenuLabel);
        String baseCmd = resolveBaseCommand();
        if (!isConsoleFreeCommand(baseCmd)) {
            throw new IllegalStateException("Refusing to register a console launcher in Explorer: " + baseCmd);
        }
        String iconValue = resolveIconPath();

        // Remove legacy v1 flat entries cleanly before installing cascading v2 menu
        for (String legacy : LEGACY_FLAT_KEYS) {
            deleteOwnedKeyRecursively(legacy);
        }

        // Remove previous v2 menu to ensure zero stale submenu verbs
        for (String root : CASCADE_ROOTS) {
            deleteOwnedKeyRecursively(root);
        }

        registerCascadeRoot("Software\\Classes\\*\\shell\\FilzaLock.Menu", label, iconValue);
        registerSubEntry("Software\\Classes\\*\\shell\\FilzaLock.Menu\\shell\\01.Open",
                "Open securely", iconValue, baseCmd + " --action=view --path=\"%1\"");
        registerSubEntry("Software\\Classes\\*\\shell\\FilzaLock.Menu\\shell\\02.Protect",
                "Protect", iconValue, baseCmd + " --action=lock --path=\"%1\"");
        registerSubEntry("Software\\Classes\\*\\shell\\FilzaLock.Menu\\shell\\03.Restore",
                "Restore access", iconValue, baseCmd + " --action=unlock --path=\"%1\"");
        registerSubEntry("Software\\Classes\\*\\shell\\FilzaLock.Menu\\shell\\04.Manage",
                "Manage protection", iconValue, baseCmd);

        registerCascadeRoot("Software\\Classes\\Directory\\shell\\FilzaLock.Menu", label, iconValue);
        registerSubEntry("Software\\Classes\\Directory\\shell\\FilzaLock.Menu\\shell\\01.Open",
                "Open securely", iconValue, baseCmd + " --action=view --path=\"%1\"");
        registerSubEntry("Software\\Classes\\Directory\\shell\\FilzaLock.Menu\\shell\\02.Protect",
                "Protect", iconValue, baseCmd + " --action=lock --path=\"%1\"");
        registerSubEntry("Software\\Classes\\Directory\\shell\\FilzaLock.Menu\\shell\\03.Restore",
                "Restore access", iconValue, baseCmd + " --action=unlock --path=\"%1\"");
        registerSubEntry("Software\\Classes\\Directory\\shell\\FilzaLock.Menu\\shell\\04.Manage",
                "Manage protection", iconValue, baseCmd);

        registerCascadeRoot("Software\\Classes\\Directory\\Background\\shell\\FilzaLock.Menu", label, iconValue);
        registerSubEntry("Software\\Classes\\Directory\\Background\\shell\\FilzaLock.Menu\\shell\\01.Manage",
                "Manage protection", iconValue, baseCmd);

        log.info("Registered cascading Windows Explorer context menu '{}' under HKCU", label);
    }

    @Override
    public void unregisterContextMenu() {
        if (!isAvailable()) return;
        for (String root : CASCADE_ROOTS) {
            deleteOwnedKeyRecursively(root);
        }
        for (String legacy : LEGACY_FLAT_KEYS) {
            deleteOwnedKeyRecursively(legacy);
        }
        log.info("Unregistered FilzaLock Windows File Explorer context-menu entries");
    }

    @Override
    public boolean isStartupEnabled() {
        if (!isAvailable()) return false;
        try {
            return Advapi32Util.registryValueExists(WinReg.HKEY_CURRENT_USER, RUN_KEY, RUN_VALUE);
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public void setStartupEnabled(boolean enabled) {
        ensureWindows();
        if (enabled) {
            String baseCmd = resolveBaseCommand();
            if (!isConsoleFreeCommand(baseCmd)) {
                throw new IllegalStateException("Refusing to register a console launcher at Windows startup: " + baseCmd);
            }
            String cmd = baseCmd + " --minimized";
            Advapi32Util.registryCreateKey(WinReg.HKEY_CURRENT_USER, RUN_KEY);
            Advapi32Util.registrySetStringValue(WinReg.HKEY_CURRENT_USER, RUN_KEY, RUN_VALUE, cmd);
            log.info("Enabled FilzaLock minimized launch at Windows sign-in (HKCU Run)");
        } else {
            if (Advapi32Util.registryValueExists(WinReg.HKEY_CURRENT_USER, RUN_KEY, RUN_VALUE)) {
                Advapi32Util.registryDeleteValue(WinReg.HKEY_CURRENT_USER, RUN_KEY, RUN_VALUE);
            }
            log.info("Disabled FilzaLock launch at Windows sign-in");
        }
    }

    @Override
    public boolean isProductionGuiLauncher() {
        String appPath = System.getProperty("jpackage.app-path");
        if (appPath == null || appPath.isBlank()) return false;
        Path exe = Paths.get(appPath);
        return Files.exists(exe) && exe.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".exe");
    }

    @Override
    public String getLaunchCommandDescription() {
        return resolveBaseCommand();
    }

    @Override
    public String getStatusSummary() {
        if (!isAvailable()) {
            return "Unavailable (non-Windows platform)";
        }
        boolean menu = isContextMenuRegistered();
        boolean startup = isStartupEnabled();
        String launcherMode = isProductionGuiLauncher() ? "Native GUI" : "Dev (javaw)";
        return "Context Menu: " + (menu ? "Cascading '" + getRegisteredMenuLabel() + "' (HKCU)" : "Not Registered")
                + " | Startup: " + (startup ? "Enabled" : "Disabled")
                + " | Launcher: " + launcherMode;
    }

    /**
     * Validates and sanitizes a user-configured context-menu parent label.
     * Prevents control characters, excessive length, and impersonation of Windows system verbs.
     */
    public static String sanitizeMenuLabel(String raw) {
        if (raw == null || raw.isBlank()) {
            return DEFAULT_MENU_LABEL;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (!Character.isISOControl(c) && c != '\\' && c != '/' && c != '"' && c != '<' && c != '>') {
                sb.append(c);
            }
        }
        String cleaned = sb.toString().trim();
        if (cleaned.length() > 32) {
            cleaned = cleaned.substring(0, 32).trim();
        }
        if (cleaned.isEmpty() || FORBIDDEN_IMPERSONATION_LABELS.contains(cleaned.toLowerCase(Locale.ROOT))) {
            return DEFAULT_MENU_LABEL;
        }
        return cleaned;
    }

    /**
     * Ensures Explorer and Startup never invoke console scripts or terminals in production.
     */
    public static boolean isConsoleFreeCommand(String cmd) {
        if (cmd == null || cmd.isBlank()) return false;
        String lower = cmd.toLowerCase(Locale.ROOT);
        if (lower.contains(".bat") || lower.contains(".cmd")
                || lower.contains("cmd.exe") || lower.contains("powershell.exe")
                || lower.contains("pwsh.exe") || lower.contains("wscript.exe")) {
            return false;
        }
        // Reject java.exe explicitly (must be javaw.exe or native GUI .exe)
        return !lower.matches(".*\\\\java\\.exe\\b.*") && !lower.startsWith("\"java.exe\"") && !lower.startsWith("java.exe ");
    }

    private void registerCascadeRoot(String keyPath, String label, String icon) {
        Advapi32Util.registryCreateKey(WinReg.HKEY_CURRENT_USER, keyPath);
        Advapi32Util.registrySetStringValue(WinReg.HKEY_CURRENT_USER, keyPath, "MUIVerb", label);
        Advapi32Util.registrySetStringValue(WinReg.HKEY_CURRENT_USER, keyPath, "SubCommands", "");
        Advapi32Util.registrySetStringValue(WinReg.HKEY_CURRENT_USER, keyPath, OWNERSHIP_VALUE, OWNERSHIP_MARKER);
        if (icon != null && !icon.isBlank()) {
            Advapi32Util.registrySetStringValue(WinReg.HKEY_CURRENT_USER, keyPath, "Icon", icon);
        }
        Advapi32Util.registryCreateKey(WinReg.HKEY_CURRENT_USER, keyPath + "\\shell");
    }

    private void registerSubEntry(String keyPath, String label, String icon, String command) {
        Advapi32Util.registryCreateKey(WinReg.HKEY_CURRENT_USER, keyPath);
        Advapi32Util.registrySetStringValue(WinReg.HKEY_CURRENT_USER, keyPath, "MUIVerb", label);
        Advapi32Util.registrySetStringValue(WinReg.HKEY_CURRENT_USER, keyPath, "", label);
        Advapi32Util.registrySetStringValue(WinReg.HKEY_CURRENT_USER, keyPath, OWNERSHIP_VALUE, OWNERSHIP_MARKER);
        if (icon != null && !icon.isBlank()) {
            Advapi32Util.registrySetStringValue(WinReg.HKEY_CURRENT_USER, keyPath, "Icon", icon);
        }
        String cmdKey = keyPath + "\\command";
        Advapi32Util.registryCreateKey(WinReg.HKEY_CURRENT_USER, cmdKey);
        Advapi32Util.registrySetStringValue(WinReg.HKEY_CURRENT_USER, cmdKey, "", command);
    }

    private void deleteOwnedKeyRecursively(String keyPath) {
        try {
            if (!Advapi32Util.registryKeyExists(WinReg.HKEY_CURRENT_USER, keyPath)) {
                return;
            }
            if (!isKeyOwnedByFilzaLock(keyPath)) {
                log.warn("Refusing to delete registry key not owned by FilzaLock: {}", keyPath);
                return;
            }
            deleteChildrenBottomUp(keyPath);
            Advapi32Util.registryDeleteKey(WinReg.HKEY_CURRENT_USER, keyPath);
        } catch (Exception e) {
            log.warn("Could not delete registry key {}: {}", keyPath, e.getMessage());
        }
    }

    private void deleteChildrenBottomUp(String keyPath) {
        try {
            String[] children = Advapi32Util.registryGetKeys(WinReg.HKEY_CURRENT_USER, keyPath);
            for (String child : children) {
                String childPath = keyPath + "\\" + child;
                deleteChildrenBottomUp(childPath);
                Advapi32Util.registryDeleteKey(WinReg.HKEY_CURRENT_USER, childPath);
            }
        } catch (Exception ignored) {}
    }

    private boolean isKeyOwnedByFilzaLock(String keyPath) {
        try {
            if (Advapi32Util.registryValueExists(WinReg.HKEY_CURRENT_USER, keyPath, OWNERSHIP_VALUE)) {
                return OWNERSHIP_MARKER.equals(
                        Advapi32Util.registryGetStringValue(WinReg.HKEY_CURRENT_USER, keyPath, OWNERSHIP_VALUE));
            }
            if (Advapi32Util.registryValueExists(WinReg.HKEY_CURRENT_USER, keyPath, "")) {
                String defVal = Advapi32Util.registryGetStringValue(WinReg.HKEY_CURRENT_USER, keyPath, "");
                return defVal != null && defVal.contains("FilzaLock");
            }
        } catch (Exception ignored) {}
        return false;
    }

    private String resolveBaseCommand() {
        // Production native GUI launcher created by jpackage (zero console window)
        try {
            String appPath = System.getProperty("jpackage.app-path");
            if (appPath != null && !appPath.isBlank()) {
                Path exe = Paths.get(appPath);
                if (Files.exists(exe)) {
                    return "\"" + exe.toAbsolutePath() + "\"";
                }
            }
        } catch (Exception ignored) {}

        // Development / JAR fallback strictly using javaw.exe (no console window)
        try {
            Path codeLocation = Paths.get(WindowsExplorerIntegrationService.class
                    .getProtectionDomain().getCodeSource().getLocation().toURI());
            String javaHome = System.getProperty("java.home");
            Path javaw = Paths.get(javaHome, "bin", "javaw.exe");
            String javaExe = Files.exists(javaw) ? javaw.toAbsolutePath().toString() : "javaw.exe";
            if (Files.isRegularFile(codeLocation) && codeLocation.toString().endsWith(".jar")) {
                return "\"" + javaExe + "\" -Dprism.lcdtext=false -jar \"" + codeLocation.toAbsolutePath() + "\"";
            }
        } catch (Exception ignored) {}

        return "FilzaLock.exe";
    }

    private String resolveIconPath() {
        try {
            String appPath = System.getProperty("jpackage.app-path");
            if (appPath != null && !appPath.isBlank() && Files.exists(Paths.get(appPath))) {
                return "\"" + Paths.get(appPath).toAbsolutePath() + "\",0";
            }
        } catch (Exception ignored) {}
        return "";
    }

    private void ensureWindows() {
        if (!isAvailable()) {
            throw new UnsupportedOperationException("Windows Explorer integration requires Windows.");
        }
    }
}
