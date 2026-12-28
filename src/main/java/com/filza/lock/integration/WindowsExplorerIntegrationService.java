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

/**
 * Registers real Windows File Explorer context-menu entries and Startup entry under HKCU
 * (per-user registry hive — no administrator elevation required).
 */
public final class WindowsExplorerIntegrationService implements ExplorerIntegrationService {
    private static final Logger log = LoggerFactory.getLogger(WindowsExplorerIntegrationService.class);

    private static final String RUN_KEY = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    private static final String RUN_VALUE = "FilzaLock";

    private static final List<String> MENU_KEYS = List.of(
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

    @Override
    public boolean isAvailable() {
        return WindowsFilesystemUtil.isWindows();
    }

    @Override
    public boolean isContextMenuRegistered() {
        if (!isAvailable()) return false;
        try {
            return Advapi32Util.registryKeyExists(WinReg.HKEY_CURRENT_USER,
                    "Software\\Classes\\*\\shell\\FilzaLock.Lock\\command");
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public void registerContextMenu() {
        ensureWindows();
        String baseCmd = resolveBaseCommand();
        String iconValue = resolveIconPath();

        registerEntry("Software\\Classes\\*\\shell\\FilzaLock.View",
                "View with FilzaLock (PIN)", iconValue, baseCmd + " --action=view --path=\"%1\"");
        registerEntry("Software\\Classes\\*\\shell\\FilzaLock.Lock",
                "Lock with FilzaLock", iconValue, baseCmd + " --action=lock --path=\"%1\"");
        registerEntry("Software\\Classes\\*\\shell\\FilzaLock.Unlock",
                "Unlock with FilzaLock", iconValue, baseCmd + " --action=unlock --path=\"%1\"");
        registerEntry("Software\\Classes\\*\\shell\\FilzaLock.Open",
                "Open FilzaLock", iconValue, baseCmd);

        registerEntry("Software\\Classes\\Directory\\shell\\FilzaLock.View",
                "View with FilzaLock (PIN)", iconValue, baseCmd + " --action=view --path=\"%1\"");
        registerEntry("Software\\Classes\\Directory\\shell\\FilzaLock.Lock",
                "Lock with FilzaLock", iconValue, baseCmd + " --action=lock --path=\"%1\"");
        registerEntry("Software\\Classes\\Directory\\shell\\FilzaLock.Unlock",
                "Unlock with FilzaLock", iconValue, baseCmd + " --action=unlock --path=\"%1\"");
        registerEntry("Software\\Classes\\Directory\\shell\\FilzaLock.Open",
                "Open FilzaLock", iconValue, baseCmd);

        registerEntry("Software\\Classes\\Directory\\Background\\shell\\FilzaLock.Open",
                "Open FilzaLock", iconValue, baseCmd);

        log.info("Registered Windows File Explorer context-menu entries under HKCU");
    }

    @Override
    public void unregisterContextMenu() {
        if (!isAvailable()) return;
        for (String key : MENU_KEYS) {
            deleteKeyRecursively(key);
        }
        log.info("Unregistered Windows File Explorer context-menu entries");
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
            String cmd = resolveBaseCommand() + " --minimized";
            Advapi32Util.registryCreateKey(WinReg.HKEY_CURRENT_USER, RUN_KEY);
            Advapi32Util.registrySetStringValue(WinReg.HKEY_CURRENT_USER, RUN_KEY, RUN_VALUE, cmd);
            log.info("Enabled FilzaLock launch at Windows sign-in");
        } else {
            if (Advapi32Util.registryValueExists(WinReg.HKEY_CURRENT_USER, RUN_KEY, RUN_VALUE)) {
                Advapi32Util.registryDeleteValue(WinReg.HKEY_CURRENT_USER, RUN_KEY, RUN_VALUE);
            }
            log.info("Disabled FilzaLock launch at Windows sign-in");
        }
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
        return "Context Menu: " + (menu ? "Registered (HKCU)" : "Not Registered")
                + " | Startup: " + (startup ? "Enabled" : "Disabled");
    }

    private static final String OWNERSHIP_VALUE = "FilzaLockManaged";
    private static final String OWNERSHIP_MARKER = "1";

    private void registerEntry(String keyPath, String label, String icon, String command) {
        Advapi32Util.registryCreateKey(WinReg.HKEY_CURRENT_USER, keyPath);
        Advapi32Util.registrySetStringValue(WinReg.HKEY_CURRENT_USER, keyPath, "", label);
        Advapi32Util.registrySetStringValue(WinReg.HKEY_CURRENT_USER, keyPath, OWNERSHIP_VALUE, OWNERSHIP_MARKER);
        if (icon != null && !icon.isBlank()) {
            Advapi32Util.registrySetStringValue(WinReg.HKEY_CURRENT_USER, keyPath, "Icon", icon);
        }
        String cmdKey = keyPath + "\\command";
        Advapi32Util.registryCreateKey(WinReg.HKEY_CURRENT_USER, cmdKey);
        Advapi32Util.registrySetStringValue(WinReg.HKEY_CURRENT_USER, cmdKey, "", command);
    }

    private void deleteKeyRecursively(String keyPath) {
        try {
            if (!Advapi32Util.registryKeyExists(WinReg.HKEY_CURRENT_USER, keyPath)) {
                return;
            }
            // Verify FilzaLock ownership before deleting any registry key
            boolean owned = false;
            try {
                if (Advapi32Util.registryValueExists(WinReg.HKEY_CURRENT_USER, keyPath, OWNERSHIP_VALUE)) {
                    owned = OWNERSHIP_MARKER.equals(
                            Advapi32Util.registryGetStringValue(WinReg.HKEY_CURRENT_USER, keyPath, OWNERSHIP_VALUE));
                } else {
                    String defVal = Advapi32Util.registryGetStringValue(WinReg.HKEY_CURRENT_USER, keyPath, "");
                    owned = defVal != null && defVal.contains("FilzaLock");
                }
            } catch (Exception ignored) {}
            if (!owned) {
                log.warn("Refusing to delete registry key not owned by FilzaLock: {}", keyPath);
                return;
            }
            String cmdKey = keyPath + "\\command";
            if (Advapi32Util.registryKeyExists(WinReg.HKEY_CURRENT_USER, cmdKey)) {
                Advapi32Util.registryDeleteKey(WinReg.HKEY_CURRENT_USER, cmdKey);
            }
            Advapi32Util.registryDeleteKey(WinReg.HKEY_CURRENT_USER, keyPath);
        } catch (Exception e) {
            log.warn("Could not delete registry key {}: {}", keyPath, e.getMessage());
        }
    }

    private String resolveBaseCommand() {
        // When launched from a jpackage native launcher (FilzaLock.exe), prefer the executable directly.
        try {
            String appPath = System.getProperty("jpackage.app-path");
            if (appPath != null && !appPath.isBlank()) {
                Path exe = Paths.get(appPath);
                if (Files.exists(exe)) {
                    return "\"" + exe.toAbsolutePath() + "\"";
                }
            }
        } catch (Exception ignored) {}

        // Development / JAR fallback
        try {
            Path codeLocation = Paths.get(WindowsExplorerIntegrationService.class
                    .getProtectionDomain().getCodeSource().getLocation().toURI());
            String javaHome = System.getProperty("java.home");
            Path javaw = Paths.get(javaHome, "bin", "javaw.exe");
            String javaExe = Files.exists(javaw) ? javaw.toAbsolutePath().toString() : "javaw";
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
