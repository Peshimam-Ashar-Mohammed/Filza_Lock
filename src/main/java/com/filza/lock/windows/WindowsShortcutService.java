package com.filza.lock.windows;

import com.filza.lock.integration.WindowsExplorerIntegrationService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.DosFileAttributeView;
import java.util.concurrent.TimeUnit;

/**
 * Creates and removes Windows .lnk double-click launcher shortcuts with the FilzaLock padlock icon
 * so double-clicking a locked item in Windows Explorer opens FilzaLock's PIN/password prompt
 * instead of Windows' hardcoded "You don't currently have permission" dialog.
 *
 * Uses WScript.Shell via PowerShell with environment variables (no shell-escaping/injection issues,
 * full Unicode path support, no external dependencies, no admin elevation required).
 */
public final class WindowsShortcutService {
    private static final Logger log = LoggerFactory.getLogger(WindowsShortcutService.class);

    private WindowsShortcutService() {}

    public static Path resolveBackingPath(Path originalPath) {
        Path norm = originalPath.toAbsolutePath().normalize();
        Path parent = norm.getParent();
        String name = norm.getFileName().toString();
        String candidateName = "." + name + ".flzdata";
        Path candidate = parent.resolve(candidateName);
        int idx = 1;
        while (Files.exists(candidate, LinkOption.NOFOLLOW_LINKS)) {
            candidate = parent.resolve("." + name + "_" + idx + ".flzdata");
            idx++;
        }
        return candidate;
    }

    public static Path resolveLauncherPath(Path originalPath) {
        Path norm = originalPath.toAbsolutePath().normalize();
        return norm.getParent().resolve(norm.getFileName().toString() + ".lnk");
    }

    public static void createDoubleClickLauncher(Path launcherPath, Path backingPath, String displayName) throws IOException {
        if (!WindowsFilesystemUtil.isWindows()) {
            throw new UnsupportedOperationException("Double-click .lnk launchers are Windows-only.");
        }

        LaunchSpec spec = resolveLaunchSpec(backingPath);
        String iconLoc = resolveIconLocation();

        String script =
                "$ws = New-Object -ComObject WScript.Shell; " +
                "$s = $ws.CreateShortcut($env:FLZ_SHORTCUT); " +
                "$s.TargetPath = $env:FLZ_TARGET; " +
                "$s.Arguments = $env:FLZ_ARGS; " +
                "$s.WorkingDirectory = $env:FLZ_WORKDIR; " +
                "$s.Description = $env:FLZ_DESC; " +
                "if ($env:FLZ_ICON) { $s.IconLocation = $env:FLZ_ICON }; " +
                "$s.Save()";

        ProcessBuilder pb = new ProcessBuilder(
                "powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script);
        pb.environment().put("FLZ_SHORTCUT", launcherPath.toAbsolutePath().normalize().toString());
        pb.environment().put("FLZ_TARGET", spec.targetExe());
        pb.environment().put("FLZ_ARGS", spec.arguments());
        pb.environment().put("FLZ_WORKDIR", spec.workingDir());
        pb.environment().put("FLZ_DESC", "Protected by FilzaLock — Double-click to enter PIN: " + displayName);
        pb.environment().put("FLZ_ICON", iconLoc);

        try {
            Process proc = pb.start();
            boolean finished = proc.waitFor(15, TimeUnit.SECONDS);
            if (!finished) {
                proc.destroyForcibly();
                throw new IOException("Timed out creating Windows shortcut launcher.");
            }
            if (proc.exitValue() != 0 || !Files.exists(launcherPath)) {
                throw new IOException("Failed to create double-click launcher shortcut (exit " + proc.exitValue() + ").");
            }
            log.info("Created FilzaLock double-click launcher at {}", launcherPath);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted while creating Windows shortcut launcher.", e);
        }
    }

    public static void setHiddenSystem(Path path, boolean hiddenSystem) {
        if (!WindowsFilesystemUtil.isWindows() || path == null || !Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        try {
            DosFileAttributeView dos = Files.getFileAttributeView(path, DosFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            if (dos != null) {
                dos.setHidden(hiddenSystem);
                dos.setSystem(hiddenSystem);
            }
        } catch (IOException e) {
            log.warn("Could not update Hidden/System attributes on {}: {}", path, e.getMessage());
        }
    }

    public static void deleteLauncherQuietly(Path launcherPath) {
        if (launcherPath == null) return;
        try {
            Files.deleteIfExists(launcherPath);
        } catch (IOException e) {
            log.warn("Could not delete launcher shortcut {}: {}", launcherPath, e.getMessage());
        }
    }

    private record LaunchSpec(String targetExe, String arguments, String workingDir) {}

    private static LaunchSpec resolveLaunchSpec(Path backingPath) {
        String argPath = "--action=view --path=\"" + backingPath.toAbsolutePath().normalize() + "\"";

        // 1. Packaged native launcher (FilzaLock.exe)
        String appPath = System.getProperty("jpackage.app-path");
        if (appPath != null && !appPath.isBlank()) {
            Path exe = Paths.get(appPath);
            if (Files.exists(exe)) {
                return new LaunchSpec(
                        exe.toAbsolutePath().toString(),
                        argPath,
                        exe.getParent() != null ? exe.getParent().toString() : ""
                );
            }
        }

        // 2. Running from JAR (e.g. run-filzalock.bat / target\dist\filzalock-1.0.0.jar)
        try {
            Path codeLocation = Paths.get(WindowsExplorerIntegrationService.class
                    .getProtectionDomain().getCodeSource().getLocation().toURI());
            String javaHome = System.getProperty("java.home");
            Path javaw = Paths.get(javaHome, "bin", "javaw.exe");
            String javaExe = Files.exists(javaw) ? javaw.toAbsolutePath().toString() : "javaw.exe";
            if (Files.isRegularFile(codeLocation) && codeLocation.toString().endsWith(".jar")) {
                return new LaunchSpec(
                        javaExe,
                        "-Dprism.lcdtext=false -jar \"" + codeLocation.toAbsolutePath() + "\" " + argPath,
                        codeLocation.getParent() != null ? codeLocation.getParent().toString() : ""
                );
            }
        } catch (Exception ignored) {}

        // 3. Fallback to FilzaLock.exe on PATH
        return new LaunchSpec("FilzaLock.exe", argPath, "");
    }

    private static String resolveIconLocation() {
        String appPath = System.getProperty("jpackage.app-path");
        if (appPath != null && !appPath.isBlank() && Files.exists(Paths.get(appPath))) {
            return Paths.get(appPath).toAbsolutePath() + ",0";
        }
        // Check source/dist icon path for dev testing
        Path devIcon = Paths.get(System.getProperty("user.dir"), "src", "main", "resources", "icons", "filzalock.ico");
        if (Files.exists(devIcon)) {
            return devIcon.toAbsolutePath() + ",0";
        }
        Path shell32 = Paths.get(System.getenv("WINDIR") != null ? System.getenv("WINDIR") : "C:\\Windows",
                "System32", "imageres.dll");
        if (Files.exists(shell32)) {
            return shell32 + ",54"; // Built-in Windows padlock icon fallback
        }
        return "";
    }
}
