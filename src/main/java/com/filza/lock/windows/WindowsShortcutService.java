package com.filza.lock.windows;

import com.filza.lock.integration.WindowsExplorerIntegrationService;
import com.sun.jna.Function;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.WString;
import com.sun.jna.platform.win32.Guid;
import com.sun.jna.platform.win32.Ole32;
import com.sun.jna.platform.win32.WinNT;
import com.sun.jna.ptr.IntByReference;
import com.sun.jna.ptr.PointerByReference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.DosFileAttributeView;

/**
 * Creates and removes Windows .lnk double-click launcher shortcuts natively in-process using
 * Win32 COM ({@code IShellLinkW} + {@code IPersistFile}) via JNA.
 *
 * Zero external shells or scripts are spawned: NO PowerShell, NO cmd.exe, NO WScript,
 * and NO console window flash. Full UTF-16 Unicode path support is preserved natively.
 */
public final class WindowsShortcutService {
    private static final Logger log = LoggerFactory.getLogger(WindowsShortcutService.class);

    private static final Guid.CLSID CLSID_SHELL_LINK = new Guid.CLSID("{00021401-0000-0000-C000-000000000046}");
    private static final Guid.IID IID_SHELL_LINK_W = new Guid.IID("{000214F9-0000-0000-C000-000000000046}");
    private static final Guid.IID IID_PERSIST_FILE = new Guid.IID("{0000010B-0000-0000-C000-000000000046}");

    private static final int CLSCTX_INPROC_SERVER = 0x1;
    private static final int COINIT_APARTMENTTHREADED = 0x2;
    private static final int S_OK = 0;
    private static final int S_FALSE = 1;
    private static final int RPC_E_CHANGED_MODE = 0x80010106;
    private static final int STGM_READ = 0x00000000;

    // COM vtable offsets (IUnknown = 0,1,2)
    private static final int VTABLE_QUERY_INTERFACE = 0;
    private static final int VTABLE_RELEASE = 2;

    // IShellLinkW vtable offsets (ShObjIdl_core.h)
    private static final int VTABLE_SL_GET_PATH = 3;
    private static final int VTABLE_SL_SET_DESCRIPTION = 7;
    private static final int VTABLE_SL_SET_WORKDIR = 9;
    private static final int VTABLE_SL_GET_ARGUMENTS = 10;
    private static final int VTABLE_SL_SET_ARGUMENTS = 11;
    private static final int VTABLE_SL_GET_ICON_LOCATION = 16;
    private static final int VTABLE_SL_SET_ICON_LOCATION = 17;
    private static final int VTABLE_SL_SET_PATH = 20;

    // IPersistFile vtable offsets (objidl.h)
    private static final int VTABLE_PF_LOAD = 5;
    private static final int VTABLE_PF_SAVE = 6;

    public record ShortcutDetails(String targetPath, String arguments, String iconPath, int iconIndex) {}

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
        createDoubleClickLauncher(launcherPath, backingPath, displayName, null);
    }

    public static void createDoubleClickLauncher(Path launcherPath, Path backingPath, String displayName, String customIconPath) throws IOException {
        if (!WindowsFilesystemUtil.isWindows()) {
            throw new UnsupportedOperationException("Double-click .lnk launchers are Windows-only.");
        }

        LaunchSpec spec = resolveLaunchSpec(backingPath);
        if (!WindowsExplorerIntegrationService.isConsoleFreeCommand(spec.targetExe())) {
            throw new IOException("Refusing to create double-click launcher pointing to a console binary: " + spec.targetExe());
        }

        String iconPath = "";
        int iconIndex = 0;
        String resolvedIcon = (customIconPath != null && !customIconPath.isBlank() && Files.exists(Paths.get(customIconPath)))
                ? Paths.get(customIconPath).toAbsolutePath() + ",0"
                : resolveIconLocation();
        if (resolvedIcon != null && !resolvedIcon.isBlank()) {
            int comma = resolvedIcon.lastIndexOf(',');
            if (comma > 0) {
                iconPath = resolvedIcon.substring(0, comma).trim();
                try {
                    iconIndex = Integer.parseInt(resolvedIcon.substring(comma + 1).trim());
                } catch (NumberFormatException ignored) {
                    iconIndex = 0;
                }
            } else {
                iconPath = resolvedIcon.trim();
            }
        }

        String description = (customIconPath != null && !customIconPath.isBlank())
                ? "Protected Item — Double-click to authenticate: " + displayName
                : "Protected by FilzaLock — Double-click to enter PIN: " + displayName;

        createShortcutNative(
                launcherPath.toAbsolutePath().normalize(),
                spec.targetExe(),
                spec.arguments(),
                spec.workingDir(),
                description,
                iconPath,
                iconIndex
        );
        log.info("Created native COM FilzaLock double-click launcher at {}", launcherPath);
    }

    /**
     * Low-level native COM shortcut writer using IShellLinkW + IPersistFile (zero shell spawn).
     */
    public static void createShortcutNative(
            Path shortcutPath,
            String targetPath,
            String arguments,
            String workingDir,
            String description,
            String iconPath,
            int iconIndex
    ) throws IOException {
        if (!WindowsFilesystemUtil.isWindows()) {
            throw new UnsupportedOperationException("Native .lnk creation requires Windows.");
        }
        if (shortcutPath.getParent() != null) {
            Files.createDirectories(shortcutPath.getParent());
        }

        WinNT.HRESULT hrInit = Ole32.INSTANCE.CoInitializeEx(Pointer.NULL, COINIT_APARTMENTTHREADED);
        boolean shouldUninit = hrInit.intValue() == S_OK || hrInit.intValue() == S_FALSE;
        if (!shouldUninit && hrInit.intValue() != RPC_E_CHANGED_MODE) {
            throw new IOException(String.format("CoInitializeEx failed (HRESULT 0x%08X).", hrInit.intValue()));
        }

        Pointer shellLink = null;
        Pointer persistFile = null;
        try {
            PointerByReference slRef = new PointerByReference();
            WinNT.HRESULT hrCreate = Ole32.INSTANCE.CoCreateInstance(
                    CLSID_SHELL_LINK, Pointer.NULL, CLSCTX_INPROC_SERVER, IID_SHELL_LINK_W, slRef);
            if (hrCreate.intValue() != S_OK || slRef.getValue() == null) {
                throw new IOException(String.format("CoCreateInstance(CLSID_ShellLink) failed (HRESULT 0x%08X).", hrCreate.intValue()));
            }
            shellLink = slRef.getValue();

            String canonicalTarget = canonicalizeIfExists(targetPath);
            String canonicalWorkDir = canonicalizeIfExists(workingDir);
            String canonicalIcon = canonicalizeIfExists(iconPath);

            checkHr(callComInt(shellLink, VTABLE_SL_SET_PATH, new WString(canonicalTarget)), "IShellLinkW::SetPath");
            if (arguments != null && !arguments.isEmpty()) {
                checkHr(callComInt(shellLink, VTABLE_SL_SET_ARGUMENTS, new WString(arguments)), "IShellLinkW::SetArguments");
            }
            if (canonicalWorkDir != null && !canonicalWorkDir.isEmpty()) {
                checkHr(callComInt(shellLink, VTABLE_SL_SET_WORKDIR, new WString(canonicalWorkDir)), "IShellLinkW::SetWorkingDirectory");
            }
            if (description != null && !description.isEmpty()) {
                checkHr(callComInt(shellLink, VTABLE_SL_SET_DESCRIPTION, new WString(description)), "IShellLinkW::SetDescription");
            }
            if (canonicalIcon != null && !canonicalIcon.isEmpty()) {
                checkHr(callComInt(shellLink, VTABLE_SL_SET_ICON_LOCATION, new WString(canonicalIcon), iconIndex), "IShellLinkW::SetIconLocation");
            }

            PointerByReference pfRef = new PointerByReference();
            checkHr(callComInt(shellLink, VTABLE_QUERY_INTERFACE, IID_PERSIST_FILE.getPointer(), pfRef), "QueryInterface(IPersistFile)");
            persistFile = pfRef.getValue();
            if (persistFile == null) {
                throw new IOException("QueryInterface(IPersistFile) returned null pointer.");
            }

            checkHr(callComInt(persistFile, VTABLE_PF_SAVE, new WString(shortcutPath.toString()), 1), "IPersistFile::Save");
            if (!Files.exists(shortcutPath, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Windows COM reported success, but shortcut file was not created: " + shortcutPath);
            }
        } finally {
            if (persistFile != null) {
                callComInt(persistFile, VTABLE_RELEASE);
            }
            if (shellLink != null) {
                callComInt(shellLink, VTABLE_RELEASE);
            }
            if (shouldUninit) {
                Ole32.INSTANCE.CoUninitialize();
            }
        }
    }

    /**
     * Reads back a Windows .lnk file natively via COM (used for verification and tests).
     */
    public static ShortcutDetails readShortcutNative(Path shortcutPath) throws IOException {
        if (!WindowsFilesystemUtil.isWindows()) {
            throw new UnsupportedOperationException("Native .lnk reading requires Windows.");
        }
        WinNT.HRESULT hrInit = Ole32.INSTANCE.CoInitializeEx(Pointer.NULL, COINIT_APARTMENTTHREADED);
        boolean shouldUninit = hrInit.intValue() == S_OK || hrInit.intValue() == S_FALSE;
        if (!shouldUninit && hrInit.intValue() != RPC_E_CHANGED_MODE) {
            throw new IOException(String.format("CoInitializeEx failed (HRESULT 0x%08X).", hrInit.intValue()));
        }

        Pointer shellLink = null;
        Pointer persistFile = null;
        try {
            PointerByReference slRef = new PointerByReference();
            checkHr(Ole32.INSTANCE.CoCreateInstance(
                    CLSID_SHELL_LINK, Pointer.NULL, CLSCTX_INPROC_SERVER, IID_SHELL_LINK_W, slRef).intValue(),
                    "CoCreateInstance(CLSID_ShellLink)");
            shellLink = slRef.getValue();

            PointerByReference pfRef = new PointerByReference();
            checkHr(callComInt(shellLink, VTABLE_QUERY_INTERFACE, IID_PERSIST_FILE.getPointer(), pfRef), "QueryInterface(IPersistFile)");
            persistFile = pfRef.getValue();

            checkHr(callComInt(persistFile, VTABLE_PF_LOAD, new WString(shortcutPath.toAbsolutePath().normalize().toString()), STGM_READ),
                    "IPersistFile::Load");

            char[] pathBuf = new char[1024];
            char[] argsBuf = new char[2048];
            char[] iconBuf = new char[1024];
            IntByReference iconIdx = new IntByReference();

            checkHr(callComInt(shellLink, VTABLE_SL_GET_PATH, pathBuf, pathBuf.length, Pointer.NULL, 0), "IShellLinkW::GetPath");
            checkHr(callComInt(shellLink, VTABLE_SL_GET_ARGUMENTS, argsBuf, argsBuf.length), "IShellLinkW::GetArguments");
            checkHr(callComInt(shellLink, VTABLE_SL_GET_ICON_LOCATION, iconBuf, iconBuf.length, iconIdx), "IShellLinkW::GetIconLocation");

            return new ShortcutDetails(
                    Native.toString(pathBuf),
                    Native.toString(argsBuf),
                    Native.toString(iconBuf),
                    iconIdx.getValue()
            );
        } finally {
            if (persistFile != null) callComInt(persistFile, VTABLE_RELEASE);
            if (shellLink != null) callComInt(shellLink, VTABLE_RELEASE);
            if (shouldUninit) Ole32.INSTANCE.CoUninitialize();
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

    private static int callComInt(Pointer comObj, int vtableIndex, Object... extraArgs) {
        Pointer vtable = comObj.getPointer(0);
        Pointer fnPtr = vtable.getPointer((long) vtableIndex * Native.POINTER_SIZE);
        Function fn = Function.getFunction(fnPtr, Function.ALT_CONVENTION);
        Object[] allArgs = new Object[extraArgs.length + 1];
        allArgs[0] = comObj;
        System.arraycopy(extraArgs, 0, allArgs, 1, extraArgs.length);
        return fn.invokeInt(allArgs);
    }

    private static void checkHr(int hr, String operation) throws IOException {
        if (hr < 0) {
            throw new IOException(String.format("%s failed (HRESULT 0x%08X).", operation, hr));
        }
    }

    /**
     * Resolves Windows 8.3 short paths (e.g. C:\Users\RUNNER~1\...) to canonical long paths
     * when the target already exists so shortcuts stay consistent across Win32 Shell APIs.
     */
    private static String canonicalizeIfExists(String rawPath) {
        if (rawPath == null || rawPath.isBlank()) return rawPath;
        try {
            Path p = Paths.get(rawPath);
            if (Files.exists(p, LinkOption.NOFOLLOW_LINKS)) {
                return p.toRealPath(LinkOption.NOFOLLOW_LINKS).toString();
            }
            return p.toAbsolutePath().normalize().toString();
        } catch (Exception ignored) {
            return rawPath;
        }
    }

    private record LaunchSpec(String targetExe, String arguments, String workingDir) {}

    private static LaunchSpec resolveLaunchSpec(Path backingPath) {
        String argPath = "--action=view --path=\"" + backingPath.toAbsolutePath().normalize() + "\"";

        // 1. Packaged native GUI launcher (FilzaLock.exe — zero console window)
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

        // 2. Development JAR fallback strictly using javaw.exe (no console window)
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

        // 3. Fallback to FilzaLock.exe
        return new LaunchSpec("FilzaLock.exe", argPath, "");
    }

    private static String resolveIconLocation() {
        String appPath = System.getProperty("jpackage.app-path");
        if (appPath != null && !appPath.isBlank() && Files.exists(Paths.get(appPath))) {
            return Paths.get(appPath).toAbsolutePath() + ",0";
        }
        Path devIcon = Paths.get(System.getProperty("user.dir"), "src", "main", "resources", "icons", "filzalock.ico");
        if (Files.exists(devIcon)) {
            return devIcon.toAbsolutePath() + ",0";
        }
        Path imageres = Paths.get(System.getenv("WINDIR") != null ? System.getenv("WINDIR") : "C:\\Windows",
                "System32", "imageres.dll");
        if (Files.exists(imageres)) {
            return imageres + ",54";
        }
        return "";
    }
}
