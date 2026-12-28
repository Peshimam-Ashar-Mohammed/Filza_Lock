package com.filza.lock.windows;

import com.sun.jna.Native;
import com.sun.jna.Structure;
import com.sun.jna.WString;
import com.sun.jna.platform.win32.Kernel32;
import com.sun.jna.platform.win32.WinBase;
import com.sun.jna.platform.win32.WinNT;
import com.sun.jna.win32.StdCallLibrary;
import com.sun.jna.win32.W32APIOptions;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

/**
 * Native Win32 file-identity inspection via GetFileInformationByHandle.
 * Detects NTFS hard links (nNumberOfLinks > 1) and binds TOCTOU checks to the
 * underlying volume serial number + 64-bit file index rather than path strings alone.
 */
public final class WindowsFileIdentityUtil {
    private static final Logger log = LoggerFactory.getLogger(WindowsFileIdentityUtil.class);

    private static final int FILE_READ_ATTRIBUTES = 0x0080;
    private static final int FILE_SHARE_READ = 0x00000001;
    private static final int FILE_SHARE_WRITE = 0x00000002;
    private static final int FILE_SHARE_DELETE = 0x00000004;
    private static final int OPEN_EXISTING = 3;
    private static final int FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
    private static final int FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
    private static final int FILE_ATTRIBUTE_DIRECTORY = 0x00000010;
    private static final int FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;

    public record FileIdentity(
            int volumeSerial,
            long fileIndex,
            int linkCount,
            boolean directory,
            boolean reparsePoint
    ) {
        public boolean sameObjectAs(FileIdentity other) {
            return other != null
                    && this.volumeSerial == other.volumeSerial
                    && this.fileIndex == other.fileIndex;
        }

        public boolean hasMultipleHardLinks() {
            return !directory && linkCount > 1;
        }

        public String compactId() {
            return String.format("%08X:%016X", volumeSerial, fileIndex);
        }
    }

    /** Exact Win32 BY_HANDLE_FILE_INFORMATION layout (52 bytes). */
    public static class ByHandleFileInformation extends Structure {
        public int dwFileAttributes;
        public WinBase.FILETIME ftCreationTime;
        public WinBase.FILETIME ftLastAccessTime;
        public WinBase.FILETIME ftLastWriteTime;
        public int dwVolumeSerialNumber;
        public int nFileSizeHigh;
        public int nFileSizeLow;
        public int nNumberOfLinks;
        public int nFileIndexHigh;
        public int nFileIndexLow;

        @Override
        protected List<String> getFieldOrder() {
            return List.of(
                    "dwFileAttributes", "ftCreationTime", "ftLastAccessTime", "ftLastWriteTime",
                    "dwVolumeSerialNumber", "nFileSizeHigh", "nFileSizeLow",
                    "nNumberOfLinks", "nFileIndexHigh", "nFileIndexLow"
            );
        }
    }

    private interface Kernel32Id extends StdCallLibrary {
        Kernel32Id INSTANCE = Native.load("kernel32", Kernel32Id.class, W32APIOptions.DEFAULT_OPTIONS);

        WinNT.HANDLE CreateFileW(
                WString lpFileName,
                int dwDesiredAccess,
                int dwShareMode,
                WinBase.SECURITY_ATTRIBUTES lpSecurityAttributes,
                int dwCreationDisposition,
                int dwFlagsAndAttributes,
                WinNT.HANDLE hTemplateFile
        );

        boolean GetFileInformationByHandle(
                WinNT.HANDLE hFile,
                ByHandleFileInformation lpFileInformation
        );
    }

    private WindowsFileIdentityUtil() {}

    public static Optional<FileIdentity> inspect(Path path) {
        if (path == null || !WindowsFilesystemUtil.isWindows()) {
            return Optional.empty();
        }
        String winPath = WindowsAclService.toWin32Path(path);
        WinNT.HANDLE handle = Kernel32Id.INSTANCE.CreateFileW(
                new WString(winPath),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null
        );
        if (handle == null || WinBase.INVALID_HANDLE_VALUE.equals(handle)) {
            int err = Kernel32.INSTANCE.GetLastError();
            log.debug("Could not open handle for file identity check on {} (Win32 error {})", path, err);
            return Optional.empty();
        }
        try {
            ByHandleFileInformation info = new ByHandleFileInformation();
            if (!Kernel32Id.INSTANCE.GetFileInformationByHandle(handle, info)) {
                int err = Kernel32.INSTANCE.GetLastError();
                log.debug("GetFileInformationByHandle failed for {} (Win32 error {})", path, err);
                return Optional.empty();
            }
            int attrs = info.dwFileAttributes;
            long high = Integer.toUnsignedLong(info.nFileIndexHigh);
            long low = Integer.toUnsignedLong(info.nFileIndexLow);
            long fileIndex = (high << 32) | low;
            int links = info.nNumberOfLinks;
            boolean isDir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
            boolean isReparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            return Optional.of(new FileIdentity(info.dwVolumeSerialNumber, fileIndex, links, isDir, isReparse));
        } finally {
            Kernel32.INSTANCE.CloseHandle(handle);
        }
    }
}
