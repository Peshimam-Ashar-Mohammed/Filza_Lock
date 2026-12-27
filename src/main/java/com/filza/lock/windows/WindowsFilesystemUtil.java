package com.filza.lock.windows;

import com.filza.lock.model.FilesystemInfo;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

public final class WindowsFilesystemUtil {
    private static final Logger log = LoggerFactory.getLogger(WindowsFilesystemUtil.class);

    private WindowsFilesystemUtil() {}

    public static boolean isWindows() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        return os.contains("win");
    }

    public static FilesystemInfo detectFilesystem(Path path) {
        if (path == null) {
            return new FilesystemInfo("", "Unknown", false, "Path is null.");
        }
        Path normalized = path.toAbsolutePath().normalize();
        Path root = normalized.getRoot();
        if (root == null) {
            return new FilesystemInfo("", "Unknown", false, "Unable to determine volume root.");
        }
        String rootStr = root.toString();
        if (rootStr.startsWith("\\\\")) {
            return new FilesystemInfo(rootStr, "Network/UNC", false,
                    "Network/UNC paths are not supported for safe local NTFS ACL protection.");
        }
        try {
            String type = Files.getFileStore(normalized).type();
            boolean ntfsOrRefs = "NTFS".equalsIgnoreCase(type) || "ReFS".equalsIgnoreCase(type);
            String reason = ntfsOrRefs
                    ? "Supported Windows filesystem (" + type + ")."
                    : "Filesystem '" + type + "' does not support Windows NTFS ACL protection. Use Encrypted Vault instead.";
            return new FilesystemInfo(rootStr, type, ntfsOrRefs, reason);
        } catch (IOException e) {
            log.warn("Could not inspect file store for {}: {}", normalized, e.getMessage());
            return new FilesystemInfo(rootStr, "Unknown", false,
                    "Could not verify filesystem type: " + e.getMessage());
        }
    }

    public static long safeCalculateSize(Path path, AtomicBoolean cancelled) {
        if (path == null || !Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            return 0L;
        }
        try {
            BasicFileAttributes attrs = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (attrs.isSymbolicLink()) {
                return 0L;
            }
            if (attrs.isRegularFile()) {
                return attrs.size();
            }
            if (!attrs.isDirectory()) {
                return 0L;
            }
            AtomicLong total = new AtomicLong(0);
            Files.walkFileTree(path, java.util.Set.of(), Integer.MAX_VALUE, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes dirAttrs) {
                    if (cancelled != null && cancelled.get()) return FileVisitResult.TERMINATE;
                    if (!dir.equals(path) && dirAttrs.isSymbolicLink()) {
                        return FileVisitResult.SKIP_SUBTREE;
                    }
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes fileAttrs) {
                    if (cancelled != null && cancelled.get()) return FileVisitResult.TERMINATE;
                    if (fileAttrs.isRegularFile()) {
                        total.addAndGet(fileAttrs.size());
                    }
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFileFailed(Path file, IOException exc) {
                    return FileVisitResult.CONTINUE;
                }
            });
            return total.get();
        } catch (IOException e) {
            return 0L;
        }
    }

    public static boolean isProtectedSystemRoot(Path path) {
        if (path == null) return true;
        Path norm = path.toAbsolutePath().normalize();
        if (norm.getParent() == null) {
            return true; // Drive root like C:\
        }
        String lower = norm.toString().toLowerCase(Locale.ROOT);
        String winDir = System.getenv("WINDIR");
        if (winDir != null) {
            String w = winDir.toLowerCase(Locale.ROOT);
            if (lower.equals(w) || lower.startsWith(w + "\\")) {
                return true;
            }
        }
        return lower.equals("c:\\program files")
                || lower.equals("c:\\program files (x86)")
                || lower.equals("c:\\users")
                || lower.equals("c:\\windows");
    }
}
