package com.filza.lock.app;

import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * Parses CLI launch flags (used by Windows File Explorer context-menu integration and startup launch).
 */
public record CliArgs(
        String action, // null, "lock", "unlock"
        Path targetPath,
        boolean minimized
) {
    public static CliArgs parse(String[] args) {
        String action = null;
        Path path = null;
        boolean minimized = false;

        if (args != null) {
            for (String arg : args) {
                if (arg == null) continue;
                if (arg.startsWith("--action=")) {
                    action = arg.substring("--action=".length()).trim().toLowerCase();
                } else if (arg.startsWith("--path=")) {
                    String raw = arg.substring("--path=".length()).trim();
                    if (raw.startsWith("\"") && raw.endsWith("\"") && raw.length() >= 2) {
                        raw = raw.substring(1, raw.length() - 1);
                    }
                    if (!raw.isBlank()) {
                        path = Paths.get(raw);
                    }
                } else if ("--minimized".equalsIgnoreCase(arg)) {
                    minimized = true;
                }
            }
        }
        return new CliArgs(action, path, minimized);
    }

    public boolean isExplorerAction() {
        return action != null && targetPath != null && ("lock".equals(action) || "unlock".equals(action));
    }
}
