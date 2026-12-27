package com.filza.lock.util;

import java.text.DecimalFormat;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

public final class FormatUtils {
    private static final DateTimeFormatter TIMESTAMP_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());
    private static final DateTimeFormatter DATE_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.systemDefault());
    private static final DecimalFormat SIZE_FMT = new DecimalFormat("0.##");

    private FormatUtils() {}

    public static String formatBytes(long bytes) {
        if (bytes < 0) return "—";
        if (bytes < 1024) return bytes + " B";
        double kb = bytes / 1024.0;
        if (kb < 1024) return SIZE_FMT.format(kb) + " KB";
        double mb = kb / 1024.0;
        if (mb < 1024) return SIZE_FMT.format(mb) + " MB";
        double gb = mb / 1024.0;
        if (gb < 1024) return SIZE_FMT.format(gb) + " GB";
        return SIZE_FMT.format(gb / 1024.0) + " TB";
    }

    public static String formatTimestamp(Instant instant) {
        if (instant == null) return "—";
        return TIMESTAMP_FMT.format(instant);
    }

    public static String formatDate(Instant instant) {
        if (instant == null) return "—";
        return DATE_FMT.format(instant);
    }

    public static String truncateMiddle(String value, int maxLen) {
        if (value == null || value.length() <= maxLen || maxLen < 7) {
            return value == null ? "" : value;
        }
        int keep = (maxLen - 3) / 2;
        return value.substring(0, keep) + "..." + value.substring(value.length() - keep);
    }

    public static String sanitizeForLog(String value) {
        if (value == null) return "";
        return value.replace('\r', ' ').replace('\n', ' ');
    }

    public static String csvEscape(String value) {
        if (value == null) return "";
        if (value.contains(",") || value.contains("\"") || value.contains("\n") || value.contains("\r")) {
            return "\"" + value.replace("\"", "\"\"") + "\"";
        }
        return value;
    }
}
