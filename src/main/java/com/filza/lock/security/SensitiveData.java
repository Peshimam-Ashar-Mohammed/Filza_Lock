package com.filza.lock.security;

import java.util.Arrays;

public final class SensitiveData {
    private SensitiveData() {}

    public static void wipe(char[] chars) {
        if (chars != null) {
            Arrays.fill(chars, '\0');
        }
    }

    public static void wipe(byte[] bytes) {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    public static char[] copyOf(char[] chars) {
        return chars == null ? null : Arrays.copyOf(chars, chars.length);
    }

    public static byte[] copyOf(byte[] bytes) {
        return bytes == null ? null : Arrays.copyOf(bytes, bytes.length);
    }
}
