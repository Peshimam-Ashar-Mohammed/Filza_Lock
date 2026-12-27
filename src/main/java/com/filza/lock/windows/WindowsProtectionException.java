package com.filza.lock.windows;

public class WindowsProtectionException extends RuntimeException {
    public WindowsProtectionException(String message) {
        super(message);
    }

    public WindowsProtectionException(String message, Throwable cause) {
        super(message, cause);
    }
}
