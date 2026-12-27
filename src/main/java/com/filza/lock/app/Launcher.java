package com.filza.lock.app;

/**
 * Non-Application entry point so shaded/classpath JARs and jpackage launch JavaFX cleanly on Java 21.
 */
public final class Launcher {
    public static void main(String[] args) {
        FilzaLockApp.launchApp(args);
    }
}
