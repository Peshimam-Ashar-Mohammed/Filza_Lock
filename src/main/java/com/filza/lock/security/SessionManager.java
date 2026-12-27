package com.filza.lock.security;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Tracks authenticated session state and triggers inactivity auto-lock.
 */
public final class SessionManager implements AutoCloseable {
    private final AtomicBoolean authenticated = new AtomicBoolean(false);
    private volatile Instant lastActivity = Instant.now();
    private volatile int autoLockMinutes = 5;
    private final List<Runnable> onLockListeners = new CopyOnWriteArrayList<>();
    private final ScheduledExecutorService scheduler;

    public SessionManager() {
        this.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "filzalock-autolock");
            t.setDaemon(true);
            return t;
        });
        this.scheduler.scheduleAtFixedRate(this::checkExpiry, 10, 10, TimeUnit.SECONDS);
    }

    public boolean isAuthenticated() {
        return authenticated.get();
    }

    public void markAuthenticated() {
        lastActivity = Instant.now();
        authenticated.set(true);
    }

    public void recordActivity() {
        if (authenticated.get()) {
            lastActivity = Instant.now();
        }
    }

    public void setAutoLockMinutes(int minutes) {
        this.autoLockMinutes = Math.max(0, minutes);
    }

    public int getAutoLockMinutes() {
        return autoLockMinutes;
    }

    public void addOnLockListener(Runnable listener) {
        if (listener != null) {
            onLockListeners.add(listener);
        }
    }

    public void lockSession() {
        boolean wasAuth = authenticated.getAndSet(false);
        if (wasAuth) {
            for (Runnable listener : onLockListeners) {
                try {
                    listener.run();
                } catch (Exception ignored) {
                    // Listeners must not break session lock cleanup
                }
            }
        }
    }

    private void checkExpiry() {
        int timeoutMin = autoLockMinutes;
        if (timeoutMin <= 0 || !authenticated.get()) {
            return;
        }
        Duration idle = Duration.between(lastActivity, Instant.now());
        if (idle.toMinutes() >= timeoutMin) {
            lockSession();
        }
    }

    public boolean isExpiredNow() {
        int timeoutMin = autoLockMinutes;
        if (timeoutMin <= 0 || !authenticated.get()) return false;
        return Duration.between(lastActivity, Instant.now()).toMinutes() >= timeoutMin;
    }

    @Override
    public void close() {
        scheduler.shutdownNow();
    }
}
