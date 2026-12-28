package com.filza.lock.ipc;

/**
 * Immutable snapshot of the persistent FilzaLock Windows Protection Service status.
 */
public record ServiceStatus(
        boolean available,
        boolean runningAsService,
        String serviceName,
        String serviceVersion,
        String serviceIdentity,
        String state,
        int trackedItemCount,
        int lockedItemCount,
        long stateSequence,
        long uptimeSeconds,
        boolean integrityHealthy,
        String boundUserSid,
        String diagnostic
) {
    public boolean isFullyHealthy() {
        return available && integrityHealthy && "RUNNING".equalsIgnoreCase(state);
    }

    public String summaryLabel() {
        if (!available) {
            return "Unavailable (Standalone Mode)";
        }
        if (!integrityHealthy || !"RUNNING".equalsIgnoreCase(state)) {
            return "Degraded — Needs Attention";
        }
        return runningAsService ? "Active (Windows Service)" : "Active (Console/Dev Service)";
    }

    public static ServiceStatus unavailable(String reason) {
        return new ServiceStatus(
                false,
                false,
                "FilzaLockService",
                "",
                "",
                "UNAVAILABLE",
                0,
                0,
                0,
                0,
                false,
                null,
                reason != null ? reason : "Protection service is not running."
        );
    }
}
