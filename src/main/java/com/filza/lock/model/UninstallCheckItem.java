package com.filza.lock.model;

public record UninstallCheckItem(
        String id,
        String name,
        String path,
        ProtectionMode mode,
        LockStatus status,
        boolean restored,
        boolean actionRequired,
        String message
) {}
