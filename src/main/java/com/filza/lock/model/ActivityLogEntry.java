package com.filza.lock.model;

import java.time.Instant;

public record ActivityLogEntry(
        long id,
        ActivityEventType eventType,
        String targetName,
        String targetPath,
        String outcome,
        String details,
        Instant timestamp
) {}
