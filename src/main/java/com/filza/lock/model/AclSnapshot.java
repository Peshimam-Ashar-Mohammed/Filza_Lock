package com.filza.lock.model;

import java.time.Instant;

public record AclSnapshot(
        String sddl,
        String ownerSid,
        boolean inheritanceProtected,
        String userSid,
        String filesystem,
        Instant capturedAt
) {}
