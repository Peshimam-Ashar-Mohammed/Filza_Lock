package com.filza.lock.model;

import java.time.Instant;

public record VaultEntry(
        String id,
        String blobId,
        String relativePath,
        String displayName,
        boolean directory,
        long originalSize,
        long encryptedSize,
        String sha256Hex,
        Instant addedAt,
        Instant originalModifiedAt
) {}
