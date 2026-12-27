package com.filza.lock.model;

import java.time.Instant;

public record EncryptedVault(
        String id,
        String name,
        String vaultPath,
        int fileCount,
        long totalOriginalBytes,
        long totalEncryptedBytes,
        String kdfAlgorithm,
        int kdfIterations,
        Instant lastBackupAt,
        String lastBackupPath,
        Instant createdAt,
        Instant updatedAt
) {}
