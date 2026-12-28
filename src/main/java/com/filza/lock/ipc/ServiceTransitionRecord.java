package com.filza.lock.ipc;

/**
 * Narrowly scoped, non-sensitive item transition snapshot sent to the protection service.
 * Intentionally excludes passwords, PINs, recovery keys, SDDL secrets, and file contents.
 */
public record ServiceTransitionRecord(
        String itemId,
        String displayLabel,
        String protectionMode,
        String status,
        long updatedAtEpochMs
) {}
