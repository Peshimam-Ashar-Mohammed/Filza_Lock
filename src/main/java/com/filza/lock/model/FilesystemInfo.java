package com.filza.lock.model;

public record FilesystemInfo(
        String rootPath,
        String filesystemName,
        boolean supportsNtfsAcls,
        String reason
) {}
