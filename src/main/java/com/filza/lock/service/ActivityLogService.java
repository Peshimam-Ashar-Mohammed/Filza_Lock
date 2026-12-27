package com.filza.lock.service;

import com.filza.lock.model.ActivityEventType;
import com.filza.lock.model.ActivityLogEntry;
import com.filza.lock.storage.ActivityLogRepository;
import com.filza.lock.util.FormatUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

/**
 * Records non-sensitive security activity events.
 * Callers must NEVER pass passwords, recovery keys, encryption keys, or file contents.
 */
public final class ActivityLogService {
    private static final Logger log = LoggerFactory.getLogger(ActivityLogService.class);

    private final ActivityLogRepository repository;

    public ActivityLogService(ActivityLogRepository repository) {
        this.repository = repository;
    }

    public void record(ActivityEventType eventType, String targetName, String targetPath, String outcome, String details) {
        String safeName = FormatUtils.sanitizeForLog(targetName);
        String safePath = FormatUtils.sanitizeForLog(targetPath);
        String safeOutcome = FormatUtils.sanitizeForLog(outcome);
        String safeDetails = FormatUtils.sanitizeForLog(details);
        repository.append(eventType, safeName, safePath, safeOutcome, safeDetails);
        log.info("[AUDIT] {} | outcome={} | target={}", eventType.name(), safeOutcome, safeName);
    }

    public List<ActivityLogEntry> getRecent(int limit) {
        return repository.findRecent(limit);
    }

    public List<ActivityLogEntry> search(ActivityEventType typeFilter, String searchText, int limit) {
        return repository.findFiltered(typeFilter, searchText, limit);
    }

    public long countRecentFailures(Instant since) {
        return repository.countFailedLoginsSince(since);
    }

    public void clearLogs() {
        repository.deleteAll();
    }

    public void exportCsv(Path destination, List<ActivityLogEntry> entries) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("Timestamp,Event,Outcome,TargetName,TargetPath,Details\n");
        for (ActivityLogEntry e : entries) {
            sb.append(FormatUtils.csvEscape(FormatUtils.formatTimestamp(e.timestamp()))).append(',')
              .append(FormatUtils.csvEscape(e.eventType().getDisplayName())).append(',')
              .append(FormatUtils.csvEscape(e.outcome())).append(',')
              .append(FormatUtils.csvEscape(e.targetName())).append(',')
              .append(FormatUtils.csvEscape(e.targetPath())).append(',')
              .append(FormatUtils.csvEscape(e.details())).append('\n');
        }
        Files.writeString(destination, sb.toString(), StandardCharsets.UTF_8);
    }
}
