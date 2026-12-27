package com.filza.lock.integration;

public interface ExplorerIntegrationService {

    boolean isAvailable();

    boolean isContextMenuRegistered();

    void registerContextMenu();

    void unregisterContextMenu();

    boolean isStartupEnabled();

    void setStartupEnabled(boolean enabled);

    String getLaunchCommandDescription();

    String getStatusSummary();
}
