package com.filza.lock.integration;

import java.util.List;

public interface ExplorerIntegrationService {

    List<String> RECOMMENDED_NEUTRAL_LABELS = List.of(
            "Privacy",
            "Secure Access",
            "Protected Items"
    );

    boolean isAvailable();

    boolean isContextMenuRegistered();

    void registerContextMenu();

    default void registerContextMenu(String parentMenuLabel) {
        registerContextMenu();
    }

    void unregisterContextMenu();

    default String getRegisteredMenuLabel() {
        return "Privacy";
    }

    default boolean isProductionGuiLauncher() {
        return false;
    }

    boolean isStartupEnabled();

    void setStartupEnabled(boolean enabled);

    String getLaunchCommandDescription();

    String getStatusSummary();
}
