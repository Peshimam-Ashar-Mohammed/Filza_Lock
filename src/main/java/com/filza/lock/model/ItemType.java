package com.filza.lock.model;

public enum ItemType {
    FILE("File"),
    FOLDER("Folder");

    private final String displayName;

    ItemType(String displayName) {
        this.displayName = displayName;
    }

    public String getDisplayName() {
        return displayName;
    }
}
