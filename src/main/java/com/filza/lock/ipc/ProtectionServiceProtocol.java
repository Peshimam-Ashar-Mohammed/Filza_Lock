package com.filza.lock.ipc;

import java.util.Set;

/**
 * Shared IPC protocol constants matching service/FilzaLockService/Protocol.cs.
 * Strictly allowlisted; never transports passwords, PINs, recovery keys, or encryption keys.
 */
public final class ProtectionServiceProtocol {
    public static final int PROTOCOL_VERSION = 1;
    public static final String DEFAULT_PIPE_NAME = "FilzaLock.ProtectionService.v1";
    public static final int MAX_MESSAGE_BYTES = 64 * 1024;

    public static final String CMD_PING = "PING";
    public static final String CMD_GET_STATUS = "GET_STATUS";
    public static final String CMD_SYNC_ITEM_STATE = "SYNC_ITEM_STATE";
    public static final String CMD_REMOVE_ITEM_STATE = "REMOVE_ITEM_STATE";
    public static final String CMD_LIST_ITEMS = "LIST_ITEMS";
    public static final String CMD_VERIFY_STATE = "VERIFY_STATE";

    public static final Set<String> ALLOWED_COMMANDS = Set.of(
            CMD_PING,
            CMD_GET_STATUS,
            CMD_SYNC_ITEM_STATE,
            CMD_REMOVE_ITEM_STATE,
            CMD_LIST_ITEMS,
            CMD_VERIFY_STATE
    );

    private ProtectionServiceProtocol() {}

    public static String fullPipePath(String pipeName) {
        String name = (pipeName == null || pipeName.isBlank()) ? DEFAULT_PIPE_NAME : pipeName.trim();
        String leaf = name;
        if (name.startsWith("\\\\.\\pipe\\")) {
            leaf = name.substring("\\\\.\\pipe\\".length());
        } else if (name.startsWith("\\\\")) {
            throw new IllegalArgumentException("Remote named-pipe paths are forbidden: " + name);
        }
        if (leaf.isBlank() || leaf.indexOf('\\') >= 0 || leaf.indexOf('/') >= 0
                || leaf.indexOf('\0') >= 0 || leaf.contains("..")) {
            throw new IllegalArgumentException("Invalid local named-pipe name: " + name);
        }
        return "\\\\.\\pipe\\" + leaf;
    }
}
