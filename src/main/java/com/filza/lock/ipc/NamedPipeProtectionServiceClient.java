package com.filza.lock.ipc;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.filza.lock.app.AppContext;
import com.filza.lock.windows.WindowsFilesystemUtil;
import com.sun.jna.Native;
import com.sun.jna.WString;
import com.sun.jna.platform.win32.Kernel32;
import com.sun.jna.platform.win32.WinBase;
import com.sun.jna.platform.win32.WinError;
import com.sun.jna.platform.win32.WinNT;
import com.sun.jna.ptr.IntByReference;
import com.sun.jna.win32.StdCallLibrary;
import com.sun.jna.win32.W32APIOptions;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Windows Named Pipe IPC client communicating with FilzaLockService using JNA Kernel32.
 *
 * Security properties:
 * - Connects with SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION to prevent server impersonation.
 * - Uses 4-byte big-endian length-prefixed UTF-8 JSON framing capped at 64 KiB.
 * - Rejects commands outside {@link ProtectionServiceProtocol#ALLOWED_COMMANDS}.
 * - Degrades cleanly when the service is unavailable (never crashes the GUI or unlocks files).
 */
public final class NamedPipeProtectionServiceClient implements ProtectionServiceClient {
    private static final Logger log = LoggerFactory.getLogger(NamedPipeProtectionServiceClient.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final int GENERIC_READ = 0x80000000;
    private static final int GENERIC_WRITE = 0x40000000;
    private static final int OPEN_EXISTING = 3;
    private static final int SECURITY_SQOS_PRESENT = 0x00100000;
    private static final int SECURITY_IDENTIFICATION = 0x00010000;
    private static final int CONNECT_TIMEOUT_MS = 1000;

    private final String pipePath;
    private volatile String lastDiagnostic = "Not yet checked.";

    private interface Kernel32Pipe extends StdCallLibrary {
        Kernel32Pipe INSTANCE = Native.load("kernel32", Kernel32Pipe.class, W32APIOptions.DEFAULT_OPTIONS);

        boolean WaitNamedPipeW(WString lpNamedPipeName, int nTimeOut);

        boolean GetNamedPipeServerProcessId(WinNT.HANDLE Pipe, IntByReference ServerProcessId);

        WinNT.HANDLE CreateFileW(
                WString lpFileName,
                int dwDesiredAccess,
                int dwShareMode,
                WinBase.SECURITY_ATTRIBUTES lpSecurityAttributes,
                int dwCreationDisposition,
                int dwFlagsAndAttributes,
                WinNT.HANDLE hTemplateFile
        );
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    private static class WireResponse {
        public boolean ok;
        public int protocolVersion;
        public String error;
        public String message;
        public WireStatus status;
        public List<WireItem> items;
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    private static class WireStatus {
        public String serviceName;
        public String serviceVersion;
        public String serviceIdentity;
        public boolean runningAsService;
        public String state;
        public int trackedItemCount;
        public int lockedItemCount;
        public long stateSequence;
        public long uptimeSeconds;
        public boolean integrityHealthy;
        public String boundUserSid;
        public String diagnostic;
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    private static class WireItem {
        public String itemId;
        public String displayLabel;
        public String protectionMode;
        public String status;
        public long updatedAtEpochMs;
    }

    public NamedPipeProtectionServiceClient() {
        this(ProtectionServiceProtocol.DEFAULT_PIPE_NAME);
    }

    public NamedPipeProtectionServiceClient(String pipeName) {
        String candidate = ProtectionServiceProtocol.fullPipePath(pipeName);
        if (!candidate.startsWith("\\\\.\\pipe\\") || candidate.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("Only local Windows named pipes are permitted: " + candidate);
        }
        this.pipePath = candidate;
    }

    @Override
    public ServiceStatus queryStatus() {
        WireResponse resp = send(buildCommand(ProtectionServiceProtocol.CMD_GET_STATUS));
        if (resp == null || !resp.ok || resp.status == null) {
            return ServiceStatus.unavailable(lastDiagnostic);
        }
        return toStatus(resp.status);
    }

    @Override
    public boolean ping() {
        WireResponse resp = send(buildCommand(ProtectionServiceProtocol.CMD_PING));
        return resp != null && resp.ok;
    }

    @Override
    public boolean syncItemState(ServiceTransitionRecord record) {
        if (record == null || record.itemId() == null || record.itemId().isBlank()) {
            return false;
        }
        Map<String, Object> req = buildCommand(ProtectionServiceProtocol.CMD_SYNC_ITEM_STATE);
        req.put("itemId", record.itemId());
        req.put("displayLabel", record.displayLabel() != null ? record.displayLabel() : "");
        req.put("protectionMode", record.protectionMode() != null ? record.protectionMode() : "STANDARD_LOCK");
        req.put("status", record.status());
        req.put("updatedAtEpochMs", record.updatedAtEpochMs());
        WireResponse resp = send(req);
        return resp != null && resp.ok;
    }

    @Override
    public boolean removeItemState(String itemId) {
        if (itemId == null || itemId.isBlank()) {
            return false;
        }
        Map<String, Object> req = buildCommand(ProtectionServiceProtocol.CMD_REMOVE_ITEM_STATE);
        req.put("itemId", itemId);
        WireResponse resp = send(req);
        return resp != null && resp.ok;
    }

    @Override
    public List<ServiceTransitionRecord> listTrackedItems() {
        WireResponse resp = send(buildCommand(ProtectionServiceProtocol.CMD_LIST_ITEMS));
        if (resp == null || !resp.ok || resp.items == null) {
            return List.of();
        }
        List<ServiceTransitionRecord> out = new ArrayList<>();
        for (WireItem wi : resp.items) {
            out.add(new ServiceTransitionRecord(
                    wi.itemId, wi.displayLabel, wi.protectionMode, wi.status, wi.updatedAtEpochMs));
        }
        return out;
    }

    @Override
    public ServiceStatus verifyState() {
        WireResponse resp = send(buildCommand(ProtectionServiceProtocol.CMD_VERIFY_STATE));
        if (resp == null || resp.status == null) {
            return ServiceStatus.unavailable(lastDiagnostic);
        }
        return toStatus(resp.status);
    }

    @Override
    public String getDiagnostic() {
        return lastDiagnostic;
    }

    private Map<String, Object> buildCommand(String command) {
        if (!ProtectionServiceProtocol.ALLOWED_COMMANDS.contains(command)) {
            throw new IllegalArgumentException("Disallowed IPC command: " + command);
        }
        Map<String, Object> req = new LinkedHashMap<>();
        req.put("protocolVersion", ProtectionServiceProtocol.PROTOCOL_VERSION);
        req.put("command", command);
        req.put("clientAppVersion", AppContext.APP_VERSION);
        return req;
    }

    private WireResponse send(Map<String, Object> request) {
        if (!WindowsFilesystemUtil.isWindows()) {
            lastDiagnostic = "Windows Protection Service is only available on Windows.";
            return null;
        }

        byte[] payload;
        try {
            payload = MAPPER.writeValueAsBytes(request);
            if (payload.length > ProtectionServiceProtocol.MAX_MESSAGE_BYTES) {
                lastDiagnostic = "IPC request exceeds max frame size.";
                return null;
            }
        } catch (Exception e) {
            lastDiagnostic = "Failed to serialize IPC request: " + e.getMessage();
            return null;
        }

        WString wPipe = new WString(pipePath);
        WinNT.HANDLE handle = null;
        long deadline = System.currentTimeMillis() + 2500L;
        int lastErr = 0;
        int notFoundRetries = 0;
        while (System.currentTimeMillis() < deadline) {
            handle = Kernel32Pipe.INSTANCE.CreateFileW(
                    wPipe,
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    null,
                    OPEN_EXISTING,
                    SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    null
            );
            if (handle != null && !WinBase.INVALID_HANDLE_VALUE.equals(handle)) {
                break;
            }
            lastErr = Kernel32.INSTANCE.GetLastError();
            if (lastErr == WinError.ERROR_PIPE_BUSY) {
                Kernel32Pipe.INSTANCE.WaitNamedPipeW(wPipe, 250);
            } else if (lastErr == WinError.ERROR_FILE_NOT_FOUND && notFoundRetries < 4) {
                // Brief gap between single-listener accept and next instance creation (fail fast when offline)
                notFoundRetries++;
                try { Thread.sleep(20); } catch (InterruptedException ie) { Thread.currentThread().interrupt(); break; }
            } else {
                break;
            }
        }

        if (handle == null || WinBase.INVALID_HANDLE_VALUE.equals(handle)) {
            int err = lastErr != 0 ? lastErr : Kernel32.INSTANCE.GetLastError();
            lastDiagnostic = err == WinError.ERROR_FILE_NOT_FOUND
                    ? "FilzaLock Protection Service is not running (standalone mode active)."
                    : "Cannot connect to protection service pipe (Win32 error " + err + ").";
            return null;
        }

        try {
            IntByReference serverPid = new IntByReference();
            if (Kernel32Pipe.INSTANCE.GetNamedPipeServerProcessId(handle, serverPid) && serverPid.getValue() <= 0) {
                lastDiagnostic = "Invalid named-pipe server process ID.";
                return null;
            }
            byte[] header = ByteBuffer.allocate(4).putInt(payload.length).array();
            if (!writeAll(handle, header) || !writeAll(handle, payload)) {
                lastDiagnostic = "Failed writing IPC request to protection service.";
                return null;
            }

            byte[] respHeader = readExact(handle, 4);
            if (respHeader == null) {
                lastDiagnostic = "Truncated IPC response header from protection service.";
                return null;
            }
            int respLen = ByteBuffer.wrap(respHeader).getInt();
            if (respLen <= 0 || respLen > ProtectionServiceProtocol.MAX_MESSAGE_BYTES) {
                lastDiagnostic = "Invalid IPC response size: " + respLen;
                return null;
            }
            byte[] respBody = readExact(handle, respLen);
            if (respBody == null) {
                lastDiagnostic = "Truncated IPC response body from protection service.";
                return null;
            }
            WireResponse resp = MAPPER.readValue(respBody, WireResponse.class);
            if (resp.protocolVersion != ProtectionServiceProtocol.PROTOCOL_VERSION) {
                lastDiagnostic = "Protection service protocol version mismatch: " + resp.protocolVersion;
                return null;
            }
            if (resp.status != null && (resp.status.trackedItemCount < 0
                    || resp.status.lockedItemCount < 0
                    || resp.status.lockedItemCount > resp.status.trackedItemCount
                    || resp.status.stateSequence < 0)) {
                lastDiagnostic = "Protection service returned inconsistent status bounds.";
                return null;
            }
            lastDiagnostic = resp.ok
                    ? (resp.status != null && resp.status.diagnostic != null ? resp.status.diagnostic : "OK")
                    : (resp.error != null ? resp.error : "Service rejected request.");
            return resp;
        } catch (Exception e) {
            log.debug("IPC communication error with {}: {}", pipePath, e.getMessage());
            lastDiagnostic = "IPC error: " + e.getMessage();
            return null;
        } finally {
            Kernel32.INSTANCE.CloseHandle(handle);
        }
    }

    private static boolean writeAll(WinNT.HANDLE handle, byte[] data) {
        IntByReference written = new IntByReference();
        boolean ok = Kernel32.INSTANCE.WriteFile(handle, data, data.length, written, null);
        return ok && written.getValue() == data.length;
    }

    private static byte[] readExact(WinNT.HANDLE handle, int expected) {
        byte[] out = new byte[expected];
        int offset = 0;
        IntByReference read = new IntByReference();
        while (offset < expected) {
            byte[] chunk = new byte[expected - offset];
            if (!Kernel32.INSTANCE.ReadFile(handle, chunk, chunk.length, read, null)) {
                return null;
            }
            int n = read.getValue();
            if (n <= 0) return null;
            System.arraycopy(chunk, 0, out, offset, n);
            offset += n;
        }
        return out;
    }

    private static ServiceStatus toStatus(WireStatus s) {
        return new ServiceStatus(
                true,
                s.runningAsService,
                s.serviceName != null ? s.serviceName : "FilzaLockService",
                s.serviceVersion != null ? s.serviceVersion : "",
                s.serviceIdentity != null ? s.serviceIdentity : "",
                s.state != null ? s.state : "UNKNOWN",
                s.trackedItemCount,
                s.lockedItemCount,
                s.stateSequence,
                s.uptimeSeconds,
                s.integrityHealthy,
                s.boundUserSid,
                s.diagnostic != null ? s.diagnostic : ""
        );
    }
}
