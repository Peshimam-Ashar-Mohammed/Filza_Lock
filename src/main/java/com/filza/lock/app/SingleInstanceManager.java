package com.filza.lock.app;

import com.filza.lock.security.SensitiveData;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.function.Consumer;

/**
 * Prevents duplicate FilzaLock GUI instances per data directory and forwards activation /
 * Explorer quick-action requests securely to the running instance.
 *
 * Uses an OS-managed FileLock (automatically released on crash or Task Manager termination)
 * plus a loopback-only socket authenticated with a fresh 256-bit random per-session token.
 */
public final class SingleInstanceManager implements AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(SingleInstanceManager.class);
    private static final String LOCK_FILE = "instance.lock";
    private static final String ENDPOINT_FILE = "instance.endpoint";
    private static final int MAX_LINE_LENGTH = 8192;

    private final Path lockPath;
    private final Path endpointPath;
    private FileChannel lockChannel;
    private FileLock fileLock;
    private ServerSocket serverSocket;
    private Thread listenerThread;
    private volatile boolean primary;
    private volatile boolean closed;
    private byte[] sessionToken;

    public SingleInstanceManager(Path dataDir) {
        this.lockPath = dataDir.toAbsolutePath().normalize().resolve(LOCK_FILE);
        this.endpointPath = dataDir.toAbsolutePath().normalize().resolve(ENDPOINT_FILE);
    }

    /**
     * Attempts to become the primary GUI instance. Returns true if acquired, false if another
     * instance already holds the lock.
     */
    public boolean tryAcquire(Consumer<String> onActivationMessage) {
        try {
            Files.createDirectories(lockPath.getParent());
            lockChannel = FileChannel.open(lockPath,
                    StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.READ);
            fileLock = lockChannel.tryLock();
            if (fileLock == null) {
                closeQuietly();
                return false;
            }
            primary = true;
            startActivationServer(onActivationMessage);
            return true;
        } catch (IOException | java.nio.channels.OverlappingFileLockException e) {
            closeQuietly();
            return false;
        }
    }

    public boolean isPrimary() {
        return primary;
    }

    /**
     * Sends an authenticated activation payload ("SHOW" or "ACTION:<action>:<base64path>")
     * to the running primary instance.
     */
    public boolean notifyExistingInstance(String payload) {
        if (payload == null || payload.isBlank() || payload.length() > MAX_LINE_LENGTH) {
            return false;
        }
        if (!Files.exists(endpointPath)) {
            return false;
        }
        try {
            String[] lines = Files.readString(endpointPath, StandardCharsets.UTF_8).split("\\r?\\n");
            if (lines.length < 2) {
                return false;
            }
            int port = Integer.parseInt(lines[0].trim());
            String tokenB64 = lines[1].trim();
            if (port <= 0 || port > 65535 || tokenB64.isBlank()) {
                return false;
            }

            try (Socket socket = new Socket()) {
                socket.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 1500);
                socket.setSoTimeout(1500);
                BufferedWriter writer = new BufferedWriter(
                        new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8));
                BufferedReader reader = new BufferedReader(
                        new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
                writer.write(tokenB64);
                writer.write(' ');
                writer.write(payload.replace('\r', ' ').replace('\n', ' '));
                writer.write('\n');
                writer.flush();
                String ack = reader.readLine();
                return "OK".equals(ack);
            }
        } catch (Exception e) {
            log.debug("Could not notify existing instance: {}", e.getMessage());
            return false;
        }
    }

    public static String encodeActionPayload(String action, Path targetPath) {
        if (action == null || targetPath == null) {
            return "SHOW";
        }
        String b64 = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(targetPath.toAbsolutePath().normalize().toString().getBytes(StandardCharsets.UTF_8));
        return "ACTION:" + action.trim().toLowerCase() + ":" + b64;
    }

    private void startActivationServer(Consumer<String> onActivationMessage) throws IOException {
        byte[] tok = new byte[32];
        new SecureRandom().nextBytes(tok);
        this.sessionToken = tok;

        serverSocket = new ServerSocket(0, 8, InetAddress.getLoopbackAddress());
        int port = serverSocket.getLocalPort();
        String tokenB64 = Base64.getEncoder().encodeToString(tok);
        Files.writeString(endpointPath, port + "\n" + tokenB64 + "\n", StandardCharsets.UTF_8);

        listenerThread = new Thread(() -> acceptLoop(onActivationMessage), "filzalock-single-instance");
        listenerThread.setDaemon(true);
        listenerThread.start();
    }

    private void acceptLoop(Consumer<String> onActivationMessage) {
        while (!closed && serverSocket != null && !serverSocket.isClosed()) {
            try (Socket client = serverSocket.accept()) {
                client.setSoTimeout(1000);
                BufferedReader reader = new BufferedReader(
                        new InputStreamReader(client.getInputStream(), StandardCharsets.UTF_8));
                BufferedWriter writer = new BufferedWriter(
                        new OutputStreamWriter(client.getOutputStream(), StandardCharsets.UTF_8));

                String line = reader.readLine();
                if (line == null || line.length() > MAX_LINE_LENGTH) {
                    continue;
                }
                int sp = line.indexOf(' ');
                if (sp <= 0) {
                    continue;
                }
                String providedTokB64 = line.substring(0, sp);
                String payload = line.substring(sp + 1).trim();

                byte[] providedTok;
                try {
                    providedTok = Base64.getDecoder().decode(providedTokB64);
                } catch (IllegalArgumentException ex) {
                    continue;
                }
                if (sessionToken == null || !MessageDigest.isEqual(sessionToken, providedTok)) {
                    log.warn("Rejected unauthorized single-instance activation attempt.");
                    continue;
                }
                writer.write("OK\n");
                writer.flush();

                if (onActivationMessage != null && !payload.isEmpty()) {
                    onActivationMessage.accept(payload);
                }
            } catch (IOException ignored) {
                if (closed) break;
            }
        }
    }

    @Override
    public void close() {
        closed = true;
        if (primary) {
            try { Files.deleteIfExists(endpointPath); } catch (IOException ignored) {}
        }
        if (sessionToken != null) {
            SensitiveData.wipe(sessionToken);
            sessionToken = null;
        }
        closeQuietly();
    }

    private void closeQuietly() {
        if (serverSocket != null) {
            try { serverSocket.close(); } catch (IOException ignored) {}
            serverSocket = null;
        }
        if (fileLock != null) {
            try { fileLock.release(); } catch (IOException ignored) {}
            fileLock = null;
        }
        if (lockChannel != null) {
            try { lockChannel.close(); } catch (IOException ignored) {}
            lockChannel = null;
        }
    }
}
