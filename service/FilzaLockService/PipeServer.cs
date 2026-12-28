using System.Buffers.Binary;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;

namespace FilzaLock.Service;

/// <summary>
/// Authenticated, ACL-protected Windows Named Pipe IPC server.
///
/// Hardening controls:
/// - PipeSecurity DACL restricts access to SYSTEM, Administrators, self, and the explicitly bound user SID
///   (ReadWrite does NOT include CreateNewInstance bit 0x4, preventing rogue server-instance squatting).
/// - Uses PipeOptions.FirstPipeInstance on the initial accept instance to detect pre-existing squatters.
/// - Caps concurrent client handlers via SemaphoreSlim (16 max) and applies a strict 2-second per-request timeout.
/// - Reads only the 4-byte length header first, then verifies caller SID via RunAsClient BEFORE allocating
///   or reading the body payload (defeats unauthorized memory/bandwidth abuse).
/// - Rejects Anonymous, Null, and Network (S-1-5-2) callers explicitly.
/// - Rejects malformed JSON, oversized frames (>64 KiB), unknown commands, and invalid timestamps/identifiers.
/// </summary>
public sealed class PipeServer
{
    private const int MaxConcurrentClients = 16;
    private static readonly TimeSpan PerRequestTimeout = TimeSpan.FromSeconds(2);
    private static readonly SecurityIdentifier NetworkSid = new("S-1-5-2");
    private static readonly SecurityIdentifier AnonymousSid = new("S-1-5-7");

    private readonly string _pipeName;
    private readonly StateStore _store;
    private readonly bool _runningAsService;
    private readonly DateTimeOffset _startedAt;
    private readonly string _serviceIdentity;
    private readonly string? _explicitAllowedSid;
    private readonly SemaphoreSlim _clientSlots = new(MaxConcurrentClients, MaxConcurrentClients);
    private bool _createdFirstInstance;

    public PipeServer(
        string pipeName,
        StateStore store,
        bool runningAsService,
        string? explicitAllowedSid = null)
    {
        _pipeName = pipeName;
        _store = store;
        _runningAsService = runningAsService;
        _startedAt = DateTimeOffset.UtcNow;
        _explicitAllowedSid = explicitAllowedSid;
        _serviceIdentity = WindowsIdentity.GetCurrent().Name;
    }

    public async Task RunAsync(CancellationToken ct)
    {
        _store.AppendAudit("PIPE_SERVER_START", $"Listening on \\\\.\\pipe\\{_pipeName} identity={_serviceIdentity}");
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                server = CreateSecuredPipe(firstInstance: !_createdFirstInstance);
                _createdFirstInstance = true;
                await server.WaitForConnectionAsync(ct).ConfigureAwait(false);

                if (!_clientSlots.Wait(0))
                {
                    _store.AppendAudit("IPC_RATE_SHED", "Max concurrent pipe clients reached; dropping connection.");
                    server.Dispose();
                    server = null;
                    continue;
                }

                var connectedPipe = server;
                server = null;
                _ = Task.Run(async () =>
                {
                    try
                    {
                        await HandleClientAsync(connectedPipe, ct).ConfigureAwait(false);
                    }
                    finally
                    {
                        _clientSlots.Release();
                    }
                }, ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (UnauthorizedAccessException uex)
            {
                _store.AppendAudit("PIPE_SQUAT_OR_ACL_ERROR", uex.Message);
                throw; // Fail closed if pipe name is already owned/squatted by another process
            }
            catch (Exception ex)
            {
                _store.AppendAudit("PIPE_ACCEPT_ERROR", ex.Message);
                try { await Task.Delay(250, ct).ConfigureAwait(false); } catch { break; }
            }
            finally
            {
                server?.Dispose();
            }
        }
        _store.AppendAudit("PIPE_SERVER_STOP", "Pipe server stopped cleanly; protected files untouched.");
    }

    private NamedPipeServerStream CreateSecuredPipe(bool firstInstance)
    {
        var pipeSecurity = new PipeSecurity();
        pipeSecurity.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var self = WindowsIdentity.GetCurrent().User;

        pipeSecurity.AddAccessRule(new PipeAccessRule(system, PipeAccessRights.FullControl, AccessControlType.Allow));
        pipeSecurity.AddAccessRule(new PipeAccessRule(admins, PipeAccessRights.FullControl, AccessControlType.Allow));
        if (self != null && !self.Equals(system) && !self.Equals(admins))
        {
            pipeSecurity.AddAccessRule(new PipeAccessRule(self, PipeAccessRights.FullControl, AccessControlType.Allow));
        }

        string? allowedSid = _explicitAllowedSid ?? _store.GetBoundUserSid();
        if (!string.IsNullOrWhiteSpace(allowedSid) && allowedSid.StartsWith("S-1-", StringComparison.Ordinal))
        {
            var userSid = new SecurityIdentifier(allowedSid);
            // Explicitly verify CreateNewInstance (0x4) is NOT granted to non-admin clients
            PipeAccessRights clientRights = PipeAccessRights.ReadWrite & ~PipeAccessRights.CreateNewInstance;
            pipeSecurity.AddAccessRule(new PipeAccessRule(userSid, clientRights, AccessControlType.Allow));
        }

        PipeOptions options = PipeOptions.Asynchronous | (firstInstance ? PipeOptions.FirstPipeInstance : PipeOptions.None);
        return NamedPipeServerStreamAcl.Create(
            _pipeName,
            PipeDirection.InOut,
            MaxConcurrentClients,
            PipeTransmissionMode.Byte,
            options,
            inBufferSize: 8192,
            outBufferSize: 8192,
            pipeSecurity: pipeSecurity);
    }

    private async Task HandleClientAsync(NamedPipeServerStream pipe, CancellationToken serverCt)
    {
        using (pipe)
        using (var reqCts = CancellationTokenSource.CreateLinkedTokenSource(serverCt))
        {
            reqCts.CancelAfter(PerRequestTimeout);
            CancellationToken ct = reqCts.Token;
            try
            {
                // Step 1: Read only the 4-byte length header so RunAsClient works with minimal untrusted bytes
                byte[] lenBuf = new byte[4];
                int hdrRead = await ReadExactAsync(pipe, lenBuf, ct).ConfigureAwait(false);
                if (hdrRead == 0)
                {
                    return;
                }
                if (hdrRead < 4)
                {
                    await WriteFrameAsync(pipe, new IpcResponse { Ok = false, Error = "Truncated frame header." }, ct).ConfigureAwait(false);
                    return;
                }

                // Step 2: Verify caller SID BEFORE allocating/reading body payload!
                string? callerSid = null;
                bool isAdminOrSystem = false;
                bool isNetworkOrAnonymous = false;
                try
                {
                    pipe.RunAsClient(() =>
                    {
                        using var identity = WindowsIdentity.GetCurrent();
                        var user = identity.User;
                        callerSid = user?.Value;
                        if (user == null || user.Equals(NetworkSid) || user.Equals(AnonymousSid) || identity.IsAnonymous)
                        {
                            isNetworkOrAnonymous = true;
                            return;
                        }
                        var principal = new WindowsPrincipal(identity);
                        isAdminOrSystem = identity.IsSystem || principal.IsInRole(WindowsBuiltInRole.Administrator);
                    });
                }
                catch (Exception ex)
                {
                    _store.AppendAudit("IPC_IMPERSONATION_DENIED", ex.Message);
                    await WriteFrameAsync(pipe, new IpcResponse
                    {
                        Ok = false,
                        Error = "Caller identity verification failed."
                    }, ct).ConfigureAwait(false);
                    return;
                }

                if (isNetworkOrAnonymous || !IsCallerAuthorized(callerSid, isAdminOrSystem))
                {
                    _store.AppendAudit("IPC_UNAUTHORIZED", $"Denied caller SID={callerSid ?? "unknown"}");
                    await WriteFrameAsync(pipe, new IpcResponse
                    {
                        Ok = false,
                        Error = "Unauthorized IPC caller."
                    }, ct).ConfigureAwait(false);
                    return;
                }

                // Step 3: Validate frame length strictly before allocating buffer
                int payloadLen = BinaryPrimitives.ReadInt32BigEndian(lenBuf);
                if (payloadLen <= 0 || payloadLen > Protocol.MaxMessageBytes)
                {
                    _store.AppendAudit("IPC_BAD_FRAME_LEN", $"len={payloadLen}");
                    await WriteFrameAsync(pipe, new IpcResponse
                    {
                        Ok = false,
                        Error = $"IPC frame size out of bounds (1..{Protocol.MaxMessageBytes})."
                    }, ct).ConfigureAwait(false);
                    return;
                }

                byte[] raw = new byte[payloadLen];
                int bodyRead = await ReadExactAsync(pipe, raw, ct).ConfigureAwait(false);
                if (bodyRead < payloadLen)
                {
                    await WriteFrameAsync(pipe, new IpcResponse
                    {
                        Ok = false,
                        Error = "Truncated IPC frame payload."
                    }, ct).ConfigureAwait(false);
                    return;
                }

                IpcRequest? req;
                try
                {
                    req = JsonSerializer.Deserialize<IpcRequest>(raw);
                }
                catch
                {
                    await WriteFrameAsync(pipe, new IpcResponse
                    {
                        Ok = false,
                        Error = "Malformed JSON IPC request."
                    }, ct).ConfigureAwait(false);
                    return;
                }

                IpcResponse resp = ProcessRequest(req);
                await WriteFrameAsync(pipe, resp, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                _store.AppendAudit("IPC_TIMEOUT", "Client request timed out or cancelled.");
            }
            catch (Exception ex)
            {
                _store.AppendAudit("IPC_CLIENT_ERROR", ex.Message);
            }
        }
    }

    private bool IsCallerAuthorized(string? callerSid, bool isAdminOrSystem)
    {
        if (string.IsNullOrWhiteSpace(callerSid)) return false;
        if (isAdminOrSystem) return true;
        string? selfSid = WindowsIdentity.GetCurrent().User?.Value;
        if (string.Equals(callerSid, selfSid, StringComparison.OrdinalIgnoreCase)) return true;

        string? allowedSid = _explicitAllowedSid ?? _store.GetBoundUserSid();
        return !string.IsNullOrWhiteSpace(allowedSid)
            && string.Equals(callerSid, allowedSid, StringComparison.OrdinalIgnoreCase);
    }

    public IpcResponse ProcessRequest(IpcRequest? req)
    {
        if (req == null)
            return new IpcResponse { Ok = false, Error = "Request is null." };

        if (req.ProtocolVersion != Protocol.ProtocolVersion)
            return new IpcResponse { Ok = false, Error = $"Unsupported protocol version: {req.ProtocolVersion}" };

        if (string.IsNullOrWhiteSpace(req.Command)
            || req.Command.Any(char.IsControl)
            || !Protocol.AllowedCommands.Contains(req.Command))
        {
            _store.AppendAudit("IPC_REJECTED_CMD", "Rejected disallowed or malformed command.");
            return new IpcResponse { Ok = false, Error = "Command not permitted by protection service policy." };
        }

        return req.Command switch
        {
            Protocol.CmdPing => new IpcResponse
            {
                Ok = true,
                Message = "PONG",
                Status = BuildStatus()
            },
            Protocol.CmdGetStatus => new IpcResponse
            {
                Ok = true,
                Status = BuildStatus()
            },
            Protocol.CmdVerifyState => HandleVerifyState(),
            Protocol.CmdListItems => new IpcResponse
            {
                Ok = true,
                Items = _store.ListItems(),
                Status = BuildStatus()
            },
            Protocol.CmdSyncItemState => HandleSyncItem(req),
            Protocol.CmdRemoveItemState => HandleRemoveItem(req),
            _ => new IpcResponse { Ok = false, Error = "Unhandled command." }
        };
    }

    private IpcResponse HandleVerifyState()
    {
        bool healthy = _store.VerifyIntegrity();
        return new IpcResponse
        {
            Ok = healthy,
            Message = _store.LastDiagnostic,
            Status = BuildStatus()
        };
    }

    private IpcResponse HandleSyncItem(IpcRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.ItemId) || req.ItemId.Length > 64 || !IsSafeIdentifier(req.ItemId))
            return new IpcResponse { Ok = false, Error = "Invalid itemId." };
        if (string.IsNullOrWhiteSpace(req.Status) || !Protocol.AllowedStatuses.Contains(req.Status))
            return new IpcResponse { Ok = false, Error = "Invalid status value." };
        string mode = string.IsNullOrWhiteSpace(req.ProtectionMode) ? "STANDARD_LOCK" : req.ProtectionMode;
        if (!Protocol.AllowedModes.Contains(mode))
            return new IpcResponse { Ok = false, Error = "Invalid protectionMode." };
        if (req.UpdatedAtEpochMs < 0)
            return new IpcResponse { Ok = false, Error = "Invalid updatedAtEpochMs." };

        string label = SanitizeLabel(req.DisplayLabel ?? "");
        _store.UpsertItem(new TrackedItemState
        {
            ItemId = req.ItemId,
            DisplayLabel = label,
            ProtectionMode = mode,
            Status = req.Status,
            UpdatedAtEpochMs = req.UpdatedAtEpochMs > 0
                ? req.UpdatedAtEpochMs
                : DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()
        });
        return new IpcResponse { Ok = true, Message = "State synchronized.", Status = BuildStatus() };
    }

    private IpcResponse HandleRemoveItem(IpcRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.ItemId) || req.ItemId.Length > 64 || !IsSafeIdentifier(req.ItemId))
            return new IpcResponse { Ok = false, Error = "Invalid itemId." };
        bool removed = _store.RemoveItem(req.ItemId);
        return new IpcResponse
        {
            Ok = true,
            Message = removed ? "Item state removed." : "Item not found in service state.",
            Status = BuildStatus()
        };
    }

    private ServiceStatusPayload BuildStatus()
    {
        var (tracked, locked, seq) = _store.GetCounts();
        return new ServiceStatusPayload
        {
            ServiceIdentity = _serviceIdentity,
            RunningAsService = _runningAsService,
            State = _store.IntegrityHealthy ? "RUNNING" : "DEGRADED",
            TrackedItemCount = tracked,
            LockedItemCount = locked,
            StateSequence = seq,
            UptimeSeconds = Math.Max(0, (long)(DateTimeOffset.UtcNow - _startedAt).TotalSeconds),
            IntegrityHealthy = _store.IntegrityHealthy,
            BoundUserSid = _store.GetBoundUserSid(),
            Diagnostic = _store.LastDiagnostic
        };
    }

    private static bool IsSafeIdentifier(string s)
        => s.All(ch => char.IsAsciiLetterOrDigit(ch) || ch == '-' || ch == '_');

    private static string SanitizeLabel(string label)
    {
        string cleaned = new string(label.Where(c => !char.IsControl(c)).ToArray()).Trim();
        return cleaned.Length > 128 ? cleaned[..128] : cleaned;
    }

    private static async Task WriteFrameAsync(Stream stream, IpcResponse resp, CancellationToken ct)
    {
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(resp);
        if (json.Length > Protocol.MaxMessageBytes)
            throw new InvalidOperationException("IPC response exceeds max frame size.");
        byte[] lenBuf = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(lenBuf, json.Length);
        await stream.WriteAsync(lenBuf, ct).ConfigureAwait(false);
        await stream.WriteAsync(json, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    private static async Task<int> ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct).ConfigureAwait(false);
            if (n == 0) return offset;
            offset += n;
        }
        return offset;
    }
}
