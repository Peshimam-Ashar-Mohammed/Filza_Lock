using System.Text.Json.Serialization;

namespace FilzaLock.Service;

/// <summary>
/// Narrowly scoped, allowlisted IPC protocol for FilzaLock Protection Service.
/// Intentionally forbids arbitrary commands, arbitrary shell execution, and arbitrary ACL edits.
/// NEVER carries passwords, PINs, recovery keys, or encryption keys.
/// </summary>
public static class Protocol
{
    public const int ProtocolVersion = 1;
    public const string DefaultPipeName = "FilzaLock.ProtectionService.v1";
    public const int MaxMessageBytes = 64 * 1024;

    public const string CmdPing = "PING";
    public const string CmdGetStatus = "GET_STATUS";
    public const string CmdSyncItemState = "SYNC_ITEM_STATE";
    public const string CmdRemoveItemState = "REMOVE_ITEM_STATE";
    public const string CmdListItems = "LIST_ITEMS";
    public const string CmdVerifyState = "VERIFY_STATE";

    public static readonly HashSet<string> AllowedCommands = new(StringComparer.Ordinal)
    {
        CmdPing,
        CmdGetStatus,
        CmdSyncItemState,
        CmdRemoveItemState,
        CmdListItems,
        CmdVerifyState
    };

    public static readonly HashSet<string> AllowedStatuses = new(StringComparer.Ordinal)
    {
        "LOCKED",
        "UNLOCKED",
        "PENDING_LOCK",
        "PENDING_UNLOCK",
        "MISSING",
        "ERROR"
    };

    public static readonly HashSet<string> AllowedModes = new(StringComparer.Ordinal)
    {
        "STANDARD_LOCK",
        "ENCRYPTED_VAULT"
    };
}

public sealed class IpcRequest
{
    [JsonPropertyName("protocolVersion")]
    public int ProtocolVersion { get; set; } = Protocol.ProtocolVersion;

    [JsonPropertyName("command")]
    public string Command { get; set; } = "";

    [JsonPropertyName("itemId")]
    public string? ItemId { get; set; }

    [JsonPropertyName("displayLabel")]
    public string? DisplayLabel { get; set; }

    [JsonPropertyName("protectionMode")]
    public string? ProtectionMode { get; set; }

    [JsonPropertyName("status")]
    public string? Status { get; set; }

    [JsonPropertyName("updatedAtEpochMs")]
    public long UpdatedAtEpochMs { get; set; }

    [JsonPropertyName("clientAppVersion")]
    public string? ClientAppVersion { get; set; }
}

public sealed class IpcResponse
{
    [JsonPropertyName("ok")]
    public bool Ok { get; set; }

    [JsonPropertyName("protocolVersion")]
    public int ProtocolVersion { get; set; } = Protocol.ProtocolVersion;

    [JsonPropertyName("error")]
    public string? Error { get; set; }

    [JsonPropertyName("status")]
    public ServiceStatusPayload? Status { get; set; }

    [JsonPropertyName("items")]
    public List<TrackedItemState>? Items { get; set; }

    [JsonPropertyName("message")]
    public string? Message { get; set; }
}

public sealed class ServiceStatusPayload
{
    [JsonPropertyName("serviceName")]
    public string ServiceName { get; set; } = "FilzaLockService";

    [JsonPropertyName("serviceVersion")]
    public string ServiceVersion { get; set; } = "1.1.0";

    [JsonPropertyName("serviceIdentity")]
    public string ServiceIdentity { get; set; } = "";

    [JsonPropertyName("runningAsService")]
    public bool RunningAsService { get; set; }

    [JsonPropertyName("state")]
    public string State { get; set; } = "RUNNING";

    [JsonPropertyName("trackedItemCount")]
    public int TrackedItemCount { get; set; }

    [JsonPropertyName("lockedItemCount")]
    public int LockedItemCount { get; set; }

    [JsonPropertyName("stateSequence")]
    public long StateSequence { get; set; }

    [JsonPropertyName("uptimeSeconds")]
    public long UptimeSeconds { get; set; }

    [JsonPropertyName("integrityHealthy")]
    public bool IntegrityHealthy { get; set; }

    [JsonPropertyName("boundUserSid")]
    public string? BoundUserSid { get; set; }

    [JsonPropertyName("diagnostic")]
    public string Diagnostic { get; set; } = "";
}

public sealed class TrackedItemState
{
    [JsonPropertyName("itemId")]
    public string ItemId { get; set; } = "";

    [JsonPropertyName("displayLabel")]
    public string DisplayLabel { get; set; } = "";

    [JsonPropertyName("protectionMode")]
    public string ProtectionMode { get; set; } = "STANDARD_LOCK";

    [JsonPropertyName("status")]
    public string Status { get; set; } = "LOCKED";

    [JsonPropertyName("updatedAtEpochMs")]
    public long UpdatedAtEpochMs { get; set; }
}
