using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace FilzaLock.Service;

/// <summary>
/// Persistent, DPAPI-keyed HMAC-SHA256 authenticated protection state store managed independently
/// of the desktop GUI. Never stores passwords, PINs, recovery keys, or encryption keys.
///
/// Honest security note:
/// - Keyed HMAC-SHA256 (with a DPAPI-protected 256-bit key scoped to the service account) prevents
///   tampering by unprivileged users without the service identity.
/// - It CANNOT resist tampering or rollback by local Administrators, SYSTEM, or anyone who controls
///   the service account itself; full rollback resistance requires an external TPM/hardware monotonic counter.
/// </summary>
public sealed class StateStore
{
    private const string StateFileName = "service-state.json";
    private const string BackupFileName = "service-state.json.bak";
    private const string HmacKeyFileName = "state-hmac.key.dpapi";
    private const string AuditLogName = "service-events.log";
    private const int CurrentSchemaVersion = 2;

    private readonly object _gate = new();
    private readonly string _stateDir;
    private readonly string _statePath;
    private readonly string _backupPath;
    private readonly string _hmacKeyPath;
    private readonly string _auditPath;
    private readonly byte[] _hmacKey;
    private ServiceStateData _state;

    public bool IntegrityHealthy { get; private set; } = true;
    public string LastDiagnostic { get; private set; } = "State store initialized.";

    public StateStore(string stateDir, string? initialBindUserSid = null)
    {
        _stateDir = Path.GetFullPath(stateDir);
        _statePath = Path.Combine(_stateDir, StateFileName);
        _backupPath = Path.Combine(_stateDir, BackupFileName);
        _hmacKeyPath = Path.Combine(_stateDir, HmacKeyFileName);
        _auditPath = Path.Combine(_stateDir, AuditLogName);

        Directory.CreateDirectory(_stateDir);
        ApplyDirectoryAclSafe(_stateDir);

        _hmacKey = LoadOrCreateDpapiHmacKey();
        _state = LoadOrInitialize(initialBindUserSid);
    }

    public string StateDir => _stateDir;

    public string? GetBoundUserSid()
    {
        lock (_gate) return _state.BoundUserSid;
    }

    public void BindUserSidIfUnset(string userSid)
    {
        if (string.IsNullOrWhiteSpace(userSid) || !userSid.StartsWith("S-1-", StringComparison.Ordinal))
            throw new ArgumentException("Invalid Windows SID format.");
        lock (_gate)
        {
            if (string.IsNullOrWhiteSpace(_state.BoundUserSid))
            {
                _state.BoundUserSid = userSid;
                SaveAtomically(_state);
                AppendAudit("USER_BOUND", $"Authorized client SID bound: {userSid}");
            }
        }
    }

    public (int tracked, int locked, long seq) GetCounts()
    {
        lock (_gate)
        {
            int tracked = _state.Items.Count;
            int locked = _state.Items.Count(i => string.Equals(i.Status, "LOCKED", StringComparison.Ordinal));
            return (tracked, locked, _state.Sequence);
        }
    }

    public List<TrackedItemState> ListItems()
    {
        lock (_gate)
        {
            return _state.Items.Select(i => new TrackedItemState
            {
                ItemId = i.ItemId,
                DisplayLabel = i.DisplayLabel,
                ProtectionMode = i.ProtectionMode,
                Status = i.Status,
                UpdatedAtEpochMs = i.UpdatedAtEpochMs
            }).ToList();
        }
    }

    public void UpsertItem(TrackedItemState item)
    {
        lock (_gate)
        {
            var existing = _state.Items.FindIndex(i => string.Equals(i.ItemId, item.ItemId, StringComparison.Ordinal));
            if (existing >= 0)
            {
                _state.Items[existing] = item;
            }
            else
            {
                _state.Items.Add(item);
            }
            _state.Sequence++;
            _state.LastUpdatedEpochMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            SaveAtomically(_state);
            AppendAudit("STATE_SYNC", $"itemId={item.ItemId} mode={item.ProtectionMode} status={item.Status} seq={_state.Sequence}");
        }
    }

    public bool RemoveItem(string itemId)
    {
        lock (_gate)
        {
            int removed = _state.Items.RemoveAll(i => string.Equals(i.ItemId, itemId, StringComparison.Ordinal));
            if (removed > 0)
            {
                _state.Sequence++;
                _state.LastUpdatedEpochMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                SaveAtomically(_state);
                AppendAudit("STATE_REMOVE", $"itemId={itemId} seq={_state.Sequence}");
                return true;
            }
            return false;
        }
    }

    public bool VerifyIntegrity()
    {
        lock (_gate)
        {
            if (!File.Exists(_statePath))
            {
                IntegrityHealthy = false;
                LastDiagnostic = "Primary service-state.json is missing.";
                return false;
            }
            try
            {
                var loaded = ReadAndValidate(_statePath, _hmacKey);
                if (loaded.Sequence < _state.Sequence)
                {
                    IntegrityHealthy = false;
                    LastDiagnostic = $"Possible state rollback detected (disk seq={loaded.Sequence} < memory seq={_state.Sequence}).";
                    AppendAudit("INTEGRITY_WARNING", LastDiagnostic);
                    return false;
                }
                if (File.Exists(_backupPath))
                {
                    try
                    {
                        var bak = ReadAndValidate(_backupPath, _hmacKey);
                        if (loaded.Sequence < bak.Sequence)
                        {
                            IntegrityHealthy = false;
                            LastDiagnostic = $"Primary state sequence ({loaded.Sequence}) lags backup sequence ({bak.Sequence}).";
                            AppendAudit("INTEGRITY_WARNING", LastDiagnostic);
                            return false;
                        }
                    }
                    catch
                    {
                        IntegrityHealthy = false;
                        LastDiagnostic = "Backup service-state.json.bak failed HMAC-SHA256 verification.";
                        AppendAudit("INTEGRITY_WARNING", LastDiagnostic);
                        return false;
                    }
                }
                IntegrityHealthy = true;
                LastDiagnostic = $"State verified (HMAC-SHA256 DPAPI, seq={loaded.Sequence}, items={loaded.Items.Count}).";
                return true;
            }
            catch (Exception ex)
            {
                IntegrityHealthy = false;
                LastDiagnostic = "State HMAC verification failed: " + ex.Message;
                AppendAudit("INTEGRITY_ERROR", LastDiagnostic);
                return false;
            }
        }
    }

    public void AppendAudit(string eventType, string details)
    {
        try
        {
            string cleanDetails = details.Replace('\r', ' ').Replace('\n', ' ');
            if (cleanDetails.Length > 512) cleanDetails = cleanDetails[..512];
            string line = $"{DateTimeOffset.UtcNow:O} [{eventType}] {cleanDetails}{Environment.NewLine}";
            File.AppendAllText(_auditPath, line, Encoding.UTF8);
        }
        catch
        {
            // Audit logging must not crash the protection service
        }
    }

    private ServiceStateData LoadOrInitialize(string? initialBindUserSid)
    {
        if (File.Exists(_statePath))
        {
            try
            {
                var primary = ReadAndValidate(_statePath, _hmacKey);
                IntegrityHealthy = true;
                LastDiagnostic = $"Loaded service state (HMAC-SHA256, seq={primary.Sequence}, items={primary.Items.Count}).";
                return primary;
            }
            catch (Exception ex)
            {
                AppendAudit("PRIMARY_STATE_INVALID", ex.Message);
                if (File.Exists(_backupPath))
                {
                    try
                    {
                        var bak = ReadAndValidate(_backupPath, _hmacKey);
                        IntegrityHealthy = false;
                        LastDiagnostic = "Primary state failed HMAC verification; recovered from authenticated backup.";
                        AppendAudit("BACKUP_RECOVERED", $"Recovered seq={bak.Sequence} items={bak.Items.Count}");
                        return bak;
                    }
                    catch (Exception bex)
                    {
                        // Fail closed: preserve damaged files for inspection, never silently unlock anything
                        IntegrityHealthy = false;
                        LastDiagnostic = "Both primary and backup service state files failed HMAC verification: " + bex.Message;
                        AppendAudit("STATE_FAIL_CLOSED", LastDiagnostic);
                        return new ServiceStateData { SchemaVersion = CurrentSchemaVersion, BoundUserSid = initialBindUserSid };
                    }
                }
                IntegrityHealthy = false;
                LastDiagnostic = "Primary service state failed HMAC verification and no backup found: " + ex.Message;
                return new ServiceStateData { SchemaVersion = CurrentSchemaVersion, BoundUserSid = initialBindUserSid };
            }
        }

        var fresh = new ServiceStateData
        {
            SchemaVersion = CurrentSchemaVersion,
            BoundUserSid = initialBindUserSid,
            Sequence = 1,
            LastUpdatedEpochMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()
        };
        SaveAtomically(fresh);
        LastDiagnostic = "Initialized new DPAPI-authenticated service state store.";
        return fresh;
    }

    private void SaveAtomically(ServiceStateData data)
    {
        data.SchemaVersion = CurrentSchemaVersion;
        data.IntegrityHmacSha256 = ComputeHmacHex(data, _hmacKey);
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(data, new JsonSerializerOptions { WriteIndented = true });

        string tmpPath = Path.Combine(_stateDir, $"{StateFileName}.tmp.{Guid.NewGuid():N}");
        try
        {
            using (var fs = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(json, 0, json.Length);
                fs.Flush(flushToDisk: true);
            }
            ReadAndValidate(tmpPath, _hmacKey);
            File.Move(tmpPath, _statePath, overwrite: true);

            string bakTmp = Path.Combine(_stateDir, $"{BackupFileName}.tmp.{Guid.NewGuid():N}");
            try
            {
                File.Copy(_statePath, bakTmp, overwrite: true);
                using (var bfs = new FileStream(bakTmp, FileMode.Open, FileAccess.Write, FileShare.None))
                {
                    bfs.Flush(flushToDisk: true);
                }
                File.Move(bakTmp, _backupPath, overwrite: true);
            }
            finally
            {
                TryDelete(bakTmp);
            }
        }
        finally
        {
            TryDelete(tmpPath);
        }
    }

    private static ServiceStateData ReadAndValidate(string path, byte[] hmacKey)
    {
        string raw = File.ReadAllText(path, Encoding.UTF8);
        var data = JsonSerializer.Deserialize<ServiceStateData>(raw)
            ?? throw new InvalidDataException("Empty service state JSON.");
        if (data.SchemaVersion != CurrentSchemaVersion)
            throw new InvalidDataException($"Unsupported state schema version: {data.SchemaVersion}");
        if (data.Sequence < 0)
            throw new InvalidDataException("Negative state sequence rejected.");
        if (string.IsNullOrWhiteSpace(data.IntegrityHmacSha256))
            throw new InvalidDataException("Missing state HMAC-SHA256 authentication tag.");

        byte[] provided;
        try
        {
            provided = Convert.FromHexString(data.IntegrityHmacSha256);
        }
        catch (FormatException)
        {
            throw new InvalidDataException("Malformed HMAC hex string.");
        }
        byte[] expected = ComputeHmacBytes(data, hmacKey);
        if (!CryptographicOperations.FixedTimeEquals(expected, provided))
            throw new InvalidDataException("Service state HMAC-SHA256 mismatch (possible tampering).");

        data.Items ??= [];
        return data;
    }

    private static string ComputeHmacHex(ServiceStateData data, byte[] key)
        => Convert.ToHexString(ComputeHmacBytes(data, key));

    private static byte[] ComputeHmacBytes(ServiceStateData data, byte[] key)
    {
        // Include EVERY security-relevant and display field (including DisplayLabel) unambiguously
        using var ms = new MemoryStream();
        using var bw = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);
        bw.Write(data.SchemaVersion);
        bw.Write(data.Sequence);
        bw.Write(data.BoundUserSid ?? "");
        bw.Write(data.LastUpdatedEpochMs);
        var ordered = (data.Items ?? []).OrderBy(i => i.ItemId, StringComparer.Ordinal).ToList();
        bw.Write(ordered.Count);
        foreach (var item in ordered)
        {
            bw.Write(item.ItemId ?? "");
            bw.Write(item.DisplayLabel ?? "");
            bw.Write(item.ProtectionMode ?? "");
            bw.Write(item.Status ?? "");
            bw.Write(item.UpdatedAtEpochMs);
        }
        bw.Flush();
        return HMACSHA256.HashData(key, ms.ToArray());
    }

    private byte[] LoadOrCreateDpapiHmacKey()
    {
        if (File.Exists(_hmacKeyPath))
        {
            byte[] protectedBytes = File.ReadAllBytes(_hmacKeyPath);
            byte[] key = DpapiUnprotect(protectedBytes);
            if (key.Length != 32)
            {
                CryptographicOperations.ZeroMemory(key);
                throw new InvalidDataException("Unwrapped state HMAC key has invalid length.");
            }
            return key;
        }

        byte[] newKey = RandomNumberGenerator.GetBytes(32);
        byte[] wrapped = DpapiProtect(newKey);
        string tmp = _hmacKeyPath + ".tmp." + Guid.NewGuid().ToString("N");
        try
        {
            using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(wrapped, 0, wrapped.Length);
                fs.Flush(flushToDisk: true);
            }
            File.Move(tmp, _hmacKeyPath, overwrite: false);
            return newKey;
        }
        finally
        {
            TryDelete(tmp);
        }
    }

    private static void ApplyDirectoryAclSafe(string dir)
    {
        try
        {
            var di = new DirectoryInfo(dir);
            var security = di.GetAccessControl();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var current = WindowsIdentity.GetCurrent().User;

            security.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            if (current != null && !current.Equals(system) && !current.Equals(admins))
            {
                security.AddAccessRule(new FileSystemAccessRule(current, FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            }
            di.SetAccessControl(security);
        }
        catch
        {
            // Non-admin test runs may not be able to protect inheritance; service install enforces strict ACL.
        }
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { }
    }

    // --- Minimal zero-NuGet Win32 DPAPI P/Invoke (scoped strictly to current Windows account/service identity) ---
    [StructLayout(LayoutKind.Sequential)]
    private struct DATA_BLOB
    {
        public int cbData;
        public IntPtr pbData;
    }

    private const uint CRYPTPROTECT_UI_FORBIDDEN = 0x1;

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptProtectData(
        ref DATA_BLOB pDataIn,
        string? szDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptUnprotectData(
        ref DATA_BLOB pDataIn,
        IntPtr ppszDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);

    private static byte[] DpapiProtect(byte[] plaintext)
    {
        DATA_BLOB inBlob = default;
        DATA_BLOB outBlob = default;
        try
        {
            inBlob.cbData = plaintext.Length;
            inBlob.pbData = Marshal.AllocHGlobal(plaintext.Length);
            Marshal.Copy(plaintext, 0, inBlob.pbData, plaintext.Length);
            if (!CryptProtectData(ref inBlob, "FilzaLockServiceStateKey", IntPtr.Zero, IntPtr.Zero,
                    IntPtr.Zero, CRYPTPROTECT_UI_FORBIDDEN, out outBlob))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CryptProtectData failed.");
            }
            byte[] result = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, result, 0, outBlob.cbData);
            return result;
        }
        finally
        {
            if (inBlob.pbData != IntPtr.Zero)
            {
                for (int i = 0; i < inBlob.cbData; i++) Marshal.WriteByte(inBlob.pbData, i, 0);
                Marshal.FreeHGlobal(inBlob.pbData);
            }
            if (outBlob.pbData != IntPtr.Zero) LocalFree(outBlob.pbData);
        }
    }

    private static byte[] DpapiUnprotect(byte[] ciphertext)
    {
        DATA_BLOB inBlob = default;
        DATA_BLOB outBlob = default;
        try
        {
            inBlob.cbData = ciphertext.Length;
            inBlob.pbData = Marshal.AllocHGlobal(ciphertext.Length);
            Marshal.Copy(ciphertext, 0, inBlob.pbData, ciphertext.Length);
            if (!CryptUnprotectData(ref inBlob, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                    IntPtr.Zero, CRYPTPROTECT_UI_FORBIDDEN, out outBlob))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CryptUnprotectData failed.");
            }
            byte[] result = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, result, 0, outBlob.cbData);
            return result;
        }
        finally
        {
            if (inBlob.pbData != IntPtr.Zero) Marshal.FreeHGlobal(inBlob.pbData);
            if (outBlob.pbData != IntPtr.Zero) LocalFree(outBlob.pbData);
        }
    }
}

public sealed class ServiceStateData
{
    public int SchemaVersion { get; set; } = 2;
    public long Sequence { get; set; }
    public string? BoundUserSid { get; set; }
    public long LastUpdatedEpochMs { get; set; }
    public List<TrackedItemState> Items { get; set; } = [];
    public string IntegrityHmacSha256 { get; set; } = "";
}
