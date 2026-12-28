namespace FilzaLock.Service;

public static class Program
{
    public static int Main(string[] args)
    {
        bool consoleMode = false;
        bool selfTest = false;
        string pipeName = Protocol.DefaultPipeName;
        string stateDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "FilzaLock");
        string? bindUserSid = null;

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--console":
                case "--dev":
                    consoleMode = true;
                    break;
                case "--self-test":
                    selfTest = true;
                    break;
                case "--pipe-name" when i + 1 < args.Length:
                    pipeName = args[++i];
                    break;
                case "--state-dir" when i + 1 < args.Length:
                    stateDir = args[++i];
                    break;
                case "--bind-user-sid" when i + 1 < args.Length:
                    bindUserSid = args[++i];
                    break;
                case "--help":
                case "-h":
                    Console.WriteLine("FilzaLockService — Persistent Windows Protection State Service");
                    Console.WriteLine("Options: --console | --state-dir <dir> | --pipe-name <name> | --bind-user-sid <SID> | --self-test");
                    return 0;
            }
        }

        if (selfTest)
        {
            return RunSelfTest();
        }

        var store = new StateStore(stateDir, bindUserSid);
        if (!string.IsNullOrWhiteSpace(bindUserSid))
        {
            store.BindUserSidIfUnset(bindUserSid);
        }

        var pipeServer = new PipeServer(pipeName, store, runningAsService: !consoleMode, explicitAllowedSid: bindUserSid);

        if (consoleMode)
        {
            using var cts = new CancellationTokenSource();
            Console.CancelKeyPress += (_, e) =>
            {
                e.Cancel = true;
                cts.Cancel();
            };
            Console.WriteLine($"FilzaLockService running in console mode on \\\\.\\pipe\\{pipeName}");
            pipeServer.RunAsync(cts.Token).GetAwaiter().GetResult();
            return 0;
        }

        bool started = ScmHost.RunAsWindowsService(pipeServer);
        return started ? 0 : 1;
    }

    private static int RunSelfTest()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "filzalock-svc-selftest-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new StateStore(tempDir, null);
            var server = new PipeServer("FilzaLock.SelfTest." + Guid.NewGuid().ToString("N"), store, false);

            var ping = server.ProcessRequest(new IpcRequest { Command = Protocol.CmdPing });
            if (!ping.Ok) return 10;

            var badCmd = server.ProcessRequest(new IpcRequest { Command = "EXEC_SHELL" });
            if (badCmd.Ok) return 11;

            var sync = server.ProcessRequest(new IpcRequest
            {
                Command = Protocol.CmdSyncItemState,
                ItemId = "test-item-1",
                DisplayLabel = "Personal Archive",
                ProtectionMode = "STANDARD_LOCK",
                Status = "LOCKED"
            });
            if (!sync.Ok || sync.Status?.LockedItemCount != 1) return 12;

            var verify = server.ProcessRequest(new IpcRequest { Command = Protocol.CmdVerifyState });
            if (!verify.Ok) return 13;

            // Tamper DisplayLabel on disk (must fail DPAPI HMAC-SHA256 verification!)
            string stateFile = Path.Combine(tempDir, "service-state.json");
            string tampered = File.ReadAllText(stateFile).Replace("Personal Archive", "Forged Label");
            File.WriteAllText(stateFile, tampered);
            var afterTamper = server.ProcessRequest(new IpcRequest { Command = Protocol.CmdVerifyState });
            if (afterTamper.Ok) return 14;

            Console.WriteLine("FilzaLockService self-test PASSED (allowlist, DPAPI HMAC-SHA256, DisplayLabel tamper detection).");
            return 0;
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch { }
        }
    }
}
