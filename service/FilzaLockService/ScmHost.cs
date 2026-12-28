using System.Runtime.InteropServices;

namespace FilzaLock.Service;

/// <summary>
/// Minimal, dependency-free Win32 Service Control Manager (SCM) host.
/// Handles SERVICE_CONTROL_STOP and SERVICE_CONTROL_SHUTDOWN cleanly WITHOUT unlocking protected files.
/// </summary>
public static class ScmHost
{
    public const string ServiceName = "FilzaLockService";

    private const int SERVICE_WIN32_OWN_PROCESS = 0x00000010;
    private const int SERVICE_STOPPED = 0x00000001;
    private const int SERVICE_START_PENDING = 0x00000002;
    private const int SERVICE_STOP_PENDING = 0x00000003;
    private const int SERVICE_RUNNING = 0x00000004;
    private const int SERVICE_ACCEPT_STOP = 0x00000001;
    private const int SERVICE_ACCEPT_SHUTDOWN = 0x00000004;
    private const int SERVICE_CONTROL_STOP = 0x00000001;
    private const int SERVICE_CONTROL_SHUTDOWN = 0x00000005;

    private static IntPtr _statusHandle = IntPtr.Zero;
    private static CancellationTokenSource? _cts;
    private static PipeServer? _pipeServer;
    private static ServiceMainProc? _serviceMainDelegate;
    private static HandlerExProc? _handlerDelegate;

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate void ServiceMainProc(int argc, IntPtr argv);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int HandlerExProc(int control, int eventType, IntPtr eventData, IntPtr context);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SERVICE_TABLE_ENTRY
    {
        public string? lpServiceName;
        public ServiceMainProc? lpServiceProc;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS
    {
        public int dwServiceType;
        public int dwCurrentState;
        public int dwControlsAccepted;
        public int dwWin32ExitCode;
        public int dwServiceSpecificExitCode;
        public int dwCheckPoint;
        public int dwWaitHint;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool StartServiceCtrlDispatcherW([In] SERVICE_TABLE_ENTRY[] lpServiceStartTable);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr RegisterServiceCtrlHandlerExW(string lpServiceName, HandlerExProc lpHandlerProc, IntPtr lpContext);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetServiceStatus(IntPtr hServiceStatus, ref SERVICE_STATUS lpServiceStatus);

    public static bool RunAsWindowsService(PipeServer pipeServer)
    {
        _pipeServer = pipeServer;
        _cts = new CancellationTokenSource();
        _serviceMainDelegate = ServiceMain;
        _handlerDelegate = ControlHandler;

        var table = new[]
        {
            new SERVICE_TABLE_ENTRY { lpServiceName = ServiceName, lpServiceProc = _serviceMainDelegate },
            new SERVICE_TABLE_ENTRY { lpServiceName = null, lpServiceProc = null }
        };
        return StartServiceCtrlDispatcherW(table);
    }

    private static void ServiceMain(int argc, IntPtr argv)
    {
        _statusHandle = RegisterServiceCtrlHandlerExW(ServiceName, _handlerDelegate!, IntPtr.Zero);
        if (_statusHandle == IntPtr.Zero) return;

        ReportStatus(SERVICE_START_PENDING, 0, 10000);
        try
        {
            ReportStatus(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN, 0);
            _pipeServer!.RunAsync(_cts!.Token).GetAwaiter().GetResult();
            ReportStatus(SERVICE_STOPPED, 0, 0);
        }
        catch
        {
            ReportStatus(SERVICE_STOPPED, 0, 0, exitCode: 1);
        }
    }

    private static int ControlHandler(int control, int eventType, IntPtr eventData, IntPtr context)
    {
        if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN)
        {
            ReportStatus(SERVICE_STOP_PENDING, 0, 5000);
            _cts?.Cancel();
            return 0;
        }
        return 0;
    }

    private static void ReportStatus(int state, int accepted, int waitHint, int exitCode = 0)
    {
        var status = new SERVICE_STATUS
        {
            dwServiceType = SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState = state,
            dwControlsAccepted = accepted,
            dwWin32ExitCode = exitCode,
            dwWaitHint = waitHint
        };
        SetServiceStatus(_statusHandle, ref status);
    }
}
