using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using WinIPC.Windows;
using Xunit;

#pragma warning disable CA1416 // Windows-only code runs only in [WindowsFact] tests.

namespace WinIPC.Tests;

public class ProcessHardeningTests
{
    private const uint PROCESS_TERMINATE = 0x0001;
    private const uint PROCESS_CREATE_THREAD = 0x0002;
    private const uint PROCESS_VM_OPERATION = 0x0008;
    private const uint PROCESS_VM_WRITE = 0x0020;
    private const uint PROCESS_DUP_HANDLE = 0x0040;
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint SYNCHRONIZE = 0x00100000;

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, int inherit, uint processId);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern int CloseHandle(IntPtr handle);

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenPrivilege
    {
        public uint Count;
        public uint LuidLow;
        public int LuidHigh;
        public uint Attributes;
    }

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern int OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern int DuplicateTokenEx(IntPtr token, uint access, IntPtr attributes, int level, int type, out IntPtr newToken);

    [DllImport("advapi32.dll", EntryPoint = "LookupPrivilegeValueW", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int LookupPrivilegeValue(string? system, string name, out long luid);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern int AdjustTokenPrivileges(IntPtr token, int disableAll, ref TokenPrivilege state, uint length, IntPtr previous, IntPtr returnLength);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern int SetThreadToken(IntPtr thread, IntPtr token);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern int RevertToSelf();

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern IntPtr GetCurrentProcess();

    /// <summary>
    /// Runs <paramref name="check"/> on this thread while impersonating this process's own token with SeDebugPrivilege
    /// disabled. Elevated CI runners hold that privilege enabled, and it bypasses every process DACL: the documented limit.
    /// </summary>
    private static void WithoutDebugPrivilege(Action check)
    {
        const uint TOKEN_DUPLICATE = 0x0002, TOKEN_QUERY = 0x0008, TOKEN_ADJUST_PRIVILEGES = 0x0020, TOKEN_IMPERSONATE = 0x0004;
        Assert.NotEqual(0, OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, out IntPtr processToken));
        IntPtr token = IntPtr.Zero;
        try
        {
            // SecurityImpersonation = 2, TokenImpersonation = 2.
            Assert.NotEqual(0, DuplicateTokenEx(processToken, TOKEN_IMPERSONATE | TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, IntPtr.Zero, 2, 2, out token));
            Assert.NotEqual(0, LookupPrivilegeValue(null, "SeDebugPrivilege", out long luid));
            var state = new TokenPrivilege { Count = 1, LuidLow = (uint)luid, LuidHigh = (int)(luid >> 32), Attributes = 0 };
            Assert.NotEqual(0, AdjustTokenPrivileges(token, 0, ref state, 0, IntPtr.Zero, IntPtr.Zero));   // succeeds even if not held
            Assert.NotEqual(0, SetThreadToken(IntPtr.Zero, token));
            try
            {
                check();
            }
            finally
            {
                _ = RevertToSelf();
            }
        }
        finally
        {
            if (token != IntPtr.Zero)
            {
                _ = CloseHandle(token);
            }

            _ = CloseHandle(processToken);
        }
    }

    private static bool CanOpen(int pid, uint access)
    {
        IntPtr handle = OpenProcess(access, 0, (uint)pid);
        if (handle == IntPtr.Zero)
        {
            return false;
        }

        _ = CloseHandle(handle);
        return true;
    }

    [Fact]
    public void The_default_dacl_grants_other_processes_only_query_wait_and_terminate()
    {
        string sddl = IpcProcessHardening.DefaultProcessSddl("S-1-5-21-1-2-3-1001");

        // 0x121001 = READ_CONTROL | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE.
        Assert.Equal(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | 0x20000, 0x121001u);
        Assert.Contains("(A;;0x121001;;;S-1-5-21-1-2-3-1001)", sddl, StringComparison.Ordinal);
        Assert.Contains("(A;;0x20000;;;OW)", sddl, StringComparison.Ordinal);   // OWNER RIGHTS: the owner can't rewrite the DACL
        Assert.StartsWith("D:P", sddl, StringComparison.Ordinal);               // protected: nothing inherited
        Assert.Equal(0u, 0x121001u & (PROCESS_DUP_HANDLE | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD));
    }

    [Fact]
    public void Defaults_are_the_steps_that_rarely_break_apps()
    {
        var options = new IpcHardeningOptions();
        Assert.True(options.RestrictProcessAccess && options.SafeDllSearchOrder && options.BlockRemoteAndLowLabelImages && options.PreferSystem32Images);
        Assert.False(options.DisableExtensionPoints || options.StrictHandleChecks || options.MicrosoftSignedImagesOnly);
        Assert.Null(options.ProcessAccessSddl);
    }

    [Fact]
    public void Off_windows_nothing_is_applied()
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            return;
        }

        IpcHardeningResult result = IpcProcessHardening.Apply();
        Assert.False(result.AllApplied);
        Assert.Single(result.Steps);
    }

    [WindowsFact]
    public void A_restricted_process_refuses_handle_duplication_memory_writes_and_threads()
    {
        using var child = Process.Start(new ProcessStartInfo("cmd.exe", "/c ping -n 60 127.0.0.1 >nul")
        {
            CreateNoWindow = true,
            UseShellExecute = false,
        })!;
        try
        {
            Assert.True(CanOpen(child.Id, PROCESS_DUP_HANDLE));

            Assert.Null(IpcProcessHardening.RestrictAccess(child.SafeHandle, null));

            WithoutDebugPrivilege(() =>
            {
                Assert.False(CanOpen(child.Id, PROCESS_DUP_HANDLE));
                Assert.False(CanOpen(child.Id, PROCESS_VM_WRITE | PROCESS_VM_OPERATION));
                Assert.False(CanOpen(child.Id, PROCESS_CREATE_THREAD));

                // What WinIPC peers and the user still need: identity queries, waiting for exit, and ending it.
                Assert.True(CanOpen(child.Id, PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE));
                Assert.True(CanOpen(child.Id, PROCESS_TERMINATE));
            });
        }
        finally
        {
            child.Kill();
        }
    }

    [WindowsFact]
    public void A_failing_step_is_reported_and_the_others_still_run()
    {
        // Only steps that can't affect the test process: a bad SDDL fails before anything is applied.
        IpcHardeningResult result = IpcProcessHardening.Apply(new IpcHardeningOptions
        {
            RestrictProcessAccess = true,
            ProcessAccessSddl = "not sddl",
            SafeDllSearchOrder = false,
            BlockRemoteAndLowLabelImages = false,
            PreferSystem32Images = false,
        });

        IpcHardeningStep step = Assert.Single(result.Steps);
        Assert.Equal(nameof(IpcHardeningOptions.RestrictProcessAccess), step.Name);
        Assert.False(step.Applied);
        Assert.NotNull(step.Error);
        Assert.False(result.AllApplied);
        Assert.Contains("failed", result.ToString(), StringComparison.Ordinal);
    }
}
