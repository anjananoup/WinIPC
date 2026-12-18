using System;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace WinIPC.Tests;

/// <summary>
/// Tries to open a pipe from a thread that impersonates a Low-integrity copy of this process's token,
/// which is how a sandboxed or low-rights process of the same user looks to the kernel.
/// </summary>
internal static class LowIntegrityProbe
{
    private const uint TOKEN_DUPLICATE = 0x0002;
    private const uint TOKEN_QUERY = 0x0008;
    private const uint TOKEN_ADJUST_DEFAULT = 0x0080;
    private const uint TOKEN_IMPERSONATE = 0x0004;
    private const int SecurityImpersonation = 2;
    private const int TokenImpersonation = 2;
    private const int TokenIntegrityLevel = 25;
    private const uint SE_GROUP_INTEGRITY = 0x20;

    /// <summary>Returns 0 when the pipe opened, otherwise the Win32 error.</summary>
    public static int TryOpen(string pipeName)
    {
        int result = -1;
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                result = TryOpenOnThisThread(pipeName);
            }
#pragma warning disable CA1031
            catch (Exception ex)
#pragma warning restore CA1031
            {
                failure = ex;
            }
        });
        thread.Start();
        thread.Join();
        if (failure is not null)
        {
            throw new InvalidOperationException("The low-integrity probe failed.", failure);
        }

        return result;
    }

    private static int TryOpenOnThisThread(string pipeName)
    {
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, out IntPtr processToken) == 0)
        {
            throw new InvalidOperationException("OpenProcessToken failed: " + Marshal.GetLastWin32Error());
        }

        IntPtr lowToken = IntPtr.Zero;
        IntPtr lowSid = IntPtr.Zero;
        try
        {
            if (DuplicateTokenEx(processToken, TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_IMPERSONATE, IntPtr.Zero, SecurityImpersonation, TokenImpersonation, out lowToken) == 0)
            {
                throw new InvalidOperationException("DuplicateTokenEx failed: " + Marshal.GetLastWin32Error());
            }

            if (ConvertStringSidToSid("S-1-16-4096", out lowSid) == 0)
            {
                throw new InvalidOperationException("ConvertStringSidToSid failed: " + Marshal.GetLastWin32Error());
            }

            var label = new TOKEN_MANDATORY_LABEL { Sid = lowSid, Attributes = SE_GROUP_INTEGRITY };
            if (SetTokenInformation(lowToken, TokenIntegrityLevel, ref label, (uint)(Marshal.SizeOf<TOKEN_MANDATORY_LABEL>() + GetLengthSid(lowSid))) == 0)
            {
                throw new InvalidOperationException("SetTokenInformation failed: " + Marshal.GetLastWin32Error());
            }

            if (SetThreadToken(IntPtr.Zero, lowToken) == 0)
            {
                throw new InvalidOperationException("SetThreadToken failed: " + Marshal.GetLastWin32Error());
            }

            try
            {
                using SafeFileHandle pipe = CreateFile(@"\\.\pipe\" + pipeName, 0x0012019B, 0, IntPtr.Zero, 3, 0, IntPtr.Zero);
                return pipe.IsInvalid ? Marshal.GetLastWin32Error() : 0;
            }
            finally
            {
                if (RevertToSelf() == 0)
                {
                    Environment.FailFast("RevertToSelf failed in a test.");
                }
            }
        }
        finally
        {
            if (lowSid != IntPtr.Zero)
            {
                _ = LocalFree(lowSid);
            }

            if (lowToken != IntPtr.Zero)
            {
                _ = CloseHandle(lowToken);
            }

            _ = CloseHandle(processToken);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_MANDATORY_LABEL
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern int OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern int DuplicateTokenEx(IntPtr token, uint access, IntPtr attributes, int level, int type, out IntPtr newToken);

    [DllImport("advapi32.dll", EntryPoint = "ConvertStringSidToSidW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int ConvertStringSidToSid(string sid, out IntPtr psid);

    [DllImport("advapi32.dll")]
    private static extern int GetLengthSid(IntPtr sid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern int SetTokenInformation(IntPtr token, int infoClass, ref TOKEN_MANDATORY_LABEL info, uint length);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern int SetThreadToken(IntPtr thread, IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern int RevertToSelf();
}
