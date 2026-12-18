using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;
using WinIPC.Windows.Interop;

namespace WinIPC.Windows.Pipes;

#if NET8_0_OR_GREATER
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
#endif
internal static class NamedPipeConnector
{
    public static async Task<IIpcConnection> ConnectAsync(string endpoint, NamedPipeTransportOptions options, TimeSpan timeout, CancellationToken cancellationToken)
    {
        string path = NamedPipeTransport.PipePath(endpoint);
        uint flags = NativeMethods.FILE_FLAG_OVERLAPPED;
        if (!options.AllowHostImpersonation)
        {
            flags |= NativeMethods.SECURITY_SQOS_PRESENT | NativeMethods.SECURITY_IDENTIFICATION;
        }

        var stopwatch = Stopwatch.StartNew();
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            SafePipeHandle handle = NativeMethods.CreateFile(path, NativeMethods.ClientAccess, 0, IntPtr.Zero, NativeMethods.OPEN_EXISTING, flags, IntPtr.Zero);
            if (!handle.IsInvalid)
            {
                return Wrap(endpoint, handle);
            }

            int error = Marshal.GetLastWin32Error();
            handle.Dispose();

            switch (error)
            {
                case NativeMethods.ERROR_FILE_NOT_FOUND: // host not started yet
                case NativeMethods.ERROR_PIPE_BUSY:      // all instances busy; the host creates a new one after each accept
                    break;
                case NativeMethods.ERROR_ACCESS_DENIED:
                    throw new IpcTransportException(
                        $"Access to pipe '{endpoint}' was denied. The host's pipe permissions don't allow this process.",
                        new Win32Exception(error));
                default:
                    throw new IpcTransportException($"Opening pipe '{endpoint}' failed (Win32 error {error}).", new Win32Exception(error));
            }

            TimeSpan remaining = timeout - stopwatch.Elapsed;
            if (remaining <= TimeSpan.Zero)
            {
                throw new TimeoutException($"No host answered on pipe '{endpoint}' within {timeout}.");
            }

            int delay = (int)Math.Min(50, Math.Max(1, remaining.TotalMilliseconds));
            await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
        }
    }

    private static NamedPipeConnection Wrap(string endpoint, SafePipeHandle handle)
    {
        NamedPipeClientStream stream;
        try
        {
            stream = new NamedPipeClientStream(PipeDirection.InOut, isAsync: true, isConnected: true, handle);
        }
        catch (Exception ex) when (ex is IOException or ArgumentException)
        {
            handle.Dispose();
            throw new IpcTransportException($"Wrapping pipe '{endpoint}' failed.", ex);
        }

        int? processId = NativeMethods.GetNamedPipeServerProcessId(stream.SafePipeHandle, out uint pid) ? (int)pid : null;
        return new NamedPipeConnection(stream, stream.SafePipeHandle, isServer: false, new IpcPeerInfo(processId, "pipe:" + endpoint));
    }
}
