using System;
using System.ComponentModel;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;
using WinIPC.Windows.Interop;
using WinIPC.Windows.Security;

namespace WinIPC.Windows.Pipes;

/// <summary>Keeps one pipe instance waiting for a client at all times, so the name never becomes free while the host runs.</summary>
#if NET8_0_OR_GREATER
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
#endif
internal sealed class NamedPipeListener : IIpcListener
{
    private readonly string _endpoint;
    private readonly string _path;
    private readonly NamedPipeTransportOptions _options;
    private readonly string? _sddl;
    private readonly object _lock = new();
    private NamedPipeServerStream? _waiting;
    private bool _disposed;

    private NamedPipeListener(string endpoint, NamedPipeTransportOptions options)
    {
        _endpoint = endpoint;
        _path = NamedPipeTransport.PipePath(endpoint);
        _options = options;
        _sddl = BuildSddl(options.Access);
    }

    private static string? BuildSddl(PipeAccess access)
    {
        if (access.AccessMode == PipeAccess.Mode.NamedPipeDefault)
        {
            return null;
        }

        TokenFacts self = access.AccessMode is PipeAccess.Mode.Sddl ? new TokenFacts() : WindowsSecurity.ReadCurrentProcessToken();
        string? sddl = access.BuildSddl(self.UserSid ?? string.Empty, self.LogonSid, WindowsSecurity.DerivePackageSid);
        if (sddl is not null && access.AccessMode != PipeAccess.Mode.Sddl && self.UserSid is null)
        {
            throw new IpcTransportException("Reading the host's user SID failed, so the pipe permissions can't be built.");
        }

        return sddl;
    }

    public static NamedPipeListener Start(string endpoint, NamedPipeTransportOptions options)
    {
        var listener = new NamedPipeListener(endpoint, options);
        listener._waiting = listener.CreateInstance(first: true);
        return listener;
    }

    public async Task<IIpcConnection> AcceptAsync(CancellationToken cancellationToken)
    {
        NamedPipeServerStream server;
        lock (_lock)
        {
            if (_disposed)
            {
                throw new ObjectDisposedException(nameof(NamedPipeListener));
            }

            // Recreate the waiting instance if an earlier attempt failed (for example, all instances were busy).
            _waiting ??= CreateInstance(first: false);
            server = _waiting;
        }

        try
        {
            await server.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception) when (IsDisposed)
        {
            throw new ObjectDisposedException(nameof(NamedPipeListener));
        }

        lock (_lock)
        {
            _waiting = null;
            if (_disposed)
            {
                server.Dispose();
                throw new ObjectDisposedException(nameof(NamedPipeListener));
            }

            try
            {
                _waiting = CreateInstance(first: false);
            }
            catch (IpcTransportException)
            {
                // Retried on the next AcceptAsync. The connected client is still served.
            }
        }

        int? processId = NativeMethods.GetNamedPipeClientProcessId(server.SafePipeHandle, out uint pid) ? (int)pid : null;
        return new NamedPipeConnection(server, server.SafePipeHandle, isServer: true, new IpcPeerInfo(processId, "pipe:" + _endpoint));
    }

    public void Dispose()
    {
        NamedPipeServerStream? waiting;
        lock (_lock)
        {
            _disposed = true;
            waiting = _waiting;
            _waiting = null;
        }

        waiting?.Dispose();
    }

    private bool IsDisposed
    {
        get
        {
            lock (_lock)
            {
                return _disposed;
            }
        }
    }

    private unsafe SafePipeHandle CreatePipe(uint openMode, uint pipeMode)
    {
        // NamedPipeDefault: null security attributes, so Windows applies its default descriptor.
        if (_sddl is null)
        {
            return NativeMethods.CreateNamedPipe(_path, openMode, pipeMode, (uint)_options.MaxInstances, (uint)_options.BufferSize, (uint)_options.BufferSize, 0, IntPtr.Zero);
        }

        IntPtr descriptor = WindowsSecurity.SddlToSecurityDescriptor(_sddl);
        try
        {
            var attributes = new SecurityNativeMethods.SECURITY_ATTRIBUTES
            {
                nLength = (uint)sizeof(SecurityNativeMethods.SECURITY_ATTRIBUTES),
                lpSecurityDescriptor = descriptor,
                bInheritHandle = 0,
            };

            return NativeMethods.CreateNamedPipe(_path, openMode, pipeMode, (uint)_options.MaxInstances, (uint)_options.BufferSize, (uint)_options.BufferSize, 0, (IntPtr)(&attributes));
        }
        finally
        {
            _ = SecurityNativeMethods.LocalFree(descriptor);
        }
    }

    private NamedPipeServerStream CreateInstance(bool first)
    {
        uint openMode = NativeMethods.PIPE_ACCESS_DUPLEX | NativeMethods.FILE_FLAG_OVERLAPPED;
        if (first && !_options.AllowSharedPipeName)
        {
            openMode |= NativeMethods.FILE_FLAG_FIRST_PIPE_INSTANCE;
        }

        uint pipeMode = NativeMethods.PIPE_TYPE_BYTE | NativeMethods.PIPE_READMODE_BYTE | NativeMethods.PIPE_WAIT;
        if (!_options.AllowRemoteClients)
        {
            pipeMode |= NativeMethods.PIPE_REJECT_REMOTE_CLIENTS;
        }

        SafePipeHandle handle = CreatePipe(openMode, pipeMode);

        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            handle.Dispose();
            if (first && error == NativeMethods.ERROR_ACCESS_DENIED)
            {
                throw new IpcEndpointInUseException(
                    $"The pipe '{_endpoint}' already exists. Another process is listening on it, or may have taken the name on purpose.",
                    new Win32Exception(error));
            }

            throw new IpcTransportException($"Creating pipe '{_endpoint}' failed (Win32 error {error}).", new Win32Exception(error));
        }

        try
        {
            return new NamedPipeServerStream(PipeDirection.InOut, isAsync: true, isConnected: false, handle);
        }
        catch (Exception ex) when (ex is IOException or ArgumentException)
        {
            handle.Dispose();
            throw new IpcTransportException($"Wrapping pipe '{_endpoint}' failed.", ex);
        }
    }
}
