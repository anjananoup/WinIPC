using System;
using System.IO;
using Microsoft.Win32.SafeHandles;
using WinIPC.Protocol;
using WinIPC.Sessions;
using WinIPC.Windows.Handles;
using WinIPC.Windows.Interop;
using WinIPC.Windows.Security;

namespace WinIPC.Windows.Pipes;

#if NET8_0_OR_GREATER
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
#endif
internal sealed class NamedPipeConnection : IIpcConnection, IIpcPeerInspector, IIpcPeerLiveness, IIpcHandleChannel
{
    private readonly SafePipeHandle _pipe;
    private readonly bool _isServer;
    // Process creation time and this clock come from the same system time, and a peer's creation is recorded before it can
    // connect, so a genuine peer always started earlier. No slack: any slack would widen the PID-reuse window.
    private readonly DateTimeOffset _connectedAt = DateTimeOffset.UtcNow;
    private readonly object _lock = new();
    private SafeProcessHandle? _peerProcess;
    private volatile string? _verifiedImagePath;
    private DateTimeOffset? _exitedAt;
    private bool _disposed;

    public NamedPipeConnection(Stream stream, SafePipeHandle pipe, bool isServer, IpcPeerInfo peer)
    {
        Stream = new PipeConnectionStream(stream);
        _pipe = pipe;
        _isServer = isServer;
        Peer = peer;
        Handles = new HandleExchange(this);
    }

    /// <summary>Handle passing for this connection (sending and the table of received handles).</summary>
    internal HandleExchange Handles { get; }

    public void OnHandleFrame(IpcSession session, Frame frame) => Handles.OnFrame(session, frame);

    /// <summary>
    /// Opens the peer process for duplicating handles, or null when it can't be opened, has exited, or its identity
    /// wasn't verified. The process handle kept since the handshake keeps the PID from being reused, and the start time
    /// is compared as well.
    /// </summary>
    internal SafeProcessHandle? OpenPeerForDuplication()
    {
        lock (_lock)
        {
            if (_disposed || _peerProcess is null || Peer.ProcessId is not int pid || WindowsSecurity.GetExitTime(_peerProcess) is not null)
            {
                return null;
            }

            DateTimeOffset? start = WindowsSecurity.GetStartTime(_peerProcess);
            SafeProcessHandle process = HandleNativeMethods.OpenProcess(HandleNativeMethods.PROCESS_DUP_HANDLE | HandleNativeMethods.PROCESS_QUERY_LIMITED_INFORMATION, 0, (uint)pid);
            if (process.IsInvalid || start is null || WindowsSecurity.GetStartTime(process) != start)
            {
                process.Dispose();
                return null;
            }

            return process;
        }
    }

    public Stream Stream { get; }

    public IpcPeerInfo Peer { get; }

    /// <summary>
    /// Host side: reads the client's token by impersonating it briefly (allowed only after data was read from the pipe)
    /// and opens the client process. Client side: opens the host process, reads its token if allowed, and reads the
    /// pipe's owner. The process handle stays open for the life of the connection, which keeps the PID from being reused.
    /// </summary>
    public PeerIdentity ResolvePeerIdentity()
    {
        try
        {
            TokenFacts? token = _isServer ? WindowsSecurity.ReadPipeClientToken(_pipe) : null;
            string? pipeOwner = _isServer ? null : WindowsSecurity.GetOwnerSid(_pipe);

            SafeProcessHandle? process = Peer.ProcessId is int pid ? WindowsSecurity.OpenProcessForQuery(pid) : null;
            string? imagePath = null;
            DateTimeOffset? startTime = null;
            if (process is not null)
            {
                startTime = WindowsSecurity.GetStartTime(process);

                // The PID was read when the pipe connected. If the peer has since exited and the PID was reused,
                // the process we opened started after the connection, so it can't be the peer. Report no process facts.
                if (startTime is null || startTime.Value > _connectedAt)
                {
                    process.Dispose();
                    process = null;
                    startTime = null;
                }
            }

            if (process is not null)
            {
                imagePath = WindowsSecurity.GetImagePath(process);
                if (!_isServer)
                {
                    token = WindowsSecurity.ReadProcessToken(process);
                }

                KeepProcess(process);
            }

            _verifiedImagePath = imagePath;
            return new PeerIdentity(
                processId: Peer.ProcessId,
                processStartTime: startTime,
                imagePath: imagePath,
                userSid: token?.UserSid,
                logonSid: token?.LogonSid,
                sessionId: token?.SessionId,
                integrityLevel: token?.IntegrityLevel ?? IpcIntegrityLevel.Unknown,
                isElevated: token?.IsElevated,
                isAppContainer: token?.IsAppContainer,
                appContainerSid: token?.AppContainerSid,
                packageFamilyName: token?.PackageFamilyName,
                packageFullName: token?.PackageFullName,
                pipeOwnerSid: pipeOwner);
        }
        catch (Exception ex) when (ex is ObjectDisposedException or EntryPointNotFoundException or DllNotFoundException)
        {
            return new PeerIdentity(processId: Peer.ProcessId);
        }
    }

    /// <summary>Checked on every inbound frame: one non-blocking wait on the process handle kept since the handshake.</summary>
    public DateTimeOffset? GetPeerExitTime()
    {
        lock (_lock)
        {
            if (_exitedAt is not null || _peerProcess is null || _disposed)
            {
                return _exitedAt;
            }

            try
            {
                _exitedAt = WindowsSecurity.GetExitTime(_peerProcess);
            }
            catch (ObjectDisposedException)
            {
            }

            return _exitedAt;
        }
    }

    private static readonly Lazy<PeerIdentity> LocalIdentity = new(ReadLocalIdentity);

    public PeerIdentity GetLocalIdentity() => LocalIdentity.Value;

    /// <summary>Hashes the peer's executable. Only the path read from the peer's own (still open) process handle is used.</summary>
    public string? GetPeerImageSha256() => _verifiedImagePath is string path ? ImageInspector.Sha256(path) : null;

    public IpcSignerInfo? GetPeerSigner() => _verifiedImagePath is string path ? ImageInspector.Signer(path) : null;

    private static PeerIdentity ReadLocalIdentity()
    {
        try
        {
            TokenFacts token = WindowsSecurity.ReadCurrentProcessToken();
            using var self = System.Diagnostics.Process.GetCurrentProcess();
            return new PeerIdentity(
                processId: self.Id,
                userSid: token.UserSid,
                logonSid: token.LogonSid,
                sessionId: token.SessionId,
                integrityLevel: token.IntegrityLevel,
                isElevated: token.IsElevated,
                isAppContainer: token.IsAppContainer,
                appContainerSid: token.AppContainerSid,
                packageFamilyName: token.PackageFamilyName,
                packageFullName: token.PackageFullName);
        }
        catch (IpcTransportException)
        {
            return PeerIdentity.Unknown;
        }
    }

    public void Dispose()
    {
        SafeProcessHandle? process;
        lock (_lock)
        {
            _disposed = true;
            process = _peerProcess;
            _peerProcess = null;
        }

        process?.Dispose();
        Handles.Dispose();
        Stream.Dispose();
    }

    private void KeepProcess(SafeProcessHandle process)
    {
        SafeProcessHandle? previous;
        lock (_lock)
        {
            if (_disposed)
            {
                previous = process;
            }
            else
            {
                previous = _peerProcess;
                _peerProcess = process;
            }
        }

        previous?.Dispose();
    }
}
