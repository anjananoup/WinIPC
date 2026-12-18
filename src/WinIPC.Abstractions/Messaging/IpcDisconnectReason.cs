using System;

namespace WinIPC;

/// <summary>Why a session ended.</summary>
public enum IpcDisconnectReason
{
    /// <summary>This side closed the session.</summary>
    LocalClose,
    /// <summary>The peer said goodbye or closed the connection.</summary>
    RemoteClose,
    /// <summary>The peer broke the protocol rules.</summary>
    ProtocolViolation,
    /// <summary>The peer stopped answering keep-alive pings.</summary>
    KeepAliveTimeout,
    /// <summary>The transport failed.</summary>
    TransportError,
    /// <summary>The peer rules were updated and no longer allow the peer.</summary>
    AccessRevoked,
    /// <summary>The peer's process exited but frames kept arriving on its connection, so the connection was closed.</summary>
    PeerProcessExited,
    /// <summary>The peer didn't read events fast enough on a topic whose policy is to disconnect slow consumers.</summary>
    SlowConsumer,
}

/// <summary>Data for the event raised when a session ends.</summary>
public sealed class IpcDisconnectedEventArgs : EventArgs
{
    /// <summary>Creates the event data.</summary>
    public IpcDisconnectedEventArgs(IIpcSession session, IpcDisconnectReason reason, Exception? exception)
    {
        Session = session;
        Reason = reason;
        Exception = exception;
    }

    /// <summary>The session that ended.</summary>
    public IIpcSession Session { get; }

    /// <summary>Why it ended.</summary>
    public IpcDisconnectReason Reason { get; }

    /// <summary>The error that caused it, if any.</summary>
    public Exception? Exception { get; }
}

/// <summary>Data for events about a single session.</summary>
public sealed class IpcSessionEventArgs : EventArgs
{
    /// <summary>Creates the event data.</summary>
    public IpcSessionEventArgs(IIpcSession session)
    {
        Session = session;
    }

    /// <summary>The session.</summary>
    public IIpcSession Session { get; }
}

/// <summary>Data for the event raised when the host refuses a client that no peer rule allows.</summary>
public sealed class IpcPeerRejectedEventArgs : EventArgs
{
    /// <summary>Creates the event data.</summary>
    public IpcPeerRejectedEventArgs(IpcPeerInfo peer, string claimedAppName, string reason)
    {
        Peer = peer;
        ClaimedAppName = claimedAppName;
        Reason = reason;
    }

    /// <summary>The refused peer, with its OS identity.</summary>
    public IpcPeerInfo Peer { get; }

    /// <summary>The app name the peer sent (untrusted).</summary>
    public string ClaimedAppName { get; }

    /// <summary>Why no rule matched.</summary>
    public string Reason { get; }
}
