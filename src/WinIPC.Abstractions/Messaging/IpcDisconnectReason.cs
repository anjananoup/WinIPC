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
