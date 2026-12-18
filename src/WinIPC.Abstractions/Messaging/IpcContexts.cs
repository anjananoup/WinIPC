namespace WinIPC;

/// <summary>Information passed to a request handler.</summary>
public sealed class IpcRequestContext
{
    /// <summary>Creates a context.</summary>
    public IpcRequestContext(IIpcSession session, string action, long correlationId)
    {
        Session = session;
        Action = action;
        CorrelationId = correlationId;
    }

    /// <summary>The session the request came from. Use it to call back into the sender.</summary>
    public IIpcSession Session { get; }

    /// <summary>The action name.</summary>
    public string Action { get; }

    /// <summary>The request's correlation ID, for logs.</summary>
    public long CorrelationId { get; }

    /// <summary>The process that sent the request.</summary>
    public IpcPeerInfo Sender => Session.Peer;
}

/// <summary>Information passed to a command handler.</summary>
public sealed class IpcCommandContext
{
    /// <summary>Creates a context.</summary>
    public IpcCommandContext(IIpcSession session, string action)
    {
        Session = session;
        Action = action;
    }

    /// <summary>The session the command came from.</summary>
    public IIpcSession Session { get; }

    /// <summary>The action name.</summary>
    public string Action { get; }

    /// <summary>The process that sent the command.</summary>
    public IpcPeerInfo Sender => Session.Peer;
}
