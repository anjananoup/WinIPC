namespace WinIPC;

/// <summary>Stable event IDs used in log entries, so that apps can filter or alert on them.</summary>
public static class IpcEventIds
{
    /// <summary>A host started listening.</summary>
    public const int HostStarted = 1000;
    /// <summary>A host stopped.</summary>
    public const int HostStopped = 1001;
    /// <summary>A peer connected and completed the handshake.</summary>
    public const int PeerConnected = 1002;
    /// <summary>A peer disconnected.</summary>
    public const int PeerDisconnected = 1003;
    /// <summary>A connection was refused because the host has too many connections.</summary>
    public const int ConnectionLimitReached = 1004;
    /// <summary>Accepting a connection failed.</summary>
    public const int AcceptFailed = 1005;
    /// <summary>A client connected to a host.</summary>
    public const int ClientConnected = 1006;

    /// <summary>The handshake failed or was rejected.</summary>
    public const int HandshakeFailed = 2000;
    /// <summary>The handshake did not finish in time.</summary>
    public const int HandshakeTimeout = 2001;
    /// <summary>The peer's OS identity was read.</summary>
    public const int PeerIdentityResolved = 2002;

    /// <summary>A frame broke the protocol rules; the connection was closed.</summary>
    public const int ProtocolViolation = 3000;
    /// <summary>A frame was larger than the allowed size; the connection was closed.</summary>
    public const int FrameTooLarge = 3001;
    /// <summary>The peer stopped responding to keep-alive pings.</summary>
    public const int KeepAliveTimeout = 3002;

    /// <summary>No handler is registered for a request action.</summary>
    public const int RequestHandlerNotFound = 4000;
    /// <summary>A request handler threw an exception.</summary>
    public const int RequestHandlerFailed = 4001;
    /// <summary>A request was refused because too many requests are running.</summary>
    public const int RequestRejectedBusy = 4002;
    /// <summary>A request timed out.</summary>
    public const int RequestTimedOut = 4003;

    /// <summary>No handler is registered for a command action.</summary>
    public const int CommandHandlerNotFound = 5000;
    /// <summary>A command handler threw an exception.</summary>
    public const int CommandHandlerFailed = 5001;

    /// <summary>The transport reported an error.</summary>
    public const int TransportError = 6000;

    /// <summary>The host rejected a client that no peer rule allows.</summary>
    public const int PeerRejected = 7000;
    /// <summary>The client refused a host that no trusted-host rule allows.</summary>
    public const int HostNotTrusted = 7001;
    /// <summary>A request or command was denied because the peer lacks the permission for the action.</summary>
    public const int PermissionDenied = 7002;
    /// <summary>A live session was closed because new rules no longer allow its peer.</summary>
    public const int AccessRevoked = 7003;
    /// <summary>A frame failed its HMAC check (tampered, replayed or forged).</summary>
    public const int FrameAuthenticationFailed = 7004;
    /// <summary>Frames kept arriving after the authenticated peer process exited: its connection handle may be in other hands.</summary>
    public const int PeerProcessExited = 7005;
    /// <summary>The two sides use different security settings.</summary>
    public const int SecurityMismatch = 7006;
    /// <summary>The peer failed the handshake proof (wrong key or secret).</summary>
    public const int HandshakeProofFailed = 7007;
    /// <summary>An event was dropped because a subscriber's queue was full.</summary>
    public const int EventDropped = 8000;
    /// <summary>A subscribe or publish was refused (unknown topic, missing permission, too large, rate limit).</summary>
    public const int EventDenied = 8001;
    /// <summary>An event handler threw an exception.</summary>
    public const int EventHandlerFailed = 8002;
    /// <summary>A subscriber was disconnected because it couldn't keep up.</summary>
    public const int SlowConsumerDisconnected = 8003;
    /// <summary>A stream connection joined a session.</summary>
    public const int StreamChannelOpened = 9000;
    /// <summary>A stream connection was refused (bad ticket or proof, wrong process).</summary>
    public const int StreamChannelRejected = 9001;
    /// <summary>A stream or file was received completely.</summary>
    public const int StreamReceived = 9002;
    /// <summary>A stream failed or was cancelled.</summary>
    public const int StreamFailed = 9003;
    /// <summary>A stream was refused before any data arrived.</summary>
    public const int StreamRejected = 9004;
    /// <summary>A stream handler (decide or completed callback) threw an exception.</summary>
    public const int StreamHandlerFailed = 9005;
    /// <summary>An action was routed to a registered app (<c>IpcActionRouter</c>).</summary>
    public const int ActionRouted = 10000;
    /// <summary>A registered app was skipped while routing an action: not running, not trusted, or without a handler.</summary>
    public const int ActionCandidateSkipped = 10001;
    /// <summary>No registered app could take an action.</summary>
    public const int ActionNotRouted = 10002;
    /// <summary>A host added or removed its action registrations.</summary>
    public const int ActionsAdvertised = 10003;
    /// <summary>An app that handles an action was started because none was running.</summary>
    public const int ActionAppActivated = 10004;
    /// <summary>Starting an app for an action failed or was refused.</summary>
    public const int ActionActivationFailed = 10005;
    /// <summary>A handle sent by the peer was received and is waiting to be taken.</summary>
    public const int HandleReceived = 11000;
    /// <summary>A handle offered by the peer was refused: kind not accepted, missing permission, wrong object type, failed push proof or too many pending.</summary>
    public const int HandleRefused = 11001;
    /// <summary>A received handle was closed because nobody took it in time, or the session ended.</summary>
    public const int HandleExpired = 11002;
    /// <summary>Sending a handle to the peer failed on this side.</summary>
    public const int HandleSendFailed = 11003;
    /// <summary>This bus member was elected broker and now hosts the bus endpoint.</summary>
    public const int BusBrokerElected = 12000;
    /// <summary>This bus member stopped being the broker.</summary>
    public const int BusBrokerStepDown = 12001;
    /// <summary>The elected broker couldn't host the bus endpoint (it retries), or a member couldn't reach the broker.</summary>
    public const int BusBrokerUnavailable = 12002;
}
