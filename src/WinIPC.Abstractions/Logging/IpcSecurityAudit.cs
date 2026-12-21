using System;

namespace WinIPC;

/// <summary>
/// Receives security-relevant events (connections, authentication, authorization, integrity failures, limits, activation,
/// handle passing, broker changes) apart from debug logging, for an audit trail or alerting.
/// Set it with <c>IpcOptions.AuditSink</c> on a host or client, or <c>IpcActionRouterOptions.AuditSink</c>.
/// </summary>
/// <remarks>
/// <para>Implementations must be thread-safe and fast: <see cref="Write"/> is called on the thread that made the decision,
/// sometimes inside the handshake. Queue the event if storing it is slow. An exception thrown by the sink is caught and
/// ignored, so a faulty sink never breaks IPC.</para>
/// <para><b>Privacy:</b> events carry the same text as the matching log entries: process IDs, app names, image paths, user
/// SIDs, action and topic names, never message payloads. Protect the audit store like other logs that identify users.</para>
/// <para>The sink only observes: it can't change a decision. Auditing is off by default; with a sink set, the library also
/// builds the text of debug-level entries, which costs a little on paths that log at that level.</para>
/// </remarks>
public interface IIpcSecurityAuditSink
{
    /// <summary>Receives one audit event.</summary>
    void Write(IpcSecurityAuditEvent auditEvent);
}

/// <summary>What kind of security decision an audit event records.</summary>
public enum IpcSecurityAuditCategory
{
    /// <summary>A session started or ended, or the peer's OS identity was read.</summary>
    Connection,

    /// <summary>A handshake failed, timed out or didn't agree on settings; a peer or host wasn't trusted.</summary>
    Authentication,

    /// <summary>A permission check refused an action, topic or stream, or access was revoked.</summary>
    Authorization,

    /// <summary>A frame failed its tag or broke the protocol, or the peer process exited mid-session.</summary>
    Integrity,

    /// <summary>A limit refused or closed a peer: connection count, busy requests, a slow event consumer.</summary>
    Limit,

    /// <summary>Action registration, a skipped routing candidate, or starting an app.</summary>
    Activation,

    /// <summary>A Windows handle was received, refused, expired or failed to send.</summary>
    Handle,

    /// <summary>This process became or stopped being the broker of an <c>IpcBus</c>.</summary>
    Broker,
}

/// <summary>Which component wrote an audit event.</summary>
public enum IpcSecurityAuditSource
{
    /// <summary>A host, or a session it accepted.</summary>
    Host,

    /// <summary>A client, or its session with the host.</summary>
    Client,

    /// <summary>An action router.</summary>
    Router,
}

/// <summary>One security-relevant event. See <see cref="IIpcSecurityAuditSink"/>.</summary>
public sealed class IpcSecurityAuditEvent
{
    /// <summary>Creates an event.</summary>
    public IpcSecurityAuditEvent(
        DateTimeOffset timestamp,
        int eventId,
        IpcSecurityAuditCategory category,
        IpcLogLevel level,
        IpcSecurityAuditSource source,
        string endpoint,
        string message,
        Exception? exception = null)
    {
        Timestamp = timestamp;
        EventId = eventId;
        Category = category;
        Level = level;
        Source = source;
        Endpoint = endpoint ?? string.Empty;
        Message = message ?? string.Empty;
        Exception = exception;
    }

    /// <summary>When the event happened (UTC).</summary>
    public DateTimeOffset Timestamp { get; }

    /// <summary>The event ID from <see cref="IpcEventIds"/>, the same as in the log entry.</summary>
    public int EventId { get; }

    /// <summary>The kind of decision.</summary>
    public IpcSecurityAuditCategory Category { get; }

    /// <summary>The severity the matching log entry has.</summary>
    public IpcLogLevel Level { get; }

    /// <summary>Which component wrote it.</summary>
    public IpcSecurityAuditSource Source { get; }

    /// <summary>The host's or client's endpoint name; empty for a router.</summary>
    public string Endpoint { get; }

    /// <summary>What happened, as in the log entry. Never contains message payloads.</summary>
    public string Message { get; }

    /// <summary>The related exception, if any.</summary>
    public Exception? Exception { get; }

    /// <inheritdoc/>
    public override string ToString() => $"{Timestamp:O} [{Category}] {Source} {Endpoint} {EventId}: {Message}";
}

/// <summary>Which <see cref="IpcEventIds"/> are security events, and their category.</summary>
public static class IpcSecurityAudit
{
    /// <summary>
    /// The audit category of <paramref name="eventId"/>, or null when the event isn't sent to an
    /// <see cref="IIpcSecurityAuditSink"/> (ordinary operation such as handler failures or file progress).
    /// </summary>
    public static IpcSecurityAuditCategory? CategoryOf(int eventId) => eventId switch
    {
        IpcEventIds.PeerConnected or IpcEventIds.PeerDisconnected or IpcEventIds.ClientConnected
            or IpcEventIds.PeerIdentityResolved => IpcSecurityAuditCategory.Connection,

        IpcEventIds.HandshakeFailed or IpcEventIds.HandshakeTimeout or IpcEventIds.PeerRejected or IpcEventIds.HostNotTrusted
            or IpcEventIds.SecurityMismatch or IpcEventIds.HandshakeProofFailed => IpcSecurityAuditCategory.Authentication,

        IpcEventIds.PermissionDenied or IpcEventIds.AccessRevoked or IpcEventIds.EventDenied
            or IpcEventIds.StreamChannelRejected => IpcSecurityAuditCategory.Authorization,

        IpcEventIds.FrameAuthenticationFailed or IpcEventIds.ProtocolViolation or IpcEventIds.FrameTooLarge
            or IpcEventIds.PeerProcessExited => IpcSecurityAuditCategory.Integrity,

        IpcEventIds.ConnectionLimitReached or IpcEventIds.RequestRejectedBusy
            or IpcEventIds.SlowConsumerDisconnected => IpcSecurityAuditCategory.Limit,

        IpcEventIds.ActionsAdvertised or IpcEventIds.ActionCandidateSkipped or IpcEventIds.ActionAppActivated
            or IpcEventIds.ActionActivationFailed => IpcSecurityAuditCategory.Activation,

        IpcEventIds.HandleReceived or IpcEventIds.HandleRefused or IpcEventIds.HandleExpired
            or IpcEventIds.HandleSendFailed => IpcSecurityAuditCategory.Handle,

        IpcEventIds.BusBrokerElected or IpcEventIds.BusBrokerStepDown => IpcSecurityAuditCategory.Broker,

        _ => null,
    };
}
