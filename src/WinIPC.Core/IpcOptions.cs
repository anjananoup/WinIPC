using System;
using System.Collections.Generic;
using System.Threading;

namespace WinIPC;

/// <summary>Settings shared by hosts and clients.</summary>
/// <remarks>
/// The size, count and time limits here protect this process from a peer that was admitted but misbehaves. They can be
/// raised or lowered, never removed. Raising one lets a single peer use more of this process's memory or threads;
/// lowering one too far refuses legitimate traffic with <see cref="IpcStatus.Busy"/>. docs/SECURITY.md, "Choosing
/// security settings", lists them with their defaults.
/// </remarks>
public class IpcOptions
{
    /// <summary>An informational name sent to the peer during the handshake, for logs. Never used for security decisions.</summary>
    public string AppName { get; set; } = string.Empty;

    /// <summary>Receives library logs. Defaults to <see cref="NullIpcLogger"/>.</summary>
    public IIpcLogger Logger { get; set; } = NullIpcLogger.Instance;

    /// <summary>
    /// Receives security events (connections, refused peers, failed handshakes, denied permissions, integrity failures,
    /// limits, activation, handle passing, broker changes) apart from debug logging. Default null: no auditing.
    /// <see cref="IpcSecurityAudit.CategoryOf"/> lists which event IDs are sent.
    /// </summary>
    /// <remarks>
    /// <para>Behaviour: every security event also still goes to <see cref="Logger"/> as before, at its usual level. The sink
    /// sees it whatever the logger's level, and can't change any decision.</para>
    /// <para>Risks: none to IPC (sink exceptions are caught), but the events identify processes and users, so the audit store
    /// needs the same protection as logs. A slow sink slows the thread that made the decision, sometimes the handshake.
    /// With a sink set, debug-level log text is also built.</para>
    /// <para><b>Recommended</b> for hosts that admit more than one app, services, and anything whose refusals you want to
    /// alert on. Set it before building the host or client.</para>
    /// </remarks>
    public IIpcSecurityAuditSink? AuditSink { get; set; }

    private AuditingLogger? _auditingLogger;
    private IpcSecurityAuditSource _auditSource;
    private string _auditEndpoint = string.Empty;

    /// <summary>Names the host or client these options belong to, for <see cref="IpcSecurityAuditEvent"/>.</summary>
    internal void BindAudit(IpcSecurityAuditSource source, string endpoint)
    {
        _auditSource = source;
        _auditEndpoint = endpoint;
        _auditingLogger = null;
    }

    /// <summary>The logger the library writes to: <see cref="Logger"/>, wrapped to also feed <see cref="AuditSink"/> when one is set.</summary>
    internal IIpcLogger ActiveLogger
    {
        get
        {
            IIpcSecurityAuditSink? sink = AuditSink;
            IIpcLogger logger = Logger;
            if (sink is null)
            {
                return logger;
            }

            AuditingLogger? cached = _auditingLogger;
            if (cached is not null && ReferenceEquals(cached.Inner, logger) && ReferenceEquals(cached.Sink, sink))
            {
                return cached;
            }

            var created = (AuditingLogger)AuditingLogger.Wrap(logger, sink, _auditSource, _auditEndpoint);
            _auditingLogger = created;
            return created;
        }
    }

    /// <summary>
    /// The largest Request, Response or Command payload this side accepts, in bytes. Default 4 MB.
    /// Each side announces its limit during the handshake and never sends more than the peer's limit. 1 KB to 64 MB.
    /// </summary>
    /// <remarks>
    /// Raising it lets one message use more memory; <see cref="MaxBufferedInboundBytes"/> still caps the total per
    /// session. For large data, use a stream instead of raising this.
    /// </remarks>
    public int MaxMessageSize { get; set; } = 4 * 1024 * 1024;

    /// <summary>How long a request waits for its response when no per-call or per-action timeout is set. Default 30 seconds.</summary>
    public TimeSpan DefaultRequestTimeout { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Default timeouts per action for outgoing requests. A per-call timeout takes priority.</summary>
    public IDictionary<string, TimeSpan> ActionTimeouts { get; } = new Dictionary<string, TimeSpan>(StringComparer.Ordinal);

    /// <summary>
    /// How long the handshake may take. Default 5 seconds. A longer timeout lets silent connections hold a handshake slot
    /// (<c>IpcHostOptions.MaxPendingHandshakes</c>) for longer.
    /// </summary>
    public TimeSpan HandshakeTimeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>
    /// How often to ping an idle peer. Default 10 seconds. <see cref="TimeSpan.Zero"/> turns keep-alive off.
    /// </summary>
    public TimeSpan KeepAliveInterval { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>The session closes when nothing arrives for this many keep-alive intervals. Default 3.</summary>
    public int KeepAliveMissedLimit { get; set; } = 3;

    /// <summary>
    /// The most incoming requests handled at the same time per session. Extra requests get <see cref="IpcStatus.Busy"/>.
    /// Default 64. Each running request can hold a thread-pool thread if its handler blocks, so raise it with care.
    /// </summary>
    public int MaxConcurrentRequests { get; set; } = 64;

    /// <summary>The most received commands waiting to be handled per session. Extra commands are dropped (and acknowledged as <see cref="IpcStatus.Busy"/>). Default 1024.</summary>
    public int MaxQueuedCommands { get; set; } = 1024;

    /// <summary>
    /// The most bytes of received Request and Command payloads one session may hold at once: requests whose handlers are
    /// running and commands waiting or running. A request or command that would go over gets <see cref="IpcStatus.Busy"/>,
    /// so one peer can't make this process buffer gigabytes (1024 queued commands of 4 MB each would be 4 GB). Default 64 MB.
    /// Never less than <see cref="MaxMessageSize"/>, so one message of the largest size is always accepted.
    /// </summary>
    /// <remarks>
    /// This is per session; a host's worst case is this value times <c>IpcHostOptions.MaxConnections</c>. Lower one or
    /// the other on memory-constrained hosts that admit many clients.
    /// </remarks>
    public long MaxBufferedInboundBytes { get; set; } = 64L * 1024 * 1024;

    /// <summary>The most outgoing frames waiting to be written per session before senders wait. Default 1024.</summary>
    public int MaxQueuedOutgoingFrames { get; set; } = 1024;

    /// <summary>
    /// The chunk size this side offers for streams, in bytes. Default 2 MB; 64 KB to 4 MB. When a stream connection
    /// joins, the smaller of the two sides' values is used.
    /// </summary>
    public int StreamChunkSize { get; set; } = 2 * 1024 * 1024;

    /// <summary>How many chunks of one incoming stream may be in flight (sent but not yet written). Default 4, at most 64.</summary>
    public int MaxChunksInFlight { get; set; } = 4;

    /// <summary>The most streams one peer may send to this side at the same time. Extra streams get <see cref="IpcStatus.Busy"/>. Default 4.</summary>
    public int MaxConcurrentIncomingStreams { get; set; } = 4;

    /// <summary>
    /// The most received events waiting for local event handlers. Extra events are dropped and logged. Default 1024.
    /// </summary>
    public int MaxQueuedReceivedEvents { get; set; } = 1024;

    /// <summary>
    /// The most bytes of received events waiting for, or being run by, local event handlers. Extra events are dropped and
    /// logged, like events over <see cref="MaxQueuedReceivedEvents"/>. Default 16 MB. When nothing is queued, one event
    /// is accepted whatever its size (up to <see cref="MaxMessageSize"/>), so a large event can't block a topic for good.
    /// </summary>
    /// <remarks>
    /// Without a byte limit, a host (or a client publishing through it) that sends large events while handlers are slow
    /// could make this process hold <see cref="MaxQueuedReceivedEvents"/> times <see cref="MaxMessageSize"/> bytes
    /// (4 GB with the defaults). Raise it if your handlers are slow and your events large and you'd rather use memory
    /// than drop events.
    /// </remarks>
    public long MaxQueuedReceivedEventBytes { get; set; } = 16L * 1024 * 1024;

    /// <summary>
    /// When true, the message of an unexpected handler exception is sent to the caller.
    /// Default false, so internal details don't leak to other processes.
    /// </summary>
    /// <remarks>
    /// <b>Risks:</b> exception messages can contain paths, user names, SQL or other internals. Turn it on only for
    /// development, or when every admitted peer is as trusted as this process. The stack trace is never sent, and the
    /// message of an <see cref="IpcHandlerException"/> your handler throws on purpose is always sent.
    /// </remarks>
    public bool IncludeExceptionDetails { get; set; }

    /// <summary>
    /// When set, request and command handlers run on this context, for example the UI thread of a WPF or WinForms app.
    /// When null (default), handlers run on the thread pool.
    /// </summary>
    public SynchronizationContext? HandlerSynchronizationContext { get; set; }

    /// <summary>
    /// The most handles received from the peer that may wait, not yet taken, per session. An offer beyond this is refused
    /// with <see cref="IpcStatus.Busy"/>. Default 16; 1 to 1024. Only used when <see cref="IpcSecurityOptions.AcceptedHandles"/>
    /// accepts handles.
    /// </summary>
    public int MaxPendingHandles { get; set; } = 16;

    /// <summary>
    /// How long a received handle waits to be taken before WinIPC closes it. Default 30 seconds. Handles still waiting
    /// when the session ends are closed then.
    /// </summary>
    public TimeSpan PendingHandleTimeout { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Peer rules and per-action permissions. See <see cref="IpcSecurityOptions"/>.</summary>
    public IpcSecurityOptions Security { get; } = new IpcSecurityOptions();

    internal virtual void Validate()
    {
        Security.Validate();
        if (Logger is null)
        {
            throw new ArgumentException("Logger must not be null.");
        }

        if (MaxMessageSize < 1024 || MaxMessageSize > 64 * 1024 * 1024)
        {
            throw new ArgumentException("MaxMessageSize must be between 1 KB and 64 MB.");
        }

        RequirePositive(DefaultRequestTimeout, nameof(DefaultRequestTimeout));
        RequirePositive(HandshakeTimeout, nameof(HandshakeTimeout));
        foreach (KeyValuePair<string, TimeSpan> pair in ActionTimeouts)
        {
            RequirePositive(pair.Value, "ActionTimeouts[" + pair.Key + "]");
        }

        if (KeepAliveInterval < TimeSpan.Zero)
        {
            throw new ArgumentException("KeepAliveInterval must not be negative.");
        }

        if (KeepAliveMissedLimit < 2)
        {
            throw new ArgumentException("KeepAliveMissedLimit must be at least 2.");
        }

        if (StreamChunkSize < MinChunkSize || StreamChunkSize > MaxChunkSize)
        {
            throw new ArgumentException("StreamChunkSize must be between 64 KB and 4 MB.");
        }

        if (MaxChunksInFlight < 1 || MaxChunksInFlight > 64 || MaxConcurrentIncomingStreams < 1)
        {
            throw new ArgumentException("MaxChunksInFlight must be between 1 and 64, and MaxConcurrentIncomingStreams at least 1.");
        }

        if (MaxPendingHandles < 1 || MaxPendingHandles > 1024)
        {
            throw new ArgumentException("MaxPendingHandles must be between 1 and 1024.");
        }

        RequirePositive(PendingHandleTimeout, nameof(PendingHandleTimeout));

        if (MaxConcurrentRequests < 1 || MaxQueuedCommands < 1 || MaxQueuedOutgoingFrames < 1 || MaxQueuedReceivedEvents < 1 || MaxQueuedReceivedEventBytes < 1 || MaxBufferedInboundBytes < 1)
        {
            throw new ArgumentException("Queue, buffer and concurrency limits must be at least 1.");
        }
    }

    internal const int MinChunkSize = 64 * 1024;

    internal const int MaxChunkSize = 4 * 1024 * 1024;

    internal static void RequirePositive(TimeSpan value, string name)
    {
        if (value <= TimeSpan.Zero || value.TotalMilliseconds > int.MaxValue)
        {
            throw new ArgumentException(name + " must be positive and at most about 24 days.");
        }
    }
}

/// <summary>Settings for a host.</summary>
public sealed class IpcHostOptions : IpcOptions
{
    /// <summary>
    /// The most sessions at the same time. Extra clients are rejected during the handshake. Default 256. An admitted
    /// peer can open many sessions; peer rules decide who may, this limit caps how many.
    /// </summary>
    public int MaxConnections { get; set; } = 256;

    /// <summary>
    /// The most connections that may be in the handshake at the same time. Extra connections are closed immediately,
    /// so silent clients can't tie up the host. Default 32.
    /// </summary>
    public int MaxPendingHandshakes { get; set; } = 32;

    /// <summary>The most topics one client may subscribe to. Default 256.</summary>
    public int MaxSubscriptionsPerSession { get; set; } = 256;

    /// <summary>How long a secret from <c>IpcHost.PrepareChild</c> stays valid if the child never connects. Default 60 seconds.</summary>
    public TimeSpan ChildConnectTimeout { get; set; } = TimeSpan.FromSeconds(60);

    /// <summary>Actions to register when the host starts (<c>IpcHostBuilder.Advertise</c>).</summary>
    internal List<IpcAdvertisement> Advertisements { get; } = new();

    /// <summary>Finds the pending child launch for a connecting process (set by the host).</summary>
    internal Func<int?, IpcChildLaunch?>? FindChildLaunch { get; set; }

    internal override void Validate()
    {
        base.Validate();
        if (MaxConnections < 1)
        {
            throw new ArgumentException("MaxConnections must be at least 1.");
        }

        if (MaxSubscriptionsPerSession < 1)
        {
            throw new ArgumentException("MaxSubscriptionsPerSession must be at least 1.");
        }

        if (MaxPendingHandshakes < 1)
        {
            throw new ArgumentException("MaxPendingHandshakes must be at least 1.");
        }

        RequirePositive(ChildConnectTimeout, nameof(ChildConnectTimeout));
        if (Security.Handshake.Mode == IpcHandshakeMode.PinnedHostKey && Security.Handshake.SigningKey is null)
        {
            throw new ArgumentException("A host uses the pinned-host-key handshake through IpcHandshake.HostKey(key); PinnedHostKey(...) is for clients.");
        }
    }
}

/// <summary>Settings for a client.</summary>
public sealed class IpcClientOptions : IpcOptions
{
    /// <summary>How long <c>ConnectAsync</c> keeps trying while the host isn't available. Default 5 seconds.</summary>
    public TimeSpan ConnectTimeout { get; set; } = TimeSpan.FromSeconds(5);

    internal override void Validate()
    {
        base.Validate();
        RequirePositive(ConnectTimeout, nameof(ConnectTimeout));
        if (Security.Handshake.Mode == IpcHandshakeMode.ParentChild && Security.Handshake.Key is null)
        {
            throw new ArgumentException("A child process uses the parent-child handshake through IpcClientBuilder.UseParentSecret().");
        }

        if (Security.Handshake.Mode == IpcHandshakeMode.PinnedHostKey && Security.Handshake.Pins is null)
        {
            throw new ArgumentException("A client uses the pinned-host-key handshake through IpcHandshake.PinnedHostKey(publicKeys); HostKey(key) is for hosts.");
        }
    }
}
