using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Internal;
using WinIPC.Protocol;
using WinIPC.Sessions;

namespace WinIPC;

/// <summary>
/// Accepts clients on one endpoint and runs a session for each. Create it with <see cref="IpcHostBuilder"/>.
/// Register handlers before or after <see cref="StartAsync"/>; they apply to all sessions.
/// </summary>
public sealed class IpcHost : IDisposable
{
    private readonly IIpcTransport _transport;
    private readonly IpcHostOptions _options;
    private readonly IIpcLogger _logger;
    private readonly ConcurrentDictionary<long, IpcSession> _sessions = new();
    private readonly CancellationTokenSource _stopping = new();
    private readonly ConcurrentDictionary<IpcChildLaunch, byte> _childLaunches = new();
    private readonly ConcurrentDictionary<string, StreamTicket> _streamTickets = new(StringComparer.Ordinal);
    private IIpcListener? _listener;
    private Task? _acceptLoop;
    private int _state; // 0 new, 1 started, 2 stopped
    private int _pendingHandshakes;
    private int _reservedSlots; // sessions plus connections in the handshake that will become sessions
    private readonly List<(IpcAdvertisement Advertisement, string Action)> _advertised = new();

    internal IpcHost(string endpoint, IIpcTransport transport, IpcHostOptions options)
    {
        Endpoint = endpoint;
        _transport = transport;
        _options = options;
        options.BindAudit(IpcSecurityAuditSource.Host, endpoint);
        _logger = options.ActiveLogger;
        _options.FindChildLaunch = FindChildLaunch;
        Events = new IpcHostEvents(options);
        Streams = new IpcHostStreams(this);
    }

    /// <summary>The endpoint name, for example the pipe name.</summary>
    public string Endpoint { get; }

    /// <summary>Request handlers for all sessions.</summary>
    public IpcRequestHandlers Requests { get; } = new IpcRequestHandlers();

    /// <summary>Command handlers for all sessions.</summary>
    public IpcCommandHandlers Commands { get; } = new IpcCommandHandlers();

    /// <summary>File and stream receivers, and sending files to clients.</summary>
    public IpcHostStreams Streams { get; }

    /// <summary>Broadcast topics: declare them, publish, and handle events from clients.</summary>
    public IpcHostEvents Events { get; }

    /// <summary>The sessions that are currently connected.</summary>
    public IReadOnlyCollection<IIpcSession> Sessions => _sessions.Values.Cast<IIpcSession>().ToList();

    internal int PendingHandshakeCount => Volatile.Read(ref _pendingHandshakes);

    /// <summary>Whether the host is accepting clients.</summary>
    public bool IsRunning => Volatile.Read(ref _state) == 1;

    /// <summary>Raised after a client completes the handshake.</summary>
    public event EventHandler<IpcSessionEventArgs>? PeerConnected;

    /// <summary>Raised when a client was refused because no peer rule allows it. The reason is for local logs only.</summary>
    public event EventHandler<IpcPeerRejectedEventArgs>? PeerRejected;

    /// <summary>Raised when a session ends.</summary>
    public event EventHandler<IpcDisconnectedEventArgs>? PeerDisconnected;

    /// <summary>Starts listening.</summary>
    /// <exception cref="IpcEndpointInUseException">Another process already listens on the endpoint.</exception>
    public Task StartAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (Interlocked.CompareExchange(ref _state, 1, 0) != 0)
        {
            throw new InvalidOperationException("The host can only be started once.");
        }

        try
        {
            _listener = _transport.Listen(Endpoint);
        }
        catch
        {
            Volatile.Write(ref _state, 2);
            throw;
        }

        _acceptLoop = Task.Run(AcceptLoopAsync, CancellationToken.None);
        _logger.Write(IpcLogLevel.Information, IpcEventIds.HostStarted, $"Host listening on '{Endpoint}'.");
        try
        {
            AdvertiseActions();
        }
        catch
        {
            Dispose();
            throw;
        }

        return Task.CompletedTask;
    }

    /// <summary>Stops accepting clients and closes all sessions.</summary>
    public async Task StopAsync()
    {
        if (Interlocked.Exchange(ref _state, 2) != 1)
        {
            return;
        }

        _stopping.Cancel();
        _listener?.Dispose();
        if (_acceptLoop is not null)
        {
            await _acceptLoop.ConfigureAwait(false);
        }

        await Task.WhenAll(_sessions.Values.Select(s => s.CloseAsync())).ConfigureAwait(false);
        WithdrawActions();
        Events.Stop();
        Streams.Resume.Clear();
        _logger.Write(IpcLogLevel.Information, IpcEventIds.HostStopped, $"Host on '{Endpoint}' stopped.");
    }

    /// <summary>Stops the host without waiting for goodbyes.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _state, 2) == 1)
        {
            _stopping.Cancel();
            _listener?.Dispose();
            foreach (IpcSession session in _sessions.Values)
            {
                session.Abort();
            }

            WithdrawActions();
        }

        Events.Stop();
        Streams.Resume.Clear();

        _stopping.Dispose();
    }

    /// <summary>Registers the advertised actions; on failure, removes the ones already registered and throws.</summary>
    private void AdvertiseActions()
    {
        foreach (IpcAdvertisement advertisement in _options.Advertisements)
        {
            foreach (string action in advertisement.Actions)
            {
                if (!Requests.TryGet(action, out _) && !Commands.TryGet(action, out _))
                {
                    _logger.Write(IpcLogLevel.Warning, IpcEventIds.ActionsAdvertised, $"Advertising action '{action}', which has no request or command handler yet.");
                }

                var registration = new IpcActionRegistration(action, Endpoint)
                {
                    AppName = advertisement.Options.AppName ?? (_options.AppName.Length == 0 ? null : _options.AppName),
                    Priority = advertisement.Options.Priority,
                    Activation = advertisement.Options.Activation,
                };
                foreach (KeyValuePair<string, string> property in advertisement.Options.Properties)
                {
                    registration.Properties[property.Key] = property.Value;
                }

                advertisement.Registry.Register(registration);
                lock (_advertised)
                {
                    _advertised.Add((advertisement, action));
                }
            }
        }

        if (_advertised.Count > 0)
        {
            _logger.Write(IpcLogLevel.Information, IpcEventIds.ActionsAdvertised, $"Advertised {_advertised.Count} action(s) for '{Endpoint}'.");
        }
    }

    /// <summary>Removes the registrations this host added, except those kept after stop. Never throws.</summary>
    private void WithdrawActions()
    {
        List<(IpcAdvertisement Advertisement, string Action)> advertised;
        lock (_advertised)
        {
            advertised = _advertised.ToList();
            _advertised.Clear();
        }

        foreach ((IpcAdvertisement advertisement, string action) in advertised)
        {
            if (advertisement.Options.KeepAfterStop)
            {
                continue;
            }

            try
            {
                advertisement.Registry.Unregister(action, Endpoint);
            }
#pragma warning disable CA1031 // Stopping must not fail because a registry entry couldn't be removed.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                _logger.Write(IpcLogLevel.Warning, IpcEventIds.ActionsAdvertised, $"Couldn't remove the registration of '{action}' for '{Endpoint}'.", ex);
            }
        }
    }

    private async Task AcceptLoopAsync()
    {
        while (!_stopping.IsCancellationRequested)
        {
            IIpcConnection connection;
            try
            {
                connection = await _listener!.AcceptAsync(_stopping.Token).ConfigureAwait(false);
            }
            catch (Exception) when (_stopping.IsCancellationRequested)
            {
                break;
            }
#pragma warning disable CA1031 // Keep accepting after a failed accept.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                _logger.Write(IpcLogLevel.Error, IpcEventIds.AcceptFailed, $"Accepting a client on '{Endpoint}' failed.", ex);
                try
                {
                    await Task.Delay(100, _stopping.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                continue;
            }

            _ = Task.Run(() => RunSessionAsync(connection));
        }
    }

    private async Task RunSessionAsync(IIpcConnection connection)
    {
        if (Interlocked.Increment(ref _pendingHandshakes) > _options.MaxPendingHandshakes)
        {
            Interlocked.Decrement(ref _pendingHandshakes);
            _logger.Write(IpcLogLevel.Warning, IpcEventIds.ConnectionLimitReached, $"Closing {connection.Peer}: {_options.MaxPendingHandshakes} handshakes already in progress.");
            connection.Dispose();
            return;
        }

        bool slotReserved = false;
        try
        {
            // The first frame says what this connection is: a new client (Hello) or a session's stream connection.
            Frame? first = await ReadFirstFrameAsync(connection).ConfigureAwait(false);
            if (first is null)
            {
                connection.Dispose();
                return;
            }

            if (first.Kind == FrameKind.StreamJoin)
            {
                await JoinStreamConnectionAsync(connection, first).ConfigureAwait(false);
                return;
            }

            var session = new IpcSession(connection, _options, Requests, Commands, Events, Streams) { TicketIssuer = IssueStreamTicket };
            string? rejectReason = null;
            if (Interlocked.Increment(ref _reservedSlots) > _options.MaxConnections)
            {
                Interlocked.Decrement(ref _reservedSlots);
                rejectReason = "The host has reached its connection limit.";
                _logger.Write(IpcLogLevel.Warning, IpcEventIds.ConnectionLimitReached, $"Rejecting {connection.Peer}: {_options.MaxConnections} sessions already connected.");
            }
            else
            {
                slotReserved = true;
            }

            try
            {
                await session.HostHandshakeAsync(rejectReason, first, _stopping.Token).ConfigureAwait(false);
            }
#pragma warning disable CA1031 // A failed handshake only affects this connection; it is already logged.
            catch (Exception)
#pragma warning restore CA1031
            {
                connection.Dispose();
                if (session.Rejection is IpcPeerDecision rejection)
                {
                    Raise(PeerRejected, new IpcPeerRejectedEventArgs(session.Peer, session.PeerAppName, rejection.Reason));
                }

                return;
            }

            if (_stopping.IsCancellationRequested)
            {
                connection.Dispose();
                return;
            }

            _sessions[session.Id] = session;
            session.Disconnected += OnSessionDisconnected;
            slotReserved = false; // released when the session disconnects
            session.Start();

            // The rules may have changed while this peer was in its handshake; UpdatePeerValidator can't see it yet.
            IIpcPeerValidator? current = _options.Security.PeerValidator;
            if (!ReferenceEquals(session.ValidatedWith, current))
            {
                session.Revalidate(current);
                if (!session.IsConnected)
                {
                    return;
                }
            }

            _logger.Write(IpcLogLevel.Information, IpcEventIds.PeerConnected, $"Session {session.Id}: {session.Peer} connected ('{session.PeerAppName}', {session.Protection}).");
            Raise(PeerConnected, new IpcSessionEventArgs(session));
        }
        finally
        {
            Interlocked.Decrement(ref _pendingHandshakes);
            if (slotReserved)
            {
                Interlocked.Decrement(ref _reservedSlots);
            }
        }
    }

    private async Task<Frame?> ReadFirstFrameAsync(IIpcConnection connection)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_stopping.Token);
        timeout.CancelAfter(_options.HandshakeTimeout);
        using CancellationTokenRegistration abort = timeout.Token.Register(static state => ((IIpcConnection)state!).Dispose(), connection);
        try
        {
            Frame? frame = await FrameCodec.ReadAsync(connection.Stream, new byte[FrameCodec.HeaderSize], Handshake.MaxPayload, timeout.Token).ConfigureAwait(false);
            if (frame is null)
            {
                _logger.Write(IpcLogLevel.Warning, IpcEventIds.HandshakeFailed, $"{connection.Peer} closed the connection before the handshake.");
            }

            return frame;
        }
#pragma warning disable CA1031 // A connection that never sends a valid first frame is just closed.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            if (timeout.IsCancellationRequested && !_stopping.IsCancellationRequested)
            {
                _logger.Write(IpcLogLevel.Warning, IpcEventIds.HandshakeTimeout, $"Closing {connection.Peer}: it sent nothing within {_options.HandshakeTimeout}.");
            }
            else
            {
                _logger.Write(IpcLogLevel.Warning, IpcEventIds.HandshakeFailed, $"Closing {connection.Peer}: no valid first frame ({ex.Message}).");
            }

            return null;
        }
    }

    /// <summary>Registers a one-time ticket for a session's stream connection. Replaces the session's earlier ticket.</summary>
    private byte[] IssueStreamTicket(IpcSession session)
    {
        long now = MonotonicClock.NowMs;
        foreach (KeyValuePair<string, StreamTicket> pair in _streamTickets)
        {
            if (pair.Value.ExpiresAtMs <= now || ReferenceEquals(pair.Value.Session, session))
            {
                _streamTickets.TryRemove(pair.Key, out _);
            }
        }

        byte[] ticket = HandshakeCrypto.RandomBytes(StreamCodec.TicketSize);
        _streamTickets[Convert.ToBase64String(ticket)] = new StreamTicket(session, now + (long)(_options.HandshakeTimeout.TotalMilliseconds * 2));
        return ticket;
    }

    /// <summary>
    /// Checks a stream connection: one-time ticket, proof of the session key, same process as the session. Then attaches
    /// it to the session.
    /// </summary>
    private async Task JoinStreamConnectionAsync(IIpcConnection connection, Frame join)
    {
        string? refusal = null;
        IpcSession? session = null;
        byte[] ticket = Array.Empty<byte>();
        int chunkSize = 0;
        try
        {
            (ticket, byte[] proof, int offered) = StreamCodec.DecodeJoin(join.Payload);
            if (join.Sequence != 1)
            {
                refusal = "bad sequence";
            }
            else if (!_streamTickets.TryRemove(Convert.ToBase64String(ticket), out StreamTicket? entry) || entry.ExpiresAtMs <= MonotonicClock.NowMs || !entry.Session.IsConnected)
            {
                refusal = "unknown or expired ticket";
            }
            else if (entry.Session.SessionKey is not byte[] key || !HandshakeCrypto.FixedTimeEquals(proof, HandshakeCrypto.StreamJoinProof(key, ticket)))
            {
                refusal = "wrong proof";
            }
            else if (offered < IpcOptions.MinChunkSize || offered > IpcOptions.MaxChunkSize)
            {
                refusal = "invalid chunk size";
            }
            else
            {
                session = entry.Session;
                chunkSize = Math.Min(offered, _options.StreamChunkSize);
                refusal = CompareProcess(connection, session);
            }
        }
        catch (IpcProtocolViolationException ex)
        {
            refusal = ex.Message;
        }

        try
        {
            if (refusal is not null)
            {
                _logger.Write(IpcLogLevel.Warning, IpcEventIds.StreamChannelRejected, $"Refused a stream connection from {connection.Peer}: {refusal}.");
                await WriteJoinedAsync(connection, StreamCodec.EncodeJoinRefused("The stream connection was refused.")).ConfigureAwait(false);
                connection.Dispose();
                return;
            }

            await WriteJoinedAsync(connection, StreamCodec.EncodeJoined(chunkSize, HandshakeCrypto.StreamJoinedProof(session!.SessionKey!, ticket))).ConfigureAwait(false);
            if (!session.TryAttachStreamChannel(connection, ticket, chunkSize))
            {
                connection.Dispose();
            }
        }
#pragma warning disable CA1031 // A failing stream connection only affects itself.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            _logger.Write(IpcLogLevel.Warning, IpcEventIds.StreamChannelRejected, $"Joining a stream connection from {connection.Peer} failed.", ex);
            connection.Dispose();
        }
    }

    /// <summary>The stream connection must come from the session's own process (same PID and start time).</summary>
    private static string? CompareProcess(IIpcConnection connection, IpcSession session)
    {
        PeerIdentity joined;
        try
        {
            joined = connection.ResolvePeerIdentity();
        }
#pragma warning disable CA1031 // Without an identity the check below can't pass when the session has one.
        catch
        {
            joined = PeerIdentity.Unknown;
        }
#pragma warning restore CA1031

        PeerIdentity expected = session.Peer.Identity;
        if (expected.ProcessId is int pid && joined.ProcessId != pid)
        {
            return $"it comes from process {joined.ProcessId?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "unknown"}, not the session's process {pid}";
        }

        if (expected.ProcessStartTime is DateTimeOffset start && joined.ProcessStartTime is DateTimeOffset other && start != other)
        {
            return "it comes from a different process with the same ID";
        }

        return null;
    }

    private static async Task WriteJoinedAsync(IIpcConnection connection, byte[] payload)
    {
        byte[] frame = FrameCodec.Encode(FrameKind.StreamJoined, FrameFlags.None, 1, 0, 0, null, payload);
        await connection.Stream.WriteAsync(frame, 0, frame.Length).ConfigureAwait(false);
        await connection.Stream.FlushAsync().ConfigureAwait(false);
    }

    internal bool Owns(IIpcSession session) => _sessions.TryGetValue(session.Id, out IpcSession? own) && ReferenceEquals(own, session);

    private sealed class StreamTicket
    {
        public StreamTicket(IpcSession session, long expiresAtMs)
        {
            Session = session;
            ExpiresAtMs = expiresAtMs;
        }

        public IpcSession Session { get; }

        public long ExpiresAtMs { get; }
    }

    /// <summary>
    /// Creates a one-time secret for a child process this host is about to start. Needs
    /// <see cref="IpcHandshake.ParentChild"/>. See <see cref="IpcChildLaunch"/> for the steps.
    /// </summary>
    public IpcChildLaunch PrepareChild()
    {
        if (_options.Security.Handshake.Mode != IpcHandshakeMode.ParentChild)
        {
            throw new InvalidOperationException("PrepareChild needs Security.Handshake = IpcHandshake.ParentChild().");
        }

        foreach (IpcChildLaunch stale in _childLaunches.Keys.Where(l => l.IsExpired || l.IsUsed).ToList())
        {
            _childLaunches.TryRemove(stale, out _);
        }

        var launch = new IpcChildLaunch(_options.ChildConnectTimeout);
        _childLaunches[launch] = 0;
        return launch;
    }

    /// <summary>
    /// The pending launch for a connecting process: the one bound to its process ID, or, when the transport can't tell the
    /// process ID, the only pending one. Expired and used launches don't count.
    /// </summary>
    private IpcChildLaunch? FindChildLaunch(int? processId)
    {
        var live = _childLaunches.Keys.Where(l => !l.IsExpired && !l.IsUsed).ToList();
        if (processId is int pid)
        {
            return live.FirstOrDefault(l => l.ProcessId == pid);
        }

        return live.Count == 1 ? live[0] : null;
    }

    /// <summary>
    /// Replaces the peer validator and checks every live session again: sessions whose peer is no longer allowed are
    /// closed with <see cref="IpcDisconnectReason.AccessRevoked"/>; the rest get their new permissions. Null admits everyone.
    /// </summary>
    public void UpdatePeerValidator(IIpcPeerValidator? validator)
    {
        _options.Security.PeerValidator = validator;
        foreach (IpcSession session in _sessions.Values)
        {
            session.Revalidate(validator);
        }
    }

    /// <summary>Replaces the allowed-app rules; see <see cref="UpdatePeerValidator"/>.</summary>
    public void UpdateAllowedApps(Action<IpcAppRules> configure)
    {
        if (configure is null)
        {
            throw new ArgumentNullException(nameof(configure));
        }

        var rules = new IpcAppRules();
        configure(rules);
        UpdatePeerValidator(rules);
    }

    private void OnSessionDisconnected(object? sender, IpcDisconnectedEventArgs e)
    {
        if (_sessions.TryRemove(e.Session.Id, out _))
        {
            Interlocked.Decrement(ref _reservedSlots);
        }

        Events.RemoveSession(e.Session);

        Raise(PeerDisconnected, e);
    }

    private void Raise<T>(EventHandler<T>? handler, T args)
        where T : EventArgs
    {
        if (handler is null)
        {
            return;
        }

        try
        {
            handler(this, args);
        }
#pragma warning disable CA1031 // A failing event handler must not break the host.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            _logger.Write(IpcLogLevel.Error, IpcEventIds.PeerConnected, "A host event handler threw an exception.", ex);
        }
    }
}
