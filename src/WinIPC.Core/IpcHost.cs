using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Internal;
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
    private IIpcListener? _listener;
    private Task? _acceptLoop;
    private int _state; // 0 new, 1 started, 2 stopped
    private int _pendingHandshakes;
    private int _reservedSlots; // sessions plus connections in the handshake that will become sessions

    internal IpcHost(string endpoint, IIpcTransport transport, IpcHostOptions options)
    {
        Endpoint = endpoint;
        _transport = transport;
        _options = options;
        _logger = options.Logger;
        _options.FindChildLaunch = FindChildLaunch;
        Events = new IpcHostEvents(options);
    }

    /// <summary>The endpoint name, for example the pipe name.</summary>
    public string Endpoint { get; }

    /// <summary>Request handlers for all sessions.</summary>
    public IpcRequestHandlers Requests { get; } = new IpcRequestHandlers();

    /// <summary>Command handlers for all sessions.</summary>
    public IpcCommandHandlers Commands { get; } = new IpcCommandHandlers();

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
        Events.Stop();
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
        }

        Events.Stop();

        _stopping.Dispose();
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
            var session = new IpcSession(connection, _options, Requests, Commands, Events);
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
                await session.HostHandshakeAsync(rejectReason, _stopping.Token).ConfigureAwait(false);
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

            _logger.Write(IpcLogLevel.Information, IpcEventIds.PeerConnected, $"Session {session.Id}: {session.Peer} connected ('{session.PeerAppName}').");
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
