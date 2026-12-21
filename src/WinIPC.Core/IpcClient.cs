using System;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Internal;
using WinIPC.Sessions;

namespace WinIPC;

/// <summary>
/// Connects to a host and holds one session. Create it with <see cref="IpcClientBuilder"/>.
/// The client can also handle requests and commands sent by the host.
/// </summary>
public sealed class IpcClient : IDisposable
{
    private readonly IIpcTransport _transport;
    private readonly IpcClientOptions _options;
    private readonly IIpcLogger _logger;
    private readonly SemaphoreSlim _connectLock = new(1, 1);
    private IpcSession? _session;

    internal IpcClient(string endpoint, IIpcTransport transport, IpcClientOptions options)
    {
        Endpoint = endpoint;
        _transport = transport;
        _options = options;
        options.BindAudit(IpcSecurityAuditSource.Client, endpoint);
        _logger = options.ActiveLogger;
        Requests = new IpcClientRequests(this);
        Commands = new IpcClientCommands(this);
        Events = new IpcClientEvents(this, options);
        Streams = new IpcClientStreams(this);
    }

    /// <summary>The endpoint name, for example the pipe name.</summary>
    public string Endpoint { get; }

    /// <summary>Sends requests to the host, and holds handlers for requests the host sends.</summary>
    public IpcClientRequests Requests { get; }

    /// <summary>Sends commands to the host, and holds handlers for commands the host sends.</summary>
    public IpcClientCommands Commands { get; }

    /// <summary>Sends files to the host, and holds receivers for files the host sends.</summary>
    public IpcClientStreams Streams { get; }

    /// <summary>Subscribes to the host's topics and publishes events.</summary>
    public IpcClientEvents Events { get; }

    /// <summary>The current session, or null when not connected.</summary>
    public IIpcSession? Session => Volatile.Read(ref _session);

    /// <summary>Whether a session is open.</summary>
    public bool IsConnected => Volatile.Read(ref _session)?.IsConnected == true;

    /// <summary>Raised when the session ends.</summary>
    public event EventHandler<IpcDisconnectedEventArgs>? Disconnected;

    /// <summary>Connects and performs the handshake. Retries for <see cref="IpcClientOptions.ConnectTimeout"/> while the host isn't available.</summary>
    /// <exception cref="TimeoutException">No host became available in time.</exception>
    /// <exception cref="IpcHandshakeException">The handshake failed or the host rejected the client.</exception>
    public async Task ConnectAsync(CancellationToken cancellationToken = default)
    {
        await _connectLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (IsConnected)
            {
                throw new InvalidOperationException("The client is already connected.");
            }

            IIpcConnection connection = await _transport.ConnectAsync(Endpoint, _options.ConnectTimeout, cancellationToken).ConfigureAwait(false);
            var session = new IpcSession(connection, _options, Requests, Commands, Events, Streams)
            {
                StreamConnector = token => _transport.ConnectAsync(Endpoint, _options.ConnectTimeout, token),
            };
            try
            {
                await session.ClientHandshakeAsync(cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                connection.Dispose();
                throw;
            }

            session.Disconnected += OnSessionDisconnected;
            Volatile.Write(ref _session, session);
            session.Start();
            _logger.Write(IpcLogLevel.Information, IpcEventIds.ClientConnected, $"Connected to '{Endpoint}' ({session.Peer}, '{session.PeerAppName}', {session.Protection}).");
            await Events.ResubscribeAsync().ConfigureAwait(false);
        }
        finally
        {
            _connectLock.Release();
        }
    }

    /// <summary>Says goodbye and closes the session.</summary>
    public Task DisconnectAsync() => Volatile.Read(ref _session)?.CloseAsync() ?? Task.CompletedTask;

    /// <summary>Closes the session without waiting.</summary>
    public void Dispose()
    {
        Interlocked.Exchange(ref _session, null)?.Abort();
        Events.Stop();
        Streams.Resume.Clear();
        _connectLock.Dispose();
    }

    internal IIpcSession? CurrentSession => Volatile.Read(ref _session);

    private void OnSessionDisconnected(object? sender, IpcDisconnectedEventArgs e)
    {
        Events.Reset(e.Session);
        EventHandler<IpcDisconnectedEventArgs>? handler = Disconnected;
        if (handler is null)
        {
            return;
        }

        try
        {
            handler(this, e);
        }
#pragma warning disable CA1031 // A failing event handler must not break the client.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            _logger.Write(IpcLogLevel.Error, IpcEventIds.PeerDisconnected, "A Disconnected event handler threw an exception.", ex);
        }
    }
}

/// <summary>Request handlers on a client, plus sending requests to the host.</summary>
public sealed class IpcClientRequests : IpcRequestHandlers, IIpcRequestSender
{
    private readonly IpcClient _client;

    internal IpcClientRequests(IpcClient client)
    {
        _client = client;
    }

    /// <inheritdoc />
    public Task<IpcResult<TResponse>> SendAsync<TRequest, TResponse>(
        string action,
        TRequest request,
        IIpcSerializer<TRequest> requestSerializer,
        IIpcSerializer<TResponse> responseSerializer,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        IIpcSession? session = _client.CurrentSession;
        if (session is null)
        {
            OutgoingBody.Discard(request, requestSerializer);
            return Task.FromResult(IpcResult<TResponse>.Failure(IpcStatus.Disconnected, IpcErrorCodes.None, "The client is not connected."));
        }

        return session.Requests.SendAsync(action, request, requestSerializer, responseSerializer, timeout, cancellationToken);
    }
}

/// <summary>Command handlers on a client, plus sending commands to the host.</summary>
public sealed class IpcClientCommands : IpcCommandHandlers, IIpcCommandSender
{
    private readonly IpcClient _client;

    internal IpcClientCommands(IpcClient client)
    {
        _client = client;
    }

    /// <inheritdoc />
    public Task<IpcResult> SendAsync<T>(string action, T message, IIpcSerializer<T> serializer, bool requireAck = false, CancellationToken cancellationToken = default)
    {
        IIpcSession? session = _client.CurrentSession;
        if (session is null)
        {
            OutgoingBody.Discard(message, serializer);
            return Task.FromResult(new IpcResult(IpcStatus.Disconnected, IpcErrorCodes.None, "The client is not connected."));
        }

        return session.Commands.SendAsync(action, message, serializer, requireAck, cancellationToken);
    }
}
