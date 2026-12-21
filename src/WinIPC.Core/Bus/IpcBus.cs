using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace WinIPC;

/// <summary>Settings for an <see cref="IpcBus"/>.</summary>
public sealed class IpcBusOptions
{
    /// <summary>
    /// Picks the broker. Required. On Windows use <c>WindowsBusElection</c> (a named mutex), or call
    /// <c>UseNamedPipes()</c> on these options, which sets both the election and the transport.
    /// </summary>
    public IIpcBusElection? Election { get; set; }

    /// <summary>
    /// Configures the host that the broker runs: the transport (required, for example <c>h.UseNamedPipes(...)</c>), pipe
    /// access, allowed-app rules and handshake. Called each time this member becomes the broker.
    /// </summary>
    public Action<IpcHostBuilder>? ConfigureHost { get; set; }

    /// <summary>
    /// Configures the client that every member uses to reach the broker: the transport (required), trusted hosts and
    /// handshake. Called once, when the bus is created.
    /// </summary>
    public Action<IpcClientBuilder>? ConfigureClient { get; set; }

    /// <summary>How long to wait between attempts to reach the broker, or to host the endpoint. Default 250 ms.</summary>
    public TimeSpan RetryDelay { get; set; } = TimeSpan.FromMilliseconds(250);

    /// <summary>
    /// How long <see cref="IpcBus.PublishAsync"/> waits for a connection to the broker (during a failover, for example)
    /// before it returns <see cref="IpcStatus.Disconnected"/>. Default 5 seconds.
    /// </summary>
    public TimeSpan PublishWaitTimeout { get; set; } = TimeSpan.FromSeconds(5);

    internal void Validate()
    {
        if (Election is null)
        {
            throw new ArgumentException("IpcBusOptions.Election must be set (WindowsBusElection, InMemoryBusElection, or UseNamedPipes()).");
        }

        if (ConfigureHost is null || ConfigureClient is null)
        {
            throw new ArgumentException("IpcBusOptions.ConfigureHost and ConfigureClient must set a transport (or call UseNamedPipes()).");
        }

        IpcOptions.RequirePositive(RetryDelay, nameof(RetryDelay));
        IpcOptions.RequirePositive(PublishWaitTimeout, nameof(PublishWaitTimeout));
    }
}

/// <summary>
/// A broadcast bus between apps with no dedicated host process. Every member runs the same code: one member, picked by
/// an election, hosts the bus endpoint (the broker), and every member, the broker included, connects to it as a client to
/// publish and subscribe. When the broker's process exits or disposes its bus, another member takes over and the others
/// reconnect and subscribe again on their own.
/// </summary>
/// <remarks>
/// <para><b>Delivery:</b> at most once. Events published while there is no broker (during a failover, typically well under a
/// second) wait up to <see cref="IpcBusOptions.PublishWaitTimeout"/> for a connection, and events in flight when the broker
/// exits are lost. Members also receive their own events when they subscribe to the topic. Sticky topics start empty on a
/// new broker.</para>
/// <para><b>Failover</b> happens when the broker's process exits or disposes its bus. A broker that hangs keeps the
/// election, so members lose their connection (keep-alive) and keep retrying the same broker until it recovers or exits.</para>
/// <para><b>Topics</b> must be declared with <see cref="Topic"/> by every member, the same way: whichever member becomes the
/// broker declares them on its host. By default any member may publish and subscribe.</para>
/// <para><b>Security:</b> the broker is whichever process wins the election, so treat the broker like any host: members
/// should check it with trusted-host rules (<c>c.TrustHosts(...)</c> in <see cref="IpcBusOptions.ConfigureClient"/>), and
/// the broker should admit only member apps (<c>h.AllowApps(...)</c> in <see cref="IpcBusOptions.ConfigureHost"/>). A process
/// that can take the election's lock (on Windows, open the named mutex) can stop the bus by never hosting it; with
/// trusted-host rules it still can't read or inject events. docs/SECURITY.md, "Broker mode", has the details.</para>
/// </remarks>
public sealed class IpcBus : IDisposable
{
    private readonly IpcBusOptions _options;
    private readonly List<KeyValuePair<string, Action<IpcTopicOptions>?>> _topics = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly object _lock = new();
    private readonly IpcClient _client;
    private readonly IIpcLogger _logger;
    private Task? _leadership;
    private Task? _connection;
    private TaskCompletionSource<bool> _connected = NewSignal();
    private TaskCompletionSource<bool> _disconnected = NewSignal();
    private volatile bool _isBroker;
    private int _state; // 0 new, 1 started, 2 disposed

    /// <summary>Creates a bus member. Call <see cref="Topic"/> for each topic, then <see cref="StartAsync"/>.</summary>
    /// <param name="name">The bus name every member uses. Letters, digits, '.', '-' and '_'; at most 100 characters.</param>
    /// <param name="configure">Sets the election and transport.</param>
    public IpcBus(string name, Action<IpcBusOptions> configure)
    {
        Name = ValidateName(name);
        if (configure is null)
        {
            throw new ArgumentNullException(nameof(configure));
        }

        _options = new IpcBusOptions();
        configure(_options);
        _options.Validate();

        var builder = new IpcClientBuilder(Endpoint);
        _options.ConfigureClient!(builder);
        _client = builder.Build();
        _logger = builder.Options.ActiveLogger;
        _client.Disconnected += (_, _) => OnDisconnected();
    }

    /// <summary>The bus name.</summary>
    public string Name { get; }

    /// <summary>The endpoint the broker hosts: <c>winipc.bus.</c> followed by the name.</summary>
    public string Endpoint => "winipc.bus." + Name;

    /// <summary>Whether this member is the broker right now.</summary>
    public bool IsBroker => _isBroker;

    /// <summary>Whether this member is connected to the broker right now.</summary>
    public bool IsConnected => _client.IsConnected;

    /// <summary>Raised when this member becomes the broker (true) or stops being it (false). Runs on a background thread.</summary>
    public event EventHandler<bool>? BrokerChanged;

    /// <summary>Declares a topic. Every member should declare the same topics with the same settings, before <see cref="StartAsync"/>.</summary>
    /// <remarks>Unlike a plain host topic, a bus topic lets any member publish by default (<see cref="IpcTopicAccess.AnyPeer"/>).</remarks>
    public IpcBus Topic(string name, Action<IpcTopicOptions>? configure = null)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentException("The topic name is empty.", nameof(name));
        }

        if (Volatile.Read(ref _state) != 0)
        {
            throw new InvalidOperationException("Declare topics before StartAsync.");
        }

        _topics.Add(new KeyValuePair<string, Action<IpcTopicOptions>?>(name, configure));
        return this;
    }

    /// <summary>
    /// Joins the bus: takes part in the election and connects to the broker. Completes once connected. Cancelling
    /// <paramref name="cancellationToken"/> throws <see cref="OperationCanceledException"/> but leaves the member running:
    /// it keeps trying in the background until it is disposed.
    /// </summary>
    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        if (Interlocked.CompareExchange(ref _state, 1, 0) != 0)
        {
            throw new InvalidOperationException(_state == 1 ? "The bus is already started." : "The bus is disposed.");
        }

        IpcClient client = _client;
        _leadership = Task.Run(() => LeadershipLoopAsync(_stop.Token), CancellationToken.None);
        _connection = Task.Run(() => ConnectionLoopAsync(client, _stop.Token), CancellationToken.None);
        await WaitConnectedAsync(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Subscribes to a topic. Works before <see cref="StartAsync"/> (subscribe first so no event is missed) and while
    /// disconnected; subscriptions are renewed after every failover.
    /// </summary>
    public Task<IpcSubscription> SubscribeAsync<T>(string topic, IIpcSerializer<T> serializer, Action<T, IpcEventContext> handler, CancellationToken cancellationToken = default)
        => RequireClient().Events.SubscribeAsync(topic, serializer, handler, cancellationToken);

    /// <summary>Subscribes to a topic with an asynchronous handler.</summary>
    public Task<IpcSubscription> SubscribeAsync<T>(string topic, IIpcSerializer<T> serializer, Func<T, IpcEventContext, CancellationToken, Task> handler, CancellationToken cancellationToken = default)
        => RequireClient().Events.SubscribeAsync(topic, serializer, handler, cancellationToken);

    /// <summary>
    /// Publishes an event to every subscribed member. Waits up to <see cref="IpcBusOptions.PublishWaitTimeout"/> for a
    /// connection to the broker, and if the broker goes away while sending, waits for the next one and tries once more.
    /// With <paramref name="requireAck"/>, the result says whether the broker accepted it.
    /// </summary>
    public async Task<IpcResult> PublishAsync<T>(string topic, T message, IIpcSerializer<T> serializer, bool requireAck = false, CancellationToken cancellationToken = default)
    {
        IpcClient client = RequireClient();
        if (Volatile.Read(ref _state) == 0)
        {
            throw new InvalidOperationException("Call StartAsync first.");
        }

        if (!client.IsConnected && !await WaitConnectedAsync(_options.PublishWaitTimeout, cancellationToken).ConfigureAwait(false))
        {
            return new IpcResult(IpcStatus.Disconnected, IpcErrorCodes.None, $"No broker for bus '{Name}' answered within {_options.PublishWaitTimeout}.");
        }

        IpcResult result = await client.Events.PublishAsync(topic, message, serializer, requireAck, cancellationToken).ConfigureAwait(false);
        if (result.Status != IpcStatus.Disconnected || Volatile.Read(ref _state) != 1)
        {
            return result;
        }

        // The broker went away under us (a failover): wait for the next connection and try once more.
        await WaitDisconnectNoticedAsync(client, cancellationToken).ConfigureAwait(false);
        return await WaitConnectedAsync(_options.PublishWaitTimeout, cancellationToken).ConfigureAwait(false)
            ? await client.Events.PublishAsync(topic, message, serializer, requireAck, cancellationToken).ConfigureAwait(false)
            : result;
    }

    /// <summary>Waits briefly until the client has noticed a closed session, so IsConnected no longer reports the old broker.</summary>
    private static async Task WaitDisconnectNoticedAsync(IpcClient client, CancellationToken cancellationToken)
    {
        for (int i = 0; i < 50 && client.IsConnected; i++)
        {
            await Task.Delay(10, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Leaves the bus. If this member is the broker, it stops hosting and another member takes over.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _state, 2) == 2)
        {
            return;
        }

        _stop.Cancel();
        try
        {
            Task.WaitAll(new[] { _leadership ?? Task.CompletedTask, _connection ?? Task.CompletedTask }, TimeSpan.FromSeconds(10));
        }
        catch (AggregateException)
        {
        }

        _client.Dispose();
    }

    // ---------------------------------------------------------------- loops

    private async Task LeadershipLoopAsync(CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            IDisposable lease;
            try
            {
                lease = await _options.Election!.AcquireAsync(Name, stop).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
#pragma warning disable CA1031 // An election failure is logged and retried; it must not end the loop.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                _logger.Write(IpcLogLevel.Error, IpcEventIds.BusBrokerUnavailable, $"Bus '{Name}': the broker election failed: {ex.Message}");
                await DelayAsync(_options.RetryDelay, stop).ConfigureAwait(false);
                continue;
            }

            using (lease)
            {
                await ServeAsBrokerAsync(stop).ConfigureAwait(false);
            }
        }
    }

    /// <summary>Hosts the bus endpoint until the bus stops. Retries while the endpoint can't be hosted.</summary>
    private async Task ServeAsBrokerAsync(CancellationToken stop)
    {
        IpcHost? host = null;
        try
        {
            while (host is null && !stop.IsCancellationRequested)
            {
                IpcHost candidate = BuildHost();
                try
                {
                    await candidate.StartAsync(stop).ConfigureAwait(false);
                    host = candidate;
                }
                catch (OperationCanceledException)
                {
                    candidate.Dispose();
                    return;
                }
#pragma warning disable CA1031 // A failed start (the endpoint is still held, for example) is logged and retried.
                catch (Exception ex)
#pragma warning restore CA1031
                {
                    candidate.Dispose();
                    _logger.Write(IpcLogLevel.Warning, IpcEventIds.BusBrokerUnavailable, $"Bus '{Name}': elected broker but can't host '{Endpoint}' yet: {ex.Message}");
                    await DelayAsync(_options.RetryDelay, stop).ConfigureAwait(false);
                }
            }

            if (host is null)
            {
                return;
            }

            _isBroker = true;
            _logger.Write(IpcLogLevel.Information, IpcEventIds.BusBrokerElected, $"Bus '{Name}': this process is now the broker.");
            RaiseBrokerChanged(true);
            await DelayAsync(Timeout.InfiniteTimeSpan, stop).ConfigureAwait(false);
        }
        finally
        {
            if (host is not null)
            {
                await host.StopAsync().ConfigureAwait(false);
                host.Dispose();
                _isBroker = false;
                _logger.Write(IpcLogLevel.Information, IpcEventIds.BusBrokerStepDown, $"Bus '{Name}': this process stopped being the broker.");
                RaiseBrokerChanged(false);
            }
        }
    }

    /// <summary>Raises <see cref="BrokerChanged"/>. A handler that throws is logged; it must not end the election loop.</summary>
    private void RaiseBrokerChanged(bool isBroker)
    {
        try
        {
            BrokerChanged?.Invoke(this, isBroker);
        }
#pragma warning disable CA1031 // App code: log and carry on.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            _logger.Write(IpcLogLevel.Error, IpcEventIds.BusBrokerUnavailable, $"Bus '{Name}': a BrokerChanged handler threw: {ex.Message}");
        }
    }

    private IpcHost BuildHost()
    {
        var builder = new IpcHostBuilder(Endpoint);
        _options.ConfigureHost!(builder);
        IpcHost host = builder.Build();
        foreach (KeyValuePair<string, Action<IpcTopicOptions>?> topic in _topics)
        {
            host.Events.Topic(topic.Key, o =>
            {
                o.Publish = IpcTopicAccess.AnyPeer;
                topic.Value?.Invoke(o);
            });
        }

        return host;
    }

    private async Task ConnectionLoopAsync(IpcClient client, CancellationToken stop)
    {
        bool reported = false;
        while (!stop.IsCancellationRequested)
        {
            if (!client.IsConnected)
            {
                try
                {
                    await client.ConnectAsync(stop).ConfigureAwait(false);
                    reported = false;
                    SignalConnected();
                }
                catch (OperationCanceledException) when (stop.IsCancellationRequested)
                {
                    return;
                }
                catch (InvalidOperationException) when (client.IsConnected)
                {
                    SignalConnected();
                }
#pragma warning disable CA1031 // No broker yet, an untrusted broker, a failed handshake: log once and keep trying.
                catch (Exception ex)
#pragma warning restore CA1031
                {
                    if (!reported)
                    {
                        _logger.Write(IpcLogLevel.Warning, IpcEventIds.BusBrokerUnavailable, $"Bus '{Name}': can't reach a broker yet: {ex.Message}");
                        reported = true;
                    }

                    await DelayAsync(_options.RetryDelay, stop).ConfigureAwait(false);
                    continue;
                }
            }

            Task disconnected;
            lock (_lock)
            {
                disconnected = _disconnected.Task;
            }

            if (client.IsConnected)
            {
                await Task.WhenAny(disconnected, DelayAsync(Timeout.InfiniteTimeSpan, stop)).ConfigureAwait(false);
            }
        }
    }

    private void SignalConnected()
    {
        lock (_lock)
        {
            _connected.TrySetResult(true);
            if (_disconnected.Task.IsCompleted)
            {
                _disconnected = NewSignal();
            }
        }
    }

    private void OnDisconnected()
    {
        lock (_lock)
        {
            _disconnected.TrySetResult(true);
            if (_connected.Task.IsCompleted)
            {
                _connected = NewSignal();
            }
        }
    }

    private async Task<bool> WaitConnectedAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        Task connected;
        lock (_lock)
        {
            connected = _connected.Task;
        }

        if (IsConnected)
        {
            return true;
        }

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _stop.Token);
        Task delay = Task.Delay(timeout, linked.Token);
        Task done = await Task.WhenAny(connected, delay).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        if (done == connected)
        {
            linked.Cancel();
            return true;
        }

        return IsConnected;
    }

    private IpcClient RequireClient()
        => Volatile.Read(ref _state) == 2 ? throw new ObjectDisposedException(nameof(IpcBus)) : _client;

    private static async Task DelayAsync(TimeSpan delay, CancellationToken stop)
    {
        try
        {
            await Task.Delay(delay, stop).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
    }

    private static TaskCompletionSource<bool> NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private static string ValidateName(string name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > 100)
        {
            throw new ArgumentException("The bus name must be 1 to 100 characters.", nameof(name));
        }

        foreach (char c in name)
        {
            if (!(c is (>= 'a' and <= 'z') or (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '.' or '-' or '_'))
            {
                throw new ArgumentException("The bus name may contain only letters, digits, '.', '-' and '_'.", nameof(name));
            }
        }

        return name;
    }
}
