using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Sessions;

namespace WinIPC;

/// <summary>Settings for an <see cref="IpcActionRouter"/>.</summary>
public sealed class IpcActionRouterOptions
{
    /// <summary>
    /// Which registrations may be used at all, checked before connecting. Default: all. For example, accept only
    /// <see cref="IpcActionScope.Machine"/> entries, or only endpoints with your prefix.
    /// </summary>
    /// <remarks>
    /// <b>Security:</b> this filters claims, not identities; anyone who can write the registry can write any endpoint name.
    /// The identity checks that count are the client's <c>TrustHosts</c> rules and handshake, which run on every connect.
    /// </remarks>
    public Func<IpcActionRegistration, bool>? Filter { get; set; }

    /// <summary>
    /// Picks the order of the candidates, best first. Default: <see cref="DefaultOrder"/>. Return fewer to leave some out.
    /// </summary>
    public Func<IReadOnlyList<IpcActionRegistration>, IEnumerable<IpcActionRegistration>>? Order { get; set; }

    /// <summary>
    /// How long to try one candidate's endpoint before moving on to the next. Default 2 seconds. A host that isn't running
    /// costs up to this much, so keep it short; the client's own <c>ConnectTimeout</c> applies as well.
    /// </summary>
    public TimeSpan CandidateTimeout { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>
    /// Whether a request answered with <see cref="IpcStatus.NotFound"/> (the host has no handler: a stale registration)
    /// goes on to the next candidate. Default true.
    /// </summary>
    public bool SkipHostsWithoutHandler { get; set; } = true;

    /// <summary>
    /// Starts a registered app when none is running (registrations with an <see cref="IpcActionRegistration.Activation"/>).
    /// Default null: only running apps are used. WinIPC.Windows has <c>WindowsActivator</c>.
    /// </summary>
    /// <remarks>
    /// <b>Security:</b> starting a program named in a registry runs it with this process's rights. Per-user entries can be
    /// written by any process of the user, so a process with more rights than its user (elevated, a service) must not start
    /// them; <c>WindowsActivator</c> refuses by default. The started host is checked like any other before anything is sent.
    /// </remarks>
    public IIpcActivator? Activator { get; set; }

    /// <summary>How long to wait for a started app to accept the connection. Default 30 seconds.</summary>
    public TimeSpan ActivationTimeout { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Logger for routing decisions. Default: none.</summary>
    public IIpcLogger Logger { get; set; } = NullIpcLogger.Instance;

    /// <summary>
    /// Receives the router's security events: candidates skipped because they failed the trust rules or weren't running,
    /// and apps started or that failed to start. Default null. The clients the factory builds audit through their own
    /// <c>IpcOptions.AuditSink</c>. See <see cref="IIpcSecurityAuditSink"/> for behaviour and risks.
    /// </summary>
    public IIpcSecurityAuditSink? AuditSink { get; set; }

    /// <summary>
    /// The default order: higher <see cref="IpcActionRegistration.Priority"/> first, then <see cref="IpcActionScope.Machine"/>
    /// entries before per-user ones, then older registrations before newer ones (an app that registers later can't push
    /// an existing one aside by being newer), then by endpoint name.
    /// </summary>
    public static IEnumerable<IpcActionRegistration> DefaultOrder(IReadOnlyList<IpcActionRegistration> candidates)
        => candidates
            .OrderByDescending(r => r.Priority)
            .ThenByDescending(r => r.Scope == IpcActionScope.Machine)
            .ThenBy(r => r.RegisteredAt)
            .ThenBy(r => r.Endpoint, StringComparer.Ordinal);

    internal void Validate()
    {
        if (CandidateTimeout <= TimeSpan.Zero || CandidateTimeout > TimeSpan.FromMinutes(5))
        {
            throw new ArgumentException("CandidateTimeout must be more than zero and at most 5 minutes.");
        }

        if (ActivationTimeout < TimeSpan.FromSeconds(1) || ActivationTimeout > TimeSpan.FromMinutes(10))
        {
            throw new ArgumentException("ActivationTimeout must be between 1 second and 10 minutes.");
        }

        if (Logger is null)
        {
            throw new ArgumentException("Logger must not be null.");
        }
    }
}

/// <summary>
/// Sends to an action without naming the host, like Android's implicit intents: looks the action up in a registry, then
/// connects to the best registered app that is running and passes the client's checks.
/// </summary>
/// <remarks>
/// <para><b>Behaviour:</b> candidates come from <see cref="IIpcActionRegistry.Find"/>, filtered by
/// <see cref="IpcActionRouterOptions.Filter"/> and ranked by <see cref="IpcActionRouterOptions.Order"/>. The router tries
/// them in order and uses the first one that connects. A host that isn't running, isn't trusted by the client's rules, fails
/// the handshake or (for requests) has no handler is skipped and logged. Connections are kept, one per endpoint, and
/// reused until they drop or the router is disposed.</para>
/// <para><b>Activation:</b> with an <see cref="IpcActionRouterOptions.Activator"/>, when no registered app can be reached,
/// the router starts the first candidate that has an <see cref="IpcActionRegistration.Activation"/> and waits up to
/// <see cref="IpcActionRouterOptions.ActivationTimeout"/> for it; the message is sent once it connects. If it doesn't come
/// up, the next startable candidate is tried. Concurrent calls for the same app start it once.
/// <see cref="SendCommandToAllAsync"/> only reaches running apps.</para>
/// <para><b>Security:</b> clients come from your factory, so every connection gets the factory's <c>TrustHosts</c> rules
/// and handshake. Registrations can be written by any process that can write the registry, so without such rules any app
/// of the user could claim your action. <b>Recommendation:</b> give the factory <c>TrustHosts</c> rules (signer or package)
/// or a <c>PinnedHostKey</c> handshake, and consider a <see cref="IpcActionRouterOptions.Filter"/> that accepts only
/// <see cref="IpcActionScope.Machine"/> entries for privileged actions.</para>
/// </remarks>
public sealed class IpcActionRouter : IDisposable
{
    private readonly IIpcActionRegistry _registry;
    private readonly Func<IpcActionRegistration, IpcClient> _clientFactory;
    private readonly IpcActionRouterOptions _options;
    private readonly IIpcLogger _logger;
    private readonly Dictionary<string, Connection> _connections = new(StringComparer.Ordinal);
    private bool _disposed;

    /// <summary>Creates a router.</summary>
    /// <param name="registry">Where the actions are registered.</param>
    /// <param name="clientFactory">
    /// Builds an unconnected client for a candidate, typically
    /// <c>r => new IpcClientBuilder(r.Endpoint).UseNamedPipes().TrustHosts(...).Build()</c>. Called once per endpoint the
    /// router connects to; the router owns and disposes the client.
    /// </param>
    /// <param name="options">Settings; null for the defaults.</param>
    public IpcActionRouter(IIpcActionRegistry registry, Func<IpcActionRegistration, IpcClient> clientFactory, IpcActionRouterOptions? options = null)
    {
        _registry = registry ?? throw new ArgumentNullException(nameof(registry));
        _clientFactory = clientFactory ?? throw new ArgumentNullException(nameof(clientFactory));
        _options = options ?? new IpcActionRouterOptions();
        _options.Validate();
        _logger = AuditingLogger.Wrap(_options.Logger, _options.AuditSink, IpcSecurityAuditSource.Router, string.Empty);
    }

    /// <summary>The registered apps for <paramref name="action"/>, filtered and in the order the router would try them.</summary>
    public IReadOnlyList<IpcActionRegistration> Resolve(string action)
    {
        if (string.IsNullOrEmpty(action))
        {
            throw new ArgumentException("The action name is empty.", nameof(action));
        }

        IReadOnlyList<IpcActionRegistration> found = _registry.Find(action);
        List<IpcActionRegistration> allowed = found.Where(r => string.Equals(r.Action, action, StringComparison.Ordinal) && (_options.Filter?.Invoke(r) ?? true)).ToList();
        Func<IReadOnlyList<IpcActionRegistration>, IEnumerable<IpcActionRegistration>> order = _options.Order ?? IpcActionRouterOptions.DefaultOrder;
        return order(allowed).ToList();
    }

    /// <summary>
    /// A connected client for the best available app that handles <paramref name="action"/>, for anything the router
    /// doesn't wrap (events, files). The router owns the client: don't dispose it.
    /// </summary>
    /// <exception cref="IpcRoutingException">No registered app could be reached.</exception>
    public async Task<IpcClient> ConnectAsync(string action, CancellationToken cancellationToken = default)
    {
        var failures = new StringBuilder();
        List<IpcActionRegistration> candidates = Candidates(action);
        foreach (IpcActionRegistration candidate in candidates)
        {
            IpcClient? client = await TryConnectAsync(candidate, failures, activate: false, cancellationToken).ConfigureAwait(false);
            if (client is not null)
            {
                Routed(action, candidate);
                return client;
            }
        }

        (IpcActionRegistration Candidate, IpcClient Client)? started = await ActivateAsync(candidates, failures, cancellationToken).ConfigureAwait(false);
        if (started is { } s)
        {
            Routed(action, s.Candidate);
            return s.Client;
        }

        throw NotRouted(action, failures);
    }

    /// <summary>Sends a request to the best available app that handles <paramref name="action"/>.</summary>
    /// <returns>
    /// The response. If the app answered <see cref="IpcStatus.NotFound"/> and
    /// <see cref="IpcActionRouterOptions.SkipHostsWithoutHandler"/> is set, the next app is tried first.
    /// </returns>
    /// <remarks>
    /// A request is sent once. If the connection drops while it is in flight (the result is
    /// <see cref="IpcStatus.Disconnected"/>), the router doesn't resend it, because the app may already have acted on it;
    /// the next call reconnects. Resend yourself when the request is safe to repeat.
    /// </remarks>
    /// <exception cref="IpcRoutingException">No registered app could be reached.</exception>
    public async Task<IpcResult<TResponse>> SendAsync<TRequest, TResponse>(
        string action,
        TRequest request,
        IIpcSerializer<TRequest> requestSerializer,
        IIpcSerializer<TResponse> responseSerializer,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        // Serialized once, so the same bytes can go to a second app (and an IpcPayload is taken, as every send does).
        OutgoingBody body = Serialize(action, request, requestSerializer);
        try
        {
            var failures = new StringBuilder();
            IpcResult<TResponse>? notFound = null;
            List<IpcActionRegistration> candidates = Candidates(action);
            foreach (IpcActionRegistration candidate in candidates)
            {
                IpcClient? client = await TryConnectAsync(candidate, failures, activate: false, cancellationToken).ConfigureAwait(false);
                if (client is null)
                {
                    continue;
                }

                IpcResult<TResponse> result = await client.Requests.SendAsync(action, View(body), IpcSerializers.Payload, responseSerializer, timeout, cancellationToken).ConfigureAwait(false);
                if (result.Status == IpcStatus.NotFound && _options.SkipHostsWithoutHandler)
                {
                    Skipped(action, candidate, "it has no handler for the action", failures);
                    notFound = result;
                    continue;
                }

                Routed(action, candidate);
                return result;
            }

            // Start an app only when none could be reached; an app without the handler still answered.
            if (notFound is null && await ActivateAsync(candidates, failures, cancellationToken).ConfigureAwait(false) is { } started)
            {
                Routed(action, started.Candidate);
                return await started.Client.Requests.SendAsync(action, View(body), IpcSerializers.Payload, responseSerializer, timeout, cancellationToken).ConfigureAwait(false);
            }

            return notFound ?? throw NotRouted(action, failures);
        }
        finally
        {
            body.Release();
        }
    }

    /// <summary>Sends a command to the best available app that handles <paramref name="action"/>.</summary>
    /// <exception cref="IpcRoutingException">No registered app could be reached.</exception>
    public async Task<IpcResult> SendCommandAsync<T>(string action, T message, IIpcSerializer<T> serializer, bool requireAck = false, CancellationToken cancellationToken = default)
    {
        OutgoingBody body = Serialize(action, message, serializer);
        try
        {
            IpcClient client = await ConnectAsync(action, cancellationToken).ConfigureAwait(false);
            return await client.Commands.SendAsync(action, View(body), IpcSerializers.Payload, requireAck, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            body.Release();
        }
    }

    /// <summary>
    /// Sends a command to every registered app that handles <paramref name="action"/> and can be reached, like an Android
    /// broadcast intent. Apps that can't be reached are skipped and logged.
    /// </summary>
    /// <returns>Each reached app with its result; empty when none could be reached.</returns>
    /// <exception cref="IpcRoutingException">No app is registered for the action.</exception>
    public async Task<IReadOnlyList<KeyValuePair<IpcActionRegistration, IpcResult>>> SendCommandToAllAsync<T>(string action, T message, IIpcSerializer<T> serializer, bool requireAck = false, CancellationToken cancellationToken = default)
    {
        OutgoingBody body = Serialize(action, message, serializer);
        try
        {
            var failures = new StringBuilder();
            var results = new List<KeyValuePair<IpcActionRegistration, IpcResult>>();
            foreach (IpcActionRegistration candidate in Candidates(action))
            {
                IpcClient? client = await TryConnectAsync(candidate, failures, activate: false, cancellationToken).ConfigureAwait(false);
                if (client is null)
                {
                    continue;
                }

                IpcResult result = await client.Commands.SendAsync(action, View(body), IpcSerializers.Payload, requireAck, cancellationToken).ConfigureAwait(false);
                results.Add(new KeyValuePair<IpcActionRegistration, IpcResult>(candidate, result));
            }

            return results;
        }
        finally
        {
            body.Release();
        }
    }

    /// <summary>Disposes every client the router created.</summary>
    public void Dispose()
    {
        List<Connection> connections;
        lock (_connections)
        {
            _disposed = true;
            connections = _connections.Values.ToList();
            _connections.Clear();
        }

        foreach (Connection connection in connections)
        {
            connection.Dispose();
        }
    }

    /// <summary>
    /// Serializes once. Takes an <see cref="IpcPayload"/> even if the arguments are wrong or routing fails, as every send
    /// does; the caller releases the body.
    /// </summary>
    private static OutgoingBody Serialize<T>(string action, T message, IIpcSerializer<T> serializer)
    {
        if (serializer is null)
        {
            throw new ArgumentNullException(nameof(serializer));
        }

        if (string.IsNullOrEmpty(action))
        {
            OutgoingBody.Discard(message, serializer);
            throw new ArgumentException("The action name is empty.", nameof(action));
        }

        return OutgoingBody.Create(message, serializer);
    }

    /// <summary>A view of the body for one send; the send reads it until it completes and returns nothing to a pool.</summary>
    private static IpcPayload View(OutgoingBody body) => IpcPayload.Wrap(body.Array, body.Offset, body.Length);

    private List<IpcActionRegistration> Candidates(string action)
    {
        IReadOnlyList<IpcActionRegistration> candidates = Resolve(action);
        if (candidates.Count == 0)
        {
            _logger.Write(IpcLogLevel.Warning, IpcEventIds.ActionNotRouted, $"No app is registered for action '{action}'.");
            throw new IpcRoutingException($"No app is registered for action '{action}'.");
        }

        // The same endpoint may be registered twice (per user and per machine); try it once.
        var seen = new HashSet<string>(StringComparer.Ordinal);
        return candidates.Where(c => seen.Add(c.Endpoint)).ToList();
    }

    /// <summary>Starts the first startable candidate that comes up in time; null when none does or there is no activator.</summary>
    private async Task<(IpcActionRegistration Candidate, IpcClient Client)?> ActivateAsync(List<IpcActionRegistration> candidates, StringBuilder failures, CancellationToken cancellationToken)
    {
        if (_options.Activator is null)
        {
            return null;
        }

        foreach (IpcActionRegistration candidate in candidates.Where(c => c.Activation is not null))
        {
            IpcClient? client = await TryConnectAsync(candidate, failures, activate: true, cancellationToken).ConfigureAwait(false);
            if (client is not null)
            {
                return (candidate, client);
            }
        }

        return null;
    }

    /// <summary>
    /// The connected client for <paramref name="candidate"/>, connecting if needed; null, with the reason in
    /// <paramref name="failures"/>, when it can't be reached. With <paramref name="activate"/>, starts the app first and
    /// waits up to <see cref="IpcActionRouterOptions.ActivationTimeout"/> for it.
    /// </summary>
    private async Task<IpcClient?> TryConnectAsync(IpcActionRegistration candidate, StringBuilder failures, bool activate, CancellationToken cancellationToken)
    {
        Connection connection;
        lock (_connections)
        {
            if (_disposed)
            {
                throw new ObjectDisposedException(nameof(IpcActionRouter));
            }

            if (!_connections.TryGetValue(candidate.Endpoint, out connection!))
            {
                connection = new Connection();
                _connections.Add(candidate.Endpoint, connection);
            }
        }

        // One caller at a time per endpoint, so concurrent calls connect, and start the app, once. A caller that waited
        // while another one failed doesn't try again: it would only wait out the same timeout.
        int failuresBefore = Volatile.Read(ref activate ? ref connection.ActivationFailures : ref connection.Failures);
        await connection.Gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        bool failed = false;
        try
        {
            if (connection.Client is { IsConnected: true } connected)
            {
                return connected;
            }

            if (Volatile.Read(ref activate ? ref connection.ActivationFailures : ref connection.Failures) != failuresBefore)
            {
                Skipped(candidate.Action, candidate, activate ? "starting it just failed for another call" : "it just failed for another call", failures);
                return null;
            }

            failed = true; // until a client connects

            connection.Client?.Dispose();
            connection.Client = null;
            if (activate && !await StartAsync(candidate, failures, cancellationToken).ConfigureAwait(false))
            {
                return null;
            }

            IpcClient client;
            try
            {
                client = _clientFactory(candidate) ?? throw new InvalidOperationException("The client factory returned null.");
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Skipped(candidate.Action, candidate, "the client factory failed: " + ex.Message, failures);
                return null;
            }

            TimeSpan budget = activate ? _options.ActivationTimeout : _options.CandidateTimeout;
            using var attempt = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            attempt.CancelAfter(budget);
            while (true)
            {
                try
                {
                    await client.ConnectAsync(attempt.Token).ConfigureAwait(false);
                    lock (_connections)
                    {
                        if (_disposed)
                        {
                            // Dispose ran while this connect was in flight; it couldn't see this client.
                            client.Dispose();
                            throw new ObjectDisposedException(nameof(IpcActionRouter));
                        }

                        connection.Client = client;
                    }

                    failed = false;
                    return client;
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    client.Dispose();
                    Skipped(candidate.Action, candidate, (activate ? "it was started but didn't answer within " : "it didn't answer within ") + Seconds(budget), failures);
                    return null;
                }
                catch (Exception ex) when (activate && ex is TimeoutException or System.IO.IOException)
                {
                    // A started app may take a while to listen: keep trying until the activation timeout.
                }
                catch (Exception ex) when (ex is IpcException or TimeoutException or System.IO.IOException or UnauthorizedAccessException)
                {
                    client.Dispose();
                    Skipped(candidate.Action, candidate, ex.GetType().Name + ": " + ex.Message, failures);
                    return null;
                }
                catch
                {
                    client.Dispose();
                    throw;
                }

                try
                {
                    await Task.Delay(100, attempt.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    client.Dispose();
                    Skipped(candidate.Action, candidate, "it was started but didn't answer within " + Seconds(budget), failures);
                    return null;
                }
            }
        }
        finally
        {
            if (failed && !cancellationToken.IsCancellationRequested)
            {
                Interlocked.Increment(ref activate ? ref connection.ActivationFailures : ref connection.Failures);
            }

            connection.Gate.Release();
        }
    }

    /// <summary>Asks the activator to start the candidate's app; false, with the reason recorded, if that fails.</summary>
    private async Task<bool> StartAsync(IpcActionRegistration candidate, StringBuilder failures, CancellationToken cancellationToken)
    {
        try
        {
            await _options.Activator!.ActivateAsync(candidate.Clone(), cancellationToken).ConfigureAwait(false);
            _logger.Write(IpcLogLevel.Information, IpcEventIds.ActionAppActivated, $"Started '{candidate.Endpoint}' ({candidate.Scope}, {candidate.Activation}) for action '{candidate.Action}'.");
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            _logger.Write(IpcLogLevel.Warning, IpcEventIds.ActionActivationFailed, $"Couldn't start '{candidate.Endpoint}' ({candidate.Scope}) for action '{candidate.Action}'.", ex);
            Skipped(candidate.Action, candidate, "starting it failed: " + ex.Message, failures);
            return false;
        }
    }

    private static string Seconds(TimeSpan time) => time.TotalSeconds.ToString("0.###", System.Globalization.CultureInfo.InvariantCulture) + " s";

    private void Routed(string action, IpcActionRegistration candidate)
        => _logger.Write(IpcLogLevel.Debug, IpcEventIds.ActionRouted, $"Action '{action}' routed to '{candidate.Endpoint}' ({candidate.Scope}).");

    private void Skipped(string action, IpcActionRegistration candidate, string reason, StringBuilder failures)
    {
        _logger.Write(IpcLogLevel.Warning, IpcEventIds.ActionCandidateSkipped, $"Skipped '{candidate.Endpoint}' ({candidate.Scope}) for action '{action}': {reason}.");
        failures.Append(failures.Length == 0 ? string.Empty : "; ").Append('\'').Append(candidate.Endpoint).Append("': ").Append(reason);
    }

    private IpcRoutingException NotRouted(string action, StringBuilder failures)
    {
        string message = $"No registered app for action '{action}' could be reached: {failures}.";
        _logger.Write(IpcLogLevel.Warning, IpcEventIds.ActionNotRouted, message);
        return new IpcRoutingException(message);
    }

    private sealed class Connection : IDisposable
    {
#pragma warning disable SA1401 // Fields, so callers can pass them by reference to Interlocked and Volatile.
        public int Failures;
        public int ActivationFailures;
#pragma warning restore SA1401

        public SemaphoreSlim Gate { get; } = new(1, 1);

        public IpcClient? Client { get; set; }

        public void Dispose()
        {
            Client?.Dispose();
            Client = null;
        }
    }
}
