using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Events;
using WinIPC.Internal;
using WinIPC.Protocol;
using WinIPC.Sessions;

namespace WinIPC;

/// <summary>
/// Events on a client: subscribe to the host's topics and publish where the host allows it. Subscriptions survive a
/// reconnect: <see cref="IpcClient.ConnectAsync"/> subscribes again to every topic that still has handlers.
/// </summary>
public sealed class IpcClientEvents : IIpcEventEndpoint
{
    private readonly IpcClient _client;
    private readonly IIpcLogger _logger;
    private readonly EventDispatcher _dispatcher;
    private readonly object _lock = new();
    private readonly EventSenderCache _senders = new();

    // Topic → the Subscribe exchange with the current session (pending or done). Missing: not subscribed on the host.
    private readonly Dictionary<string, Task<IpcResult>> _remote = new(StringComparer.Ordinal);

    // The session the entries in _remote belong to.
    private IpcSession? _remoteSession;

    internal IpcClientEvents(IpcClient client, IpcClientOptions options)
    {
        _client = client;
        _logger = options.ActiveLogger;
        _dispatcher = new EventDispatcher(options);
    }

    bool IIpcEventEndpoint.IsHost => false;

    /// <summary>
    /// Subscribes to a topic. When connected, waits for the host's answer and throws when it refuses. When not connected,
    /// the handler is kept and the client subscribes on the next <see cref="IpcClient.ConnectAsync"/>.
    /// Several handlers for one topic share one subscription on the host.
    /// </summary>
    /// <exception cref="IpcRequestFailedException">The host refused (the topic doesn't exist or the client lacks access).</exception>
    public Task<IpcSubscription> SubscribeAsync<T>(string topic, IIpcSerializer<T> serializer, Func<T, IpcEventContext, CancellationToken, Task> handler, CancellationToken cancellationToken = default)
        => AddAsync(topic, new EventHandlerEntry<T>(serializer, handler), cancellationToken);

    /// <summary>Subscribes to a topic with a synchronous handler. See the async overload.</summary>
    public Task<IpcSubscription> SubscribeAsync<T>(string topic, IIpcSerializer<T> serializer, Action<T, IpcEventContext> handler, CancellationToken cancellationToken = default)
        => AddAsync(topic, EventHandlerEntry<T>.From(serializer, handler), cancellationToken);

    /// <summary>
    /// Publishes an event through the host, which sends it to every subscriber of the topic, including this client if it
    /// subscribed. The topic must allow clients to publish.
    /// </summary>
    /// <param name="topic">The topic.</param>
    /// <param name="message">The event.</param>
    /// <param name="serializer">Serializer for the event.</param>
    /// <param name="requireAck">When true, waits for the host's answer (for example <see cref="IpcStatus.Denied"/>). When false, completes once written.</param>
    /// <param name="cancellationToken">Cancels waiting.</param>
    public Task<IpcResult> PublishAsync<T>(string topic, T message, IIpcSerializer<T> serializer, bool requireAck = false, CancellationToken cancellationToken = default)
    {
        FrameCodec.EncodeAction(topic);
        if (serializer is null)
        {
            throw new ArgumentNullException(nameof(serializer));
        }

        if (_client.CurrentSession is not IpcSession session)
        {
            return Task.FromResult(new IpcResult(IpcStatus.Disconnected, IpcErrorCodes.None, "The client is not connected."));
        }

        return session.PublishRemoteAsync(topic, serializer.Serialize(message), requireAck, cancellationToken);
    }

    private async Task<IpcSubscription> AddAsync(string topic, EventHandlerEntry entry, CancellationToken cancellationToken)
    {
        FrameCodec.EncodeAction(topic);
        cancellationToken.ThrowIfCancellationRequested();
        Task<IpcResult> remote;
        lock (_lock)
        {
            _dispatcher.Add(topic, entry);
            if (!_remote.TryGetValue(topic, out remote!))
            {
                remote = StartSubscribe(topic);
            }
        }

        IpcResult result;
        try
        {
            result = await remote.WaitWithCancellationAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            Remove(topic, entry);
            throw;
        }

        if (result.Status == IpcStatus.Disconnected)
        {
            // Kept locally; ConnectAsync subscribes again.
            Forget(topic, remote);
        }
        else if (!result.IsSuccess)
        {
            Forget(topic, remote);
            Remove(topic, entry);
            throw new IpcRequestFailedException(result.Status, result.ErrorCode, $"Subscribing to '{topic}' failed: {result.ErrorMessage}");
        }

        return new IpcSubscription(topic, () => Remove(topic, entry));
    }

    /// <summary>Sends Subscribe on the current session. Call with the lock held.</summary>
    private Task<IpcResult> StartSubscribe(string topic)
    {
        var session = _client.CurrentSession as IpcSession;
        if (!ReferenceEquals(session, _remoteSession))
        {
            // Entries from an earlier session are stale.
            _remote.Clear();
            _remoteSession = session;
        }

        Task<IpcResult> remote = session is not null
            ? session.SubscribeRemoteAsync(topic, CancellationToken.None)
            : Task.FromResult(new IpcResult(IpcStatus.Disconnected, IpcErrorCodes.None, "The client is not connected."));
        _remote[topic] = remote;
        return remote;
    }

    private void Forget(string topic, Task<IpcResult> remote)
    {
        lock (_lock)
        {
            if (_remote.TryGetValue(topic, out Task<IpcResult>? current) && ReferenceEquals(current, remote))
            {
                _remote.Remove(topic);
            }
        }
    }

    private void Remove(string topic, EventHandlerEntry entry)
    {
        lock (_lock)
        {
            if (!_dispatcher.Remove(topic, entry) || !_remote.TryGetValue(topic, out Task<IpcResult>? remote))
            {
                return;
            }

            _remote.Remove(topic);
            if (remote.IsCompleted)
            {
                if (remote.Result.IsSuccess)
                {
                    (_client.CurrentSession as IpcSession)?.UnsubscribeRemote(topic);
                }

                return;
            }

            // The host may still accept the pending Subscribe; undo it then, unless someone subscribed again meanwhile.
            _ = remote.ContinueWith(
                t =>
                {
                    lock (_lock)
                    {
                        if (t.Result.IsSuccess && !_remote.ContainsKey(topic))
                        {
                            (_client.CurrentSession as IpcSession)?.UnsubscribeRemote(topic);
                        }
                    }
                },
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously | TaskContinuationOptions.OnlyOnRanToCompletion,
                TaskScheduler.Default);
        }
    }

    /// <summary>Subscribes the new session to every topic that has handlers. Failures are logged.</summary>
    internal async Task ResubscribeAsync()
    {
        var started = new List<KeyValuePair<string, Task<IpcResult>>>();
        lock (_lock)
        {
            foreach (string topic in _dispatcher.Topics())
            {
                if (!_remote.ContainsKey(topic))
                {
                    started.Add(new KeyValuePair<string, Task<IpcResult>>(topic, StartSubscribe(topic)));
                }
            }
        }

        foreach (KeyValuePair<string, Task<IpcResult>> pair in started)
        {
            IpcResult result = await pair.Value.ConfigureAwait(false);
            if (!result.IsSuccess)
            {
                Forget(pair.Key, pair.Value);
                if (result.Status != IpcStatus.Disconnected)
                {
                    _logger.Write(IpcLogLevel.Warning, IpcEventIds.EventDenied, $"Subscribing again to '{pair.Key}' failed: {result.Status} {result.ErrorMessage}");
                }
            }
        }
    }

    /// <summary>A session ended: nothing is subscribed on the host through it any more.</summary>
    internal void Reset(IIpcSession session)
    {
        lock (_lock)
        {
            // A late callback from an old session must not wipe the new session's entries.
            if (ReferenceEquals(session, _remoteSession))
            {
                _remote.Clear();
                _remoteSession = null;
            }
        }
    }

    internal void Stop() => _dispatcher.Stop();

    void IIpcEventEndpoint.OnEvent(IpcSession session, Frame frame)
    {
        IpcEventSender sender = EventCodec.Decode(frame.Payload, out int bodyOffset, _senders);
        _dispatcher.Post(frame.Action, sender, frame.Payload, bodyOffset, session);
    }

    void IIpcEventEndpoint.OnSubscribe(IpcSession session, Frame frame) => throw new IpcProtocolViolationException("Unexpected Subscribe frame on a client.");

    /// <summary>The host ended a subscription (access revoked). Handlers stay; the next subscribe or connect asks again.</summary>
    void IIpcEventEndpoint.OnUnsubscribe(IpcSession session, Frame frame)
    {
        lock (_lock)
        {
            if (!ReferenceEquals(session, _remoteSession) || !_remote.Remove(frame.Action))
            {
                return;
            }
        }

        _logger.Write(IpcLogLevel.Warning, IpcEventIds.EventDenied, $"The host ended the subscription to '{frame.Action}'.");
    }

    void IIpcEventEndpoint.OnPublish(IpcSession session, Frame frame) => throw new IpcProtocolViolationException("Unexpected Publish frame on a client.");
}
