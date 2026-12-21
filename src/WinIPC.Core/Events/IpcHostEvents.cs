using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Events;
using WinIPC.Internal;
using WinIPC.Protocol;
using WinIPC.Sessions;

namespace WinIPC;

/// <summary>
/// Broadcast events on the host. The host declares each topic and its rules; clients subscribe and, where a topic allows
/// it, publish through the host. Every event carries a sender stamped by the host from the publisher's verified session.
/// </summary>
public sealed class IpcHostEvents : IIpcEventEndpoint
{
    private const string DeniedSubscribe = "Not allowed to subscribe to this topic.";
    private const string DeniedPublish = "Not allowed to publish to this topic.";

    private readonly IpcHostOptions _options;
    private readonly IIpcLogger _logger;
    private readonly ConcurrentDictionary<string, TopicState> _topics = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<long, PeerState> _peers = new();
    private readonly EventDispatcher _local;
    private readonly Lazy<IpcEventSender> _hostSender;

    internal IpcHostEvents(IpcHostOptions options)
    {
        _options = options;
        _logger = options.ActiveLogger;
        _local = new EventDispatcher(options);
        _hostSender = new Lazy<IpcEventSender>(() =>
        {
            using Process self = Process.GetCurrentProcess();
            return new IpcEventSender(true, 0, self.Id, null, _options.AppName);
        });
    }

    bool IIpcEventEndpoint.IsHost => true;

    /// <summary>The declared topic names.</summary>
    public IReadOnlyCollection<string> Topics => new List<string>(_topics.Keys);

    /// <summary>
    /// Declares a topic. Clients can only use declared topics. By default only the host publishes and any client may
    /// subscribe; change that with <paramref name="configure"/>.
    /// </summary>
    /// <param name="name">The topic name, at most 256 UTF-8 bytes. Case-sensitive.</param>
    /// <param name="configure">Changes the topic's settings. They can't change after this call.</param>
    /// <exception cref="InvalidOperationException">The topic is already declared.</exception>
    public IpcHostEvents Topic(string name, Action<IpcTopicOptions>? configure = null)
    {
        byte[] action = FrameCodec.EncodeAction(name);
        var options = new IpcTopicOptions();
        configure?.Invoke(options);
        options = options.Copy();
        options.Validate(name);
        if (options.MaxMessageSize > _options.MaxMessageSize)
        {
            throw new ArgumentException($"Topic '{name}': MaxMessageSize must not exceed the host's MaxMessageSize ({_options.MaxMessageSize}).");
        }

        if (!_topics.TryAdd(name, new TopicState(name, action, options)))
        {
            throw new InvalidOperationException($"Topic '{name}' is already declared.");
        }

        return this;
    }

    /// <summary>
    /// Publishes an event to every subscriber of a declared topic: connected clients and handlers in this process.
    /// Never waits for slow subscribers; their queues apply the topic's slow-consumer policy.
    /// </summary>
    /// <returns>The number of client sessions the event was queued for.</returns>
    public int Publish<T>(string topic, T message, IIpcSerializer<T> serializer)
    {
        if (serializer is null)
        {
            throw new ArgumentNullException(nameof(serializer));
        }

        TopicState state = Find(topic);
        byte[] body = serializer.Serialize(message);
        if (body.Length > state.Options.MaxMessageSize)
        {
            throw new IpcException($"The event is {body.Length} bytes; topic '{topic}' allows at most {state.Options.MaxMessageSize}.");
        }

        return FanOut(state, _hostSender.Value, body, null);
    }

    /// <summary>Handles events on a declared topic inside the host process, from the host itself and from clients.</summary>
    public IpcSubscription Subscribe<T>(string topic, IIpcSerializer<T> serializer, Func<T, IpcEventContext, CancellationToken, Task> handler)
        => AddLocal(topic, new EventHandlerEntry<T>(serializer, handler));

    /// <summary>Handles events on a declared topic inside the host process, from the host itself and from clients.</summary>
    public IpcSubscription Subscribe<T>(string topic, IIpcSerializer<T> serializer, Action<T, IpcEventContext> handler)
        => AddLocal(topic, EventHandlerEntry<T>.From(serializer, handler));

    /// <summary>The number of client sessions subscribed to a topic.</summary>
    public int SubscriberCount(string topic) => Find(topic).Subscribers.Count;

    internal void RemoveSession(IIpcSession session)
    {
        if (!_peers.TryRemove(session.Id, out PeerState? peer))
        {
            return;
        }

        lock (peer.Lock)
        {
            foreach (string topic in peer.Topics)
            {
                if (_topics.TryGetValue(topic, out TopicState? state))
                {
                    state.Subscribers.TryRemove(session.Id, out _);
                }
            }

            peer.Topics.Clear();
        }
    }

    internal void Stop() => _local.Stop();

    private IpcSubscription AddLocal(string topic, EventHandlerEntry entry)
    {
        Find(topic);
        _local.Add(topic, entry);
        return new IpcSubscription(topic, () => _local.Remove(topic, entry));
    }

    private TopicState Find(string topic)
    {
        if (topic is null)
        {
            throw new ArgumentNullException(nameof(topic));
        }

        return _topics.TryGetValue(topic, out TopicState? state) ? state : throw new ArgumentException($"Topic '{topic}' is not declared. Declare it with Topic() first.", nameof(topic));
    }

    private int FanOut(TopicState state, IpcEventSender sender, byte[] body, IpcSession? publisher)
    {
        byte[] payload = EventCodec.Encode(sender, body);

        // One frame for every subscriber: it is immutable, and each session writes it with its own sequence number and tag.
        var frame = new OutgoingFrame(FrameKind.Event, 0, payload, state.Action);
        int delivered = 0;

        // The lock keeps the sticky event and live events in order for a client that subscribes right now.
        lock (state.Lock)
        {
            if (state.Options.Sticky)
            {
                state.StickyFrame = frame;
                state.StickyBodyLength = body.Length;
            }

            foreach (IpcSession session in state.Subscribers.Values)
            {
                if (Deliver(state, session, frame, body.Length))
                {
                    delivered++;
                }
            }
        }

        _local.Post(state.Name, sender, payload, payload.Length - body.Length, publisher);
        return delivered;
    }

    private bool Deliver(TopicState state, IpcSession session, OutgoingFrame frame, int bodyLength)
    {
        if (!session.IsConnected)
        {
            state.Subscribers.TryRemove(session.Id, out _);
            return false;
        }

        // Rules can change after subscribing (UpdatePeerValidator); check on every delivery.
        if (!Allows(state.Options.Subscribe, state.Options.SubscribePermission, session))
        {
            _logger.Write(IpcLogLevel.Warning, IpcEventIds.EventDenied, $"Removed {session.Peer} from '{state.Name}': it no longer may subscribe.");
            Unsubscribe(state, session);
            session.NotifyUnsubscribed(state.Action);
            return false;
        }

        if (bodyLength > session.PeerMaxMessageSize)
        {
            _logger.Write(IpcLogLevel.Warning, IpcEventIds.EventDropped, $"Skipped an event on '{state.Name}' for {session.Peer}: {bodyLength} bytes is more than it accepts ({session.PeerMaxMessageSize}).");
            return false;
        }

        return session.EnqueueEvent(state.Name, frame, state.Options.MaxQueuedEvents, state.Options.SlowConsumer);
    }

    private static bool Allows(IpcTopicAccess access, string? permission, IpcSession session) => access switch
    {
        IpcTopicAccess.AnyPeer => true,
        IpcTopicAccess.Permission => session.HasPermission(permission!),
        _ => false,
    };

    private void Unsubscribe(TopicState state, IpcSession session)
    {
        state.Subscribers.TryRemove(session.Id, out _);
        if (_peers.TryGetValue(session.Id, out PeerState? peer))
        {
            lock (peer.Lock)
            {
                peer.Topics.Remove(state.Name);
            }
        }
    }

    // ---------------------------------------------------------------- frames from clients (read loop; must not block)

    void IIpcEventEndpoint.OnSubscribe(IpcSession session, Frame frame)
    {
        string topic = frame.Action;
        if (!_topics.TryGetValue(topic, out TopicState? state) || !Allows(state.Options.Subscribe, state.Options.SubscribePermission, session))
        {
            // The client gets the same answer for unknown and forbidden topics, so it can't probe which exist.
            _logger.Write(IpcLogLevel.Warning, IpcEventIds.EventDenied, $"Refused subscription to '{topic}' from {session.Peer}: {(state is null ? "the topic is not declared" : "it lacks access")}.");
            session.SendResult(FrameKind.SubscribeAck, frame.CorrelationId, ResultCodec.EncodeFailure(IpcStatus.Denied, IpcErrorCodes.None, DeniedSubscribe));
            return;
        }

        PeerState peer = _peers.GetOrAdd(session.Id, _ => new PeerState());
        lock (peer.Lock)
        {
            if (!peer.Topics.Contains(topic))
            {
                if (peer.Topics.Count >= _options.MaxSubscriptionsPerSession)
                {
                    _logger.Write(IpcLogLevel.Warning, IpcEventIds.EventDenied, $"Refused subscription to '{topic}' from {session.Peer}: it already has {_options.MaxSubscriptionsPerSession} subscriptions.");
                    session.SendResult(FrameKind.SubscribeAck, frame.CorrelationId, ResultCodec.EncodeFailure(IpcStatus.Busy, IpcErrorCodes.None, "Too many subscriptions."));
                    return;
                }

                peer.Topics.Add(topic);
            }
        }

        lock (state.Lock)
        {
            state.Subscribers[session.Id] = session;
            session.SendResult(FrameKind.SubscribeAck, frame.CorrelationId, ResultCodec.EncodeSuccess(Array.Empty<byte>()));
            if (state.StickyFrame is OutgoingFrame sticky)
            {
                Deliver(state, session, sticky, state.StickyBodyLength);
            }
        }

        // The session may have closed before it was added; RemoveSession has then already run.
        if (!session.IsConnected)
        {
            RemoveSession(session);
        }
    }

    void IIpcEventEndpoint.OnUnsubscribe(IpcSession session, Frame frame)
    {
        if (_topics.TryGetValue(frame.Action, out TopicState? state))
        {
            Unsubscribe(state, session);
        }
    }

    void IIpcEventEndpoint.OnPublish(IpcSession session, Frame frame)
    {
        bool ack = frame.HasFlag(FrameFlags.AckRequired);
        string topic = frame.Action;
        if (!_topics.TryGetValue(topic, out TopicState? state) || !Allows(state.Options.Publish, state.Options.PublishPermission, session))
        {
            _logger.Write(IpcLogLevel.Warning, IpcEventIds.EventDenied, $"Refused an event on '{topic}' from {session.Peer}: {(state is null ? "the topic is not declared" : "it lacks access")}.");
            Answer(session, frame, ack, ResultCodec.EncodeFailure(IpcStatus.Denied, IpcErrorCodes.None, DeniedPublish));
            return;
        }

        if (frame.Payload.Length > state.Options.MaxMessageSize)
        {
            _logger.Write(IpcLogLevel.Warning, IpcEventIds.EventDenied, $"Refused an event on '{topic}' from {session.Peer}: {frame.Payload.Length} bytes is more than the topic allows ({state.Options.MaxMessageSize}).");
            Answer(session, frame, ack, ResultCodec.EncodeFailure(IpcStatus.Error, IpcErrorCodes.InvalidPayload, "The event is larger than the topic allows."));
            return;
        }

        if (state.Options.PublishRatePerSecond > 0)
        {
            PeerState peer = _peers.GetOrAdd(session.Id, _ => new PeerState());
            bool allowed;
            lock (peer.Lock)
            {
                if (!peer.Buckets.TryGetValue(topic, out TokenBucket? bucket))
                {
                    bucket = new TokenBucket(state.Options.PublishRatePerSecond, state.Options.PublishBurst);
                    peer.Buckets[topic] = bucket;
                }

                allowed = bucket.TryTake();
            }

            if (!session.IsConnected)
            {
                RemoveSession(session);
            }

            if (!allowed)
            {
                _logger.Write(IpcLogLevel.Debug, IpcEventIds.EventDenied, $"Refused an event on '{topic}' from {session.Peer}: over the publish rate limit.");
                Answer(session, frame, ack, ResultCodec.EncodeFailure(IpcStatus.Busy, IpcErrorCodes.None, "Publishing too fast."));
                return;
            }
        }

        var sender = new IpcEventSender(false, session.Id, session.Peer.ProcessId, session.Peer.Identity?.PackageFamilyName, session.PeerAppName);
        FanOut(state, sender, frame.Payload, session);
        Answer(session, frame, ack, ResultCodec.EncodeSuccess(Array.Empty<byte>()));
    }

    void IIpcEventEndpoint.OnEvent(IpcSession session, Frame frame) => throw new IpcProtocolViolationException("Unexpected Event frame on the host.");

    private static void Answer(IpcSession session, Frame frame, bool ack, byte[] result)
    {
        if (ack)
        {
            session.SendResult(FrameKind.PublishAck, frame.CorrelationId, result);
        }
    }

    private sealed class TopicState
    {
        public TopicState(string name, byte[] action, IpcTopicOptions options)
        {
            Name = name;
            Action = action;
            Options = options;
        }

        public string Name { get; }

        public byte[] Action { get; }

        public IpcTopicOptions Options { get; }

        public object Lock { get; } = new();

        public ConcurrentDictionary<long, IpcSession> Subscribers { get; } = new();

        public OutgoingFrame? StickyFrame { get; set; }

        public int StickyBodyLength { get; set; }
    }

    private sealed class PeerState
    {
        public object Lock { get; } = new();

        public HashSet<string> Topics { get; } = new(StringComparer.Ordinal);

        public Dictionary<string, TokenBucket> Buckets { get; } = new(StringComparer.Ordinal);
    }

    private sealed class TokenBucket
    {
        private readonly double _ratePerMs;
        private readonly double _capacity;
        private double _tokens;
        private long _lastMs;

        public TokenBucket(int ratePerSecond, int burst)
        {
            _ratePerMs = ratePerSecond / 1000.0;
            _capacity = burst;
            _tokens = burst;
            _lastMs = MonotonicClock.NowMs;
        }

        public bool TryTake()
        {
            long now = MonotonicClock.NowMs;
            _tokens = Math.Min(_capacity, _tokens + ((now - _lastMs) * _ratePerMs));
            _lastMs = now;
            if (_tokens < 1)
            {
                return false;
            }

            _tokens--;
            return true;
        }
    }
}
