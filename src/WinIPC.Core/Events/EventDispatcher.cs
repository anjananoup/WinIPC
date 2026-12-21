using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using WinIPC.Internal;

namespace WinIPC.Events;

internal abstract class EventHandlerEntry
{
    public abstract Task InvokeAsync(byte[] payload, int bodyOffset, IpcEventContext context, CancellationToken cancellationToken);
}

internal sealed class EventHandlerEntry<T> : EventHandlerEntry
{
    private readonly IIpcSerializer<T> _serializer;
    private readonly Func<T, IpcEventContext, CancellationToken, Task> _handler;

    public EventHandlerEntry(IIpcSerializer<T> serializer, Func<T, IpcEventContext, CancellationToken, Task> handler)
    {
        _serializer = serializer ?? throw new ArgumentNullException(nameof(serializer));
        _handler = handler ?? throw new ArgumentNullException(nameof(handler));
    }

    public static EventHandlerEntry<T> From(IIpcSerializer<T> serializer, Action<T, IpcEventContext> handler)
    {
        if (handler is null)
        {
            throw new ArgumentNullException(nameof(handler));
        }

        return new EventHandlerEntry<T>(serializer, (message, context, _) =>
        {
            handler(message, context);
            return Task.CompletedTask;
        });
    }

    public override Task InvokeAsync(byte[] payload, int bodyOffset, IpcEventContext context, CancellationToken cancellationToken)
    {
        T message = _serializer.Deserialize(new ReadOnlySpan<byte>(payload, bodyOffset, payload.Length - bodyOffset));
        return _handler(message, context, cancellationToken);
    }
}

/// <summary>
/// Local event handlers by topic, and one loop that runs them in the order events arrived. A slow handler delays later
/// events; when the queue is full (by count or by bytes), new events are dropped and logged.
/// </summary>
#pragma warning disable CA1001 // _stop is never disposed: handlers may still hold its token after Stop.
internal sealed class EventDispatcher
#pragma warning restore CA1001
{
    private static readonly EventHandlerEntry[] None = Array.Empty<EventHandlerEntry>();

    private readonly object _lock = new();
    private readonly Dictionary<string, EventHandlerEntry[]> _handlers = new(StringComparer.Ordinal);
    private readonly Channel<QueuedEvent> _queue;
    private readonly CancellationTokenSource _stop = new();
    private readonly IIpcLogger _logger;
    private readonly IpcOptions _options;
    private readonly long _maxQueuedBytes;
    private long _queuedBytes;
    private int _started;

    public EventDispatcher(IpcOptions options)
    {
        _options = options;
        _logger = options.ActiveLogger;
        _maxQueuedBytes = options.MaxQueuedReceivedEventBytes;
        _queue = Channel.CreateBounded<QueuedEvent>(new BoundedChannelOptions(options.MaxQueuedReceivedEvents)
        {
            SingleReader = true,
            FullMode = BoundedChannelFullMode.Wait, // TryWrite fails when full; nothing waits.
        });
    }

    /// <summary>Adds a handler. Returns true when it is the first one for the topic.</summary>
    public bool Add(string topic, EventHandlerEntry entry)
    {
        lock (_lock)
        {
            EventHandlerEntry[] current = _handlers.TryGetValue(topic, out EventHandlerEntry[]? list) ? list : None;
            var next = new EventHandlerEntry[current.Length + 1];
            current.CopyTo(next, 0);
            next[current.Length] = entry;
            _handlers[topic] = next;
            return current.Length == 0;
        }
    }

    /// <summary>Removes a handler. Returns true when the topic has no handlers left.</summary>
    public bool Remove(string topic, EventHandlerEntry entry)
    {
        lock (_lock)
        {
            if (!_handlers.TryGetValue(topic, out EventHandlerEntry[]? current))
            {
                return false;
            }

            int index = Array.IndexOf(current, entry);
            if (index < 0)
            {
                return false;
            }

            if (current.Length == 1)
            {
                _handlers.Remove(topic);
                return true;
            }

            var next = new EventHandlerEntry[current.Length - 1];
            Array.Copy(current, 0, next, 0, index);
            Array.Copy(current, index + 1, next, index, current.Length - index - 1);
            _handlers[topic] = next;
            return false;
        }
    }

    public List<string> Topics()
    {
        lock (_lock)
        {
            return new List<string>(_handlers.Keys);
        }
    }

    private EventHandlerEntry[] Snapshot(string topic)
    {
        lock (_lock)
        {
            return _handlers.TryGetValue(topic, out EventHandlerEntry[]? list) ? list : None;
        }
    }

    public void Post(string topic, IpcEventSender sender, byte[] payload, int bodyOffset, IIpcSession? session)
    {
        if (Snapshot(topic).Length == 0)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _started, 1, 0) == 0)
        {
            _ = Task.Run(LoopAsync);
        }

        if (!TryReserve(payload.Length))
        {
            if (!_stop.IsCancellationRequested)
            {
                _logger.Write(IpcLogLevel.Warning, IpcEventIds.EventDropped, $"Dropped an event on '{topic}' from {sender}: received events of more than {_maxQueuedBytes} bytes are waiting for handlers.");
            }

            return;
        }

        if (!_queue.Writer.TryWrite(new QueuedEvent(topic, sender, payload, bodyOffset, session)))
        {
            Interlocked.Add(ref _queuedBytes, -payload.Length);
            if (!_stop.IsCancellationRequested)
            {
                _logger.Write(IpcLogLevel.Warning, IpcEventIds.EventDropped, $"Dropped an event on '{topic}' from {sender}: {_options.MaxQueuedReceivedEvents} received events are waiting for handlers.");
            }
        }
    }

    /// <summary>Bytes of events queued or being handled. For tests.</summary>
    internal long QueuedBytes => Interlocked.Read(ref _queuedBytes);

    /// <summary>
    /// Counts an event against the byte budget. An event that doesn't fit is refused, except when nothing is queued, so
    /// one event larger than the budget can still get through.
    /// </summary>
    private bool TryReserve(int size)
    {
        while (true)
        {
            long current = Interlocked.Read(ref _queuedBytes);
            if (current > 0 && current + size > _maxQueuedBytes)
            {
                return false;
            }

            if (Interlocked.CompareExchange(ref _queuedBytes, current + size, current) == current)
            {
                return true;
            }
        }
    }

    public void Stop()
    {
        _queue.Writer.TryComplete();
        try
        {
            _stop.Cancel();
        }
#pragma warning disable CA1031 // Callbacks registered by handlers must not stop the shutdown.
        catch
        {
        }
#pragma warning restore CA1031
    }

    private async Task LoopAsync()
    {
        CancellationToken token = _stop.Token;
        SynchronizationContext? context = _options.HandlerSynchronizationContext;
        try
        {
            while (await _queue.Reader.WaitToReadAsync(token).ConfigureAwait(false))
            {
                while (_queue.Reader.TryRead(out QueuedEvent? item))
                {
                    try
                    {
                        var eventContext = new IpcEventContext(item.Topic, item.Sender, item.Session);
                        foreach (EventHandlerEntry entry in Snapshot(item.Topic))
                        {
                            // The loop already runs on the thread pool, so without a synchronization context the handler
                            // is called right here: one that finishes synchronously costs no task, closure or thread hop.
                            Task pending;
                            try
                            {
                                pending = context is null
                                    ? entry.InvokeAsync(item.Payload, item.BodyOffset, eventContext, token)
                                    : RunOnContext(context, entry, item, eventContext, token);
                            }
#pragma warning disable CA1031 // Event handler failures are logged; there is nobody to report them to.
                            catch (Exception ex) when (!(ex is OperationCanceledException && token.IsCancellationRequested))
#pragma warning restore CA1031
                            {
                                LogFailure(item.Topic, ex);
                                continue;
                            }

                            if (pending.Status != TaskStatus.RanToCompletion)
                            {
                                await AwaitHandlerAsync(pending, item.Topic, token).ConfigureAwait(false);
                            }
                        }
                    }
                    finally
                    {
                        // The payload stays referenced until its handlers are done, so it counts until then.
                        Interlocked.Add(ref _queuedBytes, -item.Payload.Length);
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private static Task<bool> RunOnContext(SynchronizationContext context, EventHandlerEntry entry, QueuedEvent item, IpcEventContext eventContext, CancellationToken token)
        => HandlerInvoker.Run(
            context,
            async () =>
            {
                await entry.InvokeAsync(item.Payload, item.BodyOffset, eventContext, token).ConfigureAwait(false);
                return true;
            });

    private async Task AwaitHandlerAsync(Task pending, string topic, CancellationToken token)
    {
        try
        {
            await pending.ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // Event handler failures are logged; there is nobody to report them to.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogFailure(topic, ex);
        }
    }

    private void LogFailure(string topic, Exception ex)
        => _logger.Write(IpcLogLevel.Error, IpcEventIds.EventHandlerFailed, $"An event handler for '{topic}' failed.", ex);

    private sealed class QueuedEvent
    {
        public QueuedEvent(string topic, IpcEventSender sender, byte[] payload, int bodyOffset, IIpcSession? session)
        {
            Topic = topic;
            Sender = sender;
            Payload = payload;
            BodyOffset = bodyOffset;
            Session = session;
        }

        public string Topic { get; }

        public IpcEventSender Sender { get; }

        public byte[] Payload { get; }

        public int BodyOffset { get; }

        public IIpcSession? Session { get; }
    }
}
