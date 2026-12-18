using System;
using System.Collections.Generic;

namespace WinIPC.Sessions;

internal enum EventEnqueueResult
{
    Queued,
    QueuedDroppedOldest,
    DroppedNewest,
    Overflow,
    Closed,
}

/// <summary>
/// Events waiting to be written to one peer, with a limit per topic. Dropping the oldest event of a topic marks it in
/// place; the write loop skips marked events. Each queued event releases the session's write signal once.
/// </summary>
internal sealed class EventOutbox
{
    private readonly object _lock = new();
    private readonly Queue<Item> _all = new();
    private readonly Dictionary<string, Queue<Item>> _byTopic = new(StringComparer.Ordinal);
    private bool _closed;

    public EventEnqueueResult Enqueue(string topic, OutgoingFrame frame, int limit, IpcSlowConsumerPolicy policy)
    {
        lock (_lock)
        {
            if (_closed)
            {
                return EventEnqueueResult.Closed;
            }

            if (!_byTopic.TryGetValue(topic, out Queue<Item>? queue))
            {
                queue = new Queue<Item>();
                _byTopic[topic] = queue;
            }

            EventEnqueueResult result = EventEnqueueResult.Queued;
            if (queue.Count >= limit)
            {
                switch (policy)
                {
                    case IpcSlowConsumerPolicy.DropNewest:
                        return EventEnqueueResult.DroppedNewest;
                    case IpcSlowConsumerPolicy.Disconnect:
                        return EventEnqueueResult.Overflow;
                    default:
                        queue.Dequeue().Dropped = true;
                        result = EventEnqueueResult.QueuedDroppedOldest;
                        break;
                }
            }

            var item = new Item(topic, frame);
            queue.Enqueue(item);
            _all.Enqueue(item);
            return result;
        }
    }

    public bool TryDequeue(out OutgoingFrame frame)
    {
        lock (_lock)
        {
            while (_all.Count > 0)
            {
                Item item = _all.Dequeue();
                if (item.Dropped)
                {
                    continue;
                }

                Queue<Item> queue = _byTopic[item.Topic];
                queue.Dequeue(); // the oldest live item of a topic is always first in its queue
                if (queue.Count == 0)
                {
                    _byTopic.Remove(item.Topic);
                }

                frame = item.Frame;
                return true;
            }

            frame = null!;
            return false;
        }
    }

    public void Close()
    {
        lock (_lock)
        {
            _closed = true;
            _all.Clear();
            _byTopic.Clear();
        }
    }

    private sealed class Item
    {
        public Item(string topic, OutgoingFrame frame)
        {
            Topic = topic;
            Frame = frame;
        }

        public string Topic { get; }

        public OutgoingFrame Frame { get; }

        public bool Dropped { get; set; }
    }
}
