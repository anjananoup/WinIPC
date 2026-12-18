using System;

namespace WinIPC;

/// <summary>Information about a received event.</summary>
public sealed class IpcEventContext
{
    internal IpcEventContext(string topic, IpcEventSender sender, IIpcSession? session)
    {
        Topic = topic;
        Sender = sender;
        Session = session;
    }

    /// <summary>The topic the event was published to.</summary>
    public string Topic { get; }

    /// <summary>Who published the event, as stamped by the host.</summary>
    public IpcEventSender Sender { get; }

    /// <summary>
    /// On a client, the session to the host. On the host, the session of the client that published, or null when the
    /// host published.
    /// </summary>
    public IIpcSession? Session { get; }
}

/// <summary>An event subscription. Dispose it to stop receiving events.</summary>
public sealed class IpcSubscription : IDisposable
{
    private Action? _remove;

    internal IpcSubscription(string topic, Action remove)
    {
        Topic = topic;
        _remove = remove;
    }

    /// <summary>The topic.</summary>
    public string Topic { get; }

    /// <summary>Stops receiving events. Safe to call more than once.</summary>
    public void Dispose() => System.Threading.Interlocked.Exchange(ref _remove, null)?.Invoke();
}
