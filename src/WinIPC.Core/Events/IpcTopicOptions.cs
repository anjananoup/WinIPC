using System;

namespace WinIPC;

/// <summary>Who may publish to, or subscribe to, a topic.</summary>
public enum IpcTopicAccess
{
    /// <summary>Only the host. For subscribing: only handlers inside the host process.</summary>
    HostOnly = 0,
    /// <summary>Any connected client. Clients are already checked by the host's peer rules.</summary>
    AnyPeer = 1,
    /// <summary>Clients that hold the topic's permission (see <see cref="IIpcSession.HasPermission"/>).</summary>
    Permission = 2,
}

/// <summary>What the host does when a subscriber's queue for a topic is full.</summary>
public enum IpcSlowConsumerPolicy
{
    /// <summary>Drop the oldest queued event for that subscriber and topic. Good for state updates where only the latest matters.</summary>
    DropOldest = 0,
    /// <summary>Drop the new event for that subscriber.</summary>
    DropNewest = 1,
    /// <summary>Close the subscriber's session with <see cref="IpcDisconnectReason.SlowConsumer"/>. For topics where a gap is worse than a reconnect.</summary>
    Disconnect = 2,
}

/// <summary>Settings for one topic, fixed when the host declares it.</summary>
/// <remarks>
/// Topic access is checked on top of the host's peer rules. <b>Recommendation:</b> keep publishing host-only unless
/// clients must publish, and use <see cref="IpcTopicAccess.Permission"/> for any topic whose events are private: every
/// subscriber the topic allows sees every event body and its metadata.
/// </remarks>
public sealed class IpcTopicOptions
{
    /// <summary>Who may publish. Default <see cref="IpcTopicAccess.HostOnly"/>.</summary>
    public IpcTopicAccess Publish { get; set; } = IpcTopicAccess.HostOnly;

    /// <summary>The permission a client needs to publish when <see cref="Publish"/> is <see cref="IpcTopicAccess.Permission"/>.</summary>
    public string? PublishPermission { get; set; }

    /// <summary>
    /// Who may subscribe. Default <see cref="IpcTopicAccess.AnyPeer"/>: every connected client can read the topic's events.
    /// </summary>
    public IpcTopicAccess Subscribe { get; set; } = IpcTopicAccess.AnyPeer;

    /// <summary>The permission a client needs to subscribe when <see cref="Subscribe"/> is <see cref="IpcTopicAccess.Permission"/>.</summary>
    public string? SubscribePermission { get; set; }

    /// <summary>
    /// When true, the host keeps the last event and sends it to each new subscriber right after it subscribes. Default false.
    /// A sticky event stays readable by every later subscriber, so don't make a topic with secrets sticky unless only trusted peers can subscribe.
    /// </summary>
    public bool Sticky { get; set; }

    /// <summary>The largest event body, in bytes. Default 64 KB. Use a Stream for large data.</summary>
    public int MaxMessageSize { get; set; } = 64 * 1024;

    /// <summary>What to do when a subscriber falls behind. Default <see cref="IpcSlowConsumerPolicy.DropOldest"/>.</summary>
    public IpcSlowConsumerPolicy SlowConsumer { get; set; } = IpcSlowConsumerPolicy.DropOldest;

    /// <summary>The most events queued for one subscriber on this topic. Default 256.</summary>
    public int MaxQueuedEvents { get; set; } = 256;

    /// <summary>
    /// How many events per second one client may publish to this topic. 0 means no limit. Default 100. With no limit, one
    /// publishing client can flood every subscriber.
    /// </summary>
    public int PublishRatePerSecond { get; set; } = 100;

    /// <summary>How many events a client may publish in a burst above the rate. Default 100.</summary>
    public int PublishBurst { get; set; } = 100;

    internal IpcTopicOptions Copy() => (IpcTopicOptions)MemberwiseClone();

    internal void Validate(string topic)
    {
        if (Publish == IpcTopicAccess.Permission && string.IsNullOrEmpty(PublishPermission))
        {
            throw new ArgumentException($"Topic '{topic}': PublishPermission is required when Publish is Permission.");
        }

        if (Subscribe == IpcTopicAccess.Permission && string.IsNullOrEmpty(SubscribePermission))
        {
            throw new ArgumentException($"Topic '{topic}': SubscribePermission is required when Subscribe is Permission.");
        }

        if (!Enum.IsDefined(typeof(IpcTopicAccess), Publish) || !Enum.IsDefined(typeof(IpcTopicAccess), Subscribe) || !Enum.IsDefined(typeof(IpcSlowConsumerPolicy), SlowConsumer))
        {
            throw new ArgumentException($"Topic '{topic}': unknown access or slow-consumer value.");
        }

        if (MaxMessageSize < 1 || MaxQueuedEvents < 1 || PublishRatePerSecond < 0 || PublishBurst < 1)
        {
            throw new ArgumentException($"Topic '{topic}': MaxMessageSize, MaxQueuedEvents and PublishBurst must be at least 1, and PublishRatePerSecond must not be negative.");
        }
    }
}
