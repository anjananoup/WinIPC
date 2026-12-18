namespace WinIPC.Protocol;

/// <summary>A decoded frame.</summary>
internal sealed class Frame
{
    public Frame(FrameKind kind, FrameFlags flags, long sequence, long correlationId, uint timeoutMs, string action, byte[] payload)
        : this(kind, flags, sequence, correlationId, timeoutMs, action, payload, payload.Length, false)
    {
    }

    public Frame(FrameKind kind, FrameFlags flags, long sequence, long correlationId, uint timeoutMs, string action, byte[] payload, int payloadLength, bool pooled)
    {
        PayloadLength = payloadLength;
        IsPooled = pooled;
        Kind = kind;
        Flags = flags;
        Sequence = sequence;
        CorrelationId = correlationId;
        TimeoutMs = timeoutMs;
        Action = action;
        Payload = payload;
    }

    public FrameKind Kind { get; }

    public FrameFlags Flags { get; }

    public long Sequence { get; }

    public long CorrelationId { get; }

    public uint TimeoutMs { get; }

    public string Action { get; }

    public byte[] Payload { get; }

    /// <summary>The payload's length. Equals Payload.Length unless the payload is a pooled buffer.</summary>
    public int PayloadLength { get; }

    /// <summary>True when <see cref="Payload"/> came from a buffer pool and must be returned to it.</summary>
    public bool IsPooled { get; }

    public bool HasFlag(FrameFlags flag) => (Flags & flag) == flag;
}
