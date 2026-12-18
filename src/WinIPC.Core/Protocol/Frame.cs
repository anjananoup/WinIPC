namespace WinIPC.Protocol;

/// <summary>A decoded frame.</summary>
internal sealed class Frame
{
    public Frame(FrameKind kind, FrameFlags flags, long sequence, long correlationId, uint timeoutMs, string action, byte[] payload)
    {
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

    public bool HasFlag(FrameFlags flag) => (Flags & flag) == flag;
}
