using System;
using System.Buffers;
using System.Threading;

namespace WinIPC.Protocol;

/// <summary>A decoded frame.</summary>
internal sealed class Frame
{
    private byte[]? _shared;

    public Frame(FrameKind kind, FrameFlags flags, long sequence, long correlationId, uint timeoutMs, string action, byte[] payload)
        : this(kind, flags, sequence, correlationId, timeoutMs, action, payload, payload.Length, false)
    {
    }

    public Frame(FrameKind kind, FrameFlags flags, long sequence, long correlationId, uint timeoutMs, string action, byte[] payload, int payloadLength, bool pooled, bool sharedPool = false)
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
        _shared = sharedPool ? payload : null;
    }

    public FrameKind Kind { get; }

    public FrameFlags Flags { get; }

    public long Sequence { get; }

    public long CorrelationId { get; }

    public uint TimeoutMs { get; }

    public string Action { get; }

    /// <summary>The payload buffer. Only the first <see cref="PayloadLength"/> bytes belong to the frame.</summary>
    public byte[] Payload { get; }

    /// <summary>The payload's length. Equals Payload.Length unless the payload is a pooled buffer.</summary>
    public int PayloadLength { get; }

    /// <summary>The payload: exactly <see cref="PayloadLength"/> bytes of <see cref="Payload"/>.</summary>
    public ReadOnlyMemory<byte> Body => new(Payload, 0, PayloadLength);

    /// <summary>True when <see cref="Payload"/> came from a buffer pool and must be returned to it.</summary>
    public bool IsPooled { get; }

    public bool HasFlag(FrameFlags flag) => (Flags & flag) == flag;

    /// <summary>
    /// Takes the payload buffer: the caller owns it from now on and, when <paramref name="pooled"/>, returns it to
    /// <see cref="ArrayPool{T}.Shared"/>. <see cref="Release"/> does nothing afterwards. False when the buffer can't be
    /// taken (already released or taken, or from another pool); the payload is still readable then until released.
    /// </summary>
    public bool TryDetach(out byte[] buffer, out bool pooled)
    {
        if (!IsPooled)
        {
            // A fresh array that only this frame refers to.
            buffer = Payload;
            pooled = false;
            return true;
        }

        byte[]? shared = Interlocked.Exchange(ref _shared, null);
        buffer = shared ?? Array.Empty<byte>();
        pooled = shared is not null;
        return shared is not null;
    }

    /// <summary>
    /// Gives a payload rented from <see cref="ArrayPool{T}.Shared"/> back. Safe to call more than once and on frames that
    /// aren't pooled. The payload must not be read afterwards. A frame that is never released is simply garbage collected.
    /// </summary>
    public void Release()
    {
        byte[]? buffer = Interlocked.Exchange(ref _shared, null);
        if (buffer is not null)
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}
