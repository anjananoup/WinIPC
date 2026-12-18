using System;
using System.Buffers;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Protocol;

namespace WinIPC.Sessions;

internal sealed class OutgoingFrame
{
    private byte[]? _lease;

    public OutgoingFrame(FrameKind kind, long correlationId = 0, byte[]? payload = null, byte[]? action = null, FrameFlags flags = FrameFlags.None, uint timeoutMs = 0, bool trackWrite = false, byte[]? prefix = null)
        : this(kind, correlationId, new OutgoingBody(payload ?? Array.Empty<byte>()), action, flags, timeoutMs, trackWrite, prefix)
    {
    }

    public OutgoingFrame(FrameKind kind, long correlationId, OutgoingBody body, byte[]? action = null, FrameFlags flags = FrameFlags.None, uint timeoutMs = 0, bool trackWrite = false, byte[]? prefix = null)
    {
        Prefix = prefix;
        Kind = kind;
        CorrelationId = correlationId;
        Payload = body.Array;
        PayloadOffset = body.Offset;
        BodyLength = body.Length;
        _lease = body.Lease;
        Action = action;
        Flags = flags;
        TimeoutMs = timeoutMs;
        Written = trackWrite ? new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously) : null;
    }

    public FrameKind Kind { get; }

    public long CorrelationId { get; }

    /// <summary>The array that holds the body: <see cref="BodyLength"/> bytes from <see cref="PayloadOffset"/>.</summary>
    public byte[] Payload { get; }

    public int PayloadOffset { get; }

    /// <summary>The body's length, without the prefix.</summary>
    public int BodyLength { get; }

    /// <summary>Bytes sent before the body in the same payload, such as a result status, so the body is never copied to add them.</summary>
    public byte[]? Prefix { get; }

    /// <summary>The frame's payload length: prefix plus body.</summary>
    public int PayloadLength => (Prefix?.Length ?? 0) + BodyLength;

    public byte[]? Action { get; }

    public FrameFlags Flags { get; }

    public uint TimeoutMs { get; }

    /// <summary>Completes with true when written, false when the session closed first. Null when nobody waits.</summary>
    public TaskCompletionSource<bool>? Written { get; }

    /// <summary>
    /// Returns a rented body array to the pool. Called once the frame was written or will never be: after this the body
    /// must not be read. Safe to call more than once.
    /// </summary>
    public void ReleaseBody()
    {
        byte[]? lease = Interlocked.Exchange(ref _lease, null);
        if (lease is not null)
        {
            ArrayPool<byte>.Shared.Return(lease);
        }
    }
}
