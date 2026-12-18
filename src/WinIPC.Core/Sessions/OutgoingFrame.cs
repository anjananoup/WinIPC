using System;
using System.Threading.Tasks;
using WinIPC.Protocol;

namespace WinIPC.Sessions;

internal sealed class OutgoingFrame
{
    public OutgoingFrame(FrameKind kind, long correlationId = 0, byte[]? payload = null, byte[]? action = null, FrameFlags flags = FrameFlags.None, uint timeoutMs = 0, bool trackWrite = false, byte[]? prefix = null)
    {
        Prefix = prefix;
        Kind = kind;
        CorrelationId = correlationId;
        Payload = payload ?? Array.Empty<byte>();
        Action = action;
        Flags = flags;
        TimeoutMs = timeoutMs;
        Written = trackWrite ? new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously) : null;
    }

    public FrameKind Kind { get; }

    public long CorrelationId { get; }

    public byte[] Payload { get; }

    /// <summary>Bytes sent before <see cref="Payload"/> in the same payload, such as a result status, so the body is never copied to add them.</summary>
    public byte[]? Prefix { get; }

    /// <summary>The frame's payload length: prefix plus payload.</summary>
    public int PayloadLength => (Prefix?.Length ?? 0) + Payload.Length;

    public byte[]? Action { get; }

    public FrameFlags Flags { get; }

    public uint TimeoutMs { get; }

    /// <summary>Completes with true when written, false when the session closed first. Null when nobody waits.</summary>
    public TaskCompletionSource<bool>? Written { get; }
}
