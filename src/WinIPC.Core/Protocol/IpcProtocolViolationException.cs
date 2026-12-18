using System;

namespace WinIPC.Protocol;

/// <summary>The peer broke the protocol rules. The connection is always closed.</summary>
internal class IpcProtocolViolationException : Exception
{
    public IpcProtocolViolationException(string message, int eventId = IpcEventIds.ProtocolViolation)
        : base(message)
    {
        EventId = eventId;
    }

    public int EventId { get; }
}

/// <summary>A frame's HMAC tag didn't match: it was tampered with, replayed from another session, or forged.</summary>
internal sealed class IpcFrameAuthenticationException : IpcProtocolViolationException
{
    public IpcFrameAuthenticationException()
        : base("A frame failed its authentication check.", IpcEventIds.FrameAuthenticationFailed)
    {
    }
}
