using System;

namespace WinIPC.Protocol;

/// <summary>The peer broke the protocol rules. The connection is always closed.</summary>
internal sealed class IpcProtocolViolationException : Exception
{
    public IpcProtocolViolationException(string message, int eventId = IpcEventIds.ProtocolViolation)
        : base(message)
    {
        EventId = eventId;
    }

    public int EventId { get; }
}
