namespace WinIPC.Protocol;

/// <summary>Frame kinds. Values are part of the wire protocol and must never change.</summary>
internal enum FrameKind : byte
{
    // Control (internal)
    Hello = 1,
    HelloAck = 2,
    Ping = 3,
    Pong = 4,
    Cancel = 5,
    Goodbye = 6,
    ProtocolError = 7,
    HelloProof = 8,
    HelloDone = 9,

    // Request
    Request = 16,
    Response = 17,

    // Command
    Command = 24,
    CommandAck = 25,

    // 32-47: events.
    Subscribe = 32,
    SubscribeAck = 33,
    Unsubscribe = 34,
    Publish = 35,
    PublishAck = 36,
    Event = 37,

    // 48-63: streams. Tickets travel on the primary connection; the rest on the stream connection.
    StreamTicketRequest = 48,
    StreamTicket = 49,
    StreamJoin = 50,
    StreamJoined = 51,
    StreamOpen = 52,
    StreamAccept = 53,
    StreamChunk = 54,
    StreamAck = 55,
    StreamEnd = 56,
    StreamResult = 57,
    StreamCancel = 58,
    StreamAbort = 59,

    // 64-71: handle passing (Windows). The sender offers a handle; the receiver pulls it, or asks the sender to push it
    // after proving it may (docs/PROTOCOL.md §11).
    HandleOffer = 64,
    HandleOfferResult = 65,
    HandlePush = 66,
    HandlePushResult = 67,
}

internal static class FrameKindExtensions
{
    public static bool IsKnown(this FrameKind kind) => kind switch
    {
        FrameKind.Hello or FrameKind.HelloAck or FrameKind.Ping or FrameKind.Pong or FrameKind.Cancel
            or FrameKind.Goodbye or FrameKind.ProtocolError or FrameKind.HelloProof or FrameKind.HelloDone or FrameKind.Request or FrameKind.Response
            or FrameKind.Command or FrameKind.CommandAck
            or FrameKind.Subscribe or FrameKind.SubscribeAck or FrameKind.Unsubscribe or FrameKind.Publish or FrameKind.PublishAck or FrameKind.Event
            or (>= FrameKind.StreamTicketRequest and <= FrameKind.StreamAbort)
            or (>= FrameKind.HandleOffer and <= FrameKind.HandlePushResult) => true,
        _ => false,
    };

    public static bool IsControl(this FrameKind kind) => (byte)kind < 16;

    public static bool IsHandshake(this FrameKind kind)
        => kind is FrameKind.Hello or FrameKind.HelloAck or FrameKind.HelloProof or FrameKind.HelloDone;
}
