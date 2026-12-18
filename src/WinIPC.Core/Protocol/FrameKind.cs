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

    // Request
    Request = 16,
    Response = 17,

    // Command
    Command = 24,
    CommandAck = 25,

    // 32-47 reserved for Event, 48-63 reserved for Stream.
}

internal static class FrameKindExtensions
{
    public static bool IsKnown(this FrameKind kind) => kind switch
    {
        FrameKind.Hello or FrameKind.HelloAck or FrameKind.Ping or FrameKind.Pong or FrameKind.Cancel
            or FrameKind.Goodbye or FrameKind.ProtocolError or FrameKind.Request or FrameKind.Response
            or FrameKind.Command or FrameKind.CommandAck => true,
        _ => false,
    };

    public static bool IsControl(this FrameKind kind) => (byte)kind < 16;
}
