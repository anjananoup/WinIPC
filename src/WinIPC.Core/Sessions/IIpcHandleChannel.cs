using WinIPC.Protocol;

namespace WinIPC.Sessions;

/// <summary>
/// Implemented by connections that can pass operating-system handles to the peer (the named-pipe connection in
/// WinIPC.Windows). The session hands it the receiving side's handle frames; the sending side lives with the connection.
/// </summary>
internal interface IIpcHandleChannel
{
    /// <summary>
    /// Handles a <see cref="FrameKind.HandleOffer"/> or <see cref="FrameKind.HandlePush"/> frame from the peer and answers
    /// it with <see cref="IpcSession.SendResult"/>. Runs on the read loop, so it must be quick. Malformed frames throw
    /// <see cref="IpcProtocolViolationException"/>; every other failure is answered as a failed result.
    /// </summary>
    void OnHandleFrame(IpcSession session, Frame frame);
}
