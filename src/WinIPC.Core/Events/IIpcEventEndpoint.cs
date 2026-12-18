using WinIPC.Protocol;
using WinIPC.Sessions;

namespace WinIPC.Events;

/// <summary>Receives event frames from a session's read loop. Must not block.</summary>
internal interface IIpcEventEndpoint
{
    /// <summary>True on the host (accepts Subscribe, Unsubscribe and Publish); false on a client (accepts Event).</summary>
    bool IsHost { get; }

    void OnSubscribe(IpcSession session, Frame frame);

    void OnUnsubscribe(IpcSession session, Frame frame);

    void OnPublish(IpcSession session, Frame frame);

    void OnEvent(IpcSession session, Frame frame);
}
