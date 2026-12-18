using System;
using System.IO;

namespace WinIPC;

/// <summary>One established, bidirectional byte connection created by a transport.</summary>
public interface IIpcConnection : IDisposable
{
    /// <summary>The duplex byte stream. WinIPC reads from one task and writes from another task at the same time.</summary>
    Stream Stream { get; }

    /// <summary>Basic information about the process on the other end, known when the connection opens.</summary>
    IpcPeerInfo Peer { get; }

    /// <summary>
    /// Reads the peer's identity from the operating system. A host calls this after the first frame from the client
    /// has been read (Windows only allows reading a pipe client's token after it has sent data).
    /// Must not throw; return what is known.
    /// </summary>
    PeerIdentity ResolvePeerIdentity();
}
