using System;
using System.IO;

namespace WinIPC;

/// <summary>One established, bidirectional byte connection created by a transport.</summary>
public interface IIpcConnection : IDisposable
{
    /// <summary>The duplex byte stream. WinIPC reads from one task and writes from another task at the same time.</summary>
    Stream Stream { get; }

    /// <summary>Information about the process on the other end.</summary>
    IpcPeerInfo Peer { get; }
}
