using System.IO;

namespace WinIPC.Windows.Pipes;

internal sealed class NamedPipeConnection : IIpcConnection
{
    public NamedPipeConnection(Stream stream, IpcPeerInfo peer)
    {
        Stream = stream;
        Peer = peer;
    }

    public Stream Stream { get; }

    public IpcPeerInfo Peer { get; }

    public void Dispose() => Stream.Dispose();
}
