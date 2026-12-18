using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Protocol;
using Xunit;

namespace WinIPC.Tests;

/// <summary>How the host copes with peers that misbehave on purpose.</summary>
public class AbuseTests
{
    [Fact]
    public async Task Silent_connections_beyond_the_handshake_limit_are_closed_immediately()
    {
        var log = new TestLogger();
        var transport = new InMemoryTransport();
        using IpcHost host = new IpcHostBuilder("flood")
            .UseInMemory(transport)
            .UseLogger(log)
            .Configure(o =>
            {
                o.MaxPendingHandshakes = 2;
                o.HandshakeTimeout = TimeSpan.FromSeconds(30);
            })
            .Build();
        await host.StartAsync();

        IIpcConnection[] silent = await Task.WhenAll(Enumerable.Range(0, 2).Select(_ => transport.ConnectAsync("flood", TimeSpan.FromSeconds(5), CancellationToken.None)));
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => host.PendingHandshakeCount == 2));

        using IIpcConnection extra = await transport.ConnectAsync("flood", TimeSpan.FromSeconds(5), CancellationToken.None);
        byte[] buffer = new byte[16];
        Task<int> read = extra.Stream.ReadAsync(buffer, 0, buffer.Length);

        Assert.Equal(0, await read.WaitAsync(TimeSpan.FromSeconds(5))); // closed without waiting for the handshake timeout
        Assert.True(log.Has(IpcEventIds.ConnectionLimitReached));
        foreach (IIpcConnection c in silent)
        {
            c.Dispose();
        }
    }

    [Fact]
    public async Task Connection_limit_holds_when_many_clients_connect_at_once()
    {
        var transport = new InMemoryTransport();
        using IpcHost host = new IpcHostBuilder("race").UseInMemory(transport).Configure(o => o.MaxConnections = 3).Build();
        await host.StartAsync();

        IpcClient[] clients = Enumerable.Range(0, 20).Select(_ => new IpcClientBuilder("race").UseInMemory(transport).Build()).ToArray();
        Task[] attempts = clients.Select(c => c.ConnectAsync()).ToArray();
        try
        {
            await Task.WhenAll(attempts);
        }
        catch (IpcHandshakeException)
        {
        }

        Assert.Equal(3, attempts.Count(t => t.Status == TaskStatus.RanToCompletion));
        Assert.Equal(3, host.Sessions.Count);

        // Freed slots can be used again.
        await clients.First(c => c.IsConnected).DisconnectAsync();
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => host.Sessions.Count == 2));
        using IpcClient late = new IpcClientBuilder("race").UseInMemory(transport).Build();
        await late.ConnectAsync();
        Assert.True(late.IsConnected);

        foreach (IpcClient c in clients)
        {
            c.Dispose();
        }
    }

    [Fact]
    public async Task Peer_that_never_reads_is_disconnected_instead_of_growing_memory()
    {
        var log = new TestLogger();
        var transport = new StallingTransport(new InMemoryTransport());
        using IpcHost host = new IpcHostBuilder("stall")
            .UseTransport(transport)
            .UseLogger(log)
            .Configure(o =>
            {
                o.KeepAliveInterval = TimeSpan.Zero;
                o.MaxQueuedOutgoingFrames = 16;
                o.MaxConcurrentRequests = 16;
            })
            .Build();
        var disconnected = new TaskCompletionSource<IpcDisconnectReason>(TaskCreationOptions.RunContinuationsAsynchronously);
        host.PeerDisconnected += (_, e) => disconnected.TrySetResult(e.Reason);
        await host.StartAsync();

        using IIpcConnection raw = await transport.Inner.ConnectAsync("stall", TimeSpan.FromSeconds(5), CancellationToken.None);
        long seq = 0;
        await WriteAsync(raw.Stream, FrameCodec.Encode(FrameKind.Hello, FrameFlags.None, ++seq, 0, 0, null, Handshake.EncodeHello(64 * 1024, 0, "abuser")));
        Frame? ack = await FrameCodec.ReadAsync(raw.Stream, new byte[FrameCodec.HeaderSize], 4096, CancellationToken.None);
        Assert.Equal(FrameKind.HelloAck, ack!.Kind);

        transport.StallWrites = true; // from now on the host can't write anything; replies pile up
        for (int i = 0; i < 2000 && !disconnected.Task.IsCompleted; i++)
        {
            await WriteAsync(raw.Stream, FrameCodec.Encode(FrameKind.Ping, FrameFlags.None, ++seq, 0, 0, null, ReadOnlySpan<byte>.Empty));
        }

        Assert.Equal(IpcDisconnectReason.ProtocolViolation, await disconnected.Task.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Contains(log.Entries, e => e.Message.IndexOf("not reading", StringComparison.Ordinal) >= 0);
    }

    private static async Task WriteAsync(Stream stream, byte[] bytes)
    {
        try
        {
            await stream.WriteAsync(bytes, 0, bytes.Length);
        }
        catch (IOException)
        {
            // The host may already have closed the connection.
        }
    }

    /// <summary>Wraps a transport so that the host's writes can be made to hang, like a peer that stopped reading.</summary>
    private sealed class StallingTransport : IIpcTransport
    {
        public StallingTransport(InMemoryTransport inner)
        {
            Inner = inner;
        }

        public InMemoryTransport Inner { get; }

        public volatile bool StallWrites;

        public IIpcListener Listen(string endpoint) => new Listener(this, Inner.Listen(endpoint));

        public Task<IIpcConnection> ConnectAsync(string endpoint, TimeSpan timeout, CancellationToken cancellationToken)
            => Inner.ConnectAsync(endpoint, timeout, cancellationToken);

        private sealed class Listener : IIpcListener
        {
            private readonly StallingTransport _owner;
            private readonly IIpcListener _inner;

            public Listener(StallingTransport owner, IIpcListener inner)
            {
                _owner = owner;
                _inner = inner;
            }

            public async Task<IIpcConnection> AcceptAsync(CancellationToken cancellationToken)
                => new Connection(_owner, await _inner.AcceptAsync(cancellationToken));

            public void Dispose() => _inner.Dispose();
        }

        private sealed class Connection : IIpcConnection
        {
            private readonly IIpcConnection _inner;

            public Connection(StallingTransport owner, IIpcConnection inner)
            {
                _inner = inner;
                Stream = new StallingStream(owner, inner.Stream);
            }

            public Stream Stream { get; }

            public IpcPeerInfo Peer => _inner.Peer;

            public PeerIdentity ResolvePeerIdentity() => _inner.ResolvePeerIdentity();

            public void Dispose() => _inner.Dispose();
        }

        private sealed class StallingStream : Stream
        {
            private readonly StallingTransport _owner;
            private readonly Stream _inner;

            public StallingStream(StallingTransport owner, Stream inner)
            {
                _owner = owner;
                _inner = inner;
            }

            public override bool CanRead => true;

            public override bool CanSeek => false;

            public override bool CanWrite => true;

            public override long Length => throw new NotSupportedException();

            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

            public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
                => _inner.ReadAsync(buffer, offset, count, cancellationToken);

            public override async Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            {
                if (_owner.StallWrites)
                {
                    await Task.Delay(Timeout.Infinite, cancellationToken);
                }

                await _inner.WriteAsync(buffer, offset, count, cancellationToken);
            }

            public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);

            public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);

            public override void Flush()
            {
            }

            public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

            public override void SetLength(long value) => throw new NotSupportedException();
        }
    }
}
