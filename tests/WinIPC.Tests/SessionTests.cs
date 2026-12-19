using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Protocol;
using Xunit;

namespace WinIPC.Tests;

public class SessionTests
{
    [Fact]
    public async Task Client_disconnect_is_seen_by_the_host_as_RemoteClose()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync();
        var disconnected = new TaskCompletionSource<IpcDisconnectReason>(TaskCreationOptions.RunContinuationsAsynchronously);
        pair.Host.PeerDisconnected += (_, e) => disconnected.TrySetResult(e.Reason);

        await pair.Client.DisconnectAsync();

        Assert.Equal(IpcDisconnectReason.RemoteClose, await disconnected.Task.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => pair.Host.Sessions.Count == 0));
        Assert.False(pair.Client.IsConnected);
    }

    [Fact]
    public async Task Host_stop_is_seen_by_the_client_as_RemoteClose()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync();
        var disconnected = new TaskCompletionSource<IpcDisconnectReason>(TaskCreationOptions.RunContinuationsAsynchronously);
        pair.Client.Disconnected += (_, e) => disconnected.TrySetResult(e.Reason);

        await pair.Host.StopAsync();

        Assert.Equal(IpcDisconnectReason.RemoteClose, await disconnected.Task.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task Client_can_reconnect_after_a_disconnect()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(host =>
            host.Requests.Handle("echo", IpcSerializers.Utf8String, IpcSerializers.Utf8String, (string s, IpcRequestContext ctx) => s));

        await pair.Client.DisconnectAsync();
        await pair.Client.ConnectAsync();

        IpcResult<string> result = await pair.Client.Requests.SendAsync("echo", "again", IpcSerializers.Utf8String, IpcSerializers.Utf8String);
        Assert.Equal("again", result.Value);
    }

    [Fact]
    public async Task Second_host_on_the_same_endpoint_fails()
    {
        var transport = new InMemoryTransport();
        using IpcHost first = new IpcHostBuilder("same").UseInMemory(transport).Build();
        using IpcHost second = new IpcHostBuilder("same").UseInMemory(transport).Build();
        await first.StartAsync();

        await Assert.ThrowsAsync<IpcEndpointInUseException>(() => second.StartAsync());
    }

    [Fact]
    public async Task Connection_limit_rejects_extra_clients_during_the_handshake()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(hostOptions: o => o.MaxConnections = 1);
        using IpcClient extra = new IpcClientBuilder(pair.Host.Endpoint).UseInMemory(pair.Transport).Build();

        var ex = await Assert.ThrowsAsync<IpcHandshakeException>(() => extra.ConnectAsync());

        Assert.Contains("connection limit", ex.Message, StringComparison.Ordinal);
        Assert.True(pair.HostLog.Has(IpcEventIds.ConnectionLimitReached));
    }

    [Fact]
    public async Task Connect_times_out_when_no_host_listens()
    {
        using IpcClient client = new IpcClientBuilder("nobody-home")
            .UseInMemory(new InMemoryTransport())
            .Configure(o => o.ConnectTimeout = TimeSpan.FromMilliseconds(100))
            .Build();

        await Assert.ThrowsAsync<TimeoutException>(() => client.ConnectAsync());
    }

    [Fact]
    public async Task Silent_client_is_dropped_by_keep_alive()
    {
        var hostLog = new TestLogger();
        var transport = new InMemoryTransport();
        using IpcHost host = new IpcHostBuilder("ka")
            .UseInMemory(transport)
            .UseLogger(hostLog)
            .Configure(o => o.KeepAliveInterval = TimeSpan.FromMilliseconds(50))
            .Build();
        var disconnected = new TaskCompletionSource<IpcDisconnectReason>(TaskCreationOptions.RunContinuationsAsynchronously);
        host.PeerDisconnected += (_, e) => disconnected.TrySetResult(e.Reason);
        await host.StartAsync();

        using RawClient raw = await RawClient.ConnectAsync(transport, "ka");
        await raw.HandshakeAsync();
        // The raw client never answers pings.

        Assert.Equal(IpcDisconnectReason.KeepAliveTimeout, await disconnected.Task.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.True(hostLog.Has(IpcEventIds.KeepAliveTimeout));
    }

    [Fact]
    public async Task Out_of_order_sequence_closes_the_session()
    {
        (IpcHost host, InMemoryTransport transport, TestLogger log, Task<IpcDisconnectReason> disconnected) = await StartHostAsync("seq");
        using (host)
        {
            using RawClient raw = await RawClient.ConnectAsync(transport, "seq");
            await raw.HandshakeAsync();
            await raw.SendAsync(FrameKind.Ping, sequence: 5);

            Assert.Equal(IpcDisconnectReason.ProtocolViolation, await disconnected.WaitAsync(TimeSpan.FromSeconds(5)));
            Assert.Contains(log.Entries, e => e.EventId == IpcEventIds.ProtocolViolation && e.Message.IndexOf("sequence", StringComparison.Ordinal) >= 0);
        }
    }

    [Fact]
    public async Task Garbage_after_the_handshake_closes_the_session()
    {
        (IpcHost host, InMemoryTransport transport, _, Task<IpcDisconnectReason> disconnected) = await StartHostAsync("garbage");
        using (host)
        {
            using RawClient raw = await RawClient.ConnectAsync(transport, "garbage");
            await raw.HandshakeAsync();
            await raw.WriteRawAsync(Enumerable.Repeat((byte)0xAB, 64).ToArray());

            Assert.Equal(IpcDisconnectReason.ProtocolViolation, await disconnected.WaitAsync(TimeSpan.FromSeconds(5)));
        }
    }

    [Fact]
    public async Task Oversized_frame_closes_the_session()
    {
        (IpcHost host, InMemoryTransport transport, TestLogger log, Task<IpcDisconnectReason> disconnected) = await StartHostAsync("big", o => o.MaxMessageSize = 1024);
        using (host)
        {
            using RawClient raw = await RawClient.ConnectAsync(transport, "big");
            await raw.HandshakeAsync();
            await raw.SendAsync(FrameKind.Command, payload: new byte[1024 + 8192], action: "x", correlationId: 1);

            Assert.Equal(IpcDisconnectReason.ProtocolViolation, await disconnected.WaitAsync(TimeSpan.FromSeconds(5)));
            Assert.True(log.Has(IpcEventIds.FrameTooLarge));
        }
    }

    [Fact]
    public async Task Frames_before_the_handshake_are_rejected()
    {
        (IpcHost host, InMemoryTransport transport, TestLogger log, _) = await StartHostAsync("early");
        using (host)
        {
            using RawClient raw = await RawClient.ConnectAsync(transport, "early");
            await raw.SendAsync(FrameKind.Request, action: "x", correlationId: 1);

            Assert.True(await TaskTestExtensions.EventuallyAsync(() => log.Has(IpcEventIds.HandshakeFailed)));
            Assert.Empty(host.Sessions);
        }
    }

    [Fact]
    public async Task Handle_frames_go_only_to_peers_that_announce_them()
    {
        // A raw client announces no features, like a peer from before handle passing, which would close the session
        // on frame kind 64. The host refuses locally and the session stays up.
        (IpcHost host, InMemoryTransport transport, _, _) = await StartHostAsync("old-peer");
        using (host)
        {
            using RawClient raw = await RawClient.ConnectAsync(transport, "old-peer");
            await raw.HandshakeAsync();
            Assert.True(await TaskTestExtensions.EventuallyAsync(() => host.Sessions.Count == 1));
            var old = (WinIPC.Sessions.IpcSession)host.Sessions.Single();

            IpcResult<byte[]> refused = await old.ExchangeHandleFrameAsync(FrameKind.HandleOffer, new byte[19], CancellationToken.None);
            Assert.Equal(IpcStatus.Denied, refused.Status);
            Assert.Equal(IpcErrorCodes.HandleNotAccepted, refused.ErrorCode);
            Assert.Contains("version", refused.ErrorMessage, StringComparison.Ordinal);
            Assert.True(old.IsConnected);
        }

        // A current peer announces the bit and answers the frame itself (here: no handle support in memory).
        using InMemoryPair pair = await InMemoryPair.StartAsync();
        var current = (WinIPC.Sessions.IpcSession)pair.HostSession;
        IpcResult<byte[]> answered = await current.ExchangeHandleFrameAsync(FrameKind.HandleOffer, new byte[19], CancellationToken.None);
        Assert.Equal(IpcStatus.Denied, answered.Status);
        Assert.Equal(IpcErrorCodes.HandleNotAccepted, answered.ErrorCode);
        Assert.Contains("transport", answered.ErrorMessage, StringComparison.Ordinal);
        Assert.True(current.IsConnected);
    }

    [Fact]
    public async Task Handshake_times_out_when_the_client_says_nothing()
    {
        (IpcHost host, InMemoryTransport transport, TestLogger log, _) = await StartHostAsync("mute", o => o.HandshakeTimeout = TimeSpan.FromMilliseconds(100));
        using (host)
        {
            using RawClient raw = await RawClient.ConnectAsync(transport, "mute");

            Assert.True(await TaskTestExtensions.EventuallyAsync(() => log.Has(IpcEventIds.HandshakeTimeout)));
            Assert.Equal(0, await raw.ReadToEndAsync());
        }
    }

    [Fact]
    public async Task Unsupported_protocol_version_in_hello_is_rejected()
    {
        (IpcHost host, InMemoryTransport transport, _, _) = await StartHostAsync("ver");
        using (host)
        {
            using RawClient raw = await RawClient.ConnectAsync(transport, "ver");
            byte[] hello = Handshake.EncodeHello(new HelloMessage(9, 4096, 0, IpcHandshakeMode.OsIdentity, IpcMessageIntegrity.Hmac, new byte[Handshake.NonceSize], "old"));
            await raw.SendAsync(FrameKind.Hello, payload: hello);

            Frame? ack = await raw.ReadAsync();
            Assert.Equal(FrameKind.HelloAck, ack!.Kind);
            HelloAckMessage message = Handshake.DecodeHelloAck(ack.Payload);
            Assert.Equal(Handshake.Rejected, message.Status);
            Assert.Contains("protocol version", message.Text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Invalid_options_are_rejected_by_Build()
    {
        Assert.Throws<ArgumentException>(() => new IpcHostBuilder("x").UseInMemory(new InMemoryTransport()).Configure(o => o.MaxMessageSize = 10).Build());
        Assert.Throws<ArgumentException>(() => new IpcClientBuilder("x").UseInMemory(new InMemoryTransport()).Configure(o => o.DefaultRequestTimeout = TimeSpan.Zero).Build());
        Assert.Throws<InvalidOperationException>(() => new IpcClientBuilder("x").Build());
        Assert.Throws<ArgumentException>(() => new IpcClientBuilder(@"bad\name"));
    }

    private static async Task<(IpcHost Host, InMemoryTransport Transport, TestLogger Log, Task<IpcDisconnectReason> Disconnected)> StartHostAsync(
        string endpoint, Action<IpcHostOptions>? configure = null)
    {
        var log = new TestLogger();
        var transport = new InMemoryTransport();
        IpcHost host = new IpcHostBuilder(endpoint)
            .UseInMemory(transport)
            .UseLogger(log)
            .Configure(o =>
            {
                o.KeepAliveInterval = TimeSpan.Zero;
                configure?.Invoke(o);
            })
            .Build();
        var disconnected = new TaskCompletionSource<IpcDisconnectReason>(TaskCreationOptions.RunContinuationsAsynchronously);
        host.PeerDisconnected += (_, e) => disconnected.TrySetResult(e.Reason);
        await host.StartAsync();
        return (host, transport, log, disconnected.Task);
    }

    /// <summary>Speaks the wire protocol by hand, to test how the host handles misbehaving peers.</summary>
    private sealed class RawClient : IDisposable
    {
        private readonly IIpcConnection _connection;
        private readonly byte[] _header = new byte[FrameCodec.HeaderSize];
        private long _sequence;
        private FrameMac? _mac;

        private RawClient(IIpcConnection connection)
        {
            _connection = connection;
        }

        public static async Task<RawClient> ConnectAsync(InMemoryTransport transport, string endpoint)
            => new RawClient(await transport.ConnectAsync(endpoint, TimeSpan.FromSeconds(5), CancellationToken.None));

        public async Task HandshakeAsync()
            => (_mac, _sequence) = await RawHandshake.RunAsync(_connection.Stream);

        public Task SendAsync(FrameKind kind, byte[]? payload = null, string? action = null, long correlationId = 0, long? sequence = null)
        {
            long seq = sequence ?? ++_sequence;
            byte[] bytes = FrameCodec.Encode(kind, FrameFlags.None, seq, correlationId, 0, action is null ? null : FrameCodec.EncodeAction(action), payload ?? Array.Empty<byte>(), _mac);
            return WriteRawAsync(bytes);
        }

        public async Task WriteRawAsync(byte[] bytes)
        {
            await _connection.Stream.WriteAsync(bytes, 0, bytes.Length);
            await _connection.Stream.FlushAsync();
        }

        public Task<Frame?> ReadAsync() => FrameCodec.ReadAsync(_connection.Stream, _header, 1024 * 1024, CancellationToken.None, _mac);

        public async Task<int> ReadToEndAsync()
        {
            int total = 0;
            byte[] buffer = new byte[256];
            int read;
            while ((read = await _connection.Stream.ReadAsync(buffer, 0, buffer.Length)) > 0)
            {
                total += read;
            }

            return total;
        }

        public void Dispose() => _connection.Dispose();
    }
}
