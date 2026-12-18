using System;
using System.Buffers;
using System.Collections.Concurrent;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf.WellKnownTypes;
using WinIPC.Protocol;
using WinIPC.Sessions;
using Xunit;

namespace WinIPC.Tests;

/// <summary>
/// Pooled messages: <see cref="IpcPayload"/> (sent from its own buffer, received in the frame's buffer) and
/// <see cref="IIpcBufferSerializer{T}"/> (serialized into a rented buffer that the write loop gives back).
/// </summary>
public class PooledPayloadTests
{
    private static readonly IIpcBufferSerializer<IpcPayload> P = IpcSerializers.Payload;

    private static readonly int[] Sizes = { 0, 1, 1000, 16 * 1024 - 1, 16 * 1024, 64 * 1024, 64 * 1024 + 1, 300_000, 1 << 20 };

    public static TheoryData<IpcMessageIntegrity> Integrities() => LargePayloadTests.Integrities();

    private static byte[] RandomBytes(int length, int seed)
    {
        byte[] data = new byte[length];
        new Random(seed).NextBytes(data);
        return data;
    }

    private static async Task<(IpcHost Host, IpcClient Client)> ConnectAsync(string name, IpcMessageIntegrity integrity, Action<IpcHost>? register = null, int clientMaxMessage = 8 << 20)
    {
        var transport = new InMemoryTransport();
        IpcHost host = new IpcHostBuilder(name).UseInMemory(transport).Configure(o =>
        {
            o.KeepAliveInterval = TimeSpan.Zero;
            o.MaxMessageSize = 8 << 20;
            o.Security.MessageIntegrity = integrity;
        }).Build();

        // Zero-copy echo: the received payload goes straight back out as the response.
        host.Requests.Handle("echo", P, P, (IpcPayload p, IpcRequestContext _) => p);
        register?.Invoke(host);
        await host.StartAsync();
        IpcClient client = new IpcClientBuilder(name).UseInMemory(transport).Configure(o =>
        {
            o.KeepAliveInterval = TimeSpan.Zero;
            o.MaxMessageSize = clientMaxMessage;
            o.Security.MessageIntegrity = integrity;
        }).Build();
        await client.ConnectAsync();
        return (host, client);
    }

    [Fact]
    public void Payload_lifetime_and_ranges()
    {
        IpcPayload rented = IpcPayload.Rent(10);
        Assert.Equal(10, rented.Length);
        rented.Span.Fill(7);
        Assert.Equal(Enumerable.Repeat((byte)7, 10), rented.ToArray());
        rented.Dispose();
        rented.Dispose();
        Assert.True(rented.IsDisposed);
        Assert.Throws<ObjectDisposedException>(() => rented.Length);
        Assert.Throws<ObjectDisposedException>(() => rented.Span.Length);

        byte[] mine = { 1, 2, 3, 4, 5 };
        using IpcPayload wrapped = IpcPayload.Wrap(mine, 1, 3);
        Assert.Equal(new byte[] { 2, 3, 4 }, wrapped.ToArray());
        wrapped.Span[0] = 9;
        Assert.Equal(9, mine[1]); // no copy

        using IpcPayload copy = IpcPayload.CopyOf(mine);
        mine[0] = 42;
        Assert.Equal(1, copy.Span[0]);

        Assert.Equal(0, IpcPayload.Rent(0).Length);
        Assert.Throws<ArgumentOutOfRangeException>(() => IpcPayload.Rent(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => IpcPayload.Wrap(mine, 3, 3));
        Assert.Throws<ArgumentNullException>(() => IpcPayload.Wrap(null!));
    }

    [Fact]
    public void Payload_serializer_takes_ownership_when_serializing()
    {
        IpcPayload first = IpcPayload.CopyOf(new byte[] { 1, 2, 3 });
        Assert.Equal(new byte[] { 1, 2, 3 }, P.Serialize(first));
        Assert.True(first.IsDisposed);

        IpcPayload second = IpcPayload.CopyOf(new byte[] { 4, 5 });
        var writer = new PooledBufferWriter();
        P.Serialize(second, writer);
        Assert.True(second.IsDisposed);
        OutgoingBody body = writer.Detach();
        Assert.Equal(new byte[] { 4, 5 }, body.Span.ToArray());
        body.Release();

        using IpcPayload read = P.Deserialize(new byte[] { 6 });
        Assert.Equal(new byte[] { 6 }, read.ToArray());
        Assert.Throws<ArgumentNullException>(() => P.Serialize(null!));
    }

    [Fact]
    public void Buffer_writer_grows_and_keeps_every_byte()
    {
        var writer = new PooledBufferWriter();
        var expected = new System.Collections.Generic.List<byte>();
        var random = new Random(5);
        for (int i = 0; i < 200; i++)
        {
            int count = random.Next(0, 5000);
            Span<byte> span = writer.GetSpan(count);
            Assert.True(span.Length >= Math.Max(count, 1));
            for (int j = 0; j < count; j++)
            {
                span[j] = (byte)(i + j);
                expected.Add((byte)(i + j));
            }

            writer.Advance(count);
        }

        Assert.Throws<ArgumentOutOfRangeException>(() => writer.Advance(int.MaxValue));
        OutgoingBody body = writer.Detach();
        Assert.Equal(expected.Count, body.Length);
        Assert.True(body.Span.SequenceEqual(expected.ToArray()));
        body.Release();
        Assert.Equal(0, writer.WrittenCount);
    }

    [Theory]
    [MemberData(nameof(Integrities))]
    public async Task Payloads_of_every_size_echo_without_copies(IpcMessageIntegrity integrity)
    {
        (IpcHost host, IpcClient client) = await ConnectAsync("payload-sizes-" + integrity, integrity);
        using (host)
        using (client)
        {
            foreach (int size in Sizes)
            {
                byte[] data = RandomBytes(size, size);
                IpcPayload request = IpcPayload.CopyOf(data);
                IpcResult<IpcPayload> result = await client.Requests.SendAsync("echo", request, P, P);
                Assert.True(request.IsDisposed, "a sent payload belongs to WinIPC");
                Assert.True(result.IsSuccess, $"{size}: {result}");
                using IpcPayload response = result.Value;
                Assert.Equal(size, response.Length);
                Assert.True(response.Span.SequenceEqual(data), $"{size} bytes came back changed");
            }
        }
    }

    [Theory]
    [MemberData(nameof(Integrities))]
    public async Task Concurrent_payload_echoes_never_share_a_buffer(IpcMessageIntegrity integrity)
    {
        (IpcHost host, IpcClient client) = await ConnectAsync("payload-concurrent-" + integrity, integrity);
        using (host)
        using (client)
        {
            // Buffers go back to the shared pool and are rented again at once; a buffer returned too early would show
            // up here as another message's bytes.
            var failures = new ConcurrentQueue<string>();
            await Task.WhenAll(Enumerable.Range(0, 48).Select(async i =>
            {
                for (int round = 0; round < 4; round++)
                {
                    int size = Sizes[(i + round) % Sizes.Length] + i;
                    byte[] data = RandomBytes(size, (i * 31) + round);
                    IpcResult<IpcPayload> result = await client.Requests.SendAsync("echo", IpcPayload.CopyOf(data), P, P);
                    if (!result.IsSuccess)
                    {
                        failures.Enqueue($"{i}/{round}: {result}");
                        continue;
                    }

                    using IpcPayload response = result.Value;
                    if (!response.Span.SequenceEqual(data))
                    {
                        failures.Enqueue($"{i}/{round}: {size} bytes changed");
                    }
                }
            }));

            Assert.Empty(failures);
        }
    }

    [Fact]
    public async Task Commands_hand_the_payload_to_the_handler()
    {
        var received = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        (IpcHost host, IpcClient client) = await ConnectAsync("payload-command", IpcMessageIntegrity.Auto, h =>
            h.Commands.Handle("store", P, (IpcPayload p, IpcCommandContext _) =>
            {
                using (p)
                {
                    received.TrySetResult(p.ToArray());
                }
            }));
        using (host)
        using (client)
        {
            byte[] data = RandomBytes(200_000, 3);
            IpcPayload message = IpcPayload.CopyOf(data);
            Assert.True((await client.Commands.SendAsync("store", message, P, requireAck: true)).IsSuccess);
            Assert.True(message.IsDisposed);
            Assert.Equal(data, await received.Task.WaitAsync(TimeSpan.FromSeconds(5)));
        }
    }

    [Fact]
    public async Task A_payload_that_is_not_sent_is_still_disposed()
    {
        (IpcHost host, IpcClient client) = await ConnectAsync("payload-unsent", IpcMessageIntegrity.Auto);
        using (host)
        {
            // Too large for the peer: the call throws, and the payload was handed over all the same.
            IpcPayload huge = IpcPayload.Rent(9 << 20);
            await Assert.ThrowsAsync<IpcException>(() => client.Requests.SendAsync("echo", huge, P, P));
            Assert.True(huge.IsDisposed);

            // Already disposed: refused.
            IpcPayload gone = IpcPayload.CopyOf(new byte[] { 1 });
            gone.Dispose();
            await Assert.ThrowsAsync<ObjectDisposedException>(() => client.Requests.SendAsync("echo", gone, P, P));

            // Disconnected: a failure result, and the payload is disposed.
            client.Dispose();
            IpcPayload late = IpcPayload.CopyOf(new byte[] { 2 });
            IpcResult<IpcPayload> result = await client.Requests.SendAsync("echo", late, P, P);
            Assert.Equal(IpcStatus.Disconnected, result.Status);
            Assert.True(late.IsDisposed);

            IpcPayload command = IpcPayload.CopyOf(new byte[] { 3 });
            Assert.Equal(IpcStatus.Disconnected, (await client.Commands.SendAsync("store", command, P)).Status);
            Assert.True(command.IsDisposed);
        }
    }

    [Fact]
    public async Task A_pooled_response_larger_than_the_caller_accepts_becomes_an_error()
    {
        (IpcHost host, IpcClient client) = await ConnectAsync("payload-too-big", IpcMessageIntegrity.Auto, h =>
            h.Requests.Handle("big", P, P, (IpcPayload p, IpcRequestContext _) =>
            {
                p.Dispose();
                return IpcPayload.Rent(8 * 1024);
            }), clientMaxMessage: 4 * 1024);
        using (host)
        using (client)
        {
            IpcResult<IpcPayload> result = await client.Requests.SendAsync("big", IpcPayload.Empty, P, P);
            Assert.Equal(IpcStatus.Error, result.Status);
            Assert.Equal(IpcErrorCodes.SerializationFailed, result.ErrorCode);

            // The session is fine afterwards.
            IpcResult<IpcPayload> echo = await client.Requests.SendAsync("echo", IpcPayload.CopyOf(new byte[] { 1, 2 }), P, P);
            Assert.True(echo.IsSuccess);
            echo.Value.Dispose();
        }
    }

    [Fact]
    public async Task Payloads_and_byte_arrays_interoperate()
    {
        (IpcHost host, IpcClient client) = await ConnectAsync("payload-interop", IpcMessageIntegrity.Auto, h =>
            h.Requests.Handle("bytes", IpcSerializers.Bytes, IpcSerializers.Bytes, (byte[] b, IpcRequestContext _) => b.Reverse().ToArray()));
        using (host)
        using (client)
        {
            byte[] data = RandomBytes(50_000, 9);
            IpcResult<IpcPayload> a = await client.Requests.SendAsync("bytes", IpcPayload.CopyOf(data), P, P);
            using IpcPayload reversed = a.Value;
            Assert.Equal(data.Reverse().ToArray(), reversed.ToArray());

            IpcResult<byte[]> b = await client.Requests.SendAsync("echo", data, IpcSerializers.Bytes, IpcSerializers.Bytes);
            Assert.Equal(data, b.Value);
        }
    }

    [Fact]
    public async Task Buffer_serializers_are_used_for_requests_and_responses()
    {
        var counting = new CountingSerializer();
        (IpcHost host, IpcClient client) = await ConnectAsync("buffer-serializer", IpcMessageIntegrity.Auto, h =>
            h.Requests.Handle("upper", counting, counting, (string s, IpcRequestContext _) => s.ToUpperInvariant()));
        using (host)
        using (client)
        {
            string text = new string('a', 100_000);
            IpcResult<string> result = await client.Requests.SendAsync("upper", text, counting, counting);
            Assert.Equal(new string('A', 100_000), result.Value);
            Assert.Equal(2, counting.BufferWrites); // request and response
            Assert.Equal(0, counting.ArrayWrites);
        }
    }

    [Fact]
    public async Task Json_and_protobuf_serializers_write_into_pooled_buffers()
    {
        IIpcBufferSerializer<Order> orders = IpcJson.Serializer(TestJson.Default.Order);
        IIpcBufferSerializer<Struct> structs = IpcProtobuf.Serializer(Struct.Parser);
        (IpcHost host, IpcClient client) = await ConnectAsync("adapters-pooled", IpcMessageIntegrity.Auto, h =>
        {
            h.Requests.Handle("order", orders, orders, (Order o, IpcRequestContext _) => new Order { Id = o.Id * 2, Name = o.Name, Tags = o.Tags });
            h.Requests.Handle("struct", structs, structs, (Struct s, IpcRequestContext _) => s);
        });
        using (host)
        using (client)
        {
            var order = new Order { Id = 21, Name = new string('n', 70_000), Tags = new[] { "x" } };
            IpcResult<Order> o = await client.Requests.SendAsync("order", order, orders, orders);
            Assert.Equal(42, o.Value.Id);
            Assert.Equal(order.Name, o.Value.Name);

            var state = new Struct();
            state.Fields["blob"] = Value.ForString(new string('b', 40_000));
            IpcResult<Struct> s = await client.Requests.SendAsync("struct", state, structs, structs);
            Assert.Equal(state, s.Value);
        }

        var writer = new ArrayBufferWriterLite();
        orders.Serialize(new Order { Id = 1, Name = "x" }, writer);
        Assert.Equal(orders.Serialize(new Order { Id = 1, Name = "x" }), writer.ToArray());
        Assert.Throws<ArgumentNullException>(() => structs.Serialize(null!, writer));
    }

    private sealed class CountingSerializer : IIpcBufferSerializer<string>
    {
        private int _bufferWrites;
        private int _arrayWrites;

        public int BufferWrites => Volatile.Read(ref _bufferWrites);

        public int ArrayWrites => Volatile.Read(ref _arrayWrites);

        public byte[] Serialize(string value)
        {
            Interlocked.Increment(ref _arrayWrites);
            return System.Text.Encoding.UTF8.GetBytes(value);
        }

        public void Serialize(string value, IBufferWriter<byte> destination)
        {
            Interlocked.Increment(ref _bufferWrites);
            byte[] bytes = System.Text.Encoding.UTF8.GetBytes(value);
            // Write in pieces, the way a streaming serializer would.
            for (int offset = 0; offset < bytes.Length; offset += 3000)
            {
                int count = Math.Min(3000, bytes.Length - offset);
                bytes.AsSpan(offset, count).CopyTo(destination.GetSpan(count));
                destination.Advance(count);
            }
        }

        public string Deserialize(ReadOnlySpan<byte> data) => System.Text.Encoding.UTF8.GetString(data.ToArray());
    }

    private sealed class ArrayBufferWriterLite : IBufferWriter<byte>
    {
        private byte[] _buffer = new byte[16];
        private int _written;

        public void Advance(int count) => _written += count;

        public Memory<byte> GetMemory(int sizeHint = 0)
        {
            Grow(sizeHint);
            return _buffer.AsMemory(_written);
        }

        public Span<byte> GetSpan(int sizeHint = 0)
        {
            Grow(sizeHint);
            return _buffer.AsSpan(_written);
        }

        public byte[] ToArray() => _buffer.AsSpan(0, _written).ToArray();

        private void Grow(int sizeHint)
        {
            if (_buffer.Length - _written < Math.Max(sizeHint, 1))
            {
                Array.Resize(ref _buffer, Math.Max(_buffer.Length * 2, _written + Math.Max(sizeHint, 1)));
            }
        }
    }
}
