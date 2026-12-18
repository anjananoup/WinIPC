using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Protocol;
using WinIPC.Sessions;
using Xunit;

namespace WinIPC.Tests;

/// <summary>
/// The large-message path: frames written straight from the payload, pooled receive buffers, slice-by-slice HMAC and
/// AES-GCM tags, and how the two sides agree on the MAC.
/// </summary>
public class LargePayloadTests
{
    public static TheoryData<IpcMessageIntegrity> Integrities()
    {
        var data = new TheoryData<IpcMessageIntegrity> { IpcMessageIntegrity.None, IpcMessageIntegrity.Hmac };
        if (FrameMac.AesGcmSupported)
        {
            data.Add(IpcMessageIntegrity.AesGcm);
        }

        return data;
    }

    private static async Task<(IpcHost Host, IpcClient Client)> ConnectAsync(string name, IpcMessageIntegrity hostIntegrity, IpcMessageIntegrity clientIntegrity, int maxMessage = 8 << 20)
    {
        var transport = new InMemoryTransport();
        IpcHost host = new IpcHostBuilder(name).UseInMemory(transport).Configure(o =>
        {
            o.KeepAliveInterval = TimeSpan.Zero;
            o.MaxMessageSize = maxMessage;
            o.MaxConcurrentRequests = 64;
            o.Security.MessageIntegrity = hostIntegrity;
        }).Build();
        host.Requests.Handle("echo", IpcSerializers.Bytes, IpcSerializers.Bytes, (byte[] b, IpcRequestContext _) => b);
        host.Requests.Handle("hash", IpcSerializers.Bytes, IpcSerializers.Bytes, (byte[] b, IpcRequestContext _) => Sha(b));
        await host.StartAsync();
        IpcClient client = new IpcClientBuilder(name).UseInMemory(transport).Configure(o =>
        {
            o.KeepAliveInterval = TimeSpan.Zero;
            o.MaxMessageSize = maxMessage;
            o.Security.MessageIntegrity = clientIntegrity;
        }).Build();
        client.Requests.Handle("echo", IpcSerializers.Bytes, IpcSerializers.Bytes, (byte[] b, IpcRequestContext _) => b);
        await client.ConnectAsync();
        return (host, client);
    }

    private static byte[] Sha(byte[] data)
    {
        using var sha = SHA256.Create();
        return sha.ComputeHash(data);
    }

    private static byte[] RandomBytes(int length, int seed)
    {
        byte[] data = new byte[length];
        new Random(seed).NextBytes(data);
        return data;
    }

    [Theory]
    [MemberData(nameof(Integrities))]
    public async Task Payloads_of_every_size_round_trip_intact(IpcMessageIntegrity integrity)
    {
        (IpcHost host, IpcClient client) = await ConnectAsync("sizes-" + integrity, integrity, integrity);
        using (host)
        using (client)
        {
            // Around the pooling threshold, the 64 KB coalescing limit, the 128 KB slice size, and well past them.
            int[] sizes = { 0, 1, 2, 1000, 16 * 1024 - 1, 16 * 1024, 65536 - 100, 65536, 65536 + 1, 128 * 1024 - 1, 128 * 1024 + 1, 300_001, 1 << 20, (3 << 20) + 7 };
            foreach (int size in sizes)
            {
                byte[] body = RandomBytes(size, size);
                IpcResult<byte[]> echoed = await client.Requests.SendAsync("echo", body, IpcSerializers.Bytes, IpcSerializers.Bytes);
                Assert.True(echoed.IsSuccess, $"{size}: {echoed}");
                Assert.True(body.AsSpan().SequenceEqual(echoed.Value), $"echo of {size} bytes came back different");

                IpcResult<byte[]> hashed = await client.Requests.SendAsync("hash", body, IpcSerializers.Bytes, IpcSerializers.Bytes);
                Assert.Equal(Sha(body), hashed.Value);

                // The other direction: the host asks the client.
                IIpcSession session = host.Sessions.Single();
                IpcResult<byte[]> back = await session.Requests.SendAsync("echo", body, IpcSerializers.Bytes, IpcSerializers.Bytes);
                Assert.True(body.AsSpan().SequenceEqual(back.Value), $"host-to-client echo of {size} bytes came back different");
            }
        }
    }

    [Theory]
    [MemberData(nameof(Integrities))]
    public async Task Concurrent_large_requests_never_see_each_others_buffers(IpcMessageIntegrity integrity)
    {
        (IpcHost host, IpcClient client) = await ConnectAsync("concurrent-" + integrity, integrity, integrity);
        using (host)
        using (client)
        {
            // Distinct payloads in flight at once, mixed with small ones: a pooled buffer given back too early or twice
            // would show up as a wrong echo.
            Task[] calls = Enumerable.Range(0, 48).Select(i => Task.Run(async () =>
            {
                for (int round = 0; round < 4; round++)
                {
                    int size = (i % 3 == 0) ? 200 + i : 20_000 + (i * 7919 % 400_000);
                    byte[] body = RandomBytes(size, (i * 31) + round);
                    IpcResult<byte[]> echoed = await client.Requests.SendAsync("echo", body, IpcSerializers.Bytes, IpcSerializers.Bytes);
                    Assert.True(echoed.IsSuccess, echoed.ToString());
                    Assert.True(body.AsSpan().SequenceEqual(echoed.Value), $"call {i}/{round} ({size} bytes) came back different");
                }
            })).ToArray();
            await Task.WhenAll(calls);
        }
    }

    [Theory]
    [MemberData(nameof(Integrities))]
    public async Task Large_commands_arrive_intact(IpcMessageIntegrity integrity)
    {
        var transport = new InMemoryTransport();
        var received = new ConcurrentQueue<byte[]>();
        using IpcHost host = new IpcHostBuilder("cmd-" + integrity).UseInMemory(transport).Configure(o =>
        {
            o.MaxMessageSize = 4 << 20;
            o.Security.MessageIntegrity = integrity;
        }).Build();
        host.Commands.Handle("store", IpcSerializers.Bytes, (byte[] b, IpcCommandContext _) => received.Enqueue(b));
        await host.StartAsync();
        using IpcClient client = new IpcClientBuilder("cmd-" + integrity).UseInMemory(transport).Configure(o =>
        {
            o.MaxMessageSize = 4 << 20;
            o.Security.MessageIntegrity = integrity;
        }).Build();
        await client.ConnectAsync();

        byte[][] sent = Enumerable.Range(0, 12).Select(i => RandomBytes(50_000 + (i * 150_000), i)).ToArray();
        foreach (byte[] body in sent)
        {
            Assert.True((await client.Commands.SendAsync("store", body, IpcSerializers.Bytes, requireAck: true)).IsSuccess);
        }

        Assert.True(await TaskTestExtensions.EventuallyAsync(() => received.Count == sent.Length));
        Assert.All(sent.Zip(received, (a, b) => (a, b)), pair => Assert.True(pair.a.AsSpan().SequenceEqual(pair.b)));
    }

    // ------------------------------------------------------------------ agreeing on the MAC

    [Fact]
    public void The_host_picks_the_algorithm_both_sides_allow_and_never_none_by_default()
    {
        const int Gcm = IntegrityNegotiation.FeatureAesGcm;
        IpcMessageIntegrity? gcmIfSupported = FrameMac.AesGcmSupported ? IpcMessageIntegrity.AesGcm : IpcMessageIntegrity.Hmac;

        // A client set to Auto offers Hmac plus the AES-GCM feature bit.
        Assert.Equal(IpcMessageIntegrity.Hmac, IntegrityNegotiation.ClientOffer(IpcMessageIntegrity.Auto));
        Assert.Equal(FrameMac.AesGcmSupported ? Gcm : 0, IntegrityNegotiation.ClientFeatures(IpcMessageIntegrity.Auto));
        Assert.Equal(0, IntegrityNegotiation.ClientFeatures(IpcMessageIntegrity.Hmac));
        Assert.Equal(0, IntegrityNegotiation.ClientFeatures(IpcMessageIntegrity.None));

        // Auto host.
        Assert.Equal(gcmIfSupported, IntegrityNegotiation.HostChoose(IpcMessageIntegrity.Auto, IpcMessageIntegrity.Hmac, Gcm));
        Assert.Equal(IpcMessageIntegrity.Hmac, IntegrityNegotiation.HostChoose(IpcMessageIntegrity.Auto, IpcMessageIntegrity.Hmac, 0)); // older client
        Assert.Null(IntegrityNegotiation.HostChoose(IpcMessageIntegrity.Auto, IpcMessageIntegrity.None, 0));
        Assert.Null(IntegrityNegotiation.HostChoose(IpcMessageIntegrity.Auto, IpcMessageIntegrity.None, Gcm));

        // Fixed hosts.
        Assert.Equal(IpcMessageIntegrity.Hmac, IntegrityNegotiation.HostChoose(IpcMessageIntegrity.Hmac, IpcMessageIntegrity.Hmac, Gcm));
        Assert.Null(IntegrityNegotiation.HostChoose(IpcMessageIntegrity.Hmac, IpcMessageIntegrity.AesGcm, Gcm));
        Assert.Null(IntegrityNegotiation.HostChoose(IpcMessageIntegrity.Hmac, IpcMessageIntegrity.None, 0));
        Assert.Equal(IpcMessageIntegrity.AesGcm, IntegrityNegotiation.HostChoose(IpcMessageIntegrity.AesGcm, IpcMessageIntegrity.Hmac, Gcm));
        Assert.Null(IntegrityNegotiation.HostChoose(IpcMessageIntegrity.AesGcm, IpcMessageIntegrity.Hmac, 0));
        Assert.Equal(IpcMessageIntegrity.None, IntegrityNegotiation.HostChoose(IpcMessageIntegrity.None, IpcMessageIntegrity.None, 0));
        Assert.Null(IntegrityNegotiation.HostChoose(IpcMessageIntegrity.None, IpcMessageIntegrity.Hmac, Gcm));

        // What a client accepts back.
        Assert.True(IntegrityNegotiation.ClientAccepts(IpcMessageIntegrity.Auto, IpcMessageIntegrity.Hmac));
        Assert.False(IntegrityNegotiation.ClientAccepts(IpcMessageIntegrity.Auto, IpcMessageIntegrity.None));
        Assert.False(IntegrityNegotiation.ClientAccepts(IpcMessageIntegrity.Hmac, IpcMessageIntegrity.AesGcm));
        Assert.False(IntegrityNegotiation.ClientAccepts(IpcMessageIntegrity.AesGcm, IpcMessageIntegrity.Hmac));
    }

    [Theory]
    [InlineData(IpcMessageIntegrity.Auto, IpcMessageIntegrity.Auto, IpcMessageIntegrity.AesGcm)]
    [InlineData(IpcMessageIntegrity.Auto, IpcMessageIntegrity.Hmac, IpcMessageIntegrity.Hmac)]
    [InlineData(IpcMessageIntegrity.Hmac, IpcMessageIntegrity.Auto, IpcMessageIntegrity.Hmac)]
    [InlineData(IpcMessageIntegrity.AesGcm, IpcMessageIntegrity.Auto, IpcMessageIntegrity.AesGcm)]
    [InlineData(IpcMessageIntegrity.Auto, IpcMessageIntegrity.AesGcm, IpcMessageIntegrity.AesGcm)]
    public async Task Sessions_agree_on_the_algorithm(IpcMessageIntegrity hostSetting, IpcMessageIntegrity clientSetting, IpcMessageIntegrity expected)
    {
        if (!FrameMac.AesGcmSupported && (expected == IpcMessageIntegrity.AesGcm))
        {
            return; // The .NET Framework build and CPUs without AES instructions settle on HMAC; covered above.
        }

        (IpcHost host, IpcClient client) = await ConnectAsync($"agree-{hostSetting}-{clientSetting}", hostSetting, clientSetting);
        using (host)
        using (client)
        {
            byte[] body = RandomBytes(200_000, 7);
            IpcResult<byte[]> echoed = await client.Requests.SendAsync("echo", body, IpcSerializers.Bytes, IpcSerializers.Bytes);
            Assert.Equal(body, echoed.Value);

            // After a request has been answered, the host's session surely exists.
            Assert.Equal(expected, ((IpcSession)client.Session!).Integrity);
            Assert.Equal(expected, ((IpcSession)host.Sessions.Single()).Integrity);
        }
    }

    [Theory]
    [InlineData(IpcMessageIntegrity.Hmac, IpcMessageIntegrity.AesGcm)]
    [InlineData(IpcMessageIntegrity.AesGcm, IpcMessageIntegrity.Hmac)]
    [InlineData(IpcMessageIntegrity.Auto, IpcMessageIntegrity.None)]
    [InlineData(IpcMessageIntegrity.None, IpcMessageIntegrity.Auto)]
    public async Task Incompatible_settings_are_a_mismatch(IpcMessageIntegrity hostSetting, IpcMessageIntegrity clientSetting)
    {
        if (!FrameMac.AesGcmSupported && (hostSetting == IpcMessageIntegrity.AesGcm || clientSetting == IpcMessageIntegrity.AesGcm))
        {
            return;
        }

        await Assert.ThrowsAsync<IpcSecurityMismatchException>(() => ConnectAsync($"mismatch-{hostSetting}-{clientSetting}", hostSetting, clientSetting));
    }

    // ------------------------------------------------------------------ the MAC itself

    [Fact]
    public void Aes_gcm_tags_catch_any_changed_byte_and_match_across_ways_of_signing()
    {
        if (!FrameMac.AesGcmSupported)
        {
            return;
        }

        byte[] k1 = RandomBytes(32, 1);
        byte[] k2 = RandomBytes(32, 2);
        using FrameMac sender = FrameMac.Create(IpcMessageIntegrity.AesGcm, k1, k2);
        using FrameMac receiver = FrameMac.Create(IpcMessageIntegrity.AesGcm, k2, k1);
        byte[] action = FrameCodec.EncodeAction("act");
        foreach (int length in new[] { 0, 1, 2, 100, 70_000 })
        {
            byte[] payload = RandomBytes(length, length);
            byte[] frame = FrameCodec.Encode(FrameKind.Request, FrameFlags.None, 42, 7, 0, action, payload, sender);
            (byte[] header, byte[] tag) = (frame.AsSpan(0, FrameCodec.HeaderSize).ToArray(), frame.AsSpan(frame.Length - FrameMac.TagSize).ToArray());
            Assert.True(receiver.Verify(header, action, payload, length, tag));

            // Signing in two parts (as the large-frame path does) gives the same tag as signing the contiguous frame.
            int head = FrameCodec.HeaderSize + action.Length + Math.Min(1, length);
            byte[] parts = new byte[FrameMac.TagSize];
            sender.SignParts(frame.AsSpan(0, head), frame.AsSpan(head, frame.Length - FrameMac.TagSize - head), parts);
            Assert.Equal(tag, parts);

            // Every changed byte of header, action, payload or tag is caught.
            for (int i = 0; i < frame.Length; i += Math.Max(1, frame.Length / 97))
            {
                byte[] bad = (byte[])frame.Clone();
                bad[i] ^= 0x20;
                byte[] badHeader = bad.AsSpan(0, FrameCodec.HeaderSize).ToArray();
                byte[] badAction = bad.AsSpan(FrameCodec.HeaderSize, action.Length).ToArray();
                byte[] badPayload = bad.AsSpan(FrameCodec.HeaderSize + action.Length, length).ToArray();
                byte[] badTag = bad.AsSpan(frame.Length - FrameMac.TagSize).ToArray();
                Assert.False(receiver.Verify(badHeader, badAction, badPayload, length, badTag), $"byte {i} of a {length}-byte frame");
            }
        }

        // The direction keys differ: a frame can't be reflected back to its sender.
        byte[] own = FrameCodec.Encode(FrameKind.Ping, FrameFlags.None, 1, 0, 0, null, ReadOnlySpan<byte>.Empty, sender);
        Assert.False(sender.Verify(own.AsSpan(0, FrameCodec.HeaderSize).ToArray(), Array.Empty<byte>(), Array.Empty<byte>(), 0, own.AsSpan(FrameCodec.HeaderSize).ToArray()));
    }
}
