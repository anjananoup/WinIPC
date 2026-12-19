using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Protocol;
using WinIPC.Sessions;
using Xunit;

namespace WinIPC.Tests;

/// <summary>Frame encryption (<see cref="IpcEncryption"/>): negotiation, the cipher, what reaches the wire, and every message path.</summary>
public sealed class EncryptionTests : IDisposable
{
    private const string Marker = "TOP-SECRET-MARKER-7f3a";
    private static readonly IIpcSerializer<string> Str = IpcSerializers.Utf8String;
    private readonly string _root = Path.Combine(Path.GetTempPath(), "winipc-tests", Guid.NewGuid().ToString("N"));

    public EncryptionTests()
    {
        Directory.CreateDirectory(_root);
    }

    private static bool Supported => FrameMac.EncryptionSupported;

    public void Dispose()
    {
        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (IOException)
        {
        }
    }

    // ------------------------------------------------------------------ negotiation rules

    [Fact]
    public void Clients_offer_encryption_only_with_AES_GCM()
    {
        const int Enc = IntegrityNegotiation.FeatureEncryption;
        const int Req = IntegrityNegotiation.FeatureEncryptionRequired;
        int encIfSupported = Supported ? Enc : 0;

        Assert.Equal(0, IntegrityNegotiation.ClientFeatures(IpcMessageIntegrity.Auto, IpcEncryption.Off) & (Enc | Req));
        Assert.Equal(encIfSupported, IntegrityNegotiation.ClientFeatures(IpcMessageIntegrity.Auto, IpcEncryption.Preferred) & (Enc | Req));
        Assert.Equal(encIfSupported | Req, IntegrityNegotiation.ClientFeatures(IpcMessageIntegrity.AesGcm, IpcEncryption.Required) & (Enc | Req));
        Assert.Equal(0, IntegrityNegotiation.ClientFeatures(IpcMessageIntegrity.Hmac, IpcEncryption.Preferred) & Enc);
    }

    [Fact]
    public void The_host_encrypts_only_when_both_allow_it_and_refuses_when_a_requirement_fails()
    {
        if (!Supported)
        {
            return;
        }

        const int Gcm = IntegrityNegotiation.FeatureAesGcm;
        const int Enc = IntegrityNegotiation.FeatureEncryption;
        const int Req = IntegrityNegotiation.FeatureEncryptionRequired;
        const IpcMessageIntegrity AesGcm = IpcMessageIntegrity.AesGcm;

        Assert.True(IntegrityNegotiation.HostEncrypts(IpcEncryption.Preferred, AesGcm, Gcm | Enc, out _));
        Assert.True(IntegrityNegotiation.HostEncrypts(IpcEncryption.Required, AesGcm, Gcm | Enc | Req, out _));
        Assert.False(IntegrityNegotiation.HostEncrypts(IpcEncryption.Off, AesGcm, Gcm | Enc, out _));
        Assert.False(IntegrityNegotiation.HostEncrypts(IpcEncryption.Preferred, AesGcm, Gcm, out _));
        Assert.False(IntegrityNegotiation.HostEncrypts(IpcEncryption.Preferred, IpcMessageIntegrity.Hmac, Gcm | Enc, out _));

        Assert.Null(IntegrityNegotiation.HostEncrypts(IpcEncryption.Required, AesGcm, Gcm, out string? reason)); // an older client
        Assert.Contains("host requires encryption", reason, StringComparison.Ordinal);
        Assert.Null(IntegrityNegotiation.HostEncrypts(IpcEncryption.Off, AesGcm, Gcm | Enc | Req, out reason));
        Assert.Contains("client requires encryption", reason, StringComparison.Ordinal);
        Assert.Null(IntegrityNegotiation.HostEncrypts(IpcEncryption.Preferred, IpcMessageIntegrity.Hmac, Gcm | Enc | Req, out _));
    }

    [Fact]
    public void Clients_refuse_encryption_they_did_not_offer_and_unencrypted_sessions_they_require()
    {
        const int Gcm = IntegrityNegotiation.FeatureAesGcm;
        const int Enc = IntegrityNegotiation.FeatureEncryption;
        const IpcMessageIntegrity AesGcm = IpcMessageIntegrity.AesGcm;

        Assert.True(IntegrityNegotiation.ClientChecksEncryption(IpcEncryption.Preferred, Gcm | Enc, AesGcm, Enc, out bool encrypted));
        Assert.True(encrypted);
        Assert.True(IntegrityNegotiation.ClientChecksEncryption(IpcEncryption.Preferred, Gcm | Enc, AesGcm, 0, out encrypted));
        Assert.False(encrypted);

        // A host that sets the bit without an offer, or with HMAC, is broken or hostile.
        Assert.Null(IntegrityNegotiation.ClientChecksEncryption(IpcEncryption.Off, Gcm, AesGcm, Enc, out _));
        Assert.Null(IntegrityNegotiation.ClientChecksEncryption(IpcEncryption.Preferred, Gcm | Enc, IpcMessageIntegrity.Hmac, Enc, out _));

        // A host that predates encryption ignores the bits and never sets them.
        Assert.False(IntegrityNegotiation.ClientChecksEncryption(IpcEncryption.Required, Gcm | Enc, AesGcm, Gcm, out _));
    }

    [Theory]
    [InlineData(IpcEncryption.Off, IpcEncryption.Off, false)]
    [InlineData(IpcEncryption.Preferred, IpcEncryption.Off, false)]
    [InlineData(IpcEncryption.Off, IpcEncryption.Preferred, false)]
    [InlineData(IpcEncryption.Preferred, IpcEncryption.Preferred, true)]
    [InlineData(IpcEncryption.Required, IpcEncryption.Preferred, true)]
    [InlineData(IpcEncryption.Preferred, IpcEncryption.Required, true)]
    [InlineData(IpcEncryption.Required, IpcEncryption.Required, true)]
    public async Task Sessions_agree_on_encryption(IpcEncryption hostSetting, IpcEncryption clientSetting, bool expected)
    {
        if (!Supported && (expected || hostSetting == IpcEncryption.Required || clientSetting == IpcEncryption.Required))
        {
            return;
        }

        using InMemoryPair pair = await InMemoryPair.StartAsync(
            host => host.Requests.Handle("echo", Str, Str, (string s, IpcRequestContext _) => s),
            hostOptions: o => o.Security.Encryption = hostSetting,
            clientOptions: o => o.Security.Encryption = clientSetting);

        Assert.Equal("hi", (await pair.Client.Requests.SendAsync("echo", "hi", Str, Str)).Value);
        Assert.Equal(expected, ((IpcSession)pair.Client.Session!).Encrypted);
        Assert.Equal(expected, ((IpcSession)pair.HostSession).Encrypted);
        Assert.Contains(expected ? "AesGcm, encrypted" : "connected", pair.HostLog.Text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(IpcEncryption.Required, IpcEncryption.Off)]
    [InlineData(IpcEncryption.Off, IpcEncryption.Required)]
    public async Task A_requirement_the_peer_does_not_meet_is_a_mismatch(IpcEncryption hostSetting, IpcEncryption clientSetting)
    {
        if (!Supported)
        {
            return;
        }

        IpcSecurityMismatchException error = await Assert.ThrowsAsync<IpcSecurityMismatchException>(() => InMemoryPair.StartAsync(
            hostOptions: o => o.Security.Encryption = hostSetting,
            clientOptions: o => o.Security.Encryption = clientSetting));
        Assert.Contains("requires encryption", error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(IpcMessageIntegrity.Hmac, IpcEncryption.Required)]
    [InlineData(IpcMessageIntegrity.Hmac, IpcEncryption.Preferred)]
    [InlineData(IpcMessageIntegrity.None, IpcEncryption.Preferred)]
    public void Encryption_needs_AES_GCM_integrity(IpcMessageIntegrity integrity, IpcEncryption encryption)
    {
        var builder = new IpcHostBuilder("bad").UseInMemory(new InMemoryTransport()).Configure(o =>
        {
            o.Security.MessageIntegrity = integrity;
            o.Security.Encryption = encryption;
        });

        Exception error = Assert.ThrowsAny<Exception>(() => builder.Build());
        Assert.Contains("MessageIntegrity must be Auto or AesGcm", error.Message, StringComparison.Ordinal);
    }

    // ------------------------------------------------------------------ the cipher

    [Fact]
    public void The_cipher_encrypts_in_place_and_catches_any_changed_byte()
    {
        if (!Supported)
        {
            return;
        }

        byte[] k1 = Bytes(32, 1);
        byte[] k2 = Bytes(32, 2);
        using FrameMac sender = FrameMac.Create(IpcMessageIntegrity.AesGcm, encrypt: true, k1, k2);
        using FrameMac receiver = FrameMac.Create(IpcMessageIntegrity.AesGcm, encrypt: true, k2, k1);
        using FrameMac wrongDirection = FrameMac.Create(IpcMessageIntegrity.AesGcm, encrypt: true, k1, k2);
        Assert.True(sender.Encrypts);
        Assert.Throws<NotSupportedException>(() => sender.SignParts(new byte[40], new byte[10], new byte[16]));

        foreach ((string actionName, int length) in new[] { ("", 0), ("a", 0), ("", 1), ("secret.action", 100), ("secret.action", 70_000) })
        {
            byte[] action = actionName.Length == 0 ? Array.Empty<byte>() : FrameCodec.EncodeAction(actionName);
            byte[] payload = Bytes(length, length + 3);
            byte[] frame = FrameCodec.Encode(FrameKind.Request, FrameFlags.None, 42, 7, 0, action, payload, sender);
            byte[] plain = FrameCodec.Encode(FrameKind.Request, FrameFlags.None, 42, 7, 0, action, payload);
            int frameLength = frame.Length - FrameMac.TagSize;

            // The header is readable; the action and payload are not.
            Assert.Equal(plain.AsSpan(0, FrameCodec.HeaderSize).ToArray(), frame.AsSpan(0, FrameCodec.HeaderSize).ToArray());
            if (action.Length + length >= 8)
            {
                Assert.NotEqual(plain.AsSpan(FrameCodec.HeaderSize).ToArray(), frame.AsSpan(FrameCodec.HeaderSize, frameLength - FrameCodec.HeaderSize).ToArray());
            }

            // In parts (the stream connection's large frames) and contiguous (the session's reader) decrypt alike.
            byte[] header = frame.AsSpan(0, FrameCodec.HeaderSize).ToArray();
            byte[] actionPart = frame.AsSpan(FrameCodec.HeaderSize, action.Length).ToArray();
            byte[] payloadPart = frame.AsSpan(FrameCodec.HeaderSize + action.Length, length).ToArray();
            Assert.True(receiver.Verify(header, actionPart, payloadPart, length, frame.AsSpan(frameLength).ToArray()));
            Assert.Equal(action, actionPart);
            Assert.Equal(payload, payloadPart);

            byte[] contiguous = (byte[])frame.Clone();
            Assert.True(receiver.VerifyContiguous(contiguous, 0, frameLength));
            Assert.Equal(plain, contiguous.AsSpan(0, frameLength).ToArray());

            // Keys are per direction: the sender's own receive key doesn't open it.
            Assert.False(wrongDirection.VerifyContiguous((byte[])frame.Clone(), 0, frameLength));

            // Any changed byte of header (sequence number included), action, payload or tag is caught.
            for (int i = 0; i < frame.Length; i += Math.Max(1, frame.Length / 97))
            {
                byte[] bad = (byte[])frame.Clone();
                bad[i] ^= 0x20;
                Assert.False(receiver.VerifyContiguous(bad, 0, frameLength), $"byte {i} of {frame.Length}");
            }
        }
    }

    [Fact]
    public void Key_agreement_derives_one_secret_and_refuses_points_off_the_curve()
    {
        if (!Supported)
        {
            return;
        }

        using KeyAgreement a = KeyAgreement.Create();
        using KeyAgreement b = KeyAgreement.Create();
        Assert.Equal(KeyAgreement.PublicKeySize, a.PublicKey.Length);
        Assert.Equal(a.DeriveSecret(b.PublicKey), b.DeriveSecret(a.PublicKey));
        Assert.NotEqual(a.PublicKey, b.PublicKey);

        byte[] offCurve = (byte[])b.PublicKey.Clone();
        offCurve[64] ^= 1;
        byte[] compressed = (byte[])b.PublicKey.Clone();
        compressed[0] = 0x02;
        byte[] beyondP = new byte[KeyAgreement.PublicKeySize];
        beyondP[0] = 0x04;
        beyondP.AsSpan(1).Fill(0xff);
        foreach (byte[] bad in new[] { offCurve, compressed, beyondP, new byte[KeyAgreement.PublicKeySize], new byte[64], Array.Empty<byte>() })
        {
            Assert.Throws<IpcProtocolViolationException>(() => a.DeriveSecret(bad));
        }
    }

    [Fact]
    public async Task A_host_refuses_a_client_key_that_is_not_on_the_curve()
    {
        if (!Supported)
        {
            return;
        }

        var transport = new InMemoryTransport();
        var log = new TestLogger();
        using IpcHost host = new IpcHostBuilder("bad-key").UseInMemory(transport).UseLogger(log).Configure(o => o.Security.Encryption = IpcEncryption.Preferred).Build();
        await host.StartAsync();
        using IIpcConnection connection = await transport.ConnectAsync("bad-key", TimeSpan.FromSeconds(5), CancellationToken.None);
        Stream stream = connection.Stream;

        byte[] header = new byte[FrameCodec.HeaderSize];
        int features = IntegrityNegotiation.FeatureAesGcm | IntegrityNegotiation.FeatureEncryption;
        byte[] hello = Handshake.EncodeHello(new HelloMessage(FrameCodec.ProtocolVersion, 64 * 1024, features, IpcHandshakeMode.OsIdentity, IpcMessageIntegrity.Hmac, HandshakeCrypto.RandomBytes(Handshake.NonceSize), "raw"));
        await WriteAsync(stream, FrameKind.Hello, 1, hello);
        Frame? ack = await FrameCodec.ReadAsync(stream, header, 8192, CancellationToken.None);
        Assert.NotEqual(0, Handshake.DecodeHelloAck(ack!.Payload).Features & IntegrityNegotiation.FeatureEncryption);

        byte[] notAPoint = new byte[KeyAgreement.PublicKeySize];
        notAPoint[0] = 0x04;
        await WriteAsync(stream, FrameKind.HelloProof, 2, Handshake.EncodeProof(Array.Empty<byte>(), notAPoint));

        // The host closes without sending HelloDone.
        Frame? next = null;
        try
        {
            next = await FrameCodec.ReadAsync(stream, header, 8192, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(10));
        }
        catch (IOException)
        {
        }

        Assert.Null(next);
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => log.Text.IndexOf("not a point on P-256", StringComparison.Ordinal) >= 0), log.Text);
        Assert.Empty(host.Sessions);
    }

    // ------------------------------------------------------------------ what reaches the wire

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Action_names_payloads_and_files_never_reach_the_wire_in_clear(bool encrypt)
    {
        if (encrypt && !Supported)
        {
            return;
        }

        var transport = new RecordingTransport(new InMemoryTransport());
        IpcEncryption setting = encrypt ? IpcEncryption.Required : IpcEncryption.Off;
        var received = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var stored = new TaskCompletionSource<IpcReceivedFile>(TaskCreationOptions.RunContinuationsAsynchronously);
        using IpcHost host = new IpcHostBuilder("wire").UseInMemory(transport.Inner).Configure(o =>
        {
            o.Security.Encryption = setting;
            o.StreamChunkSize = 64 * 1024;
        }).Build();
        host.Requests.Handle(Marker + ".request", Str, Str, (string s, IpcRequestContext _) => s + "|" + Marker);
        host.Commands.Handle(Marker + ".command", Str, (string s, IpcCommandContext _) => received.TrySetResult(s));
        host.Events.Topic(Marker + ".topic");
        host.Streams.OnFile("upload", offer => offer.Accept(Path.Combine(_root, "in", "file.bin")), f => stored.TrySetResult(f));
        await host.StartAsync();

        using IpcClient client = new IpcClientBuilder("wire").UseTransport(transport).Configure(o =>
        {
            o.Security.Encryption = setting;
            o.StreamChunkSize = 64 * 1024;
        }).Build();
        await client.ConnectAsync();
        var events = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        using IpcSubscription sub = await client.Events.SubscribeAsync(Marker + ".topic", Str, (string s, IpcEventContext _) => events.TrySetResult(s));

        Assert.Equal("small " + Marker + "|" + Marker, (await client.Requests.SendAsync(Marker + ".request", "small " + Marker, Str, Str)).Value);
        string large = string.Concat(Enumerable.Repeat(Marker, 10_000)); // 220 KB: the large-frame paths
        Assert.Equal(large + "|" + Marker, (await client.Requests.SendAsync(Marker + ".request", large, Str, Str)).Value);
        await client.Commands.SendAsync(Marker + ".command", Marker, Str, requireAck: true);
        Assert.Equal(Marker, await received.Task.WaitAsync(TimeSpan.FromSeconds(10)));
        host.Events.Publish(Marker + ".topic", Marker, Str);
        Assert.Equal(Marker, await events.Task.WaitAsync(TimeSpan.FromSeconds(10)));

        string file = Path.Combine(_root, "secret.bin");
        File.WriteAllText(file, string.Concat(Enumerable.Repeat(Marker, 20_000)));
        IpcStreamResult sent = await client.Streams.SendFileAsync("upload", file);
        Assert.True(sent.IsSuccess, sent.ToString());
        Assert.Equal(File.ReadAllBytes(file), File.ReadAllBytes((await stored.Task.WaitAsync(TimeSpan.FromSeconds(10))).Path!));

        byte[] wire = transport.Captured();
        Assert.True(wire.Length > 600_000, $"captured {wire.Length} bytes");
        Assert.Equal(!encrypt, IndexOf(wire, Encoding.UTF8.GetBytes(Marker)) >= 0);
        Assert.Equal(encrypt, ((IpcSession)client.Session!).Encrypted);
    }

    // ------------------------------------------------------------------ every message path, encrypted

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(20_000)]   // pooled on receipt, coalesced on send, read from the buffer
    [InlineData(63_000)]   // just under the coalescing and read-buffer sizes
    [InlineData(70_000)]   // encrypted large-frame write and read
    [InlineData(1_000_000)]
    public async Task Requests_round_trip_encrypted(int size)
    {
        if (!Supported)
        {
            return;
        }

        using InMemoryPair pair = await InMemoryPair.StartAsync(
            host =>
            {
                host.Requests.Handle("echo", IpcSerializers.Bytes, IpcSerializers.Bytes, (byte[] b, IpcRequestContext _) => b);
                host.Requests.Handle("payload", IpcSerializers.Payload, IpcSerializers.Payload, (IpcPayload p, IpcRequestContext _) => p);
            },
            hostOptions: Encrypted,
            clientOptions: Encrypted);

        byte[] body = Bytes(size, size);
        byte[] original = (byte[])body.Clone();
        Assert.Equal(original, (await pair.Client.Requests.SendAsync("echo", body, IpcSerializers.Bytes, IpcSerializers.Bytes)).Value);

        // Frames are encrypted in WinIPC's own buffers: the caller's array, written as it is without encryption, is unchanged.
        IpcResult<IpcPayload> echoed = await pair.Client.Requests.SendAsync("payload", IpcPayload.Wrap(body), IpcSerializers.Payload, IpcSerializers.Payload);
        using IpcPayload back = echoed.Value;
        Assert.Equal(original, back.Memory.ToArray());
        Assert.Equal(original, body);
        Assert.True(((IpcSession)pair.Client.Session!).Encrypted);
    }

    [Fact]
    public async Task Events_shared_by_several_subscribers_reach_each_intact()
    {
        if (!Supported)
        {
            return;
        }

        var transport = new InMemoryTransport();
        using IpcHost host = new IpcHostBuilder("fanout").UseInMemory(transport).Configure(Encrypted).Build();
        host.Events.Topic("big", t => t.MaxMessageSize = 1 << 20);
        await host.StartAsync();
        var clients = new List<IpcClient>();
        var results = new List<TaskCompletionSource<byte[]>>();
        try
        {
            for (int i = 0; i < 3; i++)
            {
                IpcClient client = new IpcClientBuilder("fanout").UseInMemory(transport).Configure(Encrypted).Build();
                clients.Add(client);
                await client.ConnectAsync();
                var tcs = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
                results.Add(tcs);
                await client.Events.SubscribeAsync("big", IpcSerializers.Bytes, (byte[] b, IpcEventContext _) => tcs.TrySetResult(b));
            }

            // One event frame, shared by the three sessions, each encrypting it under its own keys.
            byte[] body = Bytes(300_000, 9);
            Assert.Equal(3, host.Events.Publish("big", body, IpcSerializers.Bytes));
            foreach (TaskCompletionSource<byte[]> result in results)
            {
                Assert.Equal(body, await result.Task.WaitAsync(TimeSpan.FromSeconds(10)));
            }
        }
        finally
        {
            foreach (IpcClient client in clients)
            {
                client.Dispose();
            }
        }
    }

    private static void Encrypted(IpcOptions o) => o.Security.Encryption = IpcEncryption.Required;

    private static byte[] Bytes(int length, int seed)
    {
        byte[] data = new byte[length];
        new Random(seed).NextBytes(data);
        return data;
    }

    private static int IndexOf(byte[] haystack, byte[] needle)
    {
        for (int i = 0; i <= haystack.Length - needle.Length; i++)
        {
            if (haystack.AsSpan(i, needle.Length).SequenceEqual(needle))
            {
                return i;
            }
        }

        return -1;
    }

    private static async Task WriteAsync(Stream stream, FrameKind kind, long seq, byte[] payload)
    {
        byte[] bytes = FrameCodec.Encode(kind, FrameFlags.None, seq, 0, 0, null, payload);
        await stream.WriteAsync(bytes, 0, bytes.Length);
        await stream.FlushAsync();
    }

    /// <summary>Wraps a transport and records every byte its client connections write and read.</summary>
    private sealed class RecordingTransport : IIpcTransport
    {
        private readonly MemoryStream _captured = new();

        public RecordingTransport(InMemoryTransport inner) => Inner = inner;

        public InMemoryTransport Inner { get; }

        public IIpcListener Listen(string endpoint) => Inner.Listen(endpoint);

        public async Task<IIpcConnection> ConnectAsync(string endpoint, TimeSpan timeout, CancellationToken cancellationToken)
            => new RecordingConnection(await Inner.ConnectAsync(endpoint, timeout, cancellationToken), this);

        public byte[] Captured()
        {
            lock (_captured)
            {
                return _captured.ToArray();
            }
        }

        public void Record(byte[] buffer, int offset, int count)
        {
            lock (_captured)
            {
                _captured.Write(buffer, offset, count);
            }
        }
    }

    private sealed class RecordingConnection : IIpcConnection
    {
        private readonly IIpcConnection _inner;

        public RecordingConnection(IIpcConnection inner, RecordingTransport recorder)
        {
            _inner = inner;
            Stream = new RecordingStream(inner.Stream, recorder);
        }

        public Stream Stream { get; }

        public IpcPeerInfo Peer => _inner.Peer;

        public PeerIdentity ResolvePeerIdentity() => _inner.ResolvePeerIdentity();

        public void Dispose() => _inner.Dispose();
    }

    private sealed class RecordingStream : Stream
    {
        private readonly Stream _inner;
        private readonly RecordingTransport _recorder;

        public RecordingStream(Stream inner, RecordingTransport recorder)
        {
            _inner = inner;
            _recorder = recorder;
        }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush() => _inner.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);

        public override int Read(byte[] buffer, int offset, int count)
        {
            int read = _inner.Read(buffer, offset, count);
            _recorder.Record(buffer, offset, read);
            return read;
        }

        public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            int read = await _inner.ReadAsync(buffer, offset, count, cancellationToken);
            _recorder.Record(buffer, offset, read);
            return read;
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            _recorder.Record(buffer, offset, count);
            _inner.Write(buffer, offset, count);
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            _recorder.Record(buffer, offset, count);
            return _inner.WriteAsync(buffer, offset, count, cancellationToken);
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _inner.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
