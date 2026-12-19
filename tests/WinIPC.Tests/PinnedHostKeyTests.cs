using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Protocol;
using WinIPC.Sessions;
using Xunit;

namespace WinIPC.Tests;

/// <summary>The pinned-host-key handshake (<see cref="IpcHandshake.HostKey"/>, <see cref="IpcHandshake.PinnedHostKey(byte[][])"/>).</summary>
public sealed class PinnedHostKeyTests : IDisposable
{
    private static readonly IIpcSerializer<string> Str = IpcSerializers.Utf8String;
    private readonly IpcHostKey _hostKey = IpcHostKey.Create();
    private readonly IpcHostKey _otherKey = IpcHostKey.Create();

    private static bool Supported => KeyAgreement.IsSupported;

    public void Dispose()
    {
        _hostKey.Dispose();
        _otherKey.Dispose();
    }

    private static async Task<(IpcHost Host, TestLogger Log)> StartHostAsync(InMemoryTransport transport, string name, IpcHandshake handshake, Action<IpcHostOptions>? configure = null)
    {
        var log = new TestLogger();
        IpcHost host = new IpcHostBuilder(name).UseInMemory(transport).UseLogger(log).Configure(o =>
        {
            o.KeepAliveInterval = TimeSpan.Zero;
            o.Security.Handshake = handshake;
            configure?.Invoke(o);
        }).Build();
        host.Requests.Handle("echo", Str, Str, (string s, IpcRequestContext _) => s);
        await host.StartAsync();
        return (host, log);
    }

    private static IpcClient NewClient(IIpcTransport transport, string name, IpcHandshake handshake, TestLogger? log = null, Action<IpcClientOptions>? configure = null)
        => new IpcClientBuilder(name).UseTransport(transport).UseLogger(log ?? new TestLogger()).Configure(o =>
        {
            o.KeepAliveInterval = TimeSpan.Zero;
            o.Security.Handshake = handshake;
            configure?.Invoke(o);
        }).Build();

    private static async Task AssertEchoAsync(IpcClient client)
        => Assert.Equal("ping", (await client.Requests.SendAsync("echo", "ping", Str, Str)).Value);

    // ------------------------------------------------------------------ connecting

    [Theory]
    [InlineData(false, IpcEncryption.Off)]
    [InlineData(true, IpcEncryption.Off)]
    [InlineData(false, IpcEncryption.Required)]
    public async Task A_client_connects_to_the_host_whose_key_it_pinned(bool byFingerprint, IpcEncryption encryption)
    {
        if (!Supported || (encryption != IpcEncryption.Off && !FrameMac.EncryptionSupported))
        {
            return;
        }

        var transport = new InMemoryTransport();
        IpcHandshake pin = byFingerprint ? IpcHandshake.PinnedHostKeyFingerprints(_hostKey.Fingerprint.ToUpperInvariant()) : IpcHandshake.PinnedHostKey(_hostKey.PublicKey);
        (IpcHost host, TestLogger hostLog) = await StartHostAsync(transport, "pinned", IpcHandshake.HostKey(_hostKey), o => o.Security.Encryption = encryption);
        using (host)
        {
            var log = new TestLogger();
            using IpcClient client = NewClient(transport, "pinned", pin, log, o => o.Security.Encryption = encryption);
            await client.ConnectAsync();
            await AssertEchoAsync(client);
            string expected = encryption == IpcEncryption.Off ? "AesGcm" : "AesGcm, encrypted";
            if (FrameMac.AesGcmSupported)
            {
                Assert.Contains(expected, log.Text, StringComparison.Ordinal);
            }

            Assert.False(hostLog.Has(IpcEventIds.HandshakeProofFailed));
        }
    }

    [Fact]
    public async Task Pinning_several_keys_allows_rotation()
    {
        if (!Supported)
        {
            return;
        }

        var transport = new InMemoryTransport();
        (IpcHost host, _) = await StartHostAsync(transport, "rotate", IpcHandshake.HostKey(_hostKey));
        using (host)
        {
            using IpcClient client = NewClient(transport, "rotate", IpcHandshake.PinnedHostKey(_otherKey.PublicKey, _hostKey.PublicKey));
            await client.ConnectAsync();
            await AssertEchoAsync(client);
        }
    }

    [Fact]
    public async Task A_saved_key_loads_back_as_the_same_host()
    {
        if (!Supported)
        {
            return;
        }

        byte[] saved = _hostKey.ExportPrivateKey();
        using IpcHostKey loaded = IpcHostKey.FromPrivateKey(saved);
        Assert.Equal(_hostKey.Fingerprint, loaded.Fingerprint);
        Assert.Equal(_hostKey.PublicKey, loaded.PublicKey);
        Assert.Equal(IpcHostKey.ToFingerprint(_hostKey.PublicKey), _hostKey.Fingerprint);

        var transport = new InMemoryTransport();
        (IpcHost host, _) = await StartHostAsync(transport, "saved", IpcHandshake.HostKey(loaded));
        using (host)
        {
            using IpcClient client = NewClient(transport, "saved", IpcHandshake.PinnedHostKeyFingerprints(_hostKey.Fingerprint));
            await client.ConnectAsync();
            await AssertEchoAsync(client);
        }
    }

    // ------------------------------------------------------------------ refusing

    [Fact]
    public async Task A_host_with_another_key_is_refused_before_the_client_proves_anything()
    {
        if (!Supported)
        {
            return;
        }

        var transport = new RecordingTransport(new InMemoryTransport());
        (IpcHost host, _) = await StartHostAsync(transport.Inner, "squatter", IpcHandshake.HostKey(_otherKey));
        using (host)
        {
            var log = new TestLogger();
            using IpcClient client = NewClient(transport, "squatter", IpcHandshake.PinnedHostKey(_hostKey.PublicKey), log);
            IpcHandshakeException ex = await Assert.ThrowsAsync<IpcHandshakeException>(() => client.ConnectAsync());
            Assert.Contains("is not pinned", ex.Message, StringComparison.Ordinal);
            Assert.Contains(_otherKey.Fingerprint, ex.Message, StringComparison.Ordinal);
            Assert.True(log.Has(IpcEventIds.HandshakeProofFailed));
            Assert.Equal(1, transport.FramesWritten(FrameKind.Hello));
            Assert.Equal(0, transport.FramesWritten(FrameKind.HelloProof)); // the client sent nothing after Hello
            Assert.Empty(host.Sessions);
        }
    }

    [Theory]
    [InlineData("host key", "is not pinned")]
    [InlineData("agreement key", "signature is wrong")]
    [InlineData("signature", "signature is wrong")]
    [InlineData("algorithm", "malformed or uses an unknown algorithm")]
    public async Task A_tampered_host_proof_is_refused(string part, string expected)
    {
        if (!Supported)
        {
            return;
        }

        // HelloAck is the first frame the client reads: header, then status, sizes, mode, integrity, nonce, proof length.
        const int ProofOffset = FrameCodec.HeaderSize + 1 + 4 + 4 + 1 + 1 + Handshake.NonceSize + 2;
        int offset = ProofOffset + part switch
        {
            "algorithm" => 0,
            "host key" => 1 + 20,
            "agreement key" => 1 + KeyAgreement.PublicKeySize + 20,
            _ => 1 + (2 * KeyAgreement.PublicKeySize) + 20,
        };

        var transport = new RecordingTransport(new InMemoryTransport()) { FlipReadOffset = offset };
        (IpcHost host, _) = await StartHostAsync(transport.Inner, "tamper", IpcHandshake.HostKey(_hostKey));
        using (host)
        {
            using IpcClient client = NewClient(transport, "tamper", IpcHandshake.PinnedHostKey(_hostKey.PublicKey));
            IpcHandshakeException ex = await Assert.ThrowsAsync<IpcHandshakeException>(() => client.ConnectAsync());
            Assert.Contains(expected, ex.Message, StringComparison.Ordinal);
            Assert.Equal(0, transport.FramesWritten(FrameKind.HelloProof));
        }
    }

    [Fact]
    public async Task A_relay_that_swaps_the_client_agreement_key_ends_up_with_keys_that_do_not_match()
    {
        if (!Supported)
        {
            return;
        }

        // A man in the middle can't change the host's signed key, so it replaces the client's (HelloProof is not signed).
        // The two sides then derive different session keys, and the first frame fails its tag.
        var transport = new RecordingTransport(new InMemoryTransport()) { ReplaceClientAgreementKey = true };
        (IpcHost host, TestLogger hostLog) = await StartHostAsync(transport.Inner, "relay", IpcHandshake.HostKey(_hostKey));
        using (host)
        {
            using IpcClient client = NewClient(transport, "relay", IpcHandshake.PinnedHostKey(_hostKey.PublicKey), configure: o => o.DefaultRequestTimeout = TimeSpan.FromSeconds(2));
            try
            {
                await client.ConnectAsync();
                await client.Requests.SendAsync("echo", "ping", Str, Str);
                Assert.Fail("The session should have failed.");
            }
#pragma warning disable CA1031 // Any failure is the expected outcome here.
            catch (Exception)
#pragma warning restore CA1031
            {
            }

            Assert.True(await TaskTestExtensions.EventuallyAsync(() => hostLog.Has(IpcEventIds.FrameAuthenticationFailed)), hostLog.Text);
        }
    }

    [Fact]
    public async Task Pinned_and_unpinned_peers_fail_with_a_mismatch()
    {
        if (!Supported)
        {
            return;
        }

        var transport = new InMemoryTransport();
        (IpcHost host, _) = await StartHostAsync(transport, "m1", IpcHandshake.HostKey(_hostKey));
        using (host)
        {
            using IpcClient client = NewClient(transport, "m1", IpcHandshake.OsIdentity);
            IpcSecurityMismatchException ex = await Assert.ThrowsAsync<IpcSecurityMismatchException>(() => client.ConnectAsync());
            Assert.Contains("PinnedHostKey", ex.Message, StringComparison.Ordinal);
        }

        (IpcHost host2, _) = await StartHostAsync(transport, "m2", IpcHandshake.OsIdentity);
        using (host2)
        {
            using IpcClient client = NewClient(transport, "m2", IpcHandshake.PinnedHostKey(_hostKey.PublicKey));
            await Assert.ThrowsAsync<IpcSecurityMismatchException>(() => client.ConnectAsync());
        }
    }

    // ------------------------------------------------------------------ settings

    [Fact]
    public void Each_side_uses_its_own_half_of_the_mode()
    {
        if (!Supported)
        {
            return;
        }

        var transport = new InMemoryTransport();
        ArgumentException hostError = Assert.Throws<ArgumentException>(() => new IpcHostBuilder("x").UseInMemory(transport)
            .Configure(o => o.Security.Handshake = IpcHandshake.PinnedHostKey(_hostKey.PublicKey)).Build());
        Assert.Contains("HostKey", hostError.Message, StringComparison.Ordinal);

        ArgumentException clientError = Assert.Throws<ArgumentException>(() => new IpcClientBuilder("x").UseInMemory(transport)
            .Configure(o => o.Security.Handshake = IpcHandshake.HostKey(_hostKey)).Build());
        Assert.Contains("PinnedHostKey", clientError.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Pins_and_keys_are_checked_when_they_are_made()
    {
        Assert.Throws<ArgumentException>(() => IpcHandshake.PinnedHostKey());
        Assert.Throws<ArgumentException>(() => IpcHandshake.PinnedHostKey(new byte[64]));
        byte[] offCurve = _hostKey.PublicKey;
        offCurve[40] ^= 1;
        Assert.Throws<ArgumentException>(() => IpcHandshake.PinnedHostKey(offCurve));
        Assert.Throws<ArgumentException>(() => IpcHandshake.PinnedHostKeyFingerprints());
        Assert.Throws<ArgumentException>(() => IpcHandshake.PinnedHostKeyFingerprints("abc"));
        Assert.Throws<ArgumentException>(() => IpcHandshake.PinnedHostKeyFingerprints(new string('g', 64)));
        Assert.Throws<ArgumentNullException>(() => IpcHandshake.HostKey(null!));

        // Colons and case are accepted, as fingerprint tools print them.
        string colons = string.Join(":", Enumerable.Range(0, 32).Select(i => _hostKey.Fingerprint.Substring(2 * i, 2).ToUpperInvariant()));
        Assert.Equal(IpcHandshakeMode.PinnedHostKey, IpcHandshake.PinnedHostKeyFingerprints(colons).Mode);
        Assert.True(IpcHandshake.PinnedHostKeyFingerprints(colons).IsPinned(_hostKey.PublicKey));
        Assert.False(IpcHandshake.PinnedHostKeyFingerprints(colons).IsPinned(_otherKey.PublicKey));

        Assert.Throws<ArgumentException>(() => IpcHostKey.FromPrivateKey(new byte[95]));
        Assert.Throws<ArgumentException>(() => IpcHostKey.FromPrivateKey(new byte[96]));
        using ECDsa p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        Assert.Throws<ArgumentException>(() => IpcHostKey.FromECDsa(p384));
    }

    [Fact]
    public void FromECDsa_uses_the_key_and_leaves_it_to_the_caller_unless_told_otherwise()
    {
        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        IpcHostKey key = IpcHostKey.FromECDsa(ecdsa);
        key.Dispose();
        byte[] hash = HandshakeCrypto.Hash(new byte[] { 1, 2, 3 });
        Assert.True(ecdsa.VerifyHash(hash, ecdsa.SignHash(hash))); // still usable
        using IpcHostKey again = IpcHostKey.FromECDsa(ecdsa);
        Assert.True(IpcHostKey.Verify(again.PublicKey, hash, again.SignHash(hash)));
        Assert.False(IpcHostKey.Verify(_otherKey.PublicKey, hash, again.SignHash(hash)));
    }

    // ------------------------------------------------------------------ helpers

    /// <summary>Wraps a transport's client connections: counts the frames they write, and can tamper with the handshake.</summary>
    private sealed class RecordingTransport : IIpcTransport
    {
        private readonly int[] _written = new int[256];

        public RecordingTransport(InMemoryTransport inner) => Inner = inner;

        public InMemoryTransport Inner { get; }

        /// <summary>Flip one bit of the byte at this offset of what the client reads.</summary>
        public int FlipReadOffset { get; set; } = -1;

        /// <summary>Replace the agreement key in the client's HelloProof with a fresh one.</summary>
        public bool ReplaceClientAgreementKey { get; set; }

        public IIpcListener Listen(string endpoint) => Inner.Listen(endpoint);

        public async Task<IIpcConnection> ConnectAsync(string endpoint, TimeSpan timeout, CancellationToken cancellationToken)
            => new Connection(await Inner.ConnectAsync(endpoint, timeout, cancellationToken), this);

        public int FramesWritten(FrameKind kind) => Volatile.Read(ref _written[(int)kind]);

        public void CountWrite(byte[] buffer, int offset, int count)
        {
            // Handshake frames are written whole, one per call.
            if (count >= FrameCodec.HeaderSize)
            {
                Interlocked.Increment(ref _written[buffer[offset + 3]]);
            }
        }

        private sealed class Connection : IIpcConnection
        {
            private readonly IIpcConnection _inner;

            public Connection(IIpcConnection inner, RecordingTransport owner)
            {
                _inner = inner;
                Stream = new TamperStream(inner.Stream, owner);
            }

            public Stream Stream { get; }

            public IpcPeerInfo Peer => _inner.Peer;

            public PeerIdentity ResolvePeerIdentity() => _inner.ResolvePeerIdentity();

            public void Dispose() => _inner.Dispose();
        }

        private sealed class TamperStream : Stream
        {
            private readonly Stream _inner;
            private readonly RecordingTransport _owner;
            private long _readPosition;

            public TamperStream(Stream inner, RecordingTransport owner)
            {
                _inner = inner;
                _owner = owner;
            }

            public override bool CanRead => true;

            public override bool CanSeek => false;

            public override bool CanWrite => true;

            public override long Length => throw new NotSupportedException();

            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

            public override void Flush() => _inner.Flush();

            public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);

            public override int Read(byte[] buffer, int offset, int count) => Tamper(buffer, offset, _inner.Read(buffer, offset, count));

            public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
                => Tamper(buffer, offset, await _inner.ReadAsync(buffer, offset, count, cancellationToken));

            public override void Write(byte[] buffer, int offset, int count)
            {
                Rewrite(buffer, offset, count);
                _inner.Write(buffer, offset, count);
            }

            public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            {
                Rewrite(buffer, offset, count);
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

            private int Tamper(byte[] buffer, int offset, int read)
            {
                long flip = _owner.FlipReadOffset;
                if (flip >= _readPosition && flip < _readPosition + read)
                {
                    buffer[offset + (int)(flip - _readPosition)] ^= 0x01;
                }

                _readPosition += read;
                return read;
            }

            private void Rewrite(byte[] buffer, int offset, int count)
            {
                _owner.CountWrite(buffer, offset, count);

                // HelloProof: header, then [authLen:2][the client's agreement key]. Handshake frames have no tag.
                if (_owner.ReplaceClientAgreementKey && count >= FrameCodec.HeaderSize + 2 + KeyAgreement.PublicKeySize && buffer[offset + 3] == (byte)FrameKind.HelloProof)
                {
                    using KeyAgreement other = KeyAgreement.Create();
                    Buffer.BlockCopy(other.PublicKey, 0, buffer, offset + FrameCodec.HeaderSize + 2, KeyAgreement.PublicKeySize);
                }
            }
        }
    }
}
