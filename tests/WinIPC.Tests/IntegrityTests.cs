using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.InMemory;
using WinIPC.Protocol;
using Xunit;

namespace WinIPC.Tests;

/// <summary>Handshake modes, settings agreement, per-frame HMAC and the liveness check, over the in-memory transport.</summary>
public class IntegrityTests
{
    private static readonly IIpcSerializer<string> Str = IpcSerializers.Utf8String;
    private static readonly byte[] Key = Enumerable.Range(1, 32).Select(i => (byte)(i * 7)).ToArray();
    private static readonly byte[] OtherKey = Enumerable.Range(1, 32).Select(i => (byte)(i * 11)).ToArray();

    private static int SelfPid()
    {
        using Process self = Process.GetCurrentProcess();
        return self.Id;
    }

    private static async Task<(IpcHost Host, TestLogger Log)> StartHostAsync(InMemoryTransport transport, string name, Action<IpcHostOptions>? configure = null)
    {
        var log = new TestLogger();
        IpcHost host = new IpcHostBuilder(name).UseInMemory(transport).UseLogger(log).Configure(o =>
        {
            o.KeepAliveInterval = TimeSpan.Zero;
            configure?.Invoke(o);
        }).Build();
        host.Requests.Handle("echo", Str, Str, (string s, IpcRequestContext _) => s);
        await host.StartAsync();
        return (host, log);
    }

    private static IpcClient NewClient(InMemoryTransport transport, string name, TestLogger? log = null, Action<IpcClientOptions>? configure = null)
        => new IpcClientBuilder(name).UseInMemory(transport).UseLogger(log ?? new TestLogger()).Configure(o =>
        {
            o.KeepAliveInterval = TimeSpan.Zero;
            configure?.Invoke(o);
        }).Build();

    private static async Task AssertEchoAsync(IpcClient client)
        => Assert.Equal("ping", (await client.Requests.SendAsync("echo", "ping", Str, Str)).Value);

    // ------------------------------------------------------------------ agreement

    [Fact]
    public async Task Different_integrity_settings_fail_with_a_mismatch_instead_of_falling_back()
    {
        var transport = new InMemoryTransport();
        (IpcHost host, TestLogger hostLog) = await StartHostAsync(transport, "mismatch");
        using (host)
        {
            using IpcClient client = NewClient(transport, "mismatch", configure: o => o.Security.MessageIntegrity = IpcMessageIntegrity.None);
            IpcSecurityMismatchException ex = await Assert.ThrowsAsync<IpcSecurityMismatchException>(() => client.ConnectAsync());
            Assert.Contains("Auto", ex.Message, StringComparison.Ordinal);
            Assert.True(hostLog.Has(IpcEventIds.SecurityMismatch));
            Assert.Empty(host.Sessions);
        }
    }

    [Fact]
    public async Task Different_handshake_modes_fail_with_a_mismatch()
    {
        var transport = new InMemoryTransport();
        (IpcHost host, _) = await StartHostAsync(transport, "modes", o => o.Security.Handshake = IpcHandshake.PreSharedKey(Key));
        using (host)
        {
            using IpcClient client = NewClient(transport, "modes");
            await Assert.ThrowsAsync<IpcSecurityMismatchException>(() => client.ConnectAsync());
        }
    }

    [Fact]
    public async Task Integrity_can_be_turned_off_on_both_sides()
    {
        var transport = new InMemoryTransport();
        (IpcHost host, _) = await StartHostAsync(transport, "off", o => o.Security.MessageIntegrity = IpcMessageIntegrity.None);
        using (host)
        {
            using IpcClient client = NewClient(transport, "off", configure: o => o.Security.MessageIntegrity = IpcMessageIntegrity.None);
            await client.ConnectAsync();
            await AssertEchoAsync(client);
        }
    }

    // ------------------------------------------------------------------ pre-shared key

    [Fact]
    public async Task Pre_shared_key_handshake_connects_when_both_sides_know_the_key()
    {
        var transport = new InMemoryTransport();
        (IpcHost host, _) = await StartHostAsync(transport, "psk", o => o.Security.Handshake = IpcHandshake.PreSharedKey(Key));
        using (host)
        {
            using IpcClient client = NewClient(transport, "psk", configure: o => o.Security.Handshake = IpcHandshake.PreSharedKey(Key));
            await client.ConnectAsync();
            await AssertEchoAsync(client);
        }
    }

    [Fact]
    public async Task A_host_without_the_key_is_caught_before_the_client_proves_anything()
    {
        var transport = new InMemoryTransport();
        (IpcHost host, _) = await StartHostAsync(transport, "fakehost", o => o.Security.Handshake = IpcHandshake.PreSharedKey(OtherKey));
        using (host)
        {
            var log = new TestLogger();
            using IpcClient client = NewClient(transport, "fakehost", log, o => o.Security.Handshake = IpcHandshake.PreSharedKey(Key));
            IpcHandshakeException ex = await Assert.ThrowsAsync<IpcHandshakeException>(() => client.ConnectAsync());
            Assert.Contains("host failed", ex.Message, StringComparison.Ordinal);
            Assert.True(log.Has(IpcEventIds.HandshakeProofFailed));
            Assert.Empty(host.Sessions);
        }
    }

    [Theory]
    [InlineData(8)]
    [InlineData(15)]
    public void Short_pre_shared_keys_are_rejected(int length)
        => Assert.Throws<ArgumentException>(() => IpcHandshake.PreSharedKey(new byte[length]));

    [Fact]
    public void Constant_pre_shared_keys_are_rejected()
        => Assert.Throws<ArgumentException>(() => IpcHandshake.PreSharedKey(Enumerable.Repeat((byte)7, 32).ToArray()));

    [Fact]
    public void Pre_shared_key_is_copied()
    {
        byte[] key = (byte[])Key.Clone();
        IpcHandshake handshake = IpcHandshake.PreSharedKey(key);
        key[0] ^= 0xFF;
        Assert.Equal(Key, handshake.Key);
    }

    // ------------------------------------------------------------------ custom

    private sealed class TokenAuthenticator : IIpcHandshakeAuthenticator
    {
        private readonly string _clientToken;
        private readonly string _expectedToken;

        public TokenAuthenticator(string clientToken, string expectedToken)
        {
            _clientToken = clientToken;
            _expectedToken = expectedToken;
        }

        public byte[] CreateHostProof(IpcHandshakeContext context) => Encoding.UTF8.GetBytes("host-ok");

        public bool VerifyHostProof(IpcHandshakeContext context, byte[] proof) => Encoding.UTF8.GetString(proof) == "host-ok";

        public byte[] CreateClientProof(IpcHandshakeContext context) => Encoding.UTF8.GetBytes(_clientToken);

        public bool VerifyClientProof(IpcHandshakeContext context, byte[] proof)
            => context.TranscriptHash.Length == 32 && context.ClientNonce.Length == 32 && Encoding.UTF8.GetString(proof) == _expectedToken;

        public byte[]? GetSessionSecret(IpcHandshakeContext context) => Encoding.UTF8.GetBytes(_expectedToken);
    }

    [Fact]
    public async Task Custom_handshake_accepts_a_valid_proof()
    {
        var transport = new InMemoryTransport();
        (IpcHost host, _) = await StartHostAsync(transport, "custom", o => o.Security.Handshake = IpcHandshake.Custom(new TokenAuthenticator("", "secret")));
        using (host)
        {
            using IpcClient client = NewClient(transport, "custom", configure: o => o.Security.Handshake = IpcHandshake.Custom(new TokenAuthenticator("secret", "secret")));
            await client.ConnectAsync();
            await AssertEchoAsync(client);
        }
    }

    [Fact]
    public async Task Custom_handshake_rejects_a_wrong_proof()
    {
        var transport = new InMemoryTransport();
        (IpcHost host, TestLogger hostLog) = await StartHostAsync(transport, "custom2", o => o.Security.Handshake = IpcHandshake.Custom(new TokenAuthenticator("", "secret")));
        using (host)
        {
            using IpcClient client = NewClient(transport, "custom2", configure: o => o.Security.Handshake = IpcHandshake.Custom(new TokenAuthenticator("guess", "secret")));
            IpcHandshakeException ex = await Assert.ThrowsAsync<IpcHandshakeException>(() => client.ConnectAsync());
            Assert.Contains("proof is wrong", ex.Message, StringComparison.Ordinal);
            Assert.True(await TaskTestExtensions.EventuallyAsync(() => hostLog.Has(IpcEventIds.HandshakeProofFailed)));
            Assert.Empty(host.Sessions);
        }
    }

    private sealed class ThrowingAuthenticator : IIpcHandshakeAuthenticator
    {
        public byte[] CreateHostProof(IpcHandshakeContext context)
        {
            context.TranscriptHash[0] ^= 0xFF; // tampering with the context must not affect the session
            return Array.Empty<byte>();
        }

        public bool VerifyHostProof(IpcHandshakeContext context, byte[] proof) => true;

        public byte[] CreateClientProof(IpcHandshakeContext context) => throw new InvalidOperationException("no token");

        public bool VerifyClientProof(IpcHandshakeContext context, byte[] proof) => true;

        public byte[]? GetSessionSecret(IpcHandshakeContext context) => null;
    }

    [Fact]
    public async Task A_throwing_authenticator_fails_the_handshake_cleanly()
    {
        var transport = new InMemoryTransport();
        (IpcHost host, _) = await StartHostAsync(transport, "auththrows", o => o.Security.Handshake = IpcHandshake.Custom(new ThrowingAuthenticator()));
        using (host)
        {
            using IpcClient client = NewClient(transport, "auththrows", configure: o => o.Security.Handshake = IpcHandshake.Custom(new ThrowingAuthenticator()));
            IpcHandshakeException ex = await Assert.ThrowsAsync<IpcHandshakeException>(() => client.ConnectAsync());
            Assert.Contains("authenticator failed", ex.Message, StringComparison.Ordinal);
        }
    }

    // ------------------------------------------------------------------ parent-child

    [Fact]
    public async Task A_child_with_the_parent_secret_connects_once()
    {
        var transport = new InMemoryTransport();
        (IpcHost host, TestLogger hostLog) = await StartHostAsync(transport, "child", o => o.Security.Handshake = IpcHandshake.ParentChild());
        using (host)
        {
            using IpcChildLaunch launch = host.PrepareChild();
            byte[] secret = launch.Secret;

            // Here the "child" is this process: it reads the secret before the parent closes its copy of the read end.
            using IpcClient child = new IpcClientBuilder("child").UseInMemory(transport).UseParentSecret(launch.HandleArgument).Build();
            launch.ChildStarted(SelfPid());
            await child.ConnectAsync();
            await AssertEchoAsync(child);

            // Same secret again: refused, the secret is single-use.
            using IpcClient replay = NewClient(transport, "child", configure: o => o.Security.Handshake = IpcHandshake.ParentChildClient(secret));
            await Assert.ThrowsAsync<IpcHandshakeException>(() => replay.ConnectAsync());
            Assert.True(hostLog.Has(IpcEventIds.HandshakeProofFailed));
        }
    }

    [Fact]
    public async Task A_child_secret_only_works_for_the_bound_process()
    {
        var transport = new InMemoryTransport();
        (IpcHost host, _) = await StartHostAsync(transport, "bound", o => o.Security.Handshake = IpcHandshake.ParentChild());
        using (host)
        {
            using IpcChildLaunch launch = host.PrepareChild();
            launch.ChildStarted(SelfPid() + 100000); // some other process
            using IpcClient client = NewClient(transport, "bound", configure: o => o.Security.Handshake = IpcHandshake.ParentChildClient(launch.Secret));
            IpcHandshakeException ex = await Assert.ThrowsAsync<IpcHandshakeException>(() => client.ConnectAsync());
            Assert.Contains("not started by the host", ex.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task A_wrong_child_secret_is_caught()
    {
        var transport = new InMemoryTransport();
        (IpcHost host, _) = await StartHostAsync(transport, "wrong", o => o.Security.Handshake = IpcHandshake.ParentChild());
        using (host)
        {
            using IpcChildLaunch launch = host.PrepareChild();
            launch.ChildStarted(SelfPid());
            using IpcClient client = NewClient(transport, "wrong", configure: o => o.Security.Handshake = IpcHandshake.ParentChildClient(OtherKey));
            await Assert.ThrowsAsync<IpcHandshakeException>(() => client.ConnectAsync());

            // The real secret still works: a failed attempt doesn't burn it.
            using IpcClient real = NewClient(transport, "wrong", configure: o => o.Security.Handshake = IpcHandshake.ParentChildClient(launch.Secret));
            await real.ConnectAsync();
        }
    }

    [Fact]
    public async Task An_expired_child_secret_is_refused()
    {
        var transport = new InMemoryTransport();
        (IpcHost host, _) = await StartHostAsync(transport, "expired", o =>
        {
            o.Security.Handshake = IpcHandshake.ParentChild();
            o.ChildConnectTimeout = TimeSpan.FromMilliseconds(50);
        });
        using (host)
        {
            using IpcChildLaunch launch = host.PrepareChild();
            launch.ChildStarted(SelfPid());
            await Task.Delay(200);
            using IpcClient client = NewClient(transport, "expired", configure: o => o.Security.Handshake = IpcHandshake.ParentChildClient(launch.Secret));
            await Assert.ThrowsAsync<IpcHandshakeException>(() => client.ConnectAsync());
        }
    }

    [Fact]
    public void ParentChild_setup_errors_are_reported()
    {
        using IpcHost host = new IpcHostBuilder("pc").UseInMemory(new InMemoryTransport()).Build();
        Assert.Throws<InvalidOperationException>(() => host.PrepareChild());
        Assert.Throws<ArgumentException>(() => new IpcClientBuilder("pc").UseInMemory(new InMemoryTransport()).Configure(o => o.Security.Handshake = IpcHandshake.ParentChild()).Build());
        Assert.Throws<InvalidOperationException>(() => new IpcClientBuilder("pc").UseParentSecret(string.Empty));
    }

    [Fact]
    public void ApplyTo_requires_inheritable_start()
    {
        using IpcHost host = new IpcHostBuilder("pc2").UseInMemory(new InMemoryTransport()).Configure(o => o.Security.Handshake = IpcHandshake.ParentChild()).Build();
        using IpcChildLaunch launch = host.PrepareChild();
        Assert.Throws<ArgumentException>(() => launch.ApplyTo(new ProcessStartInfo("x") { UseShellExecute = true }));
        var psi = new ProcessStartInfo("x") { UseShellExecute = false };
        launch.ApplyTo(psi);
        Assert.Equal(launch.HandleArgument, psi.Environment[IpcChildLaunch.EnvironmentVariable]);
    }

    // ------------------------------------------------------------------ frame authentication

    private static async Task<(IpcHost Host, TestLogger Log, Task<IpcDisconnectReason> Disconnected, IIpcConnection Raw, FrameMac Mac, long Seq)> RawSessionAsync(string name)
    {
        var transport = new InMemoryTransport();
        (IpcHost host, TestLogger log) = await StartHostAsync(transport, name);
        var disconnected = new TaskCompletionSource<IpcDisconnectReason>(TaskCreationOptions.RunContinuationsAsynchronously);
        host.PeerDisconnected += (_, e) => disconnected.TrySetResult(e.Reason);
        IIpcConnection raw = await transport.ConnectAsync(name, TimeSpan.FromSeconds(5), CancellationToken.None);
        (FrameMac? mac, long seq) = await RawHandshake.RunAsync(raw.Stream);
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => host.Sessions.Count == 1));
        return (host, log, disconnected.Task, raw, mac!, seq);
    }

    private static async Task WriteAsync(Stream stream, byte[] bytes)
    {
        await stream.WriteAsync(bytes, 0, bytes.Length);
        await stream.FlushAsync();
    }

    private static byte[] Request(long seq, FrameMac? mac, string text = "x")
        => FrameCodec.Encode(FrameKind.Request, FrameFlags.None, seq, seq, 0, FrameCodec.EncodeAction("echo"), Encoding.UTF8.GetBytes(text), mac);

    [Fact]
    public async Task A_correctly_signed_raw_frame_is_answered()
    {
        (IpcHost host, _, _, IIpcConnection raw, FrameMac mac, long seq) = await RawSessionAsync("signed");
        using (host)
        using (raw)
        {
            await WriteAsync(raw.Stream, Request(++seq, mac));
            Frame? response = await FrameCodec.ReadAsync(raw.Stream, new byte[FrameCodec.HeaderSize], 4096, CancellationToken.None, mac);
            Assert.Equal(FrameKind.Response, response!.Kind);
        }
    }

    [Fact]
    public async Task A_tampered_frame_closes_the_session()
    {
        (IpcHost host, TestLogger log, Task<IpcDisconnectReason> disconnected, IIpcConnection raw, FrameMac mac, long seq) = await RawSessionAsync("tamper");
        using (host)
        using (raw)
        {
            byte[] frame = Request(++seq, mac, "pay 10");
            frame[FrameCodec.HeaderSize + 4 + 4] ^= 0x01; // flip one payload bit after signing ("pay 10" -> "pay 11")
            await WriteAsync(raw.Stream, frame);

            Assert.Equal(IpcDisconnectReason.ProtocolViolation, await disconnected.WaitAsync(TimeSpan.FromSeconds(5)));
            Assert.True(log.Has(IpcEventIds.FrameAuthenticationFailed));
        }
    }

    [Fact]
    public async Task An_unsigned_frame_closes_the_session()
    {
        (IpcHost host, TestLogger log, Task<IpcDisconnectReason> disconnected, IIpcConnection raw, _, long seq) = await RawSessionAsync("unsigned");
        using (host)
        using (raw)
        {
            await WriteAsync(raw.Stream, Request(++seq, null));
            await WriteAsync(raw.Stream, new byte[FrameMac.TagSize]); // what a forger without the key would have to guess

            Assert.Equal(IpcDisconnectReason.ProtocolViolation, await disconnected.WaitAsync(TimeSpan.FromSeconds(5)));
            Assert.True(log.Has(IpcEventIds.FrameAuthenticationFailed));
        }
    }

    [Fact]
    public async Task A_frame_signed_with_another_key_closes_the_session()
    {
        (IpcHost host, TestLogger log, Task<IpcDisconnectReason> disconnected, IIpcConnection raw, _, long seq) = await RawSessionAsync("otherkey");
        using (host)
        using (raw)
        using (var forged = new HmacFrameMac(Key, OtherKey))
        {
            await WriteAsync(raw.Stream, Request(++seq, forged));
            Assert.Equal(IpcDisconnectReason.ProtocolViolation, await disconnected.WaitAsync(TimeSpan.FromSeconds(5)));
            Assert.True(log.Has(IpcEventIds.FrameAuthenticationFailed));
        }
    }

    [Fact]
    public async Task A_replayed_signed_frame_closes_the_session()
    {
        (IpcHost host, TestLogger log, Task<IpcDisconnectReason> disconnected, IIpcConnection raw, FrameMac mac, long seq) = await RawSessionAsync("replay");
        using (host)
        using (raw)
        {
            byte[] frame = Request(++seq, mac);
            await WriteAsync(raw.Stream, frame);
            await WriteAsync(raw.Stream, frame); // valid tag, old sequence number

            Assert.Equal(IpcDisconnectReason.ProtocolViolation, await disconnected.WaitAsync(TimeSpan.FromSeconds(5)));
            Assert.True(log.Has(IpcEventIds.ProtocolViolation));
        }
    }

    [Fact]
    public async Task A_frame_reflected_back_to_its_sender_fails()
    {
        // The host signs with the host-to-client key; sending its own frame back must fail on the client-to-host key.
        (IpcHost host, TestLogger log, Task<IpcDisconnectReason> disconnected, IIpcConnection raw, FrameMac mac, long seq) = await RawSessionAsync("reflect");
        using (host)
        using (raw)
        {
            await WriteAsync(raw.Stream, Request(++seq, mac));
            byte[] header = new byte[FrameCodec.HeaderSize];
            Frame? response = await FrameCodec.ReadAsync(raw.Stream, header, 4096, CancellationToken.None, mac);
            Assert.NotNull(response);

            using var reflect = new HmacFrameMac(new byte[32], new byte[32]);
            byte[] asIfFromHost = FrameCodec.Encode(FrameKind.Command, FrameFlags.None, ++seq, 99, 0, FrameCodec.EncodeAction("echo"), Encoding.UTF8.GetBytes("x"));
            await WriteAsync(raw.Stream, asIfFromHost);
            await WriteAsync(raw.Stream, new byte[FrameMac.TagSize]);
            Assert.Equal(IpcDisconnectReason.ProtocolViolation, await disconnected.WaitAsync(TimeSpan.FromSeconds(5)));
            Assert.True(log.Has(IpcEventIds.FrameAuthenticationFailed));
        }
    }

    // ------------------------------------------------------------------ liveness

    /// <summary>Wraps the in-memory transport so the host's connections report a peer exit time the test controls.</summary>
    private sealed class ExitingTransport : IIpcTransport
    {
        public InMemoryTransport Inner { get; } = new();

        public DateTimeOffset? ExitTime { get; set; }

        public IIpcListener Listen(string endpoint) => new Listener(this, Inner.Listen(endpoint));

        public Task<IIpcConnection> ConnectAsync(string endpoint, TimeSpan timeout, CancellationToken cancellationToken)
            => Inner.ConnectAsync(endpoint, timeout, cancellationToken);

        private sealed class Listener : IIpcListener
        {
            private readonly ExitingTransport _owner;
            private readonly IIpcListener _inner;

            public Listener(ExitingTransport owner, IIpcListener inner)
            {
                _owner = owner;
                _inner = inner;
            }

            public async Task<IIpcConnection> AcceptAsync(CancellationToken cancellationToken)
                => new Connection(_owner, await _inner.AcceptAsync(cancellationToken));

            public void Dispose() => _inner.Dispose();
        }

        private sealed class Connection : IIpcConnection, IIpcPeerLiveness
        {
            private readonly ExitingTransport _owner;
            private readonly IIpcConnection _inner;

            public Connection(ExitingTransport owner, IIpcConnection inner)
            {
                _owner = owner;
                _inner = inner;
            }

            public Stream Stream => _inner.Stream;

            public IpcPeerInfo Peer => _inner.Peer;

            public PeerIdentity ResolvePeerIdentity() => _inner.ResolvePeerIdentity();

            public DateTimeOffset? GetPeerExitTime() => _owner.ExitTime;

            public void Dispose() => _inner.Dispose();
        }
    }

    private static async Task<(IpcHost Host, IpcClient Client, TestLogger Log, Task<IpcDisconnectReason> Disconnected)> LivenessPairAsync(ExitingTransport transport, Action<IpcHostOptions>? configure = null)
    {
        var log = new TestLogger();
        IpcHost host = new IpcHostBuilder("live").UseTransport(transport).UseLogger(log).Configure(o =>
        {
            o.KeepAliveInterval = TimeSpan.Zero;
            configure?.Invoke(o);
        }).Build();
        host.Requests.Handle("echo", Str, Str, (string s, IpcRequestContext _) => s);
        var disconnected = new TaskCompletionSource<IpcDisconnectReason>(TaskCreationOptions.RunContinuationsAsynchronously);
        host.PeerDisconnected += (_, e) => disconnected.TrySetResult(e.Reason);
        await host.StartAsync();
        IpcClient client = new IpcClientBuilder("live").UseInMemory(transport.Inner).Configure(o => o.KeepAliveInterval = TimeSpan.Zero).Build();
        await client.ConnectAsync();
        return (host, client, log, disconnected.Task);
    }

    [Fact]
    public async Task Frames_long_after_the_peer_exited_close_the_session()
    {
        var transport = new ExitingTransport();
        (IpcHost host, IpcClient client, TestLogger log, Task<IpcDisconnectReason> disconnected) = await LivenessPairAsync(transport);
        using (host)
        using (client)
        {
            await AssertEchoAsync(client);
            transport.ExitTime = DateTimeOffset.UtcNow - TimeSpan.FromSeconds(30);

            IpcResult<string> result = await client.Requests.SendAsync("echo", "after exit", Str, Str, TimeSpan.FromSeconds(5));
            Assert.Equal(IpcStatus.Disconnected, result.Status);
            Assert.Equal(IpcDisconnectReason.PeerProcessExited, await disconnected.WaitAsync(TimeSpan.FromSeconds(5)));
            Assert.True(log.Has(IpcEventIds.PeerProcessExited));
        }
    }

    [Fact]
    public async Task Frames_right_after_the_peer_exited_are_still_accepted()
    {
        var transport = new ExitingTransport();
        (IpcHost host, IpcClient client, _, _) = await LivenessPairAsync(transport);
        using (host)
        using (client)
        {
            transport.ExitTime = DateTimeOffset.UtcNow; // still within the grace period: frames from the pipe buffer
            await AssertEchoAsync(client);
        }
    }

    [Fact]
    public async Task The_liveness_check_can_be_turned_off()
    {
        var transport = new ExitingTransport { ExitTime = DateTimeOffset.UtcNow - TimeSpan.FromMinutes(5) };
        (IpcHost host, IpcClient client, _, _) = await LivenessPairAsync(transport, o => o.Security.CheckPeerLiveness = false);
        using (host)
        using (client)
        {
            await AssertEchoAsync(client);
        }
    }
}
