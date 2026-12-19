using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Protocol;
using Xunit;
using Xunit.Abstractions;

namespace WinIPC.Tests;

/// <summary>
/// Deterministic fuzzing. Every decoder gets random inputs and mutations of valid encodings, and may only fail with the
/// protocol's own exceptions. Then live sessions run real traffic through a transport that corrupts bytes, and every
/// error the host and client report must be one the protocol expects. Seeds are fixed so a failure reproduces; set
/// WINIPC_FUZZ_ITERATIONS (codec inputs per target) and WINIPC_FUZZ_SESSIONS for longer runs.
/// </summary>
public class FuzzTests
{
    private static readonly int Iterations = ReadSetting("WINIPC_FUZZ_ITERATIONS", 20_000);
    private static readonly int Sessions = ReadSetting("WINIPC_FUZZ_SESSIONS", 48);

    private readonly ITestOutputHelper _output;

    public FuzzTests(ITestOutputHelper output) => _output = output;

    public static IEnumerable<object[]> Targets() => CodecTargets.All.Select(t => new object[] { t.Name });

    [Theory]
    [MemberData(nameof(Targets))]
    public void Decoders_reject_malformed_input_only_with_protocol_errors(string name)
    {
        CodecTarget target = CodecTargets.All.Single(t => t.Name == name);
        var random = new Random(name.Aggregate(17, (h, c) => (h * 31) + c));
        int accepted = 0;

        for (int i = 0; i < Iterations; i++)
        {
            byte[] input = i % 8 == 0
                ? RandomBytes(random, random.Next(0, 160))
                : Mutator.Mutate(random, target.Seeds[random.Next(target.Seeds.Length)]);
            try
            {
                target.Decode(input);
                accepted++;
            }
            catch (Exception ex) when (target.IsExpected(ex))
            {
            }
            catch (Exception ex)
            {
                Assert.Fail($"{name} threw {ex.GetType().Name} for input {Convert.ToBase64String(input)}: {ex}");
            }
        }

        _output.WriteLine($"{name}: {Iterations} inputs, {accepted} accepted");
    }

    [Fact]
    public void Valid_encodings_round_trip()
    {
        var random = new Random(7);
        for (int i = 0; i < 2000; i++)
        {
            var hello = new HelloMessage(1, random.Next(1024, int.MaxValue), random.Next(), IpcHandshakeMode.OsIdentity, IpcMessageIntegrity.Hmac, RandomBytes(random, 32), RandomText(random));
            HelloMessage decoded = Handshake.DecodeHello(Handshake.EncodeHello(hello));
            Assert.Equal(hello.MaxMessageSize, decoded.MaxMessageSize);
            Assert.Equal(hello.Nonce, decoded.Nonce);
            Assert.Equal(hello.Text, decoded.Text);

            long total = random.Next(-1, int.MaxValue);
            string fileName = RandomText(random);
            byte[] message = RandomBytes(random, random.Next(0, 64));
            StreamCodec.OpenMessage open = StreamCodec.DecodeOpen(StreamCodec.EncodeOpen(i % 2 == 0, total, fileName, message));
            Assert.Equal((i % 2 == 0, total, fileName), (open.Resume, open.TotalSize, open.FileName));
            Assert.Equal(message, open.Message);

            var sender = new IpcEventSender(i % 2 == 0, random.Next(), i % 3 == 0 ? null : random.Next(), i % 5 == 0 ? null : RandomText(random), RandomText(random));
            byte[] body = RandomBytes(random, random.Next(0, 64));
            byte[] eventPayload = EventCodec.Encode(sender, body);
            IpcEventSender decodedSender = EventCodec.Decode(eventPayload, out int offset);
            Assert.Equal(sender.ToString(), decodedSender.ToString());
            Assert.Equal(body, eventPayload.Skip(offset).ToArray());

            int code = random.Next();
            string error = RandomText(random);
            DecodedResult result = ResultCodec.Decode(ResultCodec.EncodeFailure(IpcStatus.Error, code, error));
            Assert.Equal((IpcStatus.Error, code, error), (result.Status, result.ErrorCode, result.Message));
        }
    }

    // One host per integrity setting: none, HMAC and (where available) AES-GCM.
    private static readonly string[] Endpoints = FrameMac.AesGcmSupported ? new[] { "fuzz", "fuzz-hmac", "fuzz-gcm" } : new[] { "fuzz", "fuzz-hmac" };

    private static IpcMessageIntegrity IntegrityFor(string endpoint) => endpoint switch
    {
        "fuzz-hmac" => IpcMessageIntegrity.Hmac,
        "fuzz-gcm" => IpcMessageIntegrity.AesGcm,
        _ => IpcMessageIntegrity.None,
    };

    [Fact]
    public async Task Live_sessions_survive_corrupted_traffic_and_report_only_expected_errors()
    {
        var unexpected = new ConcurrentQueue<string>();
        var log = new ExceptionLog(unexpected);
        var inner = new InMemoryTransport();
        var transport = new CorruptingTransport(inner);
        string folder = Path.Combine(Path.GetTempPath(), "winipc-fuzz-" + Guid.NewGuid().ToString("N"));
        int hostDisconnects = 0;
        var reasons = new ConcurrentDictionary<IpcDisconnectReason, int>();

        using IpcHost host = new IpcHostBuilder("fuzz")
            .UseTransport(transport)
            .UseLogger(log)
            .Configure(o =>
            {
                o.HandshakeTimeout = TimeSpan.FromSeconds(2);
                o.Security.MessageIntegrity = IpcMessageIntegrity.None;
                o.StreamChunkSize = IpcOptions.MinChunkSize;
            })
            .Build();
        using IpcHost hmacHost = new IpcHostBuilder("fuzz-hmac")
            .UseTransport(transport)
            .UseLogger(log)
            .Configure(o =>
            {
                o.HandshakeTimeout = TimeSpan.FromSeconds(2);
                o.Security.MessageIntegrity = IpcMessageIntegrity.Hmac;
                o.StreamChunkSize = IpcOptions.MinChunkSize;
            })
            .Build();
        using IpcHost? gcmHost = !FrameMac.AesGcmSupported ? null : new IpcHostBuilder("fuzz-gcm")
            .UseTransport(transport)
            .UseLogger(log)
            .Configure(o =>
            {
                o.HandshakeTimeout = TimeSpan.FromSeconds(2);
                o.Security.MessageIntegrity = IpcMessageIntegrity.AesGcm;
                o.StreamChunkSize = IpcOptions.MinChunkSize;
            })
            .Build();

        foreach (IpcHost h in gcmHost is null ? new[] { host, hmacHost } : new[] { host, hmacHost, gcmHost })
        {
            h.Requests.Handle("echo", IpcSerializers.Bytes, IpcSerializers.Bytes, (byte[] b, IpcRequestContext _) => b);
            h.Commands.Handle("note", IpcSerializers.Bytes, (byte[] _, IpcCommandContext _) => { });
            h.Events.Topic("chat", t => t.Publish = IpcTopicAccess.AnyPeer).Topic("news", t => t.Sticky = true);
            h.Events.Publish("news", new byte[] { 1, 2, 3 }, IpcSerializers.Bytes);
            h.Streams.OnFile("upload", offer => offer.Accept(), _ => { }, o => o.DefaultFolder = folder);
            h.PeerDisconnected += (_, e) =>
            {
                Interlocked.Increment(ref hostDisconnects);
                reasons.AddOrUpdate(e.Reason, 1, (_, n) => n + 1);
                Check("host session", e.Exception, unexpected);
            };
            await h.StartAsync();
        }

        try
        {
            var random = new Random(20261218);
            for (int i = 0; i < Sessions; i++)
            {
                string endpoint = Endpoints[i % Endpoints.Length];
                var plan = new CorruptionPlan(random.Next(), corruptClient: i % 4 < 2, startAfterBytes: random.Next(0, 3000), rate: 0.02 + (random.NextDouble() * 0.2));
                transport.Next = plan;
                await RunCorruptedSessionAsync(endpoint, transport, log, plan, unexpected);
            }

            // Both hosts still serve a clean client.
            transport.Next = null;
            foreach (string endpoint in Endpoints)
            {
                using IpcClient clean = new IpcClientBuilder(endpoint).UseTransport(transport)
                    .Configure(o => o.Security.MessageIntegrity = IntegrityFor(endpoint))
                    .Build();
                await clean.ConnectAsync();
                IpcResult<byte[]> ok = await clean.Requests.SendAsync("echo", new byte[] { 42 }, IpcSerializers.Bytes, IpcSerializers.Bytes);
                Assert.True(ok.IsSuccess, ok.ToString());
            }
        }
        finally
        {
            transport.Next = null;
            await Task.Delay(200);
            try
            {
                Directory.Delete(folder, recursive: true);
            }
            catch (DirectoryNotFoundException)
            {
            }
        }

        _output.WriteLine($"{Sessions} corrupted sessions, {hostDisconnects} host disconnects, {transport.Corrupted} bytes corrupted");
        _output.WriteLine("host disconnect reasons: " + string.Join(", ", reasons.Select(r => $"{r.Key}={r.Value}")));
        Assert.True(transport.Corrupted > 0);
        Assert.True(unexpected.IsEmpty, string.Join(Environment.NewLine + Environment.NewLine, unexpected.Take(5)));
    }

    private static async Task RunCorruptedSessionAsync(string endpoint, IIpcTransport transport, IIpcLogger log, CorruptionPlan plan, ConcurrentQueue<string> unexpected)
    {
        IpcClient client = new IpcClientBuilder(endpoint)
            .UseTransport(transport)
            .UseLogger(log)
            .Configure(o =>
            {
                o.ConnectTimeout = TimeSpan.FromSeconds(2);
                o.HandshakeTimeout = TimeSpan.FromSeconds(2);
                o.DefaultRequestTimeout = TimeSpan.FromSeconds(1);
                o.Security.MessageIntegrity = IntegrityFor(endpoint);
                o.StreamChunkSize = IpcOptions.MinChunkSize;
            })
            .Build();
        client.Disconnected += (_, e) => Check("client session", e.Exception, unexpected);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var random = new Random(plan.Seed);

        try
        {
            await client.ConnectAsync(cts.Token);
            using IpcSubscription sub = await client.Events.SubscribeAsync("news", IpcSerializers.Bytes, (byte[] _, IpcEventContext _) => { }, cts.Token);
            var work = new List<Task>();
            for (int op = 0; op < 12; op++)
            {
                byte[] body = RandomBytes(random, random.Next(0, 3000));
                work.Add((op % 4) switch
                {
                    0 => client.Requests.SendAsync("echo", body, IpcSerializers.Bytes, IpcSerializers.Bytes, cancellationToken: cts.Token),
                    1 => client.Commands.SendAsync("note", body, IpcSerializers.Bytes, requireAck: true, cancellationToken: cts.Token),
                    2 => client.Events.PublishAsync("chat", body, IpcSerializers.Bytes, requireAck: op % 3 == 0, cancellationToken: cts.Token),
                    _ => client.Streams.SendAsync("upload", new MemoryStream(RandomBytes(random, random.Next(0, 200_000))), "f" + op + ".bin", cancellationToken: cts.Token),
                });
            }

            await Task.WhenAll(work.Select(t => Observe(t, unexpected)));
        }
        catch (Exception ex)
        {
            Check("client call", ex, unexpected);
        }
        finally
        {
            client.Dispose();
        }
    }

    private static async Task Observe(Task task, ConcurrentQueue<string> unexpected)
    {
        try
        {
            await task.ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Check("client call", ex, unexpected);
        }
    }

    /// <summary>Errors the protocol is expected to produce when bytes are corrupted. Anything else is a bug.</summary>
    private static void Check(string where, Exception? ex, ConcurrentQueue<string> unexpected)
    {
        if (ex is null or IpcProtocolViolationException or IOException or ObjectDisposedException or OperationCanceledException
            or TimeoutException or IpcHandshakeException or IpcTransportException or IpcRequestFailedException)
        {
            return;
        }

        unexpected.Enqueue($"{where}: {ex}");
    }

    private static byte[] RandomBytes(Random random, int length)
    {
        byte[] bytes = new byte[length];
        random.NextBytes(bytes);
        return bytes;
    }

    private static string RandomText(Random random)
    {
        const string alphabet = "abcXYZ019 ._-/\\éø漢字🙂";
        int length = random.Next(0, 24);
        var chars = new System.Text.StringBuilder();
        for (int i = 0; i < length; i++)
        {
            chars.Append(alphabet[random.Next(alphabet.Length)]);
            if (char.IsHighSurrogate(chars[chars.Length - 1]))
            {
                chars.Append('\uDE42');
            }
            else if (char.IsLowSurrogate(chars[chars.Length - 1]))
            {
                chars.Length--;
            }
        }

        return chars.ToString();
    }

    private static int ReadSetting(string name, int fallback)
        => int.TryParse(Environment.GetEnvironmentVariable(name), out int value) && value > 0 ? value : fallback;

    private sealed class ExceptionLog : IIpcLogger
    {
        private readonly ConcurrentQueue<string> _unexpected;

        public ExceptionLog(ConcurrentQueue<string> unexpected) => _unexpected = unexpected;

        public bool IsEnabled(IpcLogLevel level) => true;

        public void Log(IpcLogLevel level, int eventId, string message, Exception? exception = null)
        {
            if (exception is not null)
            {
                Check($"log {eventId} '{message}'", exception, _unexpected);
            }
        }
    }
}

internal sealed class CodecTarget
{
    public CodecTarget(string name, byte[][] seeds, Action<byte[]> decode, Func<Exception, bool>? alsoExpected = null)
    {
        Name = name;
        Seeds = seeds;
        Decode = decode;
        IsExpected = ex => ex is IpcProtocolViolationException || (alsoExpected?.Invoke(ex) ?? false);
    }

    public string Name { get; }

    public byte[][] Seeds { get; }

    public Action<byte[]> Decode { get; }

    public Func<Exception, bool> IsExpected { get; }
}

internal static class CodecTargets
{
    private static readonly byte[] Nonce = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
    private static readonly byte[] KeyA = Enumerable.Repeat((byte)0xA5, 32).ToArray();
    private static readonly byte[] KeyB = Enumerable.Repeat((byte)0x5A, 32).ToArray();
    private static readonly byte[] Point = new byte[] { 4 }.Concat(Enumerable.Range(1, 64).Select(i => (byte)i)).ToArray();

    public static readonly CodecTarget[] All =
    {
        new("Frame", FrameSeeds(null), input => ReadAllFrames(input, null), ex => ex is EndOfStreamException),
        new("FrameWithHmac", FrameSeeds(KeyA), input => ReadAllFrames(input, KeyA), ex => ex is EndOfStreamException),
        new("FramePooled", FrameSeeds(null), ReadAllFramesPooled, ex => ex is EndOfStreamException),
        new("Hello", new[] { Handshake.EncodeHello(new HelloMessage(1, 1 << 20, 3, IpcHandshakeMode.PreSharedKey, IpcMessageIntegrity.Hmac, Nonce, "client-app")) }, p => Handshake.DecodeHello(p)),
        new("HelloAck", new[]
        {
            Handshake.EncodeHelloAck(new HelloAckMessage(1, 1 << 20, 3, IpcHandshakeMode.PreSharedKey, IpcMessageIntegrity.Hmac, Nonce, KeyA, "host-app")),
            Handshake.EncodeHelloAck(new HelloAckMessage(0, 0, 0, IpcHandshakeMode.OsIdentity, IpcMessageIntegrity.None, Nonce, Array.Empty<byte>(), "rejected: not allowed")),
        }, p => Handshake.DecodeHelloAck(p)),
        new("HelloProof", new[] { Handshake.EncodeProof(KeyA), Handshake.EncodeProof(Array.Empty<byte>()) }, p => Handshake.DecodeProof(p)),
        new("HelloDone", new[] { Handshake.EncodeDone(1, KeyB, string.Empty), Handshake.EncodeDone(0, Array.Empty<byte>(), "bad proof") }, p => Handshake.DecodeDone(p)),
        new("HelloProofWithKey", new[] { Handshake.EncodeProof(KeyA, Point), Handshake.EncodeProof(Array.Empty<byte>(), Point) }, p => Handshake.DecodeProof(p, encrypted: true)),
        new("HelloDoneWithKey", new[] { Handshake.EncodeDone(1, KeyB, string.Empty, Point), Handshake.EncodeDone(0, Array.Empty<byte>(), "bad proof") }, p => Handshake.DecodeDone(p, encrypted: true)),
        new("PinnedHostProof", new[] { Handshake.EncodePinnedProof(Point, Point, new byte[64]) }, p => Handshake.DecodePinnedProof(p)),
        new("Result", new[] { ResultCodec.EncodeSuccess(new byte[] { 1, 2, 3 }), ResultCodec.EncodeFailure(IpcStatus.NotFound, 4, "no handler 'x'") }, p => ResultCodec.Decode(p)),
        new("EventSender", new[]
        {
            EventCodec.Encode(new IpcEventSender(true, 1, 4242, "Contoso.App_8wekyb3d8bbwe", "host"), new byte[] { 9, 9 }),
            EventCodec.Encode(new IpcEventSender(false, long.MaxValue, null, null, string.Empty), Array.Empty<byte>()),
        }, p => EventCodec.Decode(p, out _)),
        new("StreamJoin", new[] { StreamCodec.EncodeJoin(KeyA, KeyB, 2 << 20) }, p => StreamCodec.DecodeJoin(p)),
        new("StreamJoined", new[] { StreamCodec.EncodeJoined(2 << 20, KeyA), StreamCodec.EncodeJoinRefused("unknown ticket") }, p => StreamCodec.DecodeJoined(p)),
        new("StreamOpen", new[] { StreamCodec.EncodeOpen(true, 12345, "report final.pdf", new byte[] { 7 }), StreamCodec.EncodeOpen(false, -1, "..\\..\\x", Array.Empty<byte>()) }, p => StreamCodec.DecodeOpen(p)),
        new("StreamAccept", new[] { StreamCodec.EncodeAccept(3, 4, ResultCodec.EncodeSuccess(Array.Empty<byte>())), StreamCodec.EncodeAccept(0, 0, ResultCodec.EncodeFailure(IpcStatus.Denied, 10, "no")) }, p => StreamCodec.DecodeAccept(p)),
        new("StreamAck", new[] { StreamCodec.EncodeAck(5) }, p => StreamCodec.DecodeAck(p)),
        new("StreamEnd", new[] { StreamCodec.EncodeEnd(99, KeyA) }, p => StreamCodec.DecodeEnd(p)),
    };

    private static byte[][] FrameSeeds(byte[]? key)
    {
        using FrameMac? mac = key is null ? null : new HmacFrameMac(key, key);
        byte[] action = FrameCodec.EncodeAction("orders.get");
        return new[]
        {
            FrameCodec.Encode(FrameKind.Request, FrameFlags.None, 1, 1, 5000, action, new byte[] { 1, 2, 3, 4 }, mac),
            FrameCodec.Encode(FrameKind.Ping, FrameFlags.None, 2, 0, 0, null, ReadOnlySpan<byte>.Empty, mac),
            FrameCodec.Encode(FrameKind.Response, FrameFlags.None, 3, 1, 0, null, ResultCodec.EncodeSuccess(new byte[16]), mac)
                .Concat(FrameCodec.Encode(FrameKind.Event, FrameFlags.None, 4, 0, 0, action, new byte[40], mac)).ToArray(),
        };
    }

    private static void ReadAllFrames(byte[] input, byte[]? key)
    {
        using FrameMac? mac = key is null ? null : new HmacFrameMac(key, key);
        using var stream = new MemoryStream(input);
        byte[] header = new byte[FrameCodec.HeaderSize];
        while (FrameCodec.ReadAsync(stream, header, 4096, CancellationToken.None, mac).GetAwaiter().GetResult() is not null)
        {
        }
    }

    private static void ReadAllFramesPooled(byte[] input)
    {
        using var stream = new MemoryStream(input);
        byte[] header = new byte[FrameCodec.HeaderSize];
        while (true)
        {
            Frame? frame = FrameCodec.ReadPooledAsync(stream, header, 4096, (_, _) => true, n => new byte[n + 64], null, CancellationToken.None).GetAwaiter().GetResult();
            if (frame is null)
            {
                return;
            }

            Assert.True(frame.Payload.Length >= frame.PayloadLength);
        }
    }
}

/// <summary>Byte-level mutations in the style of coverage-guided fuzzers, without the coverage.</summary>
internal static class Mutator
{
    private static readonly byte[] Interesting = { 0x00, 0x01, 0x02, 0x7F, 0x80, 0xFE, 0xFF, 0x20, 0x40 };

    public static byte[] Mutate(Random random, byte[] seed)
    {
        var data = new List<byte>(seed);
        int count = 1 + random.Next(4);
        for (int i = 0; i < count; i++)
        {
            int position = data.Count == 0 ? 0 : random.Next(data.Count);
            switch (random.Next(8))
            {
                case 0 when data.Count > 0:
                    data[position] ^= (byte)(1 << random.Next(8));
                    break;
                case 1 when data.Count > 0:
                    data[position] = Interesting[random.Next(Interesting.Length)];
                    break;
                case 2 when data.Count > 0:
                    data[position] = (byte)random.Next(256);
                    break;
                case 3:
                    data.Insert(position, (byte)random.Next(256));
                    break;
                case 4 when data.Count > 0:
                    data.RemoveAt(position);
                    break;
                case 5:
                    data.RemoveRange(position, data.Count - position);
                    break;
                case 6 when data.Count >= 4:
                    // Overwrite what may be a length field with an extreme value.
                    int at = random.Next(data.Count - 3);
                    uint value = random.Next(3) switch { 0 => uint.MaxValue, 1 => 0x8000_0000u, _ => (uint)random.Next(0, 70_000) };
                    for (int b = 0; b < 4; b++)
                    {
                        data[at + b] = (byte)(value >> (8 * b));
                    }

                    break;
                default:
                    data.AddRange(Enumerable.Range(0, random.Next(1, 40)).Select(_ => (byte)random.Next(256)));
                    break;
            }
        }

        return data.ToArray();
    }
}

internal sealed class CorruptionPlan
{
    public CorruptionPlan(int seed, bool corruptClient, int startAfterBytes, double rate)
    {
        Seed = seed;
        CorruptClient = corruptClient;
        StartAfterBytes = startAfterBytes;
        Rate = rate;
    }

    public int Seed { get; }

    /// <summary>True to corrupt what the client writes (the host parses it); false for the host's writes.</summary>
    public bool CorruptClient { get; }

    public int StartAfterBytes { get; }

    /// <summary>Chance that a write gets corrupted.</summary>
    public double Rate { get; }
}

/// <summary>Wraps a transport so the next connections corrupt bytes written in one direction.</summary>
internal sealed class CorruptingTransport : IIpcTransport
{
    private readonly IIpcTransport _inner;
    private long _corrupted;

    public CorruptingTransport(IIpcTransport inner) => _inner = inner;

    public volatile CorruptionPlan? Next;

    public long Corrupted => Interlocked.Read(ref _corrupted);

    public IIpcListener Listen(string endpoint) => new Listener(this, _inner.Listen(endpoint));

    public async Task<IIpcConnection> ConnectAsync(string endpoint, TimeSpan timeout, CancellationToken cancellationToken)
    {
        IIpcConnection connection = await _inner.ConnectAsync(endpoint, timeout, cancellationToken).ConfigureAwait(false);
        CorruptionPlan? plan = Next;
        return plan is { CorruptClient: true } ? new Connection(connection, plan, this) : connection;
    }

    private sealed class Listener : IIpcListener
    {
        private readonly CorruptingTransport _owner;
        private readonly IIpcListener _inner;

        public Listener(CorruptingTransport owner, IIpcListener inner)
        {
            _owner = owner;
            _inner = inner;
        }

        public async Task<IIpcConnection> AcceptAsync(CancellationToken cancellationToken)
        {
            IIpcConnection connection = await _inner.AcceptAsync(cancellationToken).ConfigureAwait(false);
            CorruptionPlan? plan = _owner.Next;
            return plan is { CorruptClient: false } ? new Connection(connection, plan, _owner) : connection;
        }

        public void Dispose() => _inner.Dispose();
    }

    private sealed class Connection : IIpcConnection
    {
        private readonly IIpcConnection _inner;

        public Connection(IIpcConnection inner, CorruptionPlan plan, CorruptingTransport owner)
        {
            _inner = inner;
            Stream = new CorruptingStream(inner.Stream, plan, owner);
        }

        public Stream Stream { get; }

        public IpcPeerInfo Peer => _inner.Peer;

        public PeerIdentity ResolvePeerIdentity() => _inner.ResolvePeerIdentity();

        public void Dispose()
        {
            Stream.Dispose();
            _inner.Dispose();
        }
    }

    private sealed class CorruptingStream : Stream
    {
        private readonly Stream _inner;
        private readonly CorruptionPlan _plan;
        private readonly CorruptingTransport _owner;
        private readonly Random _random;
        private long _written;

        public CorruptingStream(Stream inner, CorruptionPlan plan, CorruptingTransport owner)
        {
            _inner = inner;
            _plan = plan;
            _owner = owner;
            _random = new Random(plan.Seed ^ inner.GetHashCode());
        }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            => _inner.ReadAsync(buffer, offset, count, cancellationToken);

        public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer, offset, count).GetAwaiter().GetResult();

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            long before = _written;
            _written += count;
            if (_written <= _plan.StartAfterBytes || count == 0)
            {
                return _inner.WriteAsync(buffer, offset, count, cancellationToken);
            }

            byte[] copy = new byte[count];
            Buffer.BlockCopy(buffer, offset, copy, 0, count);
            lock (_random)
            {
                if (_random.NextDouble() < _plan.Rate)
                {
                    int first = (int)Math.Max(0, _plan.StartAfterBytes - before);
                    int position = first + _random.Next(count - first);
                    copy[position] ^= (byte)(1 + _random.Next(255));
                    Interlocked.Increment(ref _owner._corrupted);
                }
            }

            return _inner.WriteAsync(copy, 0, count, cancellationToken);
        }

        public override void Flush() => _inner.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);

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
