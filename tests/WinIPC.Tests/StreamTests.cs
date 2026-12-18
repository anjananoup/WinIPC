using System;
using System.Collections.Concurrent;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Protocol;
using WinIPC.Streams;
using Xunit;

namespace WinIPC.Tests;

public sealed class StreamTests : IDisposable
{
    private const int Chunk = 64 * 1024;
    private static readonly IIpcSerializer<string> Str = IpcSerializers.Utf8String;
    private readonly string _root = Path.Combine(Path.GetTempPath(), "winipc-tests", Guid.NewGuid().ToString("N"));

    public StreamTests()
    {
        Directory.CreateDirectory(_root);
    }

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

    private string Inbox => Path.Combine(_root, "inbox");

    private string MakeFile(string name, int size, int seed = 1)
    {
        byte[] data = new byte[size];
        new Random(seed).NextBytes(data);
        string path = Path.Combine(_root, name);
        File.WriteAllBytes(path, data);
        return path;
    }

    private static void SmallChunks(IpcOptions o) => o.StreamChunkSize = Chunk;

    private static string Sha(string path)
    {
        using SHA256 sha = SHA256.Create();
        using FileStream file = File.OpenRead(path);
        return string.Concat(sha.ComputeHash(file).Select(b => b.ToString("x2", System.Globalization.CultureInfo.InvariantCulture)));
    }

    [Fact]
    public async Task Client_sends_a_file_with_a_message_and_the_host_stores_and_verifies_it()
    {
        string source = MakeFile("report.pdf", (5 * Chunk) + 123);
        var completed = new TaskCompletionSource<IpcReceivedFile>(TaskCreationOptions.RunContinuationsAsynchronously);
        string? seenMessage = null;
        using InMemoryPair pair = await InMemoryPair.StartAsync(
            host => host.Streams.OnFile("doc.upload", Str, offer =>
            {
                seenMessage = offer.Message;
                Assert.Equal("report.pdf", offer.FileName);
                Assert.Equal((5 * Chunk) + 123, offer.TotalSize);
                return offer.Accept();
            }, f => completed.TrySetResult(f), o => o.DefaultFolder = Inbox),
            hostOptions: SmallChunks,
            clientOptions: SmallChunks);

        var progress = new ConcurrentQueue<IpcStreamProgress>();
        IpcStreamResult result = await pair.Client.Streams.SendFileAsync("doc.upload", source, "Q4", Str, new IpcStreamSendOptions { Progress = new SyncProgress(progress) });

        Assert.True(result.IsSuccess, result.ToString());
        Assert.Equal((5 * Chunk) + 123, result.BytesTransferred);
        IpcReceivedFile file = await completed.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal("Q4", seenMessage);
        Assert.Equal(Path.Combine(Inbox, "report.pdf"), file.Path);
        Assert.Equal(File.ReadAllBytes(source), File.ReadAllBytes(file.Path!));
        Assert.Equal(Sha(source), file.Sha256);
        Assert.Equal(result.TransferId, file.TransferId);
        Assert.Equal(6, progress.Count);
        Assert.Equal(100, progress.Last().Percent);
        Assert.Empty(Directory.GetFiles(Inbox, "*.partial"));
    }

    [Fact]
    public async Task Host_sends_a_file_to_a_client_which_opens_the_stream_connection_on_request()
    {
        string source = MakeFile("update.bin", (3 * Chunk) + 7);
        var completed = new TaskCompletionSource<IpcReceivedFile>(TaskCreationOptions.RunContinuationsAsynchronously);
        using InMemoryPair pair = await InMemoryPair.StartAsync(
            registerClient: client => client.Streams.OnFile("update", offer => offer.Accept(Path.Combine(Inbox, "client", "update.bin")), f => completed.TrySetResult(f)),
            hostOptions: SmallChunks,
            clientOptions: SmallChunks);

        IpcStreamResult result = await pair.Host.Streams.SendFileAsync(pair.HostSession, "update", source);

        Assert.True(result.IsSuccess, result.ToString());
        IpcReceivedFile file = await completed.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(File.ReadAllBytes(source), File.ReadAllBytes(file.Path!));
        Assert.True(pair.HostLog.Has(IpcEventIds.StreamChannelOpened));
    }

    [Fact]
    public async Task Refusals_arrive_before_any_data_and_the_connection_stays_usable()
    {
        string source = MakeFile("a.txt", 1000);
        using InMemoryPair pair = await InMemoryPair.StartAsync(
            host =>
            {
                host.Streams.OnFile("no", offer => offer.Reject("not today"));
                host.Streams.OnFile("small", offer => offer.Accept(), configure: o => o.MaxFileSize = 10);
                host.Streams.OnFile("bad", (IpcFileOffer<IpcVoid> _) => throw new InvalidOperationException("boom"));
                host.Streams.OnFile("admin.upload", offer => offer.Accept(), configure: o => o.DefaultFolder = Inbox);
            },
            hostOptions: o => o.Security.AllowedApps(r => r.Add(IpcAppRule.AnyProcess().Grant("files"))).RequirePermission("admin.*", "admin"));

        IpcStreamResult rejected = await pair.Client.Streams.SendFileAsync("no", source);
        IpcStreamResult tooLarge = await pair.Client.Streams.SendFileAsync("small", source);
        IpcStreamResult failing = await pair.Client.Streams.SendFileAsync("bad", source);
        IpcStreamResult missing = await pair.Client.Streams.SendFileAsync("nobody", source);
        IpcStreamResult denied = await pair.Client.Streams.SendFileAsync("admin.upload", source);

        Assert.Equal(IpcStatus.Denied, rejected.Status);
        Assert.Equal("not today", rejected.ErrorMessage);
        Assert.Equal(IpcErrorCodes.StreamTooLarge, tooLarge.ErrorCode);
        Assert.Equal(IpcErrorCodes.HandlerFailed, failing.ErrorCode);
        Assert.Equal(IpcStatus.NotFound, missing.Status);
        Assert.Equal(IpcStatus.Denied, denied.Status);
        Assert.False(Directory.Exists(Inbox));
        Assert.True(pair.HostLog.Has(IpcEventIds.StreamHandlerFailed));
        Assert.True(pair.Client.IsConnected);
    }

    [Fact]
    public async Task Sender_file_names_never_leave_the_receivers_folder()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(host => host.Streams.OnFile("up", offer => offer.Accept(), configure: o => o.DefaultFolder = Inbox));

        using var data = new MemoryStream(new byte[] { 1, 2, 3 });
        IpcStreamResult result = await pair.Client.Streams.SendAsync("up", data, @"..\..\..\evil.txt");

        Assert.True(result.IsSuccess, result.ToString());
        Assert.True(File.Exists(Path.Combine(Inbox, "evil.txt")));
        Assert.Single(Directory.GetFiles(_root, "*", SearchOption.AllDirectories));
    }

    [Theory]
    [InlineData(@"..\..\x.txt", "x.txt")]
    [InlineData("../../etc/passwd", "passwd")]
    [InlineData(@"C:\Windows\win.ini", "win.ini")]
    [InlineData("C:x.txt", "x.txt")]
    [InlineData("report.txt:secret", "report.txt")]
    [InlineData("CON", "_CON")]
    [InlineData("nul.txt", "_nul.txt")]
    [InlineData("com1 .log", "_com1 .log")]
    [InlineData("a<b>c|d?e*.txt", "a_b_c_d_e_.txt")]
    [InlineData("trailing. . ", "trailing")]
    [InlineData("..", "file")]
    [InlineData("", "file")]
    [InlineData("\u0001\u0002", "__")]
    [InlineData("CONIN$", "_CONIN$")]
    [InlineData("conout$.txt", "_conout$.txt")]
    [InlineData("COM\u00B9.txt", "_COM\u00B9.txt")]
    [InlineData("lpt0", "_lpt0")]
    [InlineData("COM10.txt", "COM10.txt")]
    public void File_names_are_sanitized(string raw, string expected) => Assert.Equal(expected, FileNames.Sanitize(raw));

    [Fact]
    public void Long_file_names_keep_their_extension()
    {
        string name = FileNames.Sanitize(new string('a', 500) + ".pdf");
        Assert.Equal(200, name.Length);
        Assert.EndsWith(".pdf", name, StringComparison.Ordinal);
    }

    [Fact]
    public void Truncation_never_splits_a_character()
    {
        for (int prefix = 190; prefix < 200; prefix++)
        {
            string name = FileNames.Sanitize(new string('a', prefix) + string.Concat(Enumerable.Repeat("\U0001F642", 20)) + ".txt");
            Assert.True(name.Length <= 200);
            Assert.EndsWith(".txt", name, StringComparison.Ordinal);
            for (int i = 0; i < name.Length; i++)
            {
                if (char.IsHighSurrogate(name[i]))
                {
                    Assert.True(i + 1 < name.Length && char.IsLowSurrogate(name[i + 1]), $"lone high surrogate at {i} with prefix {prefix}");
                    i++; // skip the low half of the pair
                }
                else
                {
                    Assert.False(char.IsLowSurrogate(name[i]), $"lone low surrogate at {i} with prefix {prefix}");
                }
            }
        }
    }

    [Fact]
    public async Task Overwrite_policies_are_applied()
    {
        Directory.CreateDirectory(Inbox);
        File.WriteAllText(Path.Combine(Inbox, "x.txt"), "old");
        using InMemoryPair pair = await InMemoryPair.StartAsync(host =>
        {
            host.Streams.OnFile("rename", offer => offer.Accept(), configure: o => o.DefaultFolder = Inbox);
            host.Streams.OnFile("fail", offer => offer.Accept(), configure: o =>
            {
                o.DefaultFolder = Inbox;
                o.Overwrite = IpcOverwritePolicy.Fail;
            });
            host.Streams.OnFile("replace", offer => offer.Accept(), configure: o =>
            {
                o.DefaultFolder = Inbox;
                o.Overwrite = IpcOverwritePolicy.Overwrite;
            });
        });

        Assert.True((await pair.Client.Streams.SendAsync("rename", new MemoryStream(new byte[] { 1 }), "x.txt")).IsSuccess);
        Assert.True((await pair.Client.Streams.SendAsync("rename", new MemoryStream(new byte[] { 2 }), "x.txt")).IsSuccess);
        Assert.Equal(IpcErrorCodes.FileExists, (await pair.Client.Streams.SendAsync("fail", new MemoryStream(new byte[] { 3 }), "x.txt")).ErrorCode);
        Assert.Equal("old", File.ReadAllText(Path.Combine(Inbox, "x.txt")));
        Assert.Equal(new byte[] { 1 }, File.ReadAllBytes(Path.Combine(Inbox, "x (1).txt")));
        Assert.Equal(new byte[] { 2 }, File.ReadAllBytes(Path.Combine(Inbox, "x (2).txt")));

        Assert.True((await pair.Client.Streams.SendAsync("replace", new MemoryStream(new byte[] { 4 }), "x.txt")).IsSuccess);
        Assert.Equal(new byte[] { 4 }, File.ReadAllBytes(Path.Combine(Inbox, "x.txt")));
    }

    [Fact]
    public async Task Data_can_go_to_a_stream_and_come_from_a_stream_of_unknown_size()
    {
        var destination = new MemoryStream();
        long? announced = -1;
        using InMemoryPair pair = await InMemoryPair.StartAsync(
            host => host.Streams.OnFile("pipe", offer =>
            {
                announced = offer.TotalSize;
                return offer.AcceptToStream(destination, leaveOpen: true);
            }),
            hostOptions: SmallChunks,
            clientOptions: SmallChunks);

        byte[] data = new byte[(2 * Chunk) + 5];
        new Random(3).NextBytes(data);
        IpcStreamResult result = await pair.Client.Streams.SendAsync("pipe", new NonSeekable(data), "live.bin");

        Assert.True(result.IsSuccess, result.ToString());
        Assert.Null(announced);
        Assert.Equal(data, destination.ToArray());
    }

    [Fact]
    public async Task An_interrupted_transfer_resumes_where_it_stopped()
    {
        const int Size = 40 * Chunk;
        string source = MakeFile("big.bin", Size + 99);
        var completed = new TaskCompletionSource<IpcReceivedFile>(TaskCreationOptions.RunContinuationsAsynchronously);
        int decisions = 0;
        using InMemoryPair pair = await InMemoryPair.StartAsync(
            host => host.Streams.OnFile("big", offer =>
            {
                Interlocked.Increment(ref decisions);
                return offer.Accept();
            }, f => completed.TrySetResult(f), o => o.DefaultFolder = Inbox),
            hostOptions: SmallChunks,
            clientOptions: SmallChunks);

        // Drop the connection once the receiver has some chunks on disk.
        using (var file = new InterruptingStream(File.OpenRead(source), 10L * Chunk, async () =>
        {
            Assert.True(await TaskTestExtensions.EventuallyAsync(() => Directory.Exists(Inbox) && Directory.GetFiles(Inbox, "*.partial").Any(p => new FileInfo(p).Length >= 4 * Chunk)));
            await pair.Client.DisconnectAsync();
        }))
        {
            IpcStreamResult first = await pair.Client.Streams.SendAsync("big", file, "big.bin");
            Assert.Equal(IpcStatus.Disconnected, first.Status);
            Assert.True(await TaskTestExtensions.EventuallyAsync(() => pair.HostLog.Entries.Any(e => e.Message.IndexOf("kept for resume", StringComparison.Ordinal) >= 0)));

            await pair.Client.ConnectAsync();
            IpcStreamResult second = await pair.Client.Streams.SendFileAsync("big", source, new IpcStreamSendOptions { ResumeTransferId = first.TransferId });
            Assert.True(second.IsSuccess, second.ToString());
            Assert.Equal(first.TransferId, second.TransferId);
        }

        IpcReceivedFile received = await completed.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.True(received.Resumed);
        Assert.Equal(1, Volatile.Read(ref decisions));
        Assert.Equal(Sha(source), received.Sha256);
        Assert.Equal(File.ReadAllBytes(source), File.ReadAllBytes(received.Path!));
    }

    [Fact]
    public async Task Resume_with_an_unknown_transfer_starts_over()
    {
        string source = MakeFile("r.bin", (2 * Chunk) + 1);
        using InMemoryPair pair = await InMemoryPair.StartAsync(host => host.Streams.OnFile("r", offer => offer.Accept(), configure: o => o.DefaultFolder = Inbox), hostOptions: SmallChunks, clientOptions: SmallChunks);

        IpcStreamResult result = await pair.Client.Streams.SendFileAsync("r", source, new IpcStreamSendOptions { ResumeTransferId = 12345 });

        Assert.True(result.IsSuccess, result.ToString());
        Assert.Equal(File.ReadAllBytes(source), File.ReadAllBytes(Path.Combine(Inbox, "r.bin")));
    }

    [Fact]
    public async Task Sender_cancellation_stops_the_transfer_and_removes_the_partial_file()
    {
        string source = MakeFile("c.bin", 50 * Chunk);
        using InMemoryPair pair = await InMemoryPair.StartAsync(host => host.Streams.OnFile("c", offer => offer.Accept(), configure: o => o.DefaultFolder = Inbox), hostOptions: SmallChunks, clientOptions: SmallChunks);
        using var cts = new CancellationTokenSource();
        var options = new IpcStreamSendOptions { Progress = new SyncProgress(p => { if (p.BytesTransferred >= 5 * Chunk) { cts.Cancel(); } }) };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pair.Client.Streams.SendFileAsync("c", source, options, cts.Token));

        Assert.True(await TaskTestExtensions.EventuallyAsync(() => !Directory.Exists(Inbox) || Directory.GetFiles(Inbox).Length == 0));
        Assert.True(pair.Client.IsConnected);
    }

    [Fact]
    public async Task Streams_work_without_per_frame_integrity()
    {
        string source = MakeFile("n.bin", (2 * Chunk) + 3);
        void NoMac(IpcOptions o)
        {
            o.StreamChunkSize = Chunk;
            o.Security.MessageIntegrity = IpcMessageIntegrity.None;
        }

        using InMemoryPair pair = await InMemoryPair.StartAsync(host => host.Streams.OnFile("n", offer => offer.Accept(), configure: o => o.DefaultFolder = Inbox), hostOptions: NoMac, clientOptions: NoMac);

        Assert.True((await pair.Client.Streams.SendFileAsync("n", source)).IsSuccess);
        Assert.Equal(File.ReadAllBytes(source), File.ReadAllBytes(Path.Combine(Inbox, "n.bin")));
    }

    [Fact]
    public async Task Chunk_size_is_the_smaller_of_both_sides()
    {
        string source = MakeFile("s.bin", 300 * 1024);
        using InMemoryPair pair = await InMemoryPair.StartAsync(
            host => host.Streams.OnFile("s", offer => offer.Accept(), configure: o => o.DefaultFolder = Inbox),
            hostOptions: o => o.StreamChunkSize = 128 * 1024);

        Assert.True((await pair.Client.Streams.SendFileAsync("s", source)).IsSuccess);
        Assert.Contains(pair.HostLog.Entries, e => e.Message.IndexOf("(128 KB chunks)", StringComparison.Ordinal) >= 0);
    }

    [Fact]
    public async Task A_stream_connection_with_a_forged_ticket_is_refused()
    {
        var transport = new InMemoryTransport();
        var log = new TestLogger();
        using IpcHost host = new IpcHostBuilder("forge").UseInMemory(transport).UseLogger(log).Build();
        await host.StartAsync();

        using IIpcConnection raw = await transport.ConnectAsync("forge", TimeSpan.FromSeconds(5), CancellationToken.None);
        byte[] ticket = HandshakeCrypto.RandomBytes(StreamCodec.TicketSize);
        byte[] join = FrameCodec.Encode(FrameKind.StreamJoin, FrameFlags.None, 1, 0, 0, null, StreamCodec.EncodeJoin(ticket, new byte[32], 1 << 20));
        await raw.Stream.WriteAsync(join, 0, join.Length);

        Frame? reply = await FrameCodec.ReadAsync(raw.Stream, new byte[FrameCodec.HeaderSize], 4096, CancellationToken.None);
        Assert.Equal(FrameKind.StreamJoined, reply!.Kind);
        Assert.False(StreamCodec.DecodeJoined(reply.Payload).Accepted);
        Assert.True(log.Has(IpcEventIds.StreamChannelRejected));
        Assert.Empty(host.Sessions);
    }

    [Fact]
    public async Task A_ticket_works_only_with_the_session_key()
    {
        // A real ticket, stolen from the primary connection, is useless without the session key.
        using InMemoryPair pair = await InMemoryPair.StartAsync();
        var session = (WinIPC.Sessions.IpcSession)pair.HostSession;
        byte[] ticket = session.TicketIssuer!(session);

        using IIpcConnection raw = await pair.Transport.ConnectAsync(pair.Host.Endpoint, TimeSpan.FromSeconds(5), CancellationToken.None);
        byte[] join = FrameCodec.Encode(FrameKind.StreamJoin, FrameFlags.None, 1, 0, 0, null, StreamCodec.EncodeJoin(ticket, HandshakeCrypto.StreamJoinProof(new byte[32], ticket), 1 << 20));
        await raw.Stream.WriteAsync(join, 0, join.Length);

        Frame? reply = await FrameCodec.ReadAsync(raw.Stream, new byte[FrameCodec.HeaderSize], 4096, CancellationToken.None);
        Assert.False(StreamCodec.DecodeJoined(reply!.Payload).Accepted);
        Assert.Contains(pair.HostLog.Entries, e => e.Message.IndexOf("wrong proof", StringComparison.Ordinal) >= 0);
    }

    [Fact]
    public async Task A_peer_that_ignores_the_window_loses_its_stream_connection_and_no_buffer_is_handed_out_twice()
    {
        const int OddChunk = (64 * 1024) + 12_345; // a pool of its own
        void Options(IpcOptions o)
        {
            o.StreamChunkSize = OddChunk;
            o.MaxChunksInFlight = 2;
            o.Security.MessageIntegrity = IpcMessageIntegrity.None;
        }

        var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using InMemoryPair pair = await InMemoryPair.StartAsync(
            host => host.Streams.OnFile("w", offer => offer.AcceptToStream(new BlockingStream(gate.Task))),
            hostOptions: Options,
            clientOptions: Options);
        var session = (WinIPC.Sessions.IpcSession)pair.HostSession;
        byte[] ticket = session.TicketIssuer!(session);

        using IIpcConnection raw = await pair.Transport.ConnectAsync(pair.Host.Endpoint, TimeSpan.FromSeconds(5), CancellationToken.None);
        long seq = 0;
        async Task Send(FrameKind kind, long id, byte[]? action, byte[] payload)
        {
            byte[] frame = FrameCodec.Encode(kind, FrameFlags.None, ++seq, id, 0, action, payload);
            await raw.Stream.WriteAsync(frame, 0, frame.Length);
        }

        await Send(FrameKind.StreamJoin, 0, null, StreamCodec.EncodeJoin(ticket, HandshakeCrypto.StreamJoinProof(session.SessionKey!, ticket), OddChunk));
        byte[] header = new byte[FrameCodec.HeaderSize];
        Assert.True(StreamCodec.DecodeJoined((await FrameCodec.ReadAsync(raw.Stream, header, 4096, CancellationToken.None))!.Payload).Accepted);
        await Send(FrameKind.StreamOpen, 7, FrameCodec.EncodeAction("w"), StreamCodec.EncodeOpen(false, -1, "w.bin", Array.Empty<byte>()));
        Frame? accept = await FrameCodec.ReadAsync(raw.Stream, header, 4096, CancellationToken.None);
        Assert.Equal(FrameKind.StreamAccept, accept!.Kind);

        // The receiver is stuck writing the first chunk; four more exceed the window of two. The host may close the
        // stream connection before the last ones are written, which is the point of the test.
        for (long i = 0; i < 5; i++)
        {
            byte[] chunk = new byte[8 + OddChunk];
            System.Buffers.Binary.BinaryPrimitives.WriteInt64LittleEndian(chunk, i);
            try
            {
                await Send(FrameKind.StreamChunk, 7, null, chunk);
            }
            catch (IOException) when (i >= 2)
            {
                break;
            }
        }

        Assert.True(await TaskTestExtensions.EventuallyAsync(() => pair.HostLog.Entries.Any(e => e.Message.IndexOf("without waiting for acknowledgements", StringComparison.Ordinal) >= 0)));
        gate.TrySetResult(true);
        await Task.Delay(200);

        ChunkBufferPool pool = ChunkBufferPool.For(OddChunk);
        var rented = Enumerable.Range(0, 20).Select(_ => pool.Rent()).ToList();
        for (int i = 0; i < rented.Count; i++)
        {
            for (int j = i + 1; j < rented.Count; j++)
            {
                Assert.False(ReferenceEquals(rented[i], rented[j]), "a pooled buffer was handed out twice");
            }
        }
        Assert.True(pair.Client.IsConnected); // the primary session survives
    }

    [Fact]
    public void Stream_options_are_validated()
    {
        Assert.Throws<ArgumentException>(() => new IpcClientBuilder("x").UseInMemory(new InMemoryTransport()).Configure(o => o.StreamChunkSize = 1024).Build());
        Assert.Throws<ArgumentException>(() => new IpcClientBuilder("x").UseInMemory(new InMemoryTransport()).Configure(o => o.MaxChunksInFlight = 0).Build());
        var host = new IpcHostBuilder("x").UseInMemory(new InMemoryTransport()).Build();
        Assert.Throws<ArgumentException>(() => host.Streams.OnFile("a", offer => offer.Accept(), configure: o => o.MaxFileSize = -1));
        host.Dispose();
    }

    private sealed class SyncProgress : IProgress<IpcStreamProgress>
    {
        private readonly Action<IpcStreamProgress> _report;

        public SyncProgress(ConcurrentQueue<IpcStreamProgress> queue) => _report = queue.Enqueue;

        public SyncProgress(Action<IpcStreamProgress> report) => _report = report;

        public void Report(IpcStreamProgress value) => _report(value);
    }

    private sealed class BlockingStream : MemoryStream
    {
        private readonly Task _gate;

        public BlockingStream(Task gate) => _gate = gate;

        public override async Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            await _gate;
            await base.WriteAsync(buffer, offset, count, cancellationToken);
        }
    }

    private sealed class NonSeekable : MemoryStream
    {
        public NonSeekable(byte[] data)
            : base(data)
        {
        }

        public override bool CanSeek => false;

        public override long Length => throw new NotSupportedException();
    }

    /// <summary>Runs an action once reading passes a position, then keeps serving data.</summary>
    private sealed class InterruptingStream : Stream
    {
        private readonly Stream _inner;
        private readonly long _at;
        private Func<Task>? _action;

        public InterruptingStream(Stream inner, long at, Func<Task> action)
        {
            _inner = inner;
            _at = at;
            _action = action;
        }

        public override bool CanRead => true;

        public override bool CanSeek => true;

        public override bool CanWrite => false;

        public override long Length => _inner.Length;

        public override long Position { get => _inner.Position; set => _inner.Position = value; }

        public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            if (_inner.Position >= _at && Interlocked.Exchange(ref _action, null) is Func<Task> action)
            {
                await action();
            }

            return await _inner.ReadAsync(buffer, offset, count, cancellationToken);
        }

        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => _inner.Seek(offset, origin);

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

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
