using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Events;
using WinIPC.Protocol;
using Xunit;

namespace WinIPC.Tests;

/// <summary>The buffered frame reader, the event sender cache and the event dispatcher's direct handler calls.</summary>
public class FrameReaderTests
{
    private const int Max = 16 * 1024 * 1024;

    public static IEnumerable<object[]> Integrities()
    {
        yield return new object[] { IpcMessageIntegrity.None };
        yield return new object[] { IpcMessageIntegrity.Hmac };
        if (FrameMac.AesGcmSupported)
        {
            yield return new object[] { IpcMessageIntegrity.AesGcm };
        }
    }

    [Theory]
    [MemberData(nameof(Integrities))]
    public async Task Many_small_frames_from_one_read_come_back_in_order(IpcMessageIntegrity integrity)
    {
        (FrameMac? send, FrameMac? receive) = Macs(integrity);
        var stream = new MemoryStream();
        for (int i = 1; i <= 200; i++)
        {
            byte[] bytes = FrameCodec.Encode(FrameKind.Event, FrameFlags.None, i, 0, 0, FrameCodec.EncodeAction(i % 2 == 0 ? "even" : "odd"), Payload(i % 50, i), send);
            stream.Write(bytes, 0, bytes.Length);
        }

        stream.Position = 0;
        using var reader = new FrameReader(stream);
        for (int i = 1; i <= 200; i++)
        {
            Frame frame = (await reader.ReadAsync(Max, null, receive, CancellationToken.None))!;
            Assert.Equal(i, frame.Sequence);
            Assert.Equal(i % 2 == 0 ? "even" : "odd", frame.Action);
            Assert.Equal(Payload(i % 50, i), frame.Body.ToArray());
        }

        Assert.Null(await reader.ReadAsync(Max, null, receive, CancellationToken.None));
        Assert.Equal(0, reader.Buffered);
    }

    [Theory]
    [MemberData(nameof(Integrities))]
    public async Task Frames_that_arrive_a_few_bytes_at_a_time_are_put_together(IpcMessageIntegrity integrity)
    {
        (FrameMac? send, FrameMac? receive) = Macs(integrity);
        var all = new MemoryStream();
        int[] sizes = { 0, 1, 100, 70_000, 200_000, 3 };
        for (int i = 0; i < sizes.Length; i++)
        {
            byte[] bytes = FrameCodec.Encode(FrameKind.Request, FrameFlags.None, i + 1, i, 0, FrameCodec.EncodeAction("a"), Payload(sizes[i], i), send);
            all.Write(bytes, 0, bytes.Length);
        }

        using var reader = new FrameReader(new TrickleStream(all.ToArray(), 7));
        for (int i = 0; i < sizes.Length; i++)
        {
            Frame frame = (await reader.ReadAsync(Max, null, receive, CancellationToken.None))!;
            Assert.Equal(i + 1, frame.Sequence);
            Assert.Equal(Payload(sizes[i], i), frame.Body.ToArray());
        }

        Assert.Null(await reader.ReadAsync(Max, null, receive, CancellationToken.None));
    }

    [Theory]
    [MemberData(nameof(Integrities))]
    public async Task A_frame_larger_than_the_buffer_is_read_straight_into_its_payload(IpcMessageIntegrity integrity)
    {
        (FrameMac? send, FrameMac? receive) = Macs(integrity);
        byte[] big = Payload(FrameReader.BufferSize * 3 + 5, 9);
        var all = new MemoryStream();
        byte[] first = FrameCodec.Encode(FrameKind.Request, FrameFlags.None, 1, 0, 0, FrameCodec.EncodeAction("big"), big, send);
        byte[] second = FrameCodec.Encode(FrameKind.Request, FrameFlags.None, 2, 0, 0, FrameCodec.EncodeAction("small"), Payload(10, 1), send);
        all.Write(first, 0, first.Length);
        all.Write(second, 0, second.Length);
        all.Position = 0;

        using var reader = new FrameReader(all);
        Frame frame = (await reader.ReadAsync(Max, static (_, _) => true, receive, CancellationToken.None))!;
        Assert.True(frame.IsPooled);
        Assert.Equal(big, frame.Body.ToArray());
        frame.Release();
        Frame next = (await reader.ReadAsync(Max, null, receive, CancellationToken.None))!;
        Assert.Equal("small", next.Action);
        Assert.Equal(Payload(10, 1), next.Body.ToArray());
    }

    [Theory]
    [MemberData(nameof(Integrities))]
    public async Task A_changed_byte_is_caught_in_small_and_large_frames(IpcMessageIntegrity integrity)
    {
        if (integrity == IpcMessageIntegrity.None)
        {
            return;
        }

        foreach (int size in new[] { 10, FrameReader.BufferSize * 2 })
        {
            (FrameMac? send, FrameMac? receive) = Macs(integrity);
            byte[] bytes = FrameCodec.Encode(FrameKind.Request, FrameFlags.None, 1, 0, 0, FrameCodec.EncodeAction("a"), Payload(size, 3), send);
            bytes[bytes.Length - FrameMac.TagSize - 1] ^= 1; // the last payload byte
            using var reader = new FrameReader(new MemoryStream(bytes));
            await Assert.ThrowsAsync<IpcFrameAuthenticationException>(async () => await reader.ReadAsync(Max, null, receive, CancellationToken.None));
        }
    }

    [Theory]
    [MemberData(nameof(Integrities))]
    public void A_frame_whose_header_claims_a_longer_action_fails_the_check_instead_of_throwing(IpcMessageIntegrity integrity)
    {
        if (integrity == IpcMessageIntegrity.None)
        {
            return;
        }

        (FrameMac? send, FrameMac? receive) = Macs(integrity);
        byte[] bytes = FrameCodec.Encode(FrameKind.Request, FrameFlags.None, 1, 0, 0, FrameCodec.EncodeAction("a"), Payload(3, 1), send);
        bytes[6] = 0xFF; // action length 255, longer than the frame
        Assert.False(receive!.VerifyContiguous(bytes, 0, bytes.Length - FrameMac.TagSize));
    }

    [Fact]
    public async Task A_stream_that_ends_inside_a_frame_is_an_error_and_a_clean_end_is_null()
    {
        byte[] bytes = FrameCodec.Encode(FrameKind.Request, FrameFlags.None, 1, 0, 0, FrameCodec.EncodeAction("a"), Payload(100, 1));
        foreach (int cut in new[] { 5, FrameCodec.HeaderSize + 1, bytes.Length - 1 })
        {
            using var reader = new FrameReader(new MemoryStream(bytes, 0, cut));
            await Assert.ThrowsAsync<EndOfStreamException>(async () => await reader.ReadAsync(Max, null, null, CancellationToken.None));
        }

        using var empty = new FrameReader(new MemoryStream());
        Assert.Null(await empty.ReadAsync(Max, null, null, CancellationToken.None));
    }

    [Fact]
    public async Task Bad_headers_and_action_names_are_protocol_violations()
    {
        byte[] tooBig = FrameCodec.Encode(FrameKind.Request, FrameFlags.None, 1, 0, 0, null, Payload(2000, 1));
        using (var reader = new FrameReader(new MemoryStream(tooBig)))
        {
            await Assert.ThrowsAsync<IpcProtocolViolationException>(async () => await reader.ReadAsync(1000, null, null, CancellationToken.None));
        }

        // A valid name first, so the cache holds something, then invalid UTF-8 of the same length.
        var stream = new MemoryStream();
        byte[] good = FrameCodec.Encode(FrameKind.Request, FrameFlags.None, 1, 0, 0, new byte[] { 0x61, 0x62 }, Payload(1, 1));
        byte[] bad = FrameCodec.Encode(FrameKind.Request, FrameFlags.None, 2, 0, 0, new byte[] { 0xC3, 0x28 }, Payload(1, 1));
        stream.Write(good, 0, good.Length);
        stream.Write(bad, 0, bad.Length);
        stream.Position = 0;
        using var named = new FrameReader(stream);
        Assert.Equal("ab", (await named.ReadAsync(Max, null, null, CancellationToken.None))!.Action);
        await Assert.ThrowsAsync<IpcProtocolViolationException>(async () => await named.ReadAsync(Max, null, null, CancellationToken.None));
    }

    [Fact]
    public async Task Repeated_action_names_are_decoded_once()
    {
        var stream = new MemoryStream();
        for (int i = 1; i <= 3; i++)
        {
            byte[] bytes = FrameCodec.Encode(FrameKind.Event, FrameFlags.None, i, 0, 0, FrameCodec.EncodeAction("prices"), Payload(4, i));
            stream.Write(bytes, 0, bytes.Length);
        }

        stream.Position = 0;
        using var reader = new FrameReader(stream);
        Frame a = (await reader.ReadAsync(Max, null, null, CancellationToken.None))!;
        Frame b = (await reader.ReadAsync(Max, null, null, CancellationToken.None))!;
        Assert.Same(a.Action, b.Action);
    }

    [Fact]
    public void The_event_sender_cache_reuses_a_repeated_sender_and_notices_a_changed_one()
    {
        var cache = new EventSenderCache();
        var alice = new IpcEventSender(false, 5, 100, "pfn", "alice");
        var bob = new IpcEventSender(false, 6, 101, null, "bob");
        IpcEventSender first = EventCodec.Decode(EventCodec.Encode(alice, new byte[] { 1 }), out int offset, cache);
        IpcEventSender again = EventCodec.Decode(EventCodec.Encode(alice, new byte[] { 2, 3 }), out int offset2, cache);
        Assert.Same(first, again);
        Assert.Equal(offset, offset2);
        Assert.Equal("alice", again.AppName);
        Assert.Equal("pfn", again.PackageFamilyName);

        IpcEventSender other = EventCodec.Decode(EventCodec.Encode(bob, Array.Empty<byte>()), out _, cache);
        Assert.Equal(6, other.SessionId);
        Assert.Null(other.PackageFamilyName);
        Assert.Equal("bob", other.AppName);

        byte[] truncated = EventCodec.Encode(alice, Array.Empty<byte>()).AsSpan(0, 16).ToArray();
        Assert.Throws<IpcProtocolViolationException>(() => EventCodec.Decode(truncated, out _, cache));
    }

    [Fact]
    public async Task A_handler_that_throws_synchronously_is_logged_and_later_handlers_still_run()
    {
        var log = new TestLogger();
        var dispatcher = new EventDispatcher(new IpcHostOptions { Logger = log });
        var seen = new List<int>();
        var done = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        dispatcher.Add("t", EventHandlerEntry<byte[]>.From(IpcSerializers.Bytes, (_, _) => throw new InvalidOperationException("boom")));
        dispatcher.Add("t", new EventHandlerEntry<byte[]>(IpcSerializers.Bytes, async (body, _, _) =>
        {
            await Task.Yield();
            lock (seen)
            {
                seen.Add(body[0]);
                if (seen.Count == 3)
                {
                    done.TrySetResult(true);
                }
            }
        }));

        var sender = new IpcEventSender(true, 0, null, null, "host");
        for (byte i = 1; i <= 3; i++)
        {
            dispatcher.Post("t", sender, new[] { i }, 0, null);
        }

        Assert.Same(done.Task, await Task.WhenAny(done.Task, Task.Delay(TimeSpan.FromSeconds(10))));
        Assert.Equal(new[] { 1, 2, 3 }, seen);
        Assert.Equal(3, log.Entries.Count(e => e.EventId == IpcEventIds.EventHandlerFailed));
        await WaitUntil(() => dispatcher.QueuedBytes == 0);
        dispatcher.Stop();
    }

    private static async Task WaitUntil(Func<bool> condition)
    {
        for (int i = 0; i < 200 && !condition(); i++)
        {
            await Task.Delay(25);
        }

        Assert.True(condition());
    }

    private static (FrameMac? Send, FrameMac? Receive) Macs(IpcMessageIntegrity integrity)
    {
        if (integrity == IpcMessageIntegrity.None)
        {
            return (null, null);
        }

        byte[] k1 = Payload(32, 1);
        byte[] k2 = Payload(32, 2);
        return (FrameMac.Create(integrity, k1, k2), FrameMac.Create(integrity, k2, k1));
    }

    private static byte[] Payload(int length, int seed)
    {
        var bytes = new byte[length];
        new Random(seed).NextBytes(bytes);
        return bytes;
    }

    /// <summary>Returns at most a few bytes per read, as a slow pipe would.</summary>
    private sealed class TrickleStream : Stream
    {
        private readonly byte[] _data;
        private readonly int _chunk;
        private int _position;

        public TrickleStream(byte[] data, int chunk)
        {
            _data = data;
            _chunk = chunk;
        }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int n = Math.Min(Math.Min(count, _chunk), _data.Length - _position);
            Buffer.BlockCopy(_data, _position, buffer, offset, n);
            _position += n;
            return n;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            => Task.FromResult(Read(buffer, offset, count));

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
