using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Protocol;
using WinIPC.Windows.Pipes;
using Xunit;

namespace WinIPC.Tests;

/// <summary>The named pipe stream's read-ahead buffer, driven by a stream that returns data in awkward pieces.</summary>
public class PipeConnectionStreamTests
{
    [Theory]
    [InlineData(1)]
    [InlineData(7)]
    [InlineData(4096)]
    [InlineData(100_000)]
    public async Task Frames_decode_the_same_through_the_read_ahead_buffer(int pieceSize)
    {
        var random = new Random(pieceSize);
        var sent = new List<(FrameKind Kind, string Action, byte[] Payload)>();
        using var wire = new MemoryStream();
        int[] sizes = { 0, 1, 31, 32, 100, 4_095, 4_096, 4_097, 65_535, 65_536, 65_537, 200_000, 3 };
        long sequence = 0;
        foreach (int size in sizes)
        {
            byte[] payload = new byte[size];
            random.NextBytes(payload);
            string action = "a" + size;
            byte[] frame = FrameCodec.Encode(FrameKind.Command, FrameFlags.None, ++sequence, sequence, 0, FrameCodec.EncodeAction(action), payload);
            wire.Write(frame, 0, frame.Length);
            sent.Add((FrameKind.Command, action, payload));
        }

        using var stream = new PipeConnectionStream(new PiecewiseStream(wire.ToArray(), pieceSize));
        byte[] header = new byte[FrameCodec.HeaderSize];
        foreach ((FrameKind kind, string action, byte[] payload) in sent)
        {
            Frame? frame = await FrameCodec.ReadAsync(stream, header, 1 << 20, CancellationToken.None);
            Assert.NotNull(frame);
            Assert.Equal(kind, frame!.Kind);
            Assert.Equal(action, frame.Action);
            Assert.Equal(payload, frame.Payload);
        }

        Assert.Null(await FrameCodec.ReadAsync(stream, header, 1 << 20, CancellationToken.None));
    }

    [Fact]
    public void Synchronous_reads_and_flush_work()
    {
        byte[] data = Enumerable.Range(0, 70_000).Select(i => (byte)i).ToArray();
        using var stream = new PipeConnectionStream(new PiecewiseStream(data, 5000));
        var read = new List<byte>();
        byte[] buffer = new byte[3000];
        int n;
        while ((n = stream.Read(buffer, 0, buffer.Length)) > 0)
        {
            read.AddRange(buffer.Take(n));
        }

        stream.Flush();
        Assert.Equal(data, read.ToArray());
    }

    /// <summary>Returns at most <c>piece</c> bytes per read, like a pipe delivering whatever has arrived.</summary>
    private sealed class PiecewiseStream : Stream
    {
        private readonly byte[] _data;
        private readonly int _piece;
        private int _position;

        public PiecewiseStream(byte[] data, int piece)
        {
            _data = data;
            _piece = piece;
        }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int n = Math.Min(Math.Min(count, _piece), _data.Length - _position);
            Buffer.BlockCopy(_data, _position, buffer, offset, n);
            _position += n;
            return n;
        }

        public override void Flush() => throw new InvalidOperationException("The pipe must never be flushed.");

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
