using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Protocol;
using Xunit;

namespace WinIPC.Tests;

public class FrameCodecTests
{
    [Fact]
    public async Task Encode_then_read_round_trips_every_field()
    {
        byte[] action = FrameCodec.EncodeAction("user.get");
        byte[] payload = Encoding.UTF8.GetBytes("hello");
        byte[] bytes = FrameCodec.Encode(FrameKind.Request, FrameFlags.AckRequired, 7, 42, 1500, action, payload);
        Assert.Equal(FrameCodec.HeaderSize + action.Length + payload.Length, bytes.Length);

        Frame? frame = await FrameCodec.ReadAsync(new MemoryStream(bytes), new byte[FrameCodec.HeaderSize], 1024, CancellationToken.None);

        Assert.NotNull(frame);
        Assert.Equal(FrameKind.Request, frame!.Kind);
        Assert.Equal(FrameFlags.AckRequired, frame.Flags);
        Assert.Equal(7, frame.Sequence);
        Assert.Equal(42, frame.CorrelationId);
        Assert.Equal(1500u, frame.TimeoutMs);
        Assert.Equal("user.get", frame.Action);
        Assert.Equal("hello", Encoding.UTF8.GetString(frame.Payload));
    }

    [Fact]
    public async Task Clean_end_of_stream_returns_null()
    {
        Frame? frame = await FrameCodec.ReadAsync(new MemoryStream(), new byte[FrameCodec.HeaderSize], 1024, CancellationToken.None);
        Assert.Null(frame);
    }

    [Fact]
    public async Task End_of_stream_inside_a_header_throws()
    {
        byte[] bytes = FrameCodec.Encode(FrameKind.Ping, FrameFlags.None, 1, 0, 0, null, ReadOnlySpan<byte>.Empty);
        await Assert.ThrowsAsync<EndOfStreamException>(
            () => FrameCodec.ReadAsync(new MemoryStream(bytes, 0, 10), new byte[FrameCodec.HeaderSize], 1024, CancellationToken.None));
    }

    [Fact]
    public async Task End_of_stream_inside_a_payload_throws()
    {
        byte[] bytes = FrameCodec.Encode(FrameKind.Command, FrameFlags.None, 1, 1, 0, FrameCodec.EncodeAction("a"), new byte[100]);
        await Assert.ThrowsAsync<EndOfStreamException>(
            () => FrameCodec.ReadAsync(new MemoryStream(bytes, 0, bytes.Length - 1), new byte[FrameCodec.HeaderSize], 1024, CancellationToken.None));
    }

    [Fact]
    public void Bad_magic_is_rejected()
    {
        byte[] bytes = FrameCodec.Encode(FrameKind.Ping, FrameFlags.None, 1, 0, 0, null, ReadOnlySpan<byte>.Empty);
        bytes[0] = (byte)'X';
        Assert.Throws<IpcProtocolViolationException>(() => FrameCodec.ParseHeader(bytes, 1024));
    }

    [Fact]
    public void Unknown_version_kind_and_flags_are_rejected()
    {
        byte[] good = FrameCodec.Encode(FrameKind.Ping, FrameFlags.None, 1, 0, 0, null, ReadOnlySpan<byte>.Empty);

        byte[] version = (byte[])good.Clone();
        version[2] = 99;
        Assert.Throws<IpcProtocolViolationException>(() => FrameCodec.ParseHeader(version, 1024));

        byte[] kind = (byte[])good.Clone();
        kind[3] = 200;
        Assert.Throws<IpcProtocolViolationException>(() => FrameCodec.ParseHeader(kind, 1024));

        byte[] flags = (byte[])good.Clone();
        flags[5] = 0x80;
        Assert.Throws<IpcProtocolViolationException>(() => FrameCodec.ParseHeader(flags, 1024));
    }

    [Fact]
    public void Oversized_payload_is_rejected_from_the_header_alone()
    {
        // Only the 32-byte header exists: the size check must happen before any payload is allocated or read.
        byte[] header = FrameCodec.Encode(FrameKind.Request, FrameFlags.None, 1, 1, 0, null, new byte[2048]);
        var ex = Assert.Throws<IpcProtocolViolationException>(() => FrameCodec.ParseHeader(header.AsSpan(0, FrameCodec.HeaderSize), 1024));
        Assert.Equal(IpcEventIds.FrameTooLarge, ex.EventId);
    }

    [Fact]
    public void Negative_payload_length_is_rejected()
    {
        byte[] bytes = FrameCodec.Encode(FrameKind.Ping, FrameFlags.None, 1, 0, 0, null, ReadOnlySpan<byte>.Empty);
        bytes[31] = 0xFF;
        Assert.Throws<IpcProtocolViolationException>(() => FrameCodec.ParseHeader(bytes, 1024));
    }

    [Fact]
    public async Task Invalid_utf8_action_is_rejected()
    {
        byte[] bytes = FrameCodec.Encode(FrameKind.Command, FrameFlags.None, 1, 1, 0, new byte[] { 0xC3, 0x28 }, ReadOnlySpan<byte>.Empty);
        await Assert.ThrowsAsync<IpcProtocolViolationException>(
            () => FrameCodec.ReadAsync(new MemoryStream(bytes), new byte[FrameCodec.HeaderSize], 1024, CancellationToken.None));
    }

    [Fact]
    public void Action_names_are_validated()
    {
        Assert.Throws<ArgumentException>(() => FrameCodec.EncodeAction(string.Empty));
        Assert.Throws<ArgumentException>(() => FrameCodec.EncodeAction(new string('a', 257)));
        Assert.Equal(256, FrameCodec.EncodeAction(new string('a', 256)).Length);
    }

    [Fact]
    public void Result_codec_round_trips()
    {
        DecodedResult ok = ResultCodec.Decode(ResultCodec.EncodeSuccess(new byte[] { 1, 2, 3 }));
        Assert.Equal(IpcStatus.Success, ok.Status);
        Assert.Equal(new byte[] { 1, 2, 3 }, ok.Body.ToArray());

        DecodedResult error = ResultCodec.Decode(ResultCodec.EncodeFailure(IpcStatus.Error, 1234, "nope"));
        Assert.Equal(IpcStatus.Error, error.Status);
        Assert.Equal(1234, error.ErrorCode);
        Assert.Equal("nope", error.Message);
    }
}
