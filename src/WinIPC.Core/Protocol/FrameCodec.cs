using System;
using System.Buffers.Binary;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace WinIPC.Protocol;

/// <summary>
/// Encodes and decodes frames. Layout (little-endian), see docs/DESIGN.md §10:
/// <code>
/// 0  magic 'W' 'I'   2
/// 2  version         1
/// 3  kind            1
/// 4  flags           2
/// 6  actionLength    2
/// 8  sequence        8
/// 16 correlationId   8
/// 24 timeoutMs       4
/// 28 payloadLength   4
/// 32 action (UTF-8), then payload
/// then, once the session has keys, a 16-byte HMAC tag over everything above
/// </code>
/// </summary>
internal static class FrameCodec
{
    public const int HeaderSize = 32;
    public const byte ProtocolVersion = 1;
    public const int MaxActionLength = 256;

    private const byte MagicW = (byte)'W';
    private const byte MagicI = (byte)'I';

    private static readonly UTF8Encoding StrictUtf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>Validates an action or topic name and returns its UTF-8 bytes.</summary>
    public static byte[] EncodeAction(string action)
    {
        if (action is null)
        {
            throw new ArgumentNullException(nameof(action));
        }

        if (action.Length == 0)
        {
            throw new ArgumentException("The action name must not be empty.", nameof(action));
        }

        byte[] bytes = StrictUtf8.GetBytes(action);
        if (bytes.Length > MaxActionLength)
        {
            throw new ArgumentException($"The action name is longer than {MaxActionLength} UTF-8 bytes.", nameof(action));
        }

        return bytes;
    }

    /// <summary>Builds one complete frame in a single buffer, so it can be written with one call.</summary>
    public static byte[] Encode(FrameKind kind, FrameFlags flags, long sequence, long correlationId, uint timeoutMs, byte[]? action, ReadOnlySpan<byte> payload, FrameMac? mac = null)
    {
        int actionLength = action?.Length ?? 0;
        int frameLength = HeaderSize + actionLength + payload.Length;
        byte[] buffer = new byte[frameLength + (mac is null ? 0 : FrameMac.TagSize)];
        Span<byte> span = buffer;

        span[0] = MagicW;
        span[1] = MagicI;
        span[2] = ProtocolVersion;
        span[3] = (byte)kind;
        BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(4), (ushort)flags);
        BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(6), (ushort)actionLength);
        BinaryPrimitives.WriteInt64LittleEndian(span.Slice(8), sequence);
        BinaryPrimitives.WriteInt64LittleEndian(span.Slice(16), correlationId);
        BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(24), timeoutMs);
        BinaryPrimitives.WriteInt32LittleEndian(span.Slice(28), payload.Length);

        if (actionLength > 0)
        {
            action.AsSpan().CopyTo(span.Slice(HeaderSize));
        }

        payload.CopyTo(span.Slice(HeaderSize + actionLength));
        mac?.Sign(buffer, frameLength);
        return buffer;
    }

    /// <summary>
    /// Completes a frame whose payload (<paramref name="payloadLength"/> bytes, no action) the caller already wrote at
    /// <c>buffer[HeaderSize..]</c>: writes the header and the tag in place. Returns the number of bytes to send.
    /// Used for stream chunks, so a 2 MB chunk is never copied.
    /// </summary>
    public static int EncodeInPlace(byte[] buffer, FrameKind kind, long sequence, long correlationId, int payloadLength, FrameMac? mac)
    {
        Span<byte> span = buffer;
        span[0] = MagicW;
        span[1] = MagicI;
        span[2] = ProtocolVersion;
        span[3] = (byte)kind;
        BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(4), 0);
        BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(6), 0);
        BinaryPrimitives.WriteInt64LittleEndian(span.Slice(8), sequence);
        BinaryPrimitives.WriteInt64LittleEndian(span.Slice(16), correlationId);
        BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(24), 0);
        BinaryPrimitives.WriteInt32LittleEndian(span.Slice(28), payloadLength);
        int frameLength = HeaderSize + payloadLength;
        mac?.Sign(buffer, frameLength);
        return frameLength + (mac is null ? 0 : FrameMac.TagSize);
    }

    /// <summary>
    /// Like <see cref="ReadAsync"/>, but the payload of a frame accepted by <paramref name="pooled"/> is read into a buffer
    /// from <paramref name="rent"/> (it may be longer than the payload; see <see cref="Frame.PayloadLength"/>).
    /// </summary>
    public static async Task<Frame?> ReadPooledAsync(Stream stream, byte[] headerBuffer, int maxPayloadLength, Func<FrameKind, bool> pooled, Func<int, byte[]> rent, FrameMac? mac, CancellationToken cancellationToken)
    {
        int first = await ReadAtLeastAsync(stream, headerBuffer, 0, HeaderSize, cancellationToken).ConfigureAwait(false);
        if (first == 0)
        {
            return null;
        }

        if (first < HeaderSize)
        {
            throw new EndOfStreamException("The connection closed in the middle of a frame header.");
        }

        Header header = ParseHeader(headerBuffer, maxPayloadLength);
        byte[] actionBytes = header.ActionLength == 0 ? Array.Empty<byte>() : new byte[header.ActionLength];
        if (actionBytes.Length > 0)
        {
            await ReadExactlyAsync(stream, actionBytes, actionBytes.Length, cancellationToken).ConfigureAwait(false);
        }

        bool fromPool = header.PayloadLength > 0 && pooled(header.Kind);
        byte[] payload = header.PayloadLength == 0 ? Array.Empty<byte>() : fromPool ? rent(header.PayloadLength) : new byte[header.PayloadLength];
        if (header.PayloadLength > 0)
        {
            await ReadExactlyAsync(stream, payload, header.PayloadLength, cancellationToken).ConfigureAwait(false);
        }

        if (mac is not null)
        {
            byte[] tag = new byte[FrameMac.TagSize];
            await ReadExactlyAsync(stream, tag, tag.Length, cancellationToken).ConfigureAwait(false);
            if (!mac.Verify(headerBuffer, actionBytes, payload, header.PayloadLength, tag))
            {
                throw new IpcFrameAuthenticationException();
            }
        }

        string action = string.Empty;
        if (actionBytes.Length > 0)
        {
            try
            {
                action = StrictUtf8.GetString(actionBytes);
            }
            catch (ArgumentException)
            {
                throw new IpcProtocolViolationException("The action name is not valid UTF-8.");
            }
        }

        return new Frame(header.Kind, header.Flags, header.Sequence, header.CorrelationId, header.TimeoutMs, action, payload, header.PayloadLength, fromPool);
    }

    /// <summary>
    /// Reads one frame. Returns null if the stream ends cleanly before a new frame starts.
    /// Checks every header field, and the payload size against <paramref name="maxPayloadLength"/> before allocating.
    /// </summary>
    /// <exception cref="IpcProtocolViolationException">The frame is malformed or too large.</exception>
    /// <exception cref="EndOfStreamException">The stream ended in the middle of a frame.</exception>
    /// <exception cref="IpcFrameAuthenticationException">The frame's HMAC tag is wrong.</exception>
    public static async Task<Frame?> ReadAsync(Stream stream, byte[] headerBuffer, int maxPayloadLength, CancellationToken cancellationToken, FrameMac? mac = null)
    {
        int first = await ReadAtLeastAsync(stream, headerBuffer, 0, HeaderSize, cancellationToken).ConfigureAwait(false);
        if (first == 0)
        {
            return null;
        }

        if (first < HeaderSize)
        {
            throw new EndOfStreamException("The connection closed in the middle of a frame header.");
        }

        Header header = ParseHeader(headerBuffer, maxPayloadLength);

        byte[] actionBytes = header.ActionLength == 0 ? Array.Empty<byte>() : new byte[header.ActionLength];
        if (actionBytes.Length > 0)
        {
            await ReadExactlyAsync(stream, actionBytes, cancellationToken).ConfigureAwait(false);
        }

        byte[] payload = header.PayloadLength == 0 ? Array.Empty<byte>() : new byte[header.PayloadLength];
        if (payload.Length > 0)
        {
            await ReadExactlyAsync(stream, payload, cancellationToken).ConfigureAwait(false);
        }

        // Check the tag before anything in the frame is interpreted.
        if (mac is not null)
        {
            byte[] tag = new byte[FrameMac.TagSize];
            await ReadExactlyAsync(stream, tag, cancellationToken).ConfigureAwait(false);
            if (!mac.Verify(headerBuffer, actionBytes, payload, tag))
            {
                throw new IpcFrameAuthenticationException();
            }
        }

        string action = string.Empty;
        if (actionBytes.Length > 0)
        {
            try
            {
                action = StrictUtf8.GetString(actionBytes);
            }
            catch (ArgumentException)
            {
                throw new IpcProtocolViolationException("The action name is not valid UTF-8.");
            }
        }

        return new Frame(header.Kind, header.Flags, header.Sequence, header.CorrelationId, header.TimeoutMs, action, payload);
    }

    internal static Header ParseHeader(ReadOnlySpan<byte> span, int maxPayloadLength)
    {
        if (span[0] != MagicW || span[1] != MagicI)
        {
            throw new IpcProtocolViolationException("Bad frame magic. The peer is not speaking the WinIPC protocol.");
        }

        if (span[2] != ProtocolVersion)
        {
            throw new IpcProtocolViolationException($"Unsupported frame version {span[2]}.");
        }

        var kind = (FrameKind)span[3];
        if (!kind.IsKnown())
        {
            throw new IpcProtocolViolationException($"Unknown frame kind {span[3]}.");
        }

        var flags = (FrameFlags)BinaryPrimitives.ReadUInt16LittleEndian(span.Slice(4));
        if ((flags & ~FrameFlags.Known) != 0)
        {
            throw new IpcProtocolViolationException($"Unsupported frame flags 0x{(ushort)flags:X4}.");
        }

        int actionLength = BinaryPrimitives.ReadUInt16LittleEndian(span.Slice(6));
        if (actionLength > MaxActionLength)
        {
            throw new IpcProtocolViolationException($"Action name length {actionLength} exceeds {MaxActionLength}.");
        }

        long sequence = BinaryPrimitives.ReadInt64LittleEndian(span.Slice(8));
        long correlationId = BinaryPrimitives.ReadInt64LittleEndian(span.Slice(16));
        uint timeoutMs = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(24));
        int payloadLength = BinaryPrimitives.ReadInt32LittleEndian(span.Slice(28));
        if (payloadLength < 0 || payloadLength > maxPayloadLength)
        {
            throw new IpcProtocolViolationException(
                $"Frame payload of {payloadLength} bytes exceeds the limit of {maxPayloadLength} bytes.",
                IpcEventIds.FrameTooLarge);
        }

        return new Header(kind, flags, actionLength, sequence, correlationId, timeoutMs, payloadLength);
    }

    private static Task ReadExactlyAsync(Stream stream, byte[] buffer, CancellationToken cancellationToken)
        => ReadExactlyAsync(stream, buffer, buffer.Length, cancellationToken);

    private static async Task ReadExactlyAsync(Stream stream, byte[] buffer, int count, CancellationToken cancellationToken)
    {
        int read = await ReadAtLeastAsync(stream, buffer, 0, count, cancellationToken).ConfigureAwait(false);
        if (read < count)
        {
            throw new EndOfStreamException("The connection closed in the middle of a frame.");
        }
    }

    private static async Task<int> ReadAtLeastAsync(Stream stream, byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        int total = 0;
        while (total < count)
        {
            int read = await stream.ReadAsync(buffer, offset + total, count - total, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            total += read;
        }

        return total;
    }

    internal readonly struct Header
    {
        public Header(FrameKind kind, FrameFlags flags, int actionLength, long sequence, long correlationId, uint timeoutMs, int payloadLength)
        {
            Kind = kind;
            Flags = flags;
            ActionLength = actionLength;
            Sequence = sequence;
            CorrelationId = correlationId;
            TimeoutMs = timeoutMs;
            PayloadLength = payloadLength;
        }

        public FrameKind Kind { get; }

        public FrameFlags Flags { get; }

        public int ActionLength { get; }

        public long Sequence { get; }

        public long CorrelationId { get; }

        public uint TimeoutMs { get; }

        public int PayloadLength { get; }
    }
}
