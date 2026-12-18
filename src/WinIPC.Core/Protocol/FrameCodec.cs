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

    /// <summary>Largest single read of a payload; the tag is computed slice by slice.</summary>
    internal const int ReadSliceSize = 128 * 1024;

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
        WriteHeader(buffer, 0, kind, flags, sequence, correlationId, timeoutMs, actionLength, payload.Length);
        if (actionLength > 0)
        {
            action.AsSpan().CopyTo(buffer.AsSpan(HeaderSize));
        }

        payload.CopyTo(buffer.AsSpan(HeaderSize + actionLength));
        mac?.Sign(buffer, frameLength);
        return buffer;
    }

    /// <summary>
    /// Writes a complete frame whose payload is <paramref name="prefix"/> followed by <paramref name="payload"/> into
    /// <paramref name="buffer"/> at <paramref name="offset"/>, signed when <paramref name="mac"/> is set. The caller checked
    /// that it fits (<see cref="EncodedLength"/>). Returns the number of bytes written.
    /// </summary>
    public static int EncodeInto(byte[] buffer, int offset, FrameKind kind, FrameFlags flags, long sequence, long correlationId, uint timeoutMs, byte[]? action, byte[]? prefix, byte[] payload, FrameMac? mac)
        => EncodeInto(buffer, offset, kind, flags, sequence, correlationId, timeoutMs, action, prefix, payload, 0, payload.Length, mac);

    /// <summary>Encodes a frame whose body is <paramref name="bodyLength"/> bytes of <paramref name="body"/> from <paramref name="bodyOffset"/>.</summary>
    public static int EncodeInto(byte[] buffer, int offset, FrameKind kind, FrameFlags flags, long sequence, long correlationId, uint timeoutMs, byte[]? action, byte[]? prefix, byte[] body, int bodyOffset, int bodyLength, FrameMac? mac)
    {
        int actionLength = action?.Length ?? 0;
        int prefixLength = prefix?.Length ?? 0;
        int payloadLength = prefixLength + bodyLength;
        WriteHeader(buffer, offset, kind, flags, sequence, correlationId, timeoutMs, actionLength, payloadLength);
        int position = offset + HeaderSize;
        if (actionLength > 0)
        {
            Buffer.BlockCopy(action!, 0, buffer, position, actionLength);
            position += actionLength;
        }

        if (prefixLength > 0)
        {
            Buffer.BlockCopy(prefix!, 0, buffer, position, prefixLength);
            position += prefixLength;
        }

        Buffer.BlockCopy(body, bodyOffset, buffer, position, bodyLength);
        position += bodyLength;
        if (mac is not null)
        {
            mac.Sign(buffer, offset, position - offset);
            position += FrameMac.TagSize;
        }

        return position - offset;
    }

    /// <summary>The bytes a frame takes on the wire.</summary>
    public static int EncodedLength(int actionLength, int payloadLength, bool signed)
        => HeaderSize + actionLength + payloadLength + (signed ? FrameMac.TagSize : 0);

    /// <summary>Writes the 32-byte header at <paramref name="offset"/>.</summary>
    public static void WriteHeader(byte[] buffer, int offset, FrameKind kind, FrameFlags flags, long sequence, long correlationId, uint timeoutMs, int actionLength, int payloadLength)
    {
        Span<byte> span = buffer.AsSpan(offset, HeaderSize);
        span[0] = MagicW;
        span[1] = MagicI;
        span[2] = ProtocolVersion;
        span[3] = (byte)kind;
        BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(4), (ushort)flags);
        BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(6), (ushort)actionLength);
        BinaryPrimitives.WriteInt64LittleEndian(span.Slice(8), sequence);
        BinaryPrimitives.WriteInt64LittleEndian(span.Slice(16), correlationId);
        BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(24), timeoutMs);
        BinaryPrimitives.WriteInt32LittleEndian(span.Slice(28), payloadLength);
    }

    /// <summary>
    /// Completes a frame whose payload (<paramref name="payloadLength"/> bytes, no action) the caller already wrote at
    /// <c>buffer[HeaderSize..]</c>: writes the header and the tag in place. Returns the number of bytes to send.
    /// Used for stream chunks, so a 2 MB chunk is never copied.
    /// </summary>
    public static int EncodeInPlace(byte[] buffer, FrameKind kind, long sequence, long correlationId, int payloadLength, FrameMac? mac)
    {
        WriteHeader(buffer, 0, kind, FrameFlags.None, sequence, correlationId, 0, 0, payloadLength);
        int frameLength = HeaderSize + payloadLength;
        mac?.Sign(buffer, frameLength);
        return frameLength + (mac is null ? 0 : FrameMac.TagSize);
    }

    /// <summary>
    /// Like <see cref="ReadAsync"/>, but the payload of a frame accepted by <paramref name="pooled"/> is read into a buffer
    /// from <paramref name="rent"/> (it may be longer than the payload; see <see cref="Frame.PayloadLength"/>).
    /// </summary>
    public static Task<Frame?> ReadPooledAsync(Stream stream, byte[] headerBuffer, int maxPayloadLength, Func<FrameKind, int, bool> pooled, Func<int, byte[]> rent, FrameMac? mac, CancellationToken cancellationToken)
        => ReadCoreAsync(stream, headerBuffer, maxPayloadLength, pooled, rent, sharedPool: false, mac, cancellationToken);

    /// <summary>
    /// Like <see cref="ReadAsync"/>, but the payload of a frame accepted by <paramref name="pooled"/> is rented from
    /// <see cref="System.Buffers.ArrayPool{T}.Shared"/>; the receiver gives it back with <see cref="Frame.Release"/>.
    /// </summary>
    public static Task<Frame?> ReadSharedPooledAsync(Stream stream, byte[] headerBuffer, int maxPayloadLength, Func<FrameKind, int, bool> pooled, FrameMac? mac, CancellationToken cancellationToken)
        => ReadCoreAsync(stream, headerBuffer, maxPayloadLength, pooled, RentShared, sharedPool: true, mac, cancellationToken);

    /// <summary>
    /// Reads one frame. Returns null if the stream ends cleanly before a new frame starts.
    /// Checks every header field, and the payload size against <paramref name="maxPayloadLength"/> before allocating.
    /// </summary>
    /// <exception cref="IpcProtocolViolationException">The frame is malformed or too large.</exception>
    /// <exception cref="EndOfStreamException">The stream ended in the middle of a frame.</exception>
    /// <exception cref="IpcFrameAuthenticationException">The frame's HMAC tag is wrong.</exception>
    public static Task<Frame?> ReadAsync(Stream stream, byte[] headerBuffer, int maxPayloadLength, CancellationToken cancellationToken, FrameMac? mac = null)
        => ReadCoreAsync(stream, headerBuffer, maxPayloadLength, null, null, sharedPool: false, mac, cancellationToken);

    private static byte[] RentShared(int length) => System.Buffers.ArrayPool<byte>.Shared.Rent(length);

    private static async Task<Frame?> ReadCoreAsync(Stream stream, byte[] headerBuffer, int maxPayloadLength, Func<FrameKind, int, bool>? pooled, Func<int, byte[]>? rent, bool sharedPool, FrameMac? mac, CancellationToken cancellationToken)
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

        // An incremental MAC hashes the frame as it arrives; otherwise the whole frame is checked after the last byte.
        FrameMac? incremental = mac is { Incremental: true } ? mac : null;
        incremental?.AppendReceive(headerBuffer, 0, HeaderSize);
        incremental?.AppendReceive(actionBytes, 0, actionBytes.Length);

        int length = header.PayloadLength;
        bool fromPool = length > 0 && pooled is not null && pooled(header.Kind, length);
        byte[] payload = length == 0 ? Array.Empty<byte>() : fromPool ? rent!(length) : new byte[length];
        try
        {
            // Read the payload in slices and hash each slice as it arrives, so checking the tag overlaps with the
            // sender still writing the rest of the frame instead of starting after the last byte.
            int received = 0;
            while (received < length)
            {
                int read = await stream.ReadAsync(payload, received, Math.Min(length - received, ReadSliceSize), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    throw new EndOfStreamException("The connection closed in the middle of a frame.");
                }

                incremental?.AppendReceive(payload, received, read);
                received += read;
            }

            // Check the tag before anything in the frame is interpreted.
            if (mac is not null)
            {
                byte[] tag = new byte[FrameMac.TagSize];
                await ReadExactlyAsync(stream, tag, tag.Length, cancellationToken).ConfigureAwait(false);
                bool valid = incremental is not null ? incremental.FinishReceive(tag) : mac.Verify(headerBuffer, actionBytes, payload, length, tag);
                if (!valid)
                {
                    throw new IpcFrameAuthenticationException();
                }
            }
        }
        catch when (fromPool && sharedPool)
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(payload);
            throw;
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
                if (fromPool && sharedPool)
                {
                    System.Buffers.ArrayPool<byte>.Shared.Return(payload);
                }

                throw new IpcProtocolViolationException("The action name is not valid UTF-8.");
            }
        }

        return new Frame(header.Kind, header.Flags, header.Sequence, header.CorrelationId, header.TimeoutMs, action, payload, length, fromPool, fromPool && sharedPool);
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
