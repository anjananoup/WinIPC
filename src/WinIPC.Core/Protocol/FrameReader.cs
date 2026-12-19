using System;
using System.Buffers;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace WinIPC.Protocol;

/// <summary>
/// Reads frames from a stream through a read buffer. A frame that is already in the buffer, whole, is parsed without a
/// stream call, a task or a copy of its header and action: one read from the stream usually brings many small frames.
/// A frame larger than the buffer is read straight into its payload array. Not thread-safe: one reader per stream.
/// </summary>
/// <remarks>
/// The reader owns everything read from the stream: once it is used, nothing else may read the stream, or bytes it
/// buffered would be lost. Call <see cref="Dispose"/> after the last read to give the buffer back to the pool.
/// </remarks>
internal sealed class FrameReader : IDisposable
{
    /// <summary>The read buffer's size. It matches the named-pipe stream's read-ahead, so that layer is bypassed.</summary>
    public const int BufferSize = 64 * 1024;

    private const int ReadSliceSize = 128 * 1024;

    private readonly Stream _stream;
    private readonly ActionNameCache _actions = new();
    private byte[]? _buffer;
    private int _start;
    private int _end;

    public FrameReader(Stream stream)
    {
        _stream = stream ?? throw new ArgumentNullException(nameof(stream));
        _buffer = ArrayPool<byte>.Shared.Rent(BufferSize);
    }

    /// <summary>Bytes read from the stream but not yet returned in a frame. For tests.</summary>
    internal int Buffered => _end - _start;

    /// <summary>
    /// Reads one frame. Returns null if the stream ends cleanly before a new frame starts. The payload of a frame
    /// accepted by <paramref name="pooled"/> is rented from <see cref="ArrayPool{T}.Shared"/>; the receiver gives it
    /// back with <see cref="Frame.Release"/>. Checks are the same as <see cref="FrameCodec.ReadAsync"/>.
    /// </summary>
    /// <exception cref="IpcProtocolViolationException">The frame is malformed or too large.</exception>
    /// <exception cref="EndOfStreamException">The stream ended in the middle of a frame.</exception>
    /// <exception cref="IpcFrameAuthenticationException">The frame's tag is wrong.</exception>
    public ValueTask<Frame?> ReadAsync(int maxPayloadLength, Func<FrameKind, int, bool>? pooled, FrameMac? mac, CancellationToken cancellationToken)
    {
        if (TryReadBuffered(maxPayloadLength, pooled, mac, out Frame? frame))
        {
            return new ValueTask<Frame?>(frame);
        }

        return new ValueTask<Frame?>(ReadSlowAsync(maxPayloadLength, pooled, mac, cancellationToken));
    }

    public void Dispose()
    {
        byte[]? buffer = Interlocked.Exchange(ref _buffer, null);
        if (buffer is not null)
        {
            _start = _end = 0;
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private byte[] Buffer => _buffer ?? throw new ObjectDisposedException(nameof(FrameReader));

    private bool TryReadBuffered(int maxPayloadLength, Func<FrameKind, int, bool>? pooled, FrameMac? mac, out Frame? frame)
    {
        frame = null;
        byte[] buffer = Buffer;
        int available = _end - _start;
        if (available < FrameCodec.HeaderSize)
        {
            return false;
        }

        FrameCodec.Header header = FrameCodec.ParseHeader(buffer.AsSpan(_start, FrameCodec.HeaderSize), maxPayloadLength);
        int frameLength = FrameCodec.HeaderSize + header.ActionLength + header.PayloadLength;
        long total = (long)frameLength + (mac is null ? 0 : FrameMac.TagSize);
        if (total > available)
        {
            return false;
        }

        // Check the tag before anything in the frame is interpreted.
        if (mac is not null && !mac.VerifyContiguous(buffer, _start, frameLength))
        {
            throw new IpcFrameAuthenticationException();
        }

        string action = _actions.Get(buffer, _start + FrameCodec.HeaderSize, header.ActionLength);
        int length = header.PayloadLength;
        bool fromPool = length > 0 && pooled is not null && pooled(header.Kind, length);
        byte[] payload = length == 0 ? Array.Empty<byte>() : fromPool ? ArrayPool<byte>.Shared.Rent(length) : new byte[length];
        System.Buffer.BlockCopy(buffer, _start + FrameCodec.HeaderSize + header.ActionLength, payload, 0, length);
        Consume((int)total);
        frame = new Frame(header.Kind, header.Flags, header.Sequence, header.CorrelationId, header.TimeoutMs, action, payload, length, fromPool, fromPool);
        return true;
    }

    private async Task<Frame?> ReadSlowAsync(int maxPayloadLength, Func<FrameKind, int, bool>? pooled, FrameMac? mac, CancellationToken cancellationToken)
    {
        while (true)
        {
            if (TryReadBuffered(maxPayloadLength, pooled, mac, out Frame? frame))
            {
                return frame;
            }

            int available = _end - _start;
            if (available >= FrameCodec.HeaderSize)
            {
                FrameCodec.Header header = FrameCodec.ParseHeader(Buffer.AsSpan(_start, FrameCodec.HeaderSize), maxPayloadLength);
                long total = (long)FrameCodec.HeaderSize + header.ActionLength + header.PayloadLength + (mac is null ? 0 : FrameMac.TagSize);
                if (total > Buffer.Length)
                {
                    return await ReadLargeAsync(header, pooled, mac, cancellationToken).ConfigureAwait(false);
                }
            }

            if (!await FillAsync(cancellationToken).ConfigureAwait(false))
            {
                if (available == 0)
                {
                    return null;
                }

                throw new EndOfStreamException(available < FrameCodec.HeaderSize
                    ? "The connection closed in the middle of a frame header."
                    : "The connection closed in the middle of a frame.");
            }
        }
    }

    /// <summary>A frame that doesn't fit in the buffer: its payload is read from the stream into its own array.</summary>
    private async Task<Frame> ReadLargeAsync(FrameCodec.Header header, Func<FrameKind, int, bool>? pooled, FrameMac? mac, CancellationToken cancellationToken)
    {
        if (mac is GcmFrameCipherBase cipher)
        {
            return await ReadLargeEncryptedAsync(header, pooled, cipher, cancellationToken).ConfigureAwait(false);
        }

        await EnsureAsync(FrameCodec.HeaderSize + header.ActionLength, cancellationToken).ConfigureAwait(false);
        byte[] buffer = Buffer;
        byte[] headerBytes = new byte[FrameCodec.HeaderSize];
        System.Buffer.BlockCopy(buffer, _start, headerBytes, 0, FrameCodec.HeaderSize);
        byte[] actionBytes = header.ActionLength == 0 ? Array.Empty<byte>() : new byte[header.ActionLength];
        System.Buffer.BlockCopy(buffer, _start + FrameCodec.HeaderSize, actionBytes, 0, actionBytes.Length);
        Consume(FrameCodec.HeaderSize + header.ActionLength);

        // An incremental MAC hashes the frame as it arrives; otherwise the whole frame is checked after the last byte.
        FrameMac? incremental = mac is { Incremental: true } ? mac : null;
        incremental?.AppendReceive(headerBytes, 0, headerBytes.Length);
        incremental?.AppendReceive(actionBytes, 0, actionBytes.Length);

        int length = header.PayloadLength;
        bool fromPool = pooled is not null && pooled(header.Kind, length);
        byte[] payload = fromPool ? ArrayPool<byte>.Shared.Rent(length) : new byte[length];
        try
        {
            int received = Math.Min(_end - _start, length);
            System.Buffer.BlockCopy(buffer, _start, payload, 0, received);
            Consume(received);
            incremental?.AppendReceive(payload, 0, received);

            // The rest goes straight into the payload, in slices hashed as they arrive, so checking the tag overlaps with
            // the sender still writing the frame.
            while (received < length)
            {
                int read = await _stream.ReadAsync(payload, received, Math.Min(length - received, ReadSliceSize), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    throw new EndOfStreamException("The connection closed in the middle of a frame.");
                }

                incremental?.AppendReceive(payload, received, read);
                received += read;
            }

            if (mac is not null)
            {
                await EnsureAsync(FrameMac.TagSize, cancellationToken).ConfigureAwait(false);
                bool valid = CheckTag(mac, incremental, headerBytes, actionBytes, payload, length);
                Consume(FrameMac.TagSize);
                if (!valid)
                {
                    throw new IpcFrameAuthenticationException();
                }
            }

            string action = _actions.Get(actionBytes, 0, actionBytes.Length);
            return new Frame(header.Kind, header.Flags, header.Sequence, header.CorrelationId, header.TimeoutMs, action, payload, length, fromPool, fromPool);
        }
        catch when (fromPool)
        {
            ArrayPool<byte>.Shared.Return(payload);
            throw;
        }
    }

    /// <summary>
    /// A large frame of an encrypted session. Its action and payload are one ciphertext, so they are read into one pooled
    /// buffer and decrypted in place; the payload then moves to the buffer's start (pooled frames keep the buffer) or into
    /// an array of its own.
    /// </summary>
    private async Task<Frame> ReadLargeEncryptedAsync(FrameCodec.Header header, Func<FrameKind, int, bool>? pooled, GcmFrameCipherBase cipher, CancellationToken cancellationToken)
    {
        byte[] headerBytes = new byte[FrameCodec.HeaderSize];
        System.Buffer.BlockCopy(Buffer, _start, headerBytes, 0, FrameCodec.HeaderSize);
        Consume(FrameCodec.HeaderSize);

        int actionLength = header.ActionLength;
        int length = header.PayloadLength;
        int total = actionLength + length;
        bool fromPool = pooled is not null && pooled(header.Kind, length);
        byte[] work = ArrayPool<byte>.Shared.Rent(total);
        bool keep = false;
        try
        {
            int received = Math.Min(_end - _start, total);
            System.Buffer.BlockCopy(Buffer, _start, work, 0, received);
            Consume(received);
            while (received < total)
            {
                int read = await _stream.ReadAsync(work, received, Math.Min(total - received, ReadSliceSize), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    throw new EndOfStreamException("The connection closed in the middle of a frame.");
                }

                received += read;
            }

            await EnsureAsync(FrameMac.TagSize, cancellationToken).ConfigureAwait(false);
            bool valid = cipher.Open(headerBytes, work.AsSpan(0, total), Buffer.AsSpan(_start, FrameMac.TagSize));
            Consume(FrameMac.TagSize);
            if (!valid)
            {
                throw new IpcFrameAuthenticationException();
            }

            string action = _actions.Get(work, 0, actionLength);
            byte[] payload;
            if (fromPool)
            {
                System.Buffer.BlockCopy(work, actionLength, work, 0, length); // overlapping move, like memmove
                payload = work;
                keep = true;
            }
            else
            {
                payload = new byte[length];
                System.Buffer.BlockCopy(work, actionLength, payload, 0, length);
            }

            return new Frame(header.Kind, header.Flags, header.Sequence, header.CorrelationId, header.TimeoutMs, action, payload, length, fromPool, fromPool);
        }
        finally
        {
            if (!keep)
            {
                ArrayPool<byte>.Shared.Return(work);
            }
        }
    }

    private bool CheckTag(FrameMac mac, FrameMac? incremental, byte[] header, byte[] action, byte[] payload, int length)
    {
        ReadOnlySpan<byte> tag = Buffer.AsSpan(_start, FrameMac.TagSize);
        return incremental is not null ? incremental.FinishReceive(tag) : mac.Verify(header, action, payload, length, tag);
    }

    /// <summary>Reads until at least <paramref name="count"/> bytes are buffered (count is at most the buffer's size).</summary>
    private async Task EnsureAsync(int count, CancellationToken cancellationToken)
    {
        while (_end - _start < count)
        {
            if (!await FillAsync(cancellationToken).ConfigureAwait(false))
            {
                throw new EndOfStreamException("The connection closed in the middle of a frame.");
            }
        }
    }

    /// <summary>Moves what is left to the front, then reads as much as the stream has. False when the stream ended.</summary>
    private async Task<bool> FillAsync(CancellationToken cancellationToken)
    {
        byte[] buffer = Buffer;
        if (_start > 0)
        {
            int left = _end - _start;
            System.Buffer.BlockCopy(buffer, _start, buffer, 0, left);
            _start = 0;
            _end = left;
        }

        int read = await _stream.ReadAsync(buffer, _end, buffer.Length - _end, cancellationToken).ConfigureAwait(false);
        if (read == 0)
        {
            return false;
        }

        _end += read;
        return true;
    }

    private void Consume(int count)
    {
        _start += count;
        if (_start == _end)
        {
            _start = _end = 0;
        }
    }

    /// <summary>
    /// The last few action names seen, so a stream of frames for the same action decodes its name once. Only valid
    /// UTF-8 is cached, and the cache is small and fixed in size, so a peer sending many names only loses the reuse.
    /// </summary>
    private sealed class ActionNameCache
    {
        private const int Size = 16;
        private static readonly UTF8Encoding StrictUtf8 = new(false, true);
        private readonly byte[][] _bytes = new byte[Size][];
        private readonly string[] _names = new string[Size];
        private int _next;

        public string Get(byte[] buffer, int offset, int length)
        {
            if (length == 0)
            {
                return string.Empty;
            }

            ReadOnlySpan<byte> candidate = buffer.AsSpan(offset, length);
            for (int i = 0; i < Size; i++)
            {
                byte[]? known = _bytes[i];
                if (known is not null && candidate.SequenceEqual(known))
                {
                    return _names[i];
                }
            }

            string name;
            try
            {
                name = StrictUtf8.GetString(buffer, offset, length);
            }
            catch (ArgumentException)
            {
                throw new IpcProtocolViolationException("The action name is not valid UTF-8.");
            }

            int slot = _next;
            _next = (slot + 1) % Size;
            _names[slot] = name;
            _bytes[slot] = candidate.ToArray();
            return name;
        }
    }
}
