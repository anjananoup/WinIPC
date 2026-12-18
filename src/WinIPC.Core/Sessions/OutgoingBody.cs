using System;
using System.Buffers;

namespace WinIPC.Sessions;

/// <summary>
/// A serialized message on its way out: a range of an array and, when the array is rented, the duty to return it.
/// Whoever holds it either hands it to an <see cref="OutgoingFrame"/> (which returns it once written) or calls
/// <see cref="Release"/>.
/// </summary>
internal readonly struct OutgoingBody
{
    private readonly bool _pooled;

    public OutgoingBody(byte[] array)
        : this(array, 0, array.Length, false)
    {
    }

    public OutgoingBody(byte[] array, int offset, int length, bool pooled)
    {
        Array = array;
        Offset = offset;
        Length = length;
        _pooled = pooled;
    }

    public byte[] Array { get; }

    public static implicit operator OutgoingBody(byte[] array) => new(array);

    public int Offset { get; }

    public int Length { get; }

    /// <summary>The array to return to <see cref="ArrayPool{T}.Shared"/> after writing, or null.</summary>
    public byte[]? Lease => _pooled ? Array : null;

    public ReadOnlySpan<byte> Span => new(Array, Offset, Length);

    /// <summary>Returns a rented array. Call only when the body won't be sent.</summary>
    public void Release()
    {
        if (_pooled)
        {
            ArrayPool<byte>.Shared.Return(Array);
        }
    }

    /// <summary>
    /// For a message that won't be sent at all: an <see cref="IpcPayload"/> is still disposed, because passing one to a
    /// send hands it over whatever happens. Other values are left alone.
    /// </summary>
    public static void Discard<T>(T value, IIpcSerializer<T> serializer)
    {
        if (serializer is IIpcPayloadTransfer<T> transfer && value is not null && transfer.TryTake(value, out byte[] array, out _, out _, out bool pooled) && pooled)
        {
            ArrayPool<byte>.Shared.Return(array);
        }
    }

    /// <summary>
    /// Serializes a message the cheapest way the serializer allows: an <see cref="IpcPayload"/>'s own buffer, a pooled
    /// buffer for an <see cref="IIpcBufferSerializer{T}"/>, or the array <see cref="IIpcSerializer{T}.Serialize"/> returns.
    /// </summary>
    public static OutgoingBody Create<T>(T value, IIpcSerializer<T> serializer)
    {
        if (serializer is IIpcPayloadTransfer<T> transfer)
        {
            if (!transfer.TryTake(value, out byte[] array, out int offset, out int length, out bool pooled))
            {
                throw new ObjectDisposedException(nameof(IpcPayload), "The payload was disposed or already sent.");
            }

            return new OutgoingBody(array, offset, length, pooled);
        }

        if (serializer is IIpcBufferSerializer<T> buffered)
        {
            var writer = new PooledBufferWriter();
            try
            {
                buffered.Serialize(value, writer);
                return writer.Detach();
            }
            catch
            {
                writer.Dispose();
                throw;
            }
        }

        return new OutgoingBody(serializer.Serialize(value) ?? throw new InvalidOperationException("The serializer returned null."));
    }
}

/// <summary>An <see cref="IBufferWriter{T}"/> over arrays rented from <see cref="ArrayPool{T}.Shared"/>.</summary>
internal sealed class PooledBufferWriter : IBufferWriter<byte>, IDisposable
{
    private const int InitialSize = 4096;

    private byte[]? _buffer;
    private int _written;

    public int WrittenCount => _written;

    public void Advance(int count)
    {
        int available = (_buffer?.Length ?? 0) - _written;
        if (count < 0 || count > available)
        {
            throw new ArgumentOutOfRangeException(nameof(count), count, "Advanced past the end of the buffer.");
        }

        _written += count;
    }

    public Memory<byte> GetMemory(int sizeHint = 0)
    {
        Ensure(sizeHint);
        return _buffer.AsMemory(_written);
    }

    public Span<byte> GetSpan(int sizeHint = 0)
    {
        Ensure(sizeHint);
        return _buffer.AsSpan(_written);
    }

    /// <summary>Hands the written bytes over; this writer is empty afterwards.</summary>
    public OutgoingBody Detach()
    {
        byte[]? buffer = _buffer;
        int written = _written;
        _buffer = null;
        _written = 0;
        return buffer is null ? new OutgoingBody(System.Array.Empty<byte>()) : new OutgoingBody(buffer, 0, written, true);
    }

    public void Dispose()
    {
        byte[]? buffer = _buffer;
        _buffer = null;
        _written = 0;
        if (buffer is not null)
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private void Ensure(int sizeHint)
    {
        if (sizeHint < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(sizeHint));
        }

        int needed = Math.Max(sizeHint, 1);
        if (_buffer is not null && _buffer.Length - _written >= needed)
        {
            return;
        }

        long size = Math.Max(InitialSize, (long)(_buffer?.Length ?? 0) * 2);
        size = Math.Max(size, (long)_written + needed);
        if (size > int.MaxValue)
        {
            throw new InvalidOperationException("The serialized message is larger than 2 GB.");
        }

        byte[] next = ArrayPool<byte>.Shared.Rent((int)size);
        if (_buffer is not null)
        {
            System.Buffer.BlockCopy(_buffer, 0, next, 0, _written);
            ArrayPool<byte>.Shared.Return(_buffer);
        }

        _buffer = next;
    }
}
