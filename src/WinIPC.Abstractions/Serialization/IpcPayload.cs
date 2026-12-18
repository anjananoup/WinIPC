using System;
using System.Buffers;
using System.Threading;

namespace WinIPC;

/// <summary>
/// Raw message bytes in a buffer rented from <see cref="ArrayPool{T}.Shared"/>. Use it with
/// <see cref="IpcSerializers.Payload"/> to send and receive large binary messages without copying them or allocating a
/// new array for each one.
/// </summary>
/// <remarks>
/// <para><b>Ownership.</b> An <see cref="IpcPayload"/> has exactly one owner, and the owner disposes it, which gives the
/// buffer back to the pool:</para>
/// <list type="bullet">
/// <item><b>Sending hands it to WinIPC.</b> Pass it as a request, response or command and WinIPC writes it straight from
/// its buffer and disposes it once written, even if the send fails or the client isn't connected. Don't use it after
/// passing it. (A call that throws <see cref="ArgumentException"/> for its other arguments doesn't take it.)</item>
/// <item><b>Receiving hands it to you.</b> A handler or a request's caller that receives one owns it: dispose it when
/// done, or send it on (for example return it as a response) to hand it back to WinIPC. A received payload of 16 KB or
/// more is the very buffer the frame was read into.</item>
/// </list>
/// <para>Forgetting to dispose a payload is harmless: the buffer is garbage collected instead of reused. Using one after it
/// was disposed or sent throws <see cref="ObjectDisposedException"/>. Disposing more than once does nothing.</para>
/// <para>Instances are not thread-safe; <see cref="Dispose"/> is.</para>
/// </remarks>
public sealed class IpcPayload : IDisposable
{
    private byte[]? _array;
    private readonly int _offset;
    private readonly int _length;
    private readonly bool _pooled;

    private IpcPayload(byte[] array, int offset, int length, bool pooled)
    {
        _array = array;
        _offset = offset;
        _length = length;
        _pooled = pooled;
    }

    /// <summary>An empty payload. Disposing it does nothing.</summary>
    public static IpcPayload Empty => new(Array.Empty<byte>(), 0, 0, false);

    /// <summary>
    /// Rents a buffer for <paramref name="length"/> bytes. Fill it through <see cref="Span"/> or <see cref="Memory"/>.
    /// The contents are not cleared: write every byte.
    /// </summary>
    public static IpcPayload Rent(int length)
    {
        if (length < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(length), length, "The length must not be negative.");
        }

        return length == 0 ? Empty : new IpcPayload(ArrayPool<byte>.Shared.Rent(length), 0, length, true);
    }

    /// <summary>Copies <paramref name="data"/> into a rented buffer.</summary>
    public static IpcPayload CopyOf(ReadOnlySpan<byte> data)
    {
        IpcPayload payload = Rent(data.Length);
        data.CopyTo(payload.Span);
        return payload;
    }

    /// <summary>
    /// Wraps an array you own, without copying it. Nothing is returned to a pool when it is disposed. When you send it,
    /// WinIPC reads the array until the send call completes: don't change it before then.
    /// </summary>
    public static IpcPayload Wrap(byte[] array) => Wrap(array, 0, array?.Length ?? 0);

    /// <summary>Wraps part of an array you own, without copying it. See <see cref="Wrap(byte[])"/>.</summary>
    public static IpcPayload Wrap(byte[] array, int offset, int length)
    {
        if (array is null)
        {
            throw new ArgumentNullException(nameof(array));
        }

        if (offset < 0 || length < 0 || offset > array.Length - length)
        {
            throw new ArgumentOutOfRangeException(nameof(length), "The range is outside the array.");
        }

        return new IpcPayload(array, offset, length, false);
    }

    /// <summary>The number of bytes.</summary>
    public int Length
    {
        get
        {
            _ = Live;
            return _length;
        }
    }

    /// <summary>The bytes. Valid until the payload is disposed or sent.</summary>
    public Span<byte> Span => new(Live, _offset, _length);

    /// <summary>The bytes. Valid until the payload is disposed or sent; don't keep it longer.</summary>
    public Memory<byte> Memory => new(Live, _offset, _length);

    /// <summary>True once the payload was disposed or handed to WinIPC.</summary>
    public bool IsDisposed => Volatile.Read(ref _array) is null;

    private byte[] Live => Volatile.Read(ref _array) ?? throw new ObjectDisposedException(nameof(IpcPayload), "The payload was disposed or sent.");

    /// <summary>Copies the bytes to a new array.</summary>
    public byte[] ToArray() => Span.ToArray();

    /// <summary>Gives the buffer back to the pool. Safe to call more than once.</summary>
    public void Dispose()
    {
        byte[]? array = Interlocked.Exchange(ref _array, null);
        if (array is not null && _pooled)
        {
            ArrayPool<byte>.Shared.Return(array);
        }
    }

    /// <summary>Hands the buffer to the caller, who then owns it (and returns it to the pool if <paramref name="pooled"/>).</summary>
    internal bool TryTake(out byte[] array, out int offset, out int length, out bool pooled)
    {
        byte[]? taken = Interlocked.Exchange(ref _array, null);
        if (taken is null)
        {
            array = Array.Empty<byte>();
            offset = 0;
            length = 0;
            pooled = false;
            return false;
        }

        array = taken;
        offset = _offset;
        length = _length;
        pooled = _pooled;
        return true;
    }

    /// <summary>Takes ownership of a buffer WinIPC received a message into.</summary>
    internal static IpcPayload Adopt(byte[] array, int offset, int length, bool pooled) => new(array, offset, length, pooled);
}

/// <summary>
/// Lets the core move a message's buffer instead of copying it: <see cref="IpcSerializers.Payload"/> implements it.
/// </summary>
internal interface IIpcPayloadTransfer<T>
{
    /// <summary>Takes the value's buffer for sending. The value can't be used afterwards. False if it was already disposed.</summary>
    bool TryTake(T value, out byte[] array, out int offset, out int length, out bool pooled);

    /// <summary>Wraps a buffer a message was received into. The new value owns it.</summary>
    T Adopt(byte[] array, int offset, int length, bool pooled);
}
