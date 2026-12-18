using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace WinIPC.InMemory;

/// <summary>One end of an in-memory duplex connection.</summary>
internal sealed class InMemoryDuplexStream : Stream
{
    private readonly ByteBuffer _incoming;
    private readonly ByteBuffer _outgoing;
    private int _disposed;

    private InMemoryDuplexStream(ByteBuffer incoming, ByteBuffer outgoing)
    {
        _incoming = incoming;
        _outgoing = outgoing;
    }

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public static (InMemoryDuplexStream A, InMemoryDuplexStream B) CreatePair()
    {
        var aToB = new ByteBuffer();
        var bToA = new ByteBuffer();
        return (new InMemoryDuplexStream(bToA, aToB), new InMemoryDuplexStream(aToB, bToA));
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        ThrowIfDisposed();
        return _incoming.ReadAsync(buffer, offset, count, cancellationToken);
    }

#if NET8_0_OR_GREATER
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        byte[] temp = new byte[buffer.Length];
        int read = await _incoming.ReadAsync(temp, 0, temp.Length, cancellationToken).ConfigureAwait(false);
        temp.AsSpan(0, read).CopyTo(buffer.Span);
        return read;
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ThrowIfDisposed();
        byte[] copy = buffer.ToArray();
        _outgoing.Write(copy, 0, copy.Length);
        return default;
    }
#endif

    public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer, offset, count, CancellationToken.None).GetAwaiter().GetResult();

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Write(buffer, offset, count);
        return Task.CompletedTask;
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
        ThrowIfDisposed();
        _outgoing.Write(buffer, offset, count);
    }

    public override void Flush()
    {
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            // Like a broken pipe: the peer reads end-of-stream and its writes fail.
            _outgoing.Complete();
            _incoming.Complete();
        }

        base.Dispose(disposing);
    }

    private void ThrowIfDisposed()
    {
        if (Volatile.Read(ref _disposed) == 1)
        {
            throw new ObjectDisposedException(nameof(InMemoryDuplexStream));
        }
    }
}
