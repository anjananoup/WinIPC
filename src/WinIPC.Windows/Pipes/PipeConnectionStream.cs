using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace WinIPC.Windows.Pipes;

/// <summary>
/// The stream a named pipe connection hands to the session. Small reads are served from a 64 KB read-ahead buffer, writes
/// go straight to the pipe, and <see cref="Flush"/> does nothing.
/// </summary>
/// <remarks>
/// A <see cref="System.IO.Pipes.PipeStream"/> has no write buffer: once a write completes, the bytes are in the pipe. Its
/// <c>Flush</c> calls <c>FlushFileBuffers</c>, which on a pipe blocks until the other side has read everything written so
/// far. That turned every frame into a round trip and tied up a thread-pool thread per flush (Stream.FlushAsync runs Flush
/// on the pool), capping a session at about 16k frames per second. Back-pressure doesn't need it: a write still waits when
/// the pipe's buffer is full.
/// <para>
/// Reading a frame takes up to three reads (header, action, payload). On an overlapped pipe each read is a completion-port
/// round trip, so the read-ahead buffer lets one read deliver many small frames. Reads of at least the buffer's size go
/// straight to the pipe once the buffer is empty. One reader at a time, as the session's read loop guarantees.
/// </para>
/// </remarks>
internal sealed class PipeConnectionStream : Stream
{
    private const int ReadAheadSize = 64 * 1024;

    private readonly Stream _pipe;
    private readonly byte[] _readAhead = new byte[ReadAheadSize];
    private int _readStart;
    private int _readEnd;

    public PipeConnectionStream(Stream pipe) => _pipe = pipe;

    public override bool CanRead => _pipe.CanRead;

    public override bool CanSeek => false;

    public override bool CanWrite => _pipe.CanWrite;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override int Read(byte[] buffer, int offset, int count)
    {
        if (_readStart < _readEnd || count == 0)
        {
            return TakeBuffered(buffer, offset, count);
        }

        if (count >= ReadAheadSize)
        {
            return _pipe.Read(buffer, offset, count);
        }

        return Fill(_pipe.Read(_readAhead, 0, ReadAheadSize)) ? TakeBuffered(buffer, offset, count) : 0;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        if (_readStart < _readEnd || count == 0)
        {
            return Task.FromResult(TakeBuffered(buffer, offset, count));
        }

        if (count >= ReadAheadSize)
        {
            return _pipe.ReadAsync(buffer, offset, count, cancellationToken);
        }

        return ReadAheadAsync(buffer, offset, count, cancellationToken);
    }

    public override void Write(byte[] buffer, int offset, int count) => _pipe.Write(buffer, offset, count);

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => _pipe.WriteAsync(buffer, offset, count, cancellationToken);

#if NET8_0_OR_GREATER
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (_readStart < _readEnd || buffer.Length == 0)
        {
            return new ValueTask<int>(TakeBuffered(buffer.Span));
        }

        if (buffer.Length >= ReadAheadSize)
        {
            return _pipe.ReadAsync(buffer, cancellationToken);
        }

        return ReadAheadAsync(buffer, cancellationToken);
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        => _pipe.WriteAsync(buffer, cancellationToken);
#endif

    public override void Flush()
    {
    }

    public override Task FlushAsync(CancellationToken cancellationToken)
        => cancellationToken.IsCancellationRequested ? Task.FromCanceled(cancellationToken) : Task.CompletedTask;

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    private async Task<int> ReadAheadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        int read = await _pipe.ReadAsync(_readAhead, 0, ReadAheadSize, cancellationToken).ConfigureAwait(false);
        return Fill(read) ? TakeBuffered(buffer, offset, count) : 0;
    }

#if NET8_0_OR_GREATER
    private async ValueTask<int> ReadAheadAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        int read = await _pipe.ReadAsync(_readAhead.AsMemory(), cancellationToken).ConfigureAwait(false);
        return Fill(read) ? TakeBuffered(buffer.Span) : 0;
    }

    private int TakeBuffered(Span<byte> destination)
    {
        int n = Math.Min(destination.Length, _readEnd - _readStart);
        _readAhead.AsSpan(_readStart, n).CopyTo(destination);
        _readStart += n;
        return n;
    }
#endif

    private bool Fill(int read)
    {
        _readStart = 0;
        _readEnd = read;
        return read > 0;
    }

    private int TakeBuffered(byte[] buffer, int offset, int count)
    {
        int n = Math.Min(count, _readEnd - _readStart);
        Buffer.BlockCopy(_readAhead, _readStart, buffer, offset, n);
        _readStart += n;
        return n;
    }

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _pipe.Dispose();
        }

        base.Dispose(disposing);
    }
}
