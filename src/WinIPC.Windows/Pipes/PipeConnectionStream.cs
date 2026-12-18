using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace WinIPC.Windows.Pipes;

/// <summary>
/// The stream a named pipe connection hands to the session. Reads and writes go straight to the pipe; <see cref="Flush"/>
/// does nothing.
/// </summary>
/// <remarks>
/// A <see cref="System.IO.Pipes.PipeStream"/> has no write buffer: once a write completes, the bytes are in the pipe. Its
/// <c>Flush</c> calls <c>FlushFileBuffers</c>, which on a pipe blocks until the other side has read everything written so
/// far. That turned every frame into a round trip and tied up a thread-pool thread per flush (Stream.FlushAsync runs Flush
/// on the pool), capping a session at about 16k frames per second. Back-pressure doesn't need it: a write still waits when
/// the pipe's buffer is full.
/// </remarks>
internal sealed class PipeConnectionStream : Stream
{
    private readonly Stream _pipe;

    public PipeConnectionStream(Stream pipe) => _pipe = pipe;

    public override bool CanRead => _pipe.CanRead;

    public override bool CanSeek => false;

    public override bool CanWrite => _pipe.CanWrite;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override int Read(byte[] buffer, int offset, int count) => _pipe.Read(buffer, offset, count);

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => _pipe.ReadAsync(buffer, offset, count, cancellationToken);

    public override void Write(byte[] buffer, int offset, int count) => _pipe.Write(buffer, offset, count);

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => _pipe.WriteAsync(buffer, offset, count, cancellationToken);

#if NET8_0_OR_GREATER
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        => _pipe.ReadAsync(buffer, cancellationToken);

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        => _pipe.WriteAsync(buffer, cancellationToken);
#endif

    public override void Flush()
    {
    }

    public override Task FlushAsync(CancellationToken cancellationToken)
        => cancellationToken.IsCancellationRequested ? Task.FromCanceled(cancellationToken) : Task.CompletedTask;

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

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
