using System.Collections.Concurrent;
using System.Threading;

namespace WinIPC.Streams;

/// <summary>
/// Buffers for stream chunks, one pool per chunk size. ArrayPool on .NET Framework doesn't pool arrays over 1 MB, so
/// 2 MB chunks would otherwise be allocated each time. Each buffer has room for a whole chunk frame (header, chunk
/// index, data and tag), so chunks are read from disk straight into the frame that is sent.
/// </summary>
internal sealed class ChunkBufferPool
{
    /// <summary>Header + chunk index + tag, with room to spare.</summary>
    public const int FrameOverhead = 64;

    private const int MaxRetained = 16;
    private static readonly ConcurrentDictionary<int, ChunkBufferPool> Pools = new();

    private readonly ConcurrentBag<byte[]> _buffers = new();
    private int _retained;

    private ChunkBufferPool(int chunkSize)
    {
        ChunkSize = chunkSize;
        BufferSize = chunkSize + FrameOverhead;
    }

    public int ChunkSize { get; }

    public int BufferSize { get; }

    public static ChunkBufferPool For(int chunkSize) => Pools.GetOrAdd(chunkSize, static size => new ChunkBufferPool(size));

    public byte[] Rent()
    {
        if (_buffers.TryTake(out byte[]? buffer))
        {
            Interlocked.Decrement(ref _retained);
            return buffer;
        }

        return new byte[BufferSize];
    }

    public void Return(byte[] buffer)
    {
        if (buffer.Length != BufferSize || Interlocked.Increment(ref _retained) > MaxRetained)
        {
            if (buffer.Length == BufferSize)
            {
                Interlocked.Decrement(ref _retained);
            }

            return;
        }

        _buffers.Add(buffer);
    }
}
