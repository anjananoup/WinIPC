using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace WinIPC.InMemory;

/// <summary>A one-direction byte queue with one reader. Writes copy the data; reads wait until data arrives or the buffer completes.</summary>
internal sealed class ByteBuffer
{
    private readonly object _lock = new();
    private readonly Queue<byte[]> _segments = new();
    private int _headOffset;
    private bool _completed;
    private TaskCompletionSource<bool>? _waiter;

    public void Write(byte[] buffer, int offset, int count)
    {
        if (count == 0)
        {
            return;
        }

        byte[] copy = new byte[count];
        Buffer.BlockCopy(buffer, offset, copy, 0, count);
        TaskCompletionSource<bool>? waiter;
        lock (_lock)
        {
            if (_completed)
            {
                throw new IOException("The in-memory connection is closed.");
            }

            _segments.Enqueue(copy);
            waiter = _waiter;
            _waiter = null;
        }

        waiter?.TrySetResult(true);
    }

    public void Complete()
    {
        TaskCompletionSource<bool>? waiter;
        lock (_lock)
        {
            _completed = true;
            waiter = _waiter;
            _waiter = null;
        }

        waiter?.TrySetResult(true);
    }

    public async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        while (true)
        {
            TaskCompletionSource<bool> waiter;
            lock (_lock)
            {
                if (_segments.Count > 0)
                {
                    int copied = 0;
                    while (copied < count && _segments.Count > 0)
                    {
                        byte[] head = _segments.Peek();
                        int n = Math.Min(count - copied, head.Length - _headOffset);
                        Buffer.BlockCopy(head, _headOffset, buffer, offset + copied, n);
                        copied += n;
                        _headOffset += n;
                        if (_headOffset == head.Length)
                        {
                            _segments.Dequeue();
                            _headOffset = 0;
                        }
                    }

                    return copied;
                }

                if (_completed)
                {
                    return 0;
                }

                waiter = _waiter ??= new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            }

            using (cancellationToken.Register(static state => ((TaskCompletionSource<bool>)state!).TrySetCanceled(), waiter))
            {
                await waiter.Task.ConfigureAwait(false);
            }
        }
    }
}
