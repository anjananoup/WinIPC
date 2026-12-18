using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Internal;
using WinIPC.Protocol;

namespace WinIPC.Streams;

/// <summary>
/// The sending side of one stream: open, wait for the receiver's decision, send chunks inside the receiver's window,
/// end with the size and SHA-256, wait for the result.
/// </summary>
internal sealed class OutgoingTransfer : IDisposable
{
    private readonly StreamChannel _channel;
    private readonly long _id;
    private readonly TaskCompletionSource<(long ResumeFrom, int Window, DecodedResult Result)> _accepted = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource<DecodedResult> _result = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly CancellationTokenSource _failed = new();
    private readonly object _ackLock = new();
    private SemaphoreSlim? _credits;
    private long _ackedUpTo;
    private long _sentUpTo;

    public OutgoingTransfer(StreamChannel channel, long id)
    {
        _channel = channel;
        _id = id;
    }

    public async Task<IpcStreamResult> RunAsync(byte[] action, Stream source, string fileName, long totalSize, byte[] message, IpcStreamSendOptions? options, CancellationToken cancellationToken)
    {
        int chunkSize = _channel.ChunkSize;
        long bytes = 0;
        bool resume = options?.ResumeTransferId is not null && source.CanSeek;
        long origin = source.CanSeek ? source.Position : 0;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _failed.Token);
        try
        {
            await _channel.WriteAsync(FrameKind.StreamOpen, _id, action, StreamCodec.EncodeOpen(resume, totalSize, fileName, message), cancellationToken).ConfigureAwait(false);

            TimeSpan acceptTimeout = options?.AcceptTimeout ?? _channel.Options.DefaultRequestTimeout;
            (long resumeFrom, int window, DecodedResult accept) = await WaitAcceptAsync(acceptTimeout, cancellationToken).ConfigureAwait(false);
            if (accept.Status != IpcStatus.Success)
            {
                return Result(accept.Status, accept.ErrorCode, accept.Message, 0);
            }

            if (resumeFrom > 0)
            {
                long offset = resumeFrom * chunkSize;
                if (!resume || (totalSize >= 0 && offset > totalSize))
                {
                    await CancelAsync("The receiver asked to resume at an offset the source can't provide.").ConfigureAwait(false);
                    return Result(IpcStatus.Error, IpcErrorCodes.StreamSourceChanged, "The receiver asked to resume at an offset the source can't provide.", 0);
                }

                // The final hash covers the whole file, so hash the part the receiver already has.
                source.Position = origin;
                bytes = await HashPrefixAsync(source, offset, hash, stop.Token).ConfigureAwait(false);
                if (bytes != offset)
                {
                    await CancelAsync("The source is shorter than the part already sent.").ConfigureAwait(false);
                    return Result(IpcStatus.Error, IpcErrorCodes.StreamSourceChanged, "The source is shorter than the part already sent.", 0);
                }
            }

            lock (_ackLock)
            {
                _ackedUpTo = resumeFrom - 1;
                _sentUpTo = resumeFrom - 1;
                _credits = new SemaphoreSlim(window, int.MaxValue);
            }

            long index = resumeFrom;
            int dataOffset = FrameCodec.HeaderSize + StreamCodec.ChunkIndexSize;
            while (true)
            {
                await _credits.WaitAsync(stop.Token).ConfigureAwait(false);
                byte[] buffer = _channel.Pool.Rent();
                try
                {
                    int read = await ReadFullAsync(source, buffer, dataOffset, chunkSize, stop.Token).ConfigureAwait(false);
                    if (read == 0)
                    {
                        break;
                    }

                    if (totalSize >= 0 && bytes + read > totalSize)
                    {
                        await CancelAsync("The source grew while it was sent.").ConfigureAwait(false);
                        return Result(IpcStatus.Error, IpcErrorCodes.StreamSourceChanged, "The source grew while it was sent.", bytes);
                    }

                    hash.AppendData(buffer, dataOffset, read);
                    BinaryPrimitives.WriteInt64LittleEndian(buffer.AsSpan(FrameCodec.HeaderSize), index);
                    lock (_ackLock)
                    {
                        _sentUpTo = index;
                    }

                    await _channel.WriteChunkAsync(_id, buffer, StreamCodec.ChunkIndexSize + read, stop.Token).ConfigureAwait(false);
                    bytes += read;
                    index++;
                    options?.Progress?.Report(new IpcStreamProgress(_id, bytes, totalSize >= 0 ? totalSize : null));
                    if (read < chunkSize)
                    {
                        break;
                    }
                }
                finally
                {
                    _channel.Pool.Return(buffer);
                }
            }

            if (totalSize >= 0 && bytes != totalSize)
            {
                await CancelAsync("The source is shorter than announced.").ConfigureAwait(false);
                return Result(IpcStatus.Error, IpcErrorCodes.StreamSourceChanged, "The source is shorter than announced.", bytes);
            }

            await _channel.WriteAsync(FrameKind.StreamEnd, _id, null, StreamCodec.EncodeEnd(bytes, hash.GetHashAndReset()), stop.Token).ConfigureAwait(false);
            DecodedResult result = await _result.Task.WaitWithCancellationAsync(cancellationToken).ConfigureAwait(false);
            return Result(result.Status, result.ErrorCode, result.Message, bytes);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            await CancelAsync("The sender cancelled.").ConfigureAwait(false);
            throw;
        }
        catch (Exception ex) when (ex is OperationCanceledException or IOException or ObjectDisposedException && _result.Task.IsCompleted)
        {
            DecodedResult failure = _result.Task.Result;
            return Result(failure.Status, failure.ErrorCode, failure.Message, bytes);
        }
        catch (IOException ex) when (!_channel.IsOpen)
        {
            return Result(IpcStatus.Disconnected, IpcErrorCodes.None, "The stream connection closed: " + ex.Message, bytes);
        }
        catch (IOException ex)
        {
            // Reading the source failed.
            await CancelAsync("The sender couldn't read the source.").ConfigureAwait(false);
            return Result(IpcStatus.Error, IpcErrorCodes.StreamIoFailed, "Reading the source failed: " + ex.Message, bytes);
        }
    }

    private async Task<(long, int, DecodedResult)> WaitAcceptAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var timer = new CancellationTokenSource(timeout);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timer.Token);
        try
        {
            return await _accepted.Task.WaitWithCancellationAsync(linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (timer.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            await CancelAsync("No answer from the receiver.").ConfigureAwait(false);
            return (0, 0, new DecodedResult(IpcStatus.Timeout, IpcErrorCodes.None, $"The receiver didn't answer within {timeout}.", default));
        }
    }

    private async Task CancelAsync(string reason)
    {
        if (!_channel.IsOpen || _result.Task.IsCompleted)
        {
            return;
        }

        try
        {
            await _channel.WriteAsync(FrameKind.StreamCancel, _id, null, ResultCodec.EncodeFailure(IpcStatus.Cancelled, IpcErrorCodes.None, reason)).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // Best effort: the connection may already be gone.
        catch
        {
        }
#pragma warning restore CA1031
    }

    private IpcStreamResult Result(IpcStatus status, int code, string message, long bytes)
    {
        if (status != IpcStatus.Success)
        {
            _channel.Logger.Write(IpcLogLevel.Warning, IpcEventIds.StreamFailed, $"Stream {_id} to {_channel.Session.Peer} ended with {status}: {message}");
        }

        return new IpcStreamResult(_id, status, code, message, bytes);
    }

    /// <summary>Handles the receiver's frames (read loop).</summary>
    public void OnFrame(Frame frame)
    {
        switch (frame.Kind)
        {
            case FrameKind.StreamAccept:
                if (!_accepted.TrySetResult(StreamCodec.DecodeAccept(frame.Payload)))
                {
                    throw new IpcProtocolViolationException($"Second StreamAccept for stream {_id}.");
                }

                break;

            case FrameKind.StreamAck:
                OnAck(StreamCodec.DecodeAck(frame.Payload));
                break;

            case FrameKind.StreamResult:
                _result.TrySetResult(ResultCodec.Decode(frame.Payload));
                break;

            case FrameKind.StreamAbort:
                DecodedResult abort = ResultCodec.Decode(frame.Payload);
                Fail(abort.Status == IpcStatus.Success ? IpcStatus.Error : abort.Status, abort.ErrorCode, abort.Message);
                break;
        }
    }

    private void OnAck(long index)
    {
        lock (_ackLock)
        {
            if (_credits is null || index <= _ackedUpTo || index > _sentUpTo)
            {
                throw new IpcProtocolViolationException($"Acknowledgement for chunk {index} of stream {_id}, which was not in flight.");
            }

            int released = (int)(index - _ackedUpTo);
            _ackedUpTo = index;
            _credits.Release(released);
        }
    }

    /// <summary>Ends the transfer with a failure (receiver aborted, or the connection closed).</summary>
    public void Fail(IpcStatus status, int code, string message)
    {
        var failure = new DecodedResult(status, code, message, default);
        _accepted.TrySetResult((0, 0, failure));
        _result.TrySetResult(failure);
        try
        {
            _failed.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    public void Dispose()
    {
        _failed.Dispose();
        _credits?.Dispose();
    }

    private static async Task<int> ReadFullAsync(Stream source, byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        int total = 0;
        while (total < count)
        {
            int read = await source.ReadAsync(buffer, offset + total, count - total, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            total += read;
        }

        return total;
    }

    private static async Task<long> HashPrefixAsync(Stream source, long length, IncrementalHash hash, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[81920];
        long total = 0;
        while (total < length)
        {
            int read = await source.ReadAsync(buffer, 0, (int)Math.Min(buffer.Length, length - total), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            hash.AppendData(buffer, 0, read);
            total += read;
        }

        return total;
    }
}
