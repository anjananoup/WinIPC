using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using WinIPC.Internal;
using WinIPC.Protocol;

namespace WinIPC.Streams;

/// <summary>
/// The receiving side of one stream: run the decide callback, accept, write chunks to a partial file (or the app's
/// stream) while hashing, check the size and SHA-256 at the end, rename into place, report the result.
/// </summary>
#pragma warning disable CA1001 // The destination is closed by Finish or CompleteAsync, which every path reaches.
internal sealed class IncomingTransfer
#pragma warning restore CA1001
{
    private const int Deciding = 0;
    private const int Receiving = 1;
    private const int Done = 2;

    private readonly StreamChannel _channel;
    private readonly IpcStreamHandlers _handlers;
    private readonly StreamHandlerEntry _entry;
    private readonly long _id;
    private readonly string _action;
    private readonly StreamCodec.OpenMessage _open;
    private readonly Channel<Frame> _items = Channel.CreateUnbounded<Frame>(new UnboundedChannelOptions { SingleReader = true, SingleWriter = true });
    private readonly IncrementalHash _hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
    private readonly Stopwatch _watch = Stopwatch.StartNew();
    private int _state;
    private int _queuedChunks;
    private int _window;
    private volatile bool _cancelledBySender;
    private Stream? _destination;
    private bool _leaveOpen;
    private string? _partialPath;
    private string? _finalPath;
    private long _bytes;
    private long _expectedIndex;
    private bool _sawShortChunk;
    private bool _resumed;

    public IncomingTransfer(StreamChannel channel, IpcStreamHandlers handlers, StreamHandlerEntry entry, long id, string action, StreamCodec.OpenMessage open)
    {
        _channel = channel;
        _handlers = handlers;
        _entry = entry;
        _id = id;
        _action = action;
        _open = open;
    }

    private IpcFileReceiveOptions Options => _entry.Options;

    private long? TotalSize => _open.TotalSize >= 0 ? _open.TotalSize : null;

    private int ChunkSize => _channel.ChunkSize;

    // ---------------------------------------------------------------- read loop side (must not block)

    public void OnChunk(Frame frame)
    {
        int state = Volatile.Read(ref _state);
        if (state == Done)
        {
            _channel.Pool.Return(frame.Payload); // still in flight after an abort
            return;
        }

        // On a violation the read loop returns the buffer; returning it here too would hand it out twice.
        if (state == Deciding)
        {
            throw new IpcProtocolViolationException($"Chunk for stream {_id} before it was accepted.");
        }

        if (Interlocked.Increment(ref _queuedChunks) > _window)
        {
            throw new IpcProtocolViolationException($"Stream {_id} sent more than {_window} chunks without waiting for acknowledgements.");
        }

        if (!_items.Writer.TryWrite(frame))
        {
            _channel.Pool.Return(frame.Payload);
        }
    }

    public void OnControl(Frame frame)
    {
        if (frame.Kind == FrameKind.StreamCancel)
        {
            _cancelledBySender = true;
        }
        else if (Volatile.Read(ref _state) == Deciding)
        {
            throw new IpcProtocolViolationException($"StreamEnd for stream {_id} before it was accepted.");
        }

        _items.Writer.TryWrite(frame);
    }

    /// <summary>The stream connection closed.</summary>
    public void Interrupt() => _items.Writer.TryComplete();

    // ---------------------------------------------------------------- transfer task

    public async Task RunAsync()
    {
        try
        {
            if (!await PrepareAsync().ConfigureAwait(false))
            {
                return;
            }

            Volatile.Write(ref _state, Receiving);
            await _channel.WriteAsync(FrameKind.StreamAccept, _id, null, StreamCodec.EncodeAccept(_expectedIndex, _window, ResultCodec.EncodeSuccess(Array.Empty<byte>()))).ConfigureAwait(false);
            await ReceiveAsync().ConfigureAwait(false);
        }
#pragma warning disable CA1031 // Every failure ends this transfer only; the connection may already be gone.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            if (_channel.IsOpen && Volatile.Read(ref _state) != Done)
            {
                _channel.Logger.Write(IpcLogLevel.Error, IpcEventIds.StreamFailed, $"Receiving stream '{_action}' ({_id}) from {_channel.Session.Peer} failed.", ex);
                await AbortAsync(IpcStatus.Error, IpcErrorCodes.StreamIoFailed, "The receiver failed to store the data.").ConfigureAwait(false);
            }
            else
            {
                Finish(keepForResume: Volatile.Read(ref _state) == Receiving);
            }
        }
    }

    /// <summary>Resumes or asks the app; opens the destination. Returns false when the transfer was refused or cancelled.</summary>
    private async Task<bool> PrepareAsync()
    {
        _window = _channel.Options.MaxChunksInFlight;
        _handlers.Resume.PurgeExpiredNow();
        string fileName = FileNames.Sanitize(_open.FileName);
        if (TotalSize > Options.MaxFileSize)
        {
            await RefuseAsync(IpcStatus.Error, IpcErrorCodes.StreamTooLarge, $"The file is larger than the receiver allows ({Options.MaxFileSize} bytes).").ConfigureAwait(false);
            return false;
        }

        if (TotalSize is null && !Options.AllowUnknownSize)
        {
            await RefuseAsync(IpcStatus.Denied, IpcErrorCodes.None, "The receiver needs to know the size in advance.").ConfigureAwait(false);
            return false;
        }

        ResumeRecord? record = _open.Resume && Options.ResumeWindow > TimeSpan.Zero && TotalSize is long total
            ? _handlers.Resume.TryTake(_id, SenderKey(), _action, _open.FileName, total, ChunkSize)
            : null;
        if (record is not null)
        {
            await ResumeFromAsync(record).ConfigureAwait(false);
            return true;
        }

        IpcFileDecision? decision;
        try
        {
            decision = await HandlerInvoker.Run(
                _channel.Options.HandlerSynchronizationContext,
                () => _entry.DecideAsync(_action, fileName, _open.FileName, TotalSize, _open.Message, _channel.Session, _id)).ConfigureAwait(false);
        }
        catch (InvalidDataException)
        {
            await RefuseAsync(IpcStatus.Error, IpcErrorCodes.InvalidPayload, "The stream message could not be deserialized.").ConfigureAwait(false);
            return false;
        }
#pragma warning disable CA1031 // A failing decide callback refuses the transfer.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            _channel.Logger.Write(IpcLogLevel.Error, IpcEventIds.StreamHandlerFailed, $"The decide callback for '{_action}' failed.", ex);
            await RefuseAsync(IpcStatus.Error, IpcErrorCodes.HandlerFailed, "The receiver failed.").ConfigureAwait(false);
            return false;
        }

        if (decision is null || decision.Decision == IpcFileDecision.Kind.Reject)
        {
            await RefuseAsync(IpcStatus.Denied, IpcErrorCodes.None, decision?.Reason ?? "rejected").ConfigureAwait(false);
            return false;
        }

        if (_cancelledBySender || !_channel.IsOpen)
        {
            Finish(keepForResume: false);
            return false;
        }

        if (decision.Decision == IpcFileDecision.Kind.Stream)
        {
            _destination = decision.Stream;
            _leaveOpen = decision.LeaveOpen;
            return true;
        }

        return await OpenFileAsync(decision.Path ?? Path.Combine(Options.DefaultFolder, fileName)).ConfigureAwait(false);
    }

    private async Task<bool> OpenFileAsync(string path)
    {
        string final;
        try
        {
            final = Path.GetFullPath(path);
            string? folder = Path.GetDirectoryName(final);
            if (!string.IsNullOrEmpty(folder))
            {
                Directory.CreateDirectory(folder);
            }

            if (Options.Overwrite == IpcOverwritePolicy.Fail && File.Exists(final))
            {
                await RefuseAsync(IpcStatus.Error, IpcErrorCodes.FileExists, "The file already exists.").ConfigureAwait(false);
                return false;
            }

            if (TotalSize is long total && FreeSpace(final) is long free && free < total)
            {
                await RefuseAsync(IpcStatus.Error, IpcErrorCodes.DiskFull, "The receiver doesn't have enough free disk space.").ConfigureAwait(false);
                return false;
            }

            _finalPath = final;
            _partialPath = final + "." + _id.ToString("x16", CultureInfo.InvariantCulture) + ".partial";
            _destination = new FileStream(_partialPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None, 81920, useAsync: true);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            _channel.Logger.Write(IpcLogLevel.Warning, IpcEventIds.StreamRejected, $"Can't store stream '{_action}' at '{path}'.", ex);
            await RefuseAsync(IpcStatus.Error, IpcErrorCodes.StreamIoFailed, "The receiver can't create the file.").ConfigureAwait(false);
            return false;
        }
    }

    private async Task ResumeFromAsync(ResumeRecord record)
    {
        _resumed = true;
        _finalPath = record.FinalPath;
        _partialPath = record.PartialPath;
        var file = new FileStream(record.PartialPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None, 81920, useAsync: true);
        _destination = file;

        // Keep whole chunks only; a chunk that was being written when the connection dropped may be incomplete.
        long keep = file.Length / ChunkSize * ChunkSize;
        file.SetLength(keep);
        file.Position = 0;
        byte[] buffer = new byte[81920];
        long done = 0;
        while (done < keep)
        {
            int read = await file.ReadAsync(buffer, 0, (int)Math.Min(buffer.Length, keep - done)).ConfigureAwait(false);
            if (read == 0)
            {
                throw new IOException("The partial file shrank while it was read.");
            }

            _hash.AppendData(buffer, 0, read);
            done += read;
        }

        _bytes = keep;
        _expectedIndex = keep / ChunkSize;
        _channel.Logger.Write(IpcLogLevel.Information, IpcEventIds.StreamReceived, $"Resuming stream '{_action}' ({_id}) from {_channel.Session.Peer} at byte {keep}.");
    }

    private async Task ReceiveAsync()
    {
        while (await _items.Reader.WaitToReadAsync().ConfigureAwait(false))
        {
            while (_items.Reader.TryRead(out Frame? frame))
            {
                switch (frame.Kind)
                {
                    case FrameKind.StreamChunk:
                        long index;
                        try
                        {
                            index = BinaryPrimitives.ReadInt64LittleEndian(frame.Payload);
                            string? problem = await WriteChunkAsync(frame, index).ConfigureAwait(false);
                            if (problem is not null)
                            {
                                int code = problem.StartsWith("too large", StringComparison.Ordinal) ? IpcErrorCodes.StreamTooLarge : IpcErrorCodes.None;
                                await AbortAsync(IpcStatus.Error, code, "The stream is invalid: " + problem).ConfigureAwait(false);
                                return;
                            }
                        }
                        finally
                        {
                            _channel.Pool.Return(frame.Payload);
                            Interlocked.Decrement(ref _queuedChunks);
                        }

                        await _channel.WriteAsync(FrameKind.StreamAck, _id, null, StreamCodec.EncodeAck(index)).ConfigureAwait(false);
                        break;

                    case FrameKind.StreamEnd:
                        await CompleteAsync(frame).ConfigureAwait(false);
                        return;

                    default: // StreamCancel
                        _channel.Logger.Write(IpcLogLevel.Information, IpcEventIds.StreamFailed, $"The sender cancelled stream '{_action}' ({_id}).");
                        Finish(keepForResume: false);
                        return;
                }
            }
        }

        // The stream connection closed without StreamEnd.
        Finish(keepForResume: true);
    }

    /// <summary>Writes one chunk. Returns a problem description when the chunk breaks the rules.</summary>
    private async Task<string?> WriteChunkAsync(Frame frame, long index)
    {
        int length = frame.PayloadLength - StreamCodec.ChunkIndexSize;
        if (index != _expectedIndex)
        {
            return $"chunk {index} arrived, chunk {_expectedIndex} was expected";
        }

        if (length < 1 || length > ChunkSize || _sawShortChunk)
        {
            return "only the last chunk may be shorter than the chunk size";
        }

        long limit = Math.Min(TotalSize ?? long.MaxValue, Options.MaxFileSize);
        if (_bytes + length > limit)
        {
            return "too large: more data than announced or allowed";
        }

        _sawShortChunk = length < ChunkSize;
        await _destination!.WriteAsync(frame.Payload, StreamCodec.ChunkIndexSize, length).ConfigureAwait(false);
        _hash.AppendData(frame.Payload, StreamCodec.ChunkIndexSize, length);
        _bytes += length;
        _expectedIndex++;
        return null;
    }

    private async Task CompleteAsync(Frame frame)
    {
        (long totalBytes, byte[] sha256) = StreamCodec.DecodeEnd(frame.Payload);
        byte[] actual = _hash.GetHashAndReset();
        if (totalBytes != _bytes || (TotalSize is long total && total != _bytes))
        {
            await FailAtEndAsync(IpcErrorCodes.StreamSourceChanged, "The size doesn't match.").ConfigureAwait(false);
            return;
        }

        if (!HandshakeCrypto.FixedTimeEquals(actual, sha256))
        {
            await FailAtEndAsync(IpcErrorCodes.StreamHashMismatch, "The SHA-256 doesn't match.").ConfigureAwait(false);
            return;
        }

        string? path = null;
        try
        {
            await _destination!.FlushAsync().ConfigureAwait(false);
            if (_partialPath is not null)
            {
                _destination.Dispose();
                path = MoveIntoPlace(_partialPath, _finalPath!);
            }
            else if (!_leaveOpen)
            {
                _destination.Dispose();
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _channel.Logger.Write(IpcLogLevel.Warning, IpcEventIds.StreamFailed, $"Storing stream '{_action}' ({_id}) failed.", ex);
            bool exists = ex is IOException && _finalPath is not null && Options.Overwrite == IpcOverwritePolicy.Fail && File.Exists(_finalPath);
            await FailAtEndAsync(exists ? IpcErrorCodes.FileExists : IpcErrorCodes.StreamIoFailed, exists ? "The file already exists." : "The receiver couldn't store the file.").ConfigureAwait(false);
            return;
        }

        Volatile.Write(ref _state, Done);
        _channel.RemoveIncoming(_id);
        _hash.Dispose();
        await _channel.WriteAsync(FrameKind.StreamResult, _id, null, ResultCodec.EncodeSuccess(Array.Empty<byte>())).ConfigureAwait(false);
        _channel.Logger.Write(IpcLogLevel.Information, IpcEventIds.StreamReceived, $"Received '{_action}' ({_bytes} bytes) from {_channel.Session.Peer}{(path is null ? string.Empty : " into " + path)}.");

        Action<IpcReceivedFile>? completed = _entry.Completed;
        if (completed is not null)
        {
            var file = new IpcReceivedFile(_action, FileNames.Sanitize(_open.FileName), path, _bytes, ToHex(actual), _channel.Session, _watch.Elapsed, _id, _resumed);
            try
            {
                await HandlerInvoker.Run(_channel.Options.HandlerSynchronizationContext, () =>
                {
                    completed(file);
                    return Task.FromResult(true);
                }).ConfigureAwait(false);
            }
#pragma warning disable CA1031 // The transfer already succeeded; a failing callback is only logged.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                _channel.Logger.Write(IpcLogLevel.Error, IpcEventIds.StreamHandlerFailed, $"The completed callback for '{_action}' failed.", ex);
            }
        }
    }

    private string MoveIntoPlace(string partial, string final)
    {
        switch (Options.Overwrite)
        {
            case IpcOverwritePolicy.Overwrite:
                if (File.Exists(final))
                {
                    File.Delete(final);
                }

                break;
            case IpcOverwritePolicy.AutoRename:
                // Another transfer may take the same free name at the same moment; try the next one then.
                for (int attempt = 0; ; attempt++)
                {
                    string candidate = FileNames.NextFreeName(final);
                    try
                    {
                        File.Move(partial, candidate);
                        return candidate;
                    }
                    catch (IOException) when (attempt < 5 && File.Exists(candidate))
                    {
                    }
                }
        }

        File.Move(partial, final); // throws if the target exists (Fail, or a race)
        return final;
    }

    private async Task FailAtEndAsync(int code, string message)
    {
        Finish(keepForResume: false);
        await SendQuietlyAsync(FrameKind.StreamResult, ResultCodec.EncodeFailure(IpcStatus.Error, code, message)).ConfigureAwait(false);
        _channel.Logger.Write(IpcLogLevel.Warning, IpcEventIds.StreamFailed, $"Stream '{_action}' ({_id}) from {_channel.Session.Peer} failed: {message}");
    }

    private async Task RefuseAsync(IpcStatus status, int code, string message)
    {
        Finish(keepForResume: false);
        _channel.Logger.Write(IpcLogLevel.Warning, IpcEventIds.StreamRejected, $"Refused stream '{_action}' from {_channel.Session.Peer}: {message}");
        await SendQuietlyAsync(FrameKind.StreamAccept, StreamCodec.EncodeAccept(0, 0, ResultCodec.EncodeFailure(status, code, message))).ConfigureAwait(false);
    }

    private async Task AbortAsync(IpcStatus status, int code, string message)
    {
        Finish(keepForResume: false);
        _channel.Logger.Write(IpcLogLevel.Warning, IpcEventIds.StreamFailed, $"Aborted stream '{_action}' ({_id}) from {_channel.Session.Peer}: {message}");
        await SendQuietlyAsync(FrameKind.StreamAbort, ResultCodec.EncodeFailure(status, code, message)).ConfigureAwait(false);
    }

    private async Task SendQuietlyAsync(FrameKind kind, byte[] payload)
    {
        try
        {
            await _channel.WriteAsync(kind, _id, null, payload).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // The connection may be gone; nothing more to do.
        catch
        {
        }
#pragma warning restore CA1031
    }

    /// <summary>Ends the transfer: releases queued buffers, closes the destination, keeps or deletes the partial file.</summary>
    private void Finish(bool keepForResume)
    {
        if (Interlocked.Exchange(ref _state, Done) == Done)
        {
            return;
        }

        _channel.RemoveIncoming(_id);
        _items.Writer.TryComplete();
        while (_items.Reader.TryRead(out Frame? left))
        {
            if (left.IsPooled)
            {
                _channel.Pool.Return(left.Payload);
            }
        }

        try
        {
            if (_partialPath is not null || !_leaveOpen)
            {
                _destination?.Dispose();
            }
        }
#pragma warning disable CA1031 // Cleanup is best effort.
        catch
        {
        }
#pragma warning restore CA1031

        _hash.Dispose();
        if (_partialPath is null)
        {
            return;
        }

        bool resumable = keepForResume && _bytes > 0 && Options.ResumeWindow > TimeSpan.Zero && TotalSize is not null;
        if (resumable)
        {
            long expires = MonotonicClock.NowMs + (long)Options.ResumeWindow.TotalMilliseconds;
            _handlers.Resume.Add(new ResumeRecord(_id, SenderKey(), _action, _open.FileName, TotalSize!.Value, ChunkSize, _partialPath, _finalPath!, expires));
            _channel.Logger.Write(IpcLogLevel.Information, IpcEventIds.StreamFailed, $"Stream '{_action}' ({_id}) was interrupted after {_bytes} bytes; kept for resume for {Options.ResumeWindow}.");
        }
        else
        {
            ResumeStore.TryDelete(_partialPath);
        }
    }

    /// <summary>Identifies the sending app across connections, so only the same app can resume a transfer.</summary>
    private string SenderKey()
    {
        PeerIdentity? identity = _channel.Session.Peer.Identity;
        return $"{identity?.UserSid}|{identity?.PackageFamilyName}|{identity?.ImagePath}";
    }

    private static long? FreeSpace(string path)
    {
        try
        {
            string? root = Path.GetPathRoot(path);
            return string.IsNullOrEmpty(root) ? null : new DriveInfo(root).AvailableFreeSpace;
        }
#pragma warning disable CA1031 // Some volumes (network shares) don't report free space; skip the check then.
        catch
        {
            return null;
        }
#pragma warning restore CA1031
    }

    private static string ToHex(byte[] bytes)
    {
        char[] chars = new char[bytes.Length * 2];
        const string digits = "0123456789abcdef";
        for (int i = 0; i < bytes.Length; i++)
        {
            chars[2 * i] = digits[bytes[i] >> 4];
            chars[(2 * i) + 1] = digits[bytes[i] & 0xF];
        }

        return new string(chars);
    }
}
