using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using WinIPC.Internal;
using WinIPC.Streams;

namespace WinIPC;

/// <summary>
/// File and stream receivers registered by action name. The decide callback runs once per transfer, before any data
/// arrives; the library then handles chunks, flow control, hashing, the partial file, resume and the final rename.
/// </summary>
public class IpcStreamHandlers
{
    private readonly ConcurrentDictionary<string, StreamHandlerEntry> _handlers = new(StringComparer.Ordinal);

    internal IpcStreamHandlers()
    {
    }

    internal ResumeStore Resume { get; } = new();

    /// <summary>Receives files on <paramref name="action"/> without a message. Replaces any existing receiver.</summary>
    /// <param name="action">The action name.</param>
    /// <param name="decide">Accepts (and chooses where), or rejects. Runs before any data arrives.</param>
    /// <param name="completed">Runs after the file is stored and verified.</param>
    /// <param name="configure">Changes size limits, the default folder, the overwrite policy and resume.</param>
    public void OnFile(string action, Func<IpcFileOffer<IpcVoid>, IpcFileDecision> decide, Action<IpcReceivedFile>? completed = null, Action<IpcFileReceiveOptions>? configure = null)
        => OnFile(action, IpcSerializers.Void, decide, completed, configure);

    /// <summary>Receives files with a message of type <typeparamref name="T"/>. Replaces any existing receiver.</summary>
    public void OnFile<T>(string action, IIpcSerializer<T> serializer, Func<IpcFileOffer<T>, IpcFileDecision> decide, Action<IpcReceivedFile>? completed = null, Action<IpcFileReceiveOptions>? configure = null)
    {
        if (decide is null)
        {
            throw new ArgumentNullException(nameof(decide));
        }

        OnFile(action, serializer, offer => Task.FromResult(decide(offer)), completed, configure);
    }

    /// <summary>Receives files with a message, deciding asynchronously. Replaces any existing receiver.</summary>
    public void OnFile<T>(string action, IIpcSerializer<T> serializer, Func<IpcFileOffer<T>, Task<IpcFileDecision>> decide, Action<IpcReceivedFile>? completed = null, Action<IpcFileReceiveOptions>? configure = null)
    {
        Protocol.FrameCodec.EncodeAction(action);
        if (serializer is null)
        {
            throw new ArgumentNullException(nameof(serializer));
        }

        if (decide is null)
        {
            throw new ArgumentNullException(nameof(decide));
        }

        var options = new IpcFileReceiveOptions();
        configure?.Invoke(options);
        options = options.Copy();
        options.Validate();
        _handlers[action] = new StreamHandlerEntry<T>(serializer, decide, completed, options);
    }

    /// <summary>Removes the receiver for <paramref name="action"/>. Returns false if there was none.</summary>
    public bool Remove(string action) => _handlers.TryRemove(action, out _);

    internal bool TryGet(string action, out StreamHandlerEntry entry) => _handlers.TryGetValue(action, out entry!);
}

internal abstract class StreamHandlerEntry
{
    protected StreamHandlerEntry(Action<IpcReceivedFile>? completed, IpcFileReceiveOptions options)
    {
        Completed = completed;
        Options = options;
    }

    public Action<IpcReceivedFile>? Completed { get; }

    public IpcFileReceiveOptions Options { get; }

    /// <summary>Deserializes the message and runs the decide callback. Throws <see cref="InvalidDataException"/> for a bad message.</summary>
    public abstract Task<IpcFileDecision> DecideAsync(string action, string fileName, string originalName, long? totalSize, byte[] message, IIpcSession session, long transferId);
}

internal sealed class StreamHandlerEntry<T> : StreamHandlerEntry
{
    private readonly IIpcSerializer<T> _serializer;
    private readonly Func<IpcFileOffer<T>, Task<IpcFileDecision>> _decide;

    public StreamHandlerEntry(IIpcSerializer<T> serializer, Func<IpcFileOffer<T>, Task<IpcFileDecision>> decide, Action<IpcReceivedFile>? completed, IpcFileReceiveOptions options)
        : base(completed, options)
    {
        _serializer = serializer;
        _decide = decide;
    }

    public override Task<IpcFileDecision> DecideAsync(string action, string fileName, string originalName, long? totalSize, byte[] message, IIpcSession session, long transferId)
    {
        T value;
        try
        {
            value = _serializer.Deserialize(message);
        }
#pragma warning disable CA1031 // Any serializer failure means the message is invalid.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            throw new InvalidDataException("The stream message could not be deserialized.", ex);
        }

        return _decide(new IpcFileOffer<T>(action, fileName, originalName, totalSize, value, session, transferId));
    }
}

/// <summary>Partial files of interrupted transfers, kept for a while so the sender can resume.</summary>
internal sealed class ResumeStore
{
    private readonly object _lock = new();
    private readonly Dictionary<long, ResumeRecord> _records = new();

    public void Add(ResumeRecord record)
    {
        lock (_lock)
        {
            PurgeExpired();
            if (_records.TryGetValue(record.TransferId, out ResumeRecord? old))
            {
                TryDelete(old.PartialPath);
            }

            _records[record.TransferId] = record;
        }
    }

    /// <summary>Takes the record for a transfer if it is still valid and matches the new attempt exactly.</summary>
    public ResumeRecord? TryTake(long transferId, string senderKey, string action, string originalName, long totalSize, int chunkSize)
    {
        lock (_lock)
        {
            PurgeExpired();
            if (!_records.TryGetValue(transferId, out ResumeRecord? record))
            {
                return null;
            }

            _records.Remove(transferId);
            bool matches = record.SenderKey == senderKey && record.Action == action && record.OriginalName == originalName
                && record.TotalSize == totalSize && record.ChunkSize == chunkSize && File.Exists(record.PartialPath);
            if (!matches)
            {
                TryDelete(record.PartialPath);
                return null;
            }

            return record;
        }
    }

    /// <summary>Deletes partial files whose resume window has passed.</summary>
    public void PurgeExpiredNow()
    {
        lock (_lock)
        {
            PurgeExpired();
        }
    }

    /// <summary>Deletes every kept partial file.</summary>
    public void Clear()
    {
        lock (_lock)
        {
            foreach (ResumeRecord record in _records.Values)
            {
                TryDelete(record.PartialPath);
            }

            _records.Clear();
        }
    }

    private void PurgeExpired()
    {
        long now = MonotonicClock.NowMs;
        List<long>? expired = null;
        foreach (KeyValuePair<long, ResumeRecord> pair in _records)
        {
            if (pair.Value.ExpiresAtMs <= now)
            {
                (expired ??= new List<long>()).Add(pair.Key);
            }
        }

        if (expired is null)
        {
            return;
        }

        foreach (long id in expired)
        {
            TryDelete(_records[id].PartialPath);
            _records.Remove(id);
        }
    }

    internal static void TryDelete(string? path)
    {
        if (path is null)
        {
            return;
        }

        try
        {
            File.Delete(path);
        }
#pragma warning disable CA1031 // Cleanup is best effort.
        catch
        {
        }
#pragma warning restore CA1031
    }
}

internal sealed class ResumeRecord
{
    public ResumeRecord(long transferId, string senderKey, string action, string originalName, long totalSize, int chunkSize, string partialPath, string finalPath, long expiresAtMs)
    {
        TransferId = transferId;
        SenderKey = senderKey;
        Action = action;
        OriginalName = originalName;
        TotalSize = totalSize;
        ChunkSize = chunkSize;
        PartialPath = partialPath;
        FinalPath = finalPath;
        ExpiresAtMs = expiresAtMs;
    }

    public long TransferId { get; }

    public string SenderKey { get; }

    public string Action { get; }

    public string OriginalName { get; }

    public long TotalSize { get; }

    public int ChunkSize { get; }

    public string PartialPath { get; }

    public string FinalPath { get; }

    public long ExpiresAtMs { get; }
}
