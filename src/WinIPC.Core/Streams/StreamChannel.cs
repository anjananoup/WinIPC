using System;
using System.Collections.Concurrent;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Protocol;
using WinIPC.Sessions;

namespace WinIPC.Streams;

/// <summary>
/// The stream connection of one session: a second transport connection that joined with a ticket. Carries every stream
/// frame (open, chunks, acks, end, result) in both directions, so large transfers never delay the primary connection.
/// Has its own sequence numbers and, with integrity on, its own frame keys.
/// </summary>
#pragma warning disable CA1001 // _writeLock and _lifetime are never disposed: late callbacks may still touch them after close.
internal sealed class StreamChannel
#pragma warning restore CA1001
{
    private readonly IpcSession _session;
    private readonly IIpcConnection _connection;
    private readonly Stream _stream;
    private readonly FrameMac? _mac;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly CancellationTokenSource _lifetime = new();
    private readonly byte[] _header = new byte[FrameCodec.HeaderSize];
    private readonly ConcurrentDictionary<long, OutgoingTransfer> _outgoing = new();
    private readonly ConcurrentDictionary<long, IncomingTransfer> _incoming = new();
    private long _sendSequence = 1; // the join frames used sequence 1 in each direction
    private long _receiveSequence = 1;
    private int _closed;

    public StreamChannel(IpcSession session, IIpcConnection connection, byte[] ticket, int chunkSize, bool isHost)
    {
        _session = session;
        _connection = connection;
        _stream = connection.Stream;
        ChunkSize = chunkSize;
        Pool = ChunkBufferPool.For(chunkSize);
        if (session.UsesIntegrity)
        {
            (byte[] clientToHost, byte[] hostToClient) = HandshakeCrypto.DirectionKeys(HandshakeCrypto.StreamKey(session.SessionKey!, ticket));
            _mac = isHost
                ? FrameMac.Create(session.Integrity, session.Encrypted, hostToClient, clientToHost)
                : FrameMac.Create(session.Integrity, session.Encrypted, clientToHost, hostToClient);
        }
    }

    public int ChunkSize { get; }

    public ChunkBufferPool Pool { get; }

    public IpcSession Session => _session;

    public bool IsOpen => Volatile.Read(ref _closed) == 0;

    public CancellationToken Lifetime => _lifetime.Token;

    public IpcOptions Options => _session.Options;

    public IIpcLogger Logger => _session.Options.ActiveLogger;

    public event Action<StreamChannel>? Closed;

    public void Start() => _ = Task.Run(ReadLoopAsync);

    // ---------------------------------------------------------------- writing

    public async Task WriteAsync(FrameKind kind, long transferId, byte[]? action, byte[] payload, CancellationToken cancellationToken = default)
    {
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfClosed();
            byte[] bytes = FrameCodec.Encode(kind, FrameFlags.None, ++_sendSequence, transferId, 0, action, payload, _mac);
            await WriteBytesAsync(bytes, bytes.Length).ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    /// <summary>Writes a chunk frame whose payload (index and data) is already at <c>buffer[HeaderSize..]</c>.</summary>
    public async Task WriteChunkAsync(long transferId, byte[] buffer, int payloadLength, CancellationToken cancellationToken)
    {
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfClosed();
            int length = FrameCodec.EncodeInPlace(buffer, FrameKind.StreamChunk, ++_sendSequence, transferId, payloadLength, _mac);
            await WriteBytesAsync(buffer, length).ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    /// <summary>Writes without waiting, for answers sent from the read loop. Failures close the channel.</summary>
    public void Post(FrameKind kind, long transferId, byte[] payload) => _ = PostAsync(kind, transferId, payload);

    private async Task PostAsync(FrameKind kind, long transferId, byte[] payload)
    {
        try
        {
            await WriteAsync(kind, transferId, null, payload).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // A failed write has already closed the channel.
        catch
        {
        }
#pragma warning restore CA1031
    }

    private async Task WriteBytesAsync(byte[] bytes, int length)
    {
        try
        {
            // Never cancel a write halfway: a partial frame would corrupt the connection. Only closing stops it.
            await _stream.WriteAsync(bytes, 0, length, _lifetime.Token).ConfigureAwait(false);
            await _stream.FlushAsync(_lifetime.Token).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Close(ex);
            throw new IOException("The stream connection closed.", ex);
        }
    }

    private void ThrowIfClosed()
    {
        if (!IsOpen)
        {
            throw new IOException("The stream connection is closed.");
        }
    }

    // ---------------------------------------------------------------- sending a stream

    public async Task<IpcStreamResult> SendAsync(string action, Stream source, string fileName, long totalSize, byte[] message, IpcStreamSendOptions? options, CancellationToken cancellationToken)
    {
        byte[] actionBytes = FrameCodec.EncodeAction(action);
        long id = options?.ResumeTransferId ?? NewTransferId();
        if (id <= 0)
        {
            throw new ArgumentException("ResumeTransferId must be positive.", nameof(options));
        }

        var transfer = new OutgoingTransfer(this, id);
        if (!_outgoing.TryAdd(id, transfer))
        {
            throw new InvalidOperationException($"Transfer {id} is already running.");
        }

        try
        {
            return await transfer.RunAsync(actionBytes, source, fileName, totalSize, message, options, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _outgoing.TryRemove(id, out _);
            transfer.Dispose();
        }
    }

    private static long NewTransferId()
    {
        byte[] bytes = HandshakeCrypto.RandomBytes(8);
        long id = BitConverter.ToInt64(bytes, 0) & long.MaxValue;
        return id == 0 ? 1 : id;
    }

    internal void RemoveIncoming(long id) => _incoming.TryRemove(id, out _);

    // ---------------------------------------------------------------- reading

    private async Task ReadLoopAsync()
    {
        Exception? error = null;
        try
        {
            int maxPayload = Math.Max(ChunkSize + StreamCodec.ChunkIndexSize, Options.MaxMessageSize + 4096);
            while (true)
            {
                Frame? frame = await FrameCodec.ReadPooledAsync(
                    _stream,
                    _header,
                    maxPayload,
                    static (kind, _) => kind == FrameKind.StreamChunk,
                    RentChunk,
                    _mac,
                    _lifetime.Token).ConfigureAwait(false);
                if (frame is null)
                {
                    break;
                }

                try
                {
                    if (frame.Sequence != _receiveSequence + 1)
                    {
                        throw new IpcProtocolViolationException($"Out-of-order frame on the stream connection: expected sequence {_receiveSequence + 1}, received {frame.Sequence}.");
                    }

                    _receiveSequence++;
                    Dispatch(frame);
                }
                catch
                {
                    if (frame.IsPooled)
                    {
                        Pool.Return(frame.Payload);
                    }

                    throw;
                }
            }
        }
        catch (IpcProtocolViolationException ex)
        {
            Logger.Write(IpcLogLevel.Warning, ex.EventId, $"Protocol violation on the stream connection of {_session.Peer}: {ex.Message}");
            error = ex;
        }
#pragma warning disable CA1031 // Any failure ends the stream connection; the session stays.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            error = ex;
        }

        Close(error);
    }

    private byte[] RentChunk(int length)
    {
        if (length > ChunkSize + StreamCodec.ChunkIndexSize)
        {
            throw new IpcProtocolViolationException($"A chunk of {length} bytes is larger than the agreed chunk size {ChunkSize}.");
        }

        return Pool.Rent();
    }

    private void Dispatch(Frame frame)
    {
        long id = frame.CorrelationId;
        if (id <= 0)
        {
            throw new IpcProtocolViolationException($"{frame.Kind} frame without a valid transfer id.");
        }

        switch (frame.Kind)
        {
            case FrameKind.StreamOpen:
                HandleOpen(frame);
                break;

            case FrameKind.StreamChunk:
                if (_incoming.TryGetValue(id, out IncomingTransfer? target))
                {
                    target.OnChunk(frame);
                }
                else
                {
                    Pool.Return(frame.Payload); // a chunk still in flight for a transfer that already ended
                }

                break;

            case FrameKind.StreamEnd:
            case FrameKind.StreamCancel:
                if (_incoming.TryGetValue(id, out IncomingTransfer? incoming))
                {
                    incoming.OnControl(frame);
                }

                break;

            case FrameKind.StreamAccept:
            case FrameKind.StreamAck:
            case FrameKind.StreamResult:
            case FrameKind.StreamAbort:
                if (_outgoing.TryGetValue(id, out OutgoingTransfer? outgoing))
                {
                    outgoing.OnFrame(frame);
                }

                break;

            default:
                throw new IpcProtocolViolationException($"Unexpected {frame.Kind} frame on the stream connection.");
        }
    }

    private void HandleOpen(Frame frame)
    {
        if (frame.Action.Length == 0)
        {
            throw new IpcProtocolViolationException("StreamOpen frame without an action name.");
        }

        StreamCodec.OpenMessage open = StreamCodec.DecodeOpen(frame.Payload);
        long id = frame.CorrelationId;
        if (_incoming.ContainsKey(id))
        {
            throw new IpcProtocolViolationException($"Duplicate stream id {id}.");
        }

        IpcStreamHandlers? handlers = _session.StreamHandlers;
        if (handlers is null || !handlers.TryGet(frame.Action, out StreamHandlerEntry? entry))
        {
            Refuse(id, frame.Action, IpcStatus.NotFound, IpcErrorCodes.None, $"No receiver for action '{frame.Action}'.");
            return;
        }

        // Permissions first, like requests, so a peer can't probe which receivers exist.
        string? missing = Options.Security.FindMissingPermission(frame.Action, _session.HasPermission);
        if (missing is not null)
        {
            Refuse(id, frame.Action, IpcStatus.Denied, IpcErrorCodes.None, "Permission denied.");
            return;
        }

        if (_incoming.Count >= Options.MaxConcurrentIncomingStreams)
        {
            Refuse(id, frame.Action, IpcStatus.Busy, IpcErrorCodes.None, "Too many streams are running.");
            return;
        }

        var transfer = new IncomingTransfer(this, handlers, entry, id, frame.Action, open);
        _incoming[id] = transfer;
        _ = transfer.RunAsync();
    }

    private void Refuse(long id, string action, IpcStatus status, int code, string message)
    {
        Logger.Write(IpcLogLevel.Warning, IpcEventIds.StreamRejected, $"Refused stream '{action}' from {_session.Peer}: {message}");
        Post(FrameKind.StreamAccept, id, StreamCodec.EncodeAccept(0, 0, ResultCodec.EncodeFailure(status, code, message)));
    }

    // ---------------------------------------------------------------- closing

    public void Close(Exception? error)
    {
        if (Interlocked.Exchange(ref _closed, 1) == 1)
        {
            return;
        }

        try
        {
            _lifetime.Cancel();
        }
#pragma warning disable CA1031 // Callbacks registered on the token must not stop the close.
        catch
        {
        }
#pragma warning restore CA1031

        try
        {
            _connection.Dispose();
        }
#pragma warning disable CA1031 // A failing transport must not stop the close.
        catch
        {
        }
#pragma warning restore CA1031

        foreach (OutgoingTransfer transfer in _outgoing.Values)
        {
            transfer.Fail(IpcStatus.Disconnected, IpcErrorCodes.None, "The stream connection closed.");
        }

        foreach (IncomingTransfer transfer in _incoming.Values)
        {
            transfer.Interrupt();
        }

        Logger.Write(error is null ? IpcLogLevel.Debug : IpcLogLevel.Warning, IpcEventIds.StreamFailed, $"The stream connection of session {_session.Id} closed.", error);
        try
        {
            Closed?.Invoke(this);
        }
#pragma warning disable CA1031 // Internal subscribers only; never let them break the close.
        catch
        {
        }
#pragma warning restore CA1031
    }
}
