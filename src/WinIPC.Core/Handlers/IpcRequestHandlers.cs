using System;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Protocol;
using WinIPC.Sessions;

namespace WinIPC;

/// <summary>Request handlers registered by action name. Handlers can be added or removed at any time.</summary>
public class IpcRequestHandlers
{
    private readonly ConcurrentDictionary<string, RequestHandlerEntry> _handlers = new(StringComparer.Ordinal);

    internal IpcRequestHandlers()
    {
    }

    /// <summary>Registers an async handler for <paramref name="action"/>, replacing any existing one.</summary>
    /// <param name="action">The action name, at most 256 UTF-8 bytes.</param>
    /// <param name="requestSerializer">Serializer for the request.</param>
    /// <param name="responseSerializer">Serializer for the response.</param>
    /// <param name="handler">
    /// The handler. Its token fires when the caller cancels, when the caller's deadline passes, when
    /// <paramref name="timeout"/> passes, or when the session closes.
    /// Throw <see cref="IpcHandlerException"/> to return an error code and message.
    /// </param>
    /// <param name="timeout">The longest this handler may run. Null means only the caller's deadline applies.</param>
    public void Handle<TRequest, TResponse>(
        string action,
        IIpcSerializer<TRequest> requestSerializer,
        IIpcSerializer<TResponse> responseSerializer,
        Func<TRequest, IpcRequestContext, CancellationToken, Task<TResponse>> handler,
        TimeSpan? timeout = null)
    {
        Protocol.FrameCodec.EncodeAction(action);
        if (requestSerializer is null)
        {
            throw new ArgumentNullException(nameof(requestSerializer));
        }

        if (responseSerializer is null)
        {
            throw new ArgumentNullException(nameof(responseSerializer));
        }

        if (handler is null)
        {
            throw new ArgumentNullException(nameof(handler));
        }

        if (timeout is TimeSpan t)
        {
            IpcOptions.RequirePositive(t, nameof(timeout));
        }

        _handlers[action] = new RequestHandlerEntry<TRequest, TResponse>(requestSerializer, responseSerializer, handler, timeout);
    }

    /// <summary>Registers a synchronous handler for <paramref name="action"/>, replacing any existing one.</summary>
    public void Handle<TRequest, TResponse>(
        string action,
        IIpcSerializer<TRequest> requestSerializer,
        IIpcSerializer<TResponse> responseSerializer,
        Func<TRequest, IpcRequestContext, TResponse> handler,
        TimeSpan? timeout = null)
    {
        if (handler is null)
        {
            throw new ArgumentNullException(nameof(handler));
        }

        Handle(action, requestSerializer, responseSerializer, (request, context, _) => Task.FromResult(handler(request, context)), timeout);
    }

    /// <summary>Removes the handler for <paramref name="action"/>. Returns false if there was none.</summary>
    public bool Remove(string action) => _handlers.TryRemove(action, out _);

    internal bool TryGet(string action, out RequestHandlerEntry entry) => _handlers.TryGetValue(action, out entry!);
}

internal abstract class RequestHandlerEntry
{
    protected RequestHandlerEntry(TimeSpan? timeout)
    {
        Timeout = timeout;
    }

    public TimeSpan? Timeout { get; }

    /// <summary>Deserializes, runs the handler and serializes the response.</summary>
    /// <summary>
    /// Deserializes the frame's payload (an <see cref="IpcPayload"/> takes its buffer), runs the handler and serializes
    /// the response. The caller owns the returned body and must send or release it.
    /// </summary>
    public abstract Task<OutgoingBody> InvokeAsync(Frame frame, IpcRequestContext context, CancellationToken cancellationToken);
}

internal sealed class RequestHandlerEntry<TRequest, TResponse> : RequestHandlerEntry
{
    private readonly IIpcSerializer<TRequest> _requestSerializer;
    private readonly IIpcSerializer<TResponse> _responseSerializer;
    private readonly Func<TRequest, IpcRequestContext, CancellationToken, Task<TResponse>> _handler;

    public RequestHandlerEntry(
        IIpcSerializer<TRequest> requestSerializer,
        IIpcSerializer<TResponse> responseSerializer,
        Func<TRequest, IpcRequestContext, CancellationToken, Task<TResponse>> handler,
        TimeSpan? timeout)
        : base(timeout)
    {
        _requestSerializer = requestSerializer;
        _responseSerializer = responseSerializer;
        _handler = handler;
    }

    public override async Task<OutgoingBody> InvokeAsync(Frame frame, IpcRequestContext context, CancellationToken cancellationToken)
    {
        TRequest request;
        try
        {
            request = IpcSession.ReadBody(frame, new ArraySegment<byte>(frame.Payload, 0, frame.PayloadLength), _requestSerializer);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw new IpcHandlerException(IpcErrorCodes.InvalidPayload, "The request could not be deserialized.");
        }

        TResponse response = await _handler(request, context, cancellationToken).ConfigureAwait(false);

        try
        {
            return OutgoingBody.Create(response, _responseSerializer);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw new IpcHandlerException(IpcErrorCodes.SerializationFailed, "The response could not be serialized.");
        }
    }
}
