using System;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Protocol;
using WinIPC.Sessions;

namespace WinIPC;

/// <summary>Command handlers registered by action name. Commands from one session are handled one at a time, in order.</summary>
public class IpcCommandHandlers
{
    private readonly ConcurrentDictionary<string, CommandHandlerEntry> _handlers = new(StringComparer.Ordinal);

    internal IpcCommandHandlers()
    {
    }

    /// <summary>Registers an async handler for <paramref name="action"/>, replacing any existing one.</summary>
    /// <param name="action">The action name, at most 256 UTF-8 bytes.</param>
    /// <param name="serializer">Serializer for the command message.</param>
    /// <param name="handler">The handler. Its token fires when the session closes. Exceptions are logged, not sent back.</param>
    public void Handle<T>(string action, IIpcSerializer<T> serializer, Func<T, IpcCommandContext, CancellationToken, Task> handler)
    {
        Protocol.FrameCodec.EncodeAction(action);
        if (serializer is null)
        {
            throw new ArgumentNullException(nameof(serializer));
        }

        if (handler is null)
        {
            throw new ArgumentNullException(nameof(handler));
        }

        _handlers[action] = new CommandHandlerEntry<T>(serializer, handler);
    }

    /// <summary>Registers a synchronous handler for <paramref name="action"/>, replacing any existing one.</summary>
    public void Handle<T>(string action, IIpcSerializer<T> serializer, Action<T, IpcCommandContext> handler)
    {
        if (handler is null)
        {
            throw new ArgumentNullException(nameof(handler));
        }

        Handle<T>(action, serializer, (message, context, _) =>
        {
            handler(message, context);
            return Task.CompletedTask;
        });
    }

    /// <summary>Removes the handler for <paramref name="action"/>. Returns false if there was none.</summary>
    public bool Remove(string action) => _handlers.TryRemove(action, out _);

    internal bool TryGet(string action, out CommandHandlerEntry entry) => _handlers.TryGetValue(action, out entry!);
}

internal abstract class CommandHandlerEntry
{
    /// <summary>Deserializes the frame's payload (an <see cref="IpcPayload"/> takes its buffer) and runs the handler.</summary>
    public abstract Task InvokeAsync(Frame frame, IpcCommandContext context, CancellationToken cancellationToken);
}

internal sealed class CommandHandlerEntry<T> : CommandHandlerEntry
{
    private readonly IIpcSerializer<T> _serializer;
    private readonly Func<T, IpcCommandContext, CancellationToken, Task> _handler;

    public CommandHandlerEntry(IIpcSerializer<T> serializer, Func<T, IpcCommandContext, CancellationToken, Task> handler)
    {
        _serializer = serializer;
        _handler = handler;
    }

    public override Task InvokeAsync(Frame frame, IpcCommandContext context, CancellationToken cancellationToken)
    {
        T message = IpcSession.ReadBody(frame, new ArraySegment<byte>(frame.Payload, 0, frame.PayloadLength), _serializer);
        return _handler(message, context, cancellationToken);
    }
}
