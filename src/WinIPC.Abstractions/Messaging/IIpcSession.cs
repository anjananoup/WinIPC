using System;
using System.Threading;
using System.Threading.Tasks;

namespace WinIPC;

/// <summary>One live, authenticated connection between a host and a client. Both sides can send requests and commands.</summary>
public interface IIpcSession
{
    /// <summary>A unique ID for this session within the process, for logs.</summary>
    long Id { get; }

    /// <summary>The process on the other end.</summary>
    IpcPeerInfo Peer { get; }

    /// <summary>The application name the peer sent during the handshake. Informational only; never use it for security decisions.</summary>
    string PeerAppName { get; }

    /// <summary>Whether the session is still open.</summary>
    bool IsConnected { get; }

    /// <summary>
    /// Whether the peer holds a permission, as granted by the peer rule that admitted it. A session admitted without peer
    /// rules holds every permission.
    /// </summary>
    bool HasPermission(string permission);

    /// <summary>Sends requests to the peer.</summary>
    IIpcRequestSender Requests { get; }

    /// <summary>Sends commands to the peer.</summary>
    IIpcCommandSender Commands { get; }

    /// <summary>Raised once when the session ends.</summary>
    event EventHandler<IpcDisconnectedEventArgs>? Disconnected;

    /// <summary>Says goodbye to the peer and closes the session. Pending requests complete with <see cref="IpcStatus.Disconnected"/>.</summary>
    Task CloseAsync();
}

/// <summary>Sends requests and waits for their responses.</summary>
public interface IIpcRequestSender
{
    /// <summary>Sends a request and waits for the response.</summary>
    /// <param name="action">The action name the peer registered a handler for.</param>
    /// <param name="request">The request message.</param>
    /// <param name="requestSerializer">Serializer for the request.</param>
    /// <param name="responseSerializer">Serializer for the response.</param>
    /// <param name="timeout">How long to wait. Null uses the action's or the global default.</param>
    /// <param name="cancellationToken">Cancels the request; the peer is told to stop. Throws <see cref="OperationCanceledException"/>.</param>
    /// <returns>The result. Timeouts, remote errors and disconnects are returned as a status, not thrown.</returns>
    Task<IpcResult<TResponse>> SendAsync<TRequest, TResponse>(
        string action,
        TRequest request,
        IIpcSerializer<TRequest> requestSerializer,
        IIpcSerializer<TResponse> responseSerializer,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default);
}

/// <summary>Sends one-way commands.</summary>
public interface IIpcCommandSender
{
    /// <summary>Sends a command.</summary>
    /// <param name="action">The action name the peer registered a handler for.</param>
    /// <param name="message">The command message.</param>
    /// <param name="serializer">Serializer for the message.</param>
    /// <param name="requireAck">
    /// When true, waits until the peer confirms it received the command (not that it finished handling it).
    /// The result is <see cref="IpcStatus.NotFound"/> if the peer has no handler.
    /// When false, completes as soon as the command is written.
    /// </param>
    /// <param name="cancellationToken">Cancels waiting.</param>
    Task<IpcResult> SendAsync<T>(
        string action,
        T message,
        IIpcSerializer<T> serializer,
        bool requireAck = false,
        CancellationToken cancellationToken = default);
}
