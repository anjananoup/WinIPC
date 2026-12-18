using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Sessions;

namespace WinIPC;

/// <summary>Streams on a client: send files to the host, and receive files the host sends (<see cref="IpcStreamHandlers.OnFile"/>).</summary>
public sealed class IpcClientStreams : IpcStreamHandlers
{
    private readonly IpcClient _client;

    internal IpcClientStreams(IpcClient client)
    {
        _client = client;
    }

    /// <summary>Sends a file. The library sends its name; the host's receiver decides where it goes.</summary>
    /// <returns>The outcome. On <see cref="IpcStatus.Disconnected"/>, reconnect and send again with <see cref="IpcStreamSendOptions.ResumeTransferId"/>.</returns>
    public Task<IpcStreamResult> SendFileAsync(string action, string filePath, IpcStreamSendOptions? options = null, CancellationToken cancellationToken = default)
        => StreamSending.SendFileAsync(Session(), action, filePath, Array.Empty<byte>(), options, cancellationToken);

    /// <summary>Sends a file with a message the receiver sees before deciding.</summary>
    public Task<IpcStreamResult> SendFileAsync<T>(string action, string filePath, T message, IIpcSerializer<T> serializer, IpcStreamSendOptions? options = null, CancellationToken cancellationToken = default)
        => StreamSending.SendFileAsync(Session(), action, filePath, StreamSending.Serialize(message, serializer), options, cancellationToken);

    /// <summary>
    /// Sends data from any stream, from its current position to its end. The receiver sees <paramref name="fileName"/>.
    /// The stream is not disposed. Resume needs a seekable stream.
    /// </summary>
    public Task<IpcStreamResult> SendAsync(string action, Stream source, string fileName, IpcStreamSendOptions? options = null, CancellationToken cancellationToken = default)
        => StreamSending.SendAsync(Session(), action, source, fileName, Array.Empty<byte>(), options, cancellationToken);

    /// <summary>Sends data from any stream with a message. See <see cref="SendAsync(string, Stream, string, IpcStreamSendOptions?, CancellationToken)"/>.</summary>
    public Task<IpcStreamResult> SendAsync<T>(string action, Stream source, string fileName, T message, IIpcSerializer<T> serializer, IpcStreamSendOptions? options = null, CancellationToken cancellationToken = default)
        => StreamSending.SendAsync(Session(), action, source, fileName, StreamSending.Serialize(message, serializer), options, cancellationToken);

    private IpcSession? Session() => _client.CurrentSession as IpcSession;
}

/// <summary>Streams on the host: receive files from clients (<see cref="IpcStreamHandlers.OnFile"/>), and send files to a client.</summary>
public sealed class IpcHostStreams : IpcStreamHandlers
{
    private readonly IpcHost _host;

    internal IpcHostStreams(IpcHost host)
    {
        _host = host;
    }

    /// <summary>Sends a file to one client. The client's receiver decides where it goes.</summary>
    public Task<IpcStreamResult> SendFileAsync(IIpcSession session, string action, string filePath, IpcStreamSendOptions? options = null, CancellationToken cancellationToken = default)
        => StreamSending.SendFileAsync(Require(session), action, filePath, Array.Empty<byte>(), options, cancellationToken);

    /// <summary>Sends a file with a message to one client.</summary>
    public Task<IpcStreamResult> SendFileAsync<T>(IIpcSession session, string action, string filePath, T message, IIpcSerializer<T> serializer, IpcStreamSendOptions? options = null, CancellationToken cancellationToken = default)
        => StreamSending.SendFileAsync(Require(session), action, filePath, StreamSending.Serialize(message, serializer), options, cancellationToken);

    /// <summary>Sends data from any stream to one client, from its current position to its end.</summary>
    public Task<IpcStreamResult> SendAsync(IIpcSession session, string action, Stream source, string fileName, IpcStreamSendOptions? options = null, CancellationToken cancellationToken = default)
        => StreamSending.SendAsync(Require(session), action, source, fileName, Array.Empty<byte>(), options, cancellationToken);

    /// <summary>Sends data from any stream with a message to one client.</summary>
    public Task<IpcStreamResult> SendAsync<T>(IIpcSession session, string action, Stream source, string fileName, T message, IIpcSerializer<T> serializer, IpcStreamSendOptions? options = null, CancellationToken cancellationToken = default)
        => StreamSending.SendAsync(Require(session), action, source, fileName, StreamSending.Serialize(message, serializer), options, cancellationToken);

    private IpcSession Require(IIpcSession session)
    {
        if (session is null)
        {
            throw new ArgumentNullException(nameof(session));
        }

        // A closed session is passed on and reports Disconnected; a foreign one is a programming error.
        if (session is not IpcSession own || (own.IsConnected && !_host.Owns(own)))
        {
            throw new ArgumentException("The session must be one of this host's sessions.", nameof(session));
        }

        return own;
    }
}

internal static class StreamSending
{
    public static byte[] Serialize<T>(T message, IIpcSerializer<T> serializer)
        => (serializer ?? throw new ArgumentNullException(nameof(serializer))).Serialize(message);

    public static async Task<IpcStreamResult> SendFileAsync(IpcSession? session, string action, string filePath, byte[] message, IpcStreamSendOptions? options, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(filePath))
        {
            throw new ArgumentException("The file path must not be empty.", nameof(filePath));
        }

        if (session is null)
        {
            return NotConnected(options);
        }

        using var file = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true);
        return await session.SendStreamAsync(action, file, Path.GetFileName(filePath), file.Length, message, options, cancellationToken).ConfigureAwait(false);
    }

    public static Task<IpcStreamResult> SendAsync(IpcSession? session, string action, Stream source, string fileName, byte[] message, IpcStreamSendOptions? options, CancellationToken cancellationToken)
    {
        if (source is null)
        {
            throw new ArgumentNullException(nameof(source));
        }

        if (!source.CanRead)
        {
            throw new ArgumentException("The stream must be readable.", nameof(source));
        }

        if (string.IsNullOrEmpty(fileName))
        {
            throw new ArgumentException("The file name must not be empty.", nameof(fileName));
        }

        if (session is null)
        {
            return Task.FromResult(NotConnected(options));
        }

        long total = source.CanSeek ? source.Length - source.Position : -1;
        return session.SendStreamAsync(action, source, fileName, total, message, options, cancellationToken);
    }

    private static IpcStreamResult NotConnected(IpcStreamSendOptions? options)
        => new(options?.ResumeTransferId ?? 0, IpcStatus.Disconnected, IpcErrorCodes.None, "Not connected.", 0);
}
