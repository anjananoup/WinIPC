using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using WinIPC.InMemory;

namespace WinIPC;

/// <summary>
/// A transport that connects hosts and clients inside one process. Use it for unit tests and samples.
/// Hosts and clients must share the same <see cref="InMemoryTransport"/> instance.
/// </summary>
public sealed class InMemoryTransport : IIpcTransport
{
    private static readonly int CurrentProcessId = GetCurrentProcessId();
    private readonly ConcurrentDictionary<string, Listener> _listeners = new(StringComparer.Ordinal);

    /// <inheritdoc />
    public IIpcListener Listen(string endpoint)
    {
        var listener = new Listener(this, endpoint);
        if (!_listeners.TryAdd(endpoint, listener))
        {
            throw new IpcEndpointInUseException($"Something already listens on in-memory endpoint '{endpoint}'.");
        }

        return listener;
    }

    /// <inheritdoc />
    public async Task<IIpcConnection> ConnectAsync(string endpoint, TimeSpan timeout, CancellationToken cancellationToken)
    {
        var stopwatch = Stopwatch.StartNew();
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (_listeners.TryGetValue(endpoint, out Listener? listener))
            {
                (InMemoryDuplexStream clientEnd, InMemoryDuplexStream hostEnd) = InMemoryDuplexStream.CreatePair();
                if (listener.TryEnqueue(new Connection(hostEnd, endpoint)))
                {
                    return new Connection(clientEnd, endpoint);
                }

                clientEnd.Dispose();
                hostEnd.Dispose();
            }

            if (stopwatch.Elapsed >= timeout)
            {
                throw new TimeoutException($"No host listened on in-memory endpoint '{endpoint}' within {timeout}.");
            }

            await Task.Delay(10, cancellationToken).ConfigureAwait(false);
        }
    }

    private static int GetCurrentProcessId()
    {
        using Process process = Process.GetCurrentProcess();
        return process.Id;
    }

    private sealed class Listener : IIpcListener
    {
        private readonly InMemoryTransport _owner;
        private readonly string _endpoint;
        private readonly Channel<IIpcConnection> _pending = Channel.CreateUnbounded<IIpcConnection>();

        public Listener(InMemoryTransport owner, string endpoint)
        {
            _owner = owner;
            _endpoint = endpoint;
        }

        public bool TryEnqueue(IIpcConnection connection) => _pending.Writer.TryWrite(connection);

        public async Task<IIpcConnection> AcceptAsync(CancellationToken cancellationToken)
        {
            try
            {
                return await _pending.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (ChannelClosedException)
            {
                throw new ObjectDisposedException(nameof(InMemoryTransport), "The listener was disposed.");
            }
        }

        public void Dispose()
        {
            if (_pending.Writer.TryComplete())
            {
                _owner._listeners.TryRemove(_endpoint, out _);
                while (_pending.Reader.TryRead(out IIpcConnection? left))
                {
                    left.Dispose();
                }
            }
        }
    }

    private sealed class Connection : IIpcConnection
    {
        public Connection(Stream stream, string endpoint)
        {
            Stream = stream;
            Peer = new IpcPeerInfo(CurrentProcessId, "in-memory:" + endpoint);
        }

        public Stream Stream { get; }

        public IpcPeerInfo Peer { get; }

        // Both ends live in this process; only the process ID is meaningful.
        public PeerIdentity ResolvePeerIdentity() => new PeerIdentity(processId: CurrentProcessId);

        public void Dispose() => Stream.Dispose();
    }
}

/// <summary>Extension methods to use <see cref="InMemoryTransport"/>.</summary>
public static class InMemoryTransportExtensions
{
    /// <summary>Uses an in-memory transport. The client must use the same <paramref name="transport"/> instance.</summary>
    public static IpcHostBuilder UseInMemory(this IpcHostBuilder builder, InMemoryTransport transport)
    {
        if (builder is null)
        {
            throw new ArgumentNullException(nameof(builder));
        }

        return builder.UseTransport(transport);
    }

    /// <summary>Uses an in-memory transport. The host must use the same <paramref name="transport"/> instance.</summary>
    public static IpcClientBuilder UseInMemory(this IpcClientBuilder builder, InMemoryTransport transport)
    {
        if (builder is null)
        {
            throw new ArgumentNullException(nameof(builder));
        }

        return builder.UseTransport(transport);
    }
}
