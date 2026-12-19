using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace WinIPC;

/// <summary>
/// Picks one member of an <see cref="IpcBus"/> to be its broker. At most one lease per bus name is held at a time, and a
/// lease held by a process that exits must be released by the operating system so another member can take over.
/// </summary>
/// <remarks>WinIPC.Windows provides a named-mutex election (<c>WindowsBusElection</c>); <see cref="InMemoryBusElection"/> works inside one process, for tests.</remarks>
public interface IIpcBusElection
{
    /// <summary>
    /// Waits until this caller holds the broker lease for <paramref name="busName"/>. Disposing the returned lease steps
    /// down. Cancelling stops waiting.
    /// </summary>
    Task<IDisposable> AcquireAsync(string busName, CancellationToken cancellationToken);
}

/// <summary>An election inside one process (for tests and the in-memory transport). Bus names are shared process-wide.</summary>
public sealed class InMemoryBusElection : IIpcBusElection
{
    private readonly Dictionary<string, SemaphoreSlim> _locks = new(StringComparer.Ordinal);

    /// <summary>The election shared by every in-memory bus in this process.</summary>
    public static InMemoryBusElection Shared { get; } = new();

    /// <inheritdoc/>
    public async Task<IDisposable> AcquireAsync(string busName, CancellationToken cancellationToken)
    {
        SemaphoreSlim gate;
        lock (_locks)
        {
            if (!_locks.TryGetValue(busName, out gate!))
            {
                gate = new SemaphoreSlim(1, 1);
                _locks[busName] = gate;
            }
        }

        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        return new Lease(gate);
    }

    private sealed class Lease : IDisposable
    {
        private SemaphoreSlim? _gate;

        public Lease(SemaphoreSlim gate) => _gate = gate;

        public void Dispose() => Interlocked.Exchange(ref _gate, null)?.Release();
    }
}
