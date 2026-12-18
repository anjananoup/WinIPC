using System;
using System.Threading;
using System.Threading.Tasks;

namespace WinIPC;

/// <summary>Accepts incoming connections for a host. Created already listening by <see cref="IIpcTransport.Listen"/>.</summary>
public interface IIpcListener : IDisposable
{
    /// <summary>Waits for the next client. Disposing the listener ends a pending wait.</summary>
    Task<IIpcConnection> AcceptAsync(CancellationToken cancellationToken);
}
