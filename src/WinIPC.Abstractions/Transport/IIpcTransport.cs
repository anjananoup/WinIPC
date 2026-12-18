using System;
using System.Threading;
using System.Threading.Tasks;

namespace WinIPC;

/// <summary>Creates connections between hosts and clients, for example over named pipes.</summary>
public interface IIpcTransport
{
    /// <summary>Starts listening on <paramref name="endpoint"/>.</summary>
    /// <exception cref="IpcEndpointInUseException">Another process already listens on this endpoint.</exception>
    IIpcListener Listen(string endpoint);

    /// <summary>Connects to a host on <paramref name="endpoint"/>, retrying until <paramref name="timeout"/> while the host isn't available.</summary>
    /// <exception cref="TimeoutException">No host became available in time.</exception>
    Task<IIpcConnection> ConnectAsync(string endpoint, TimeSpan timeout, CancellationToken cancellationToken);
}
