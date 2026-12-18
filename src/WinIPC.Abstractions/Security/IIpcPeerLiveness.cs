using System;

namespace WinIPC;

/// <summary>
/// Optional interface for an <see cref="IIpcConnection"/> that holds the peer's process and can tell when it exited.
/// Used to spot a connection handle that outlived (was stolen from) the process that authenticated.
/// </summary>
public interface IIpcPeerLiveness
{
    /// <summary>When the peer process exited, or null while it runs (or when unknown). Must be cheap and must not throw.</summary>
    DateTimeOffset? GetPeerExitTime();
}
