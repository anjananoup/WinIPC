namespace WinIPC;

/// <summary>
/// Basic information about the process on the other end of a connection, as reported by the transport.
/// Phase 1 provides the process ID only; full identity (package, signer, user) arrives with peer validation.
/// </summary>
public sealed class IpcPeerInfo
{
    /// <summary>Creates peer information.</summary>
    /// <param name="processId">The peer process ID, if the transport knows it.</param>
    /// <param name="description">A short description for logs, such as the transport and endpoint.</param>
    public IpcPeerInfo(int? processId, string description)
    {
        ProcessId = processId;
        Description = description ?? string.Empty;
    }

    /// <summary>The peer's process ID, or null if the transport can't tell.</summary>
    public int? ProcessId { get; }

    /// <summary>A short description for logs.</summary>
    public string Description { get; }

    /// <inheritdoc />
    public override string ToString() => ProcessId is int pid ? $"{Description} (pid {pid})" : Description;
}
