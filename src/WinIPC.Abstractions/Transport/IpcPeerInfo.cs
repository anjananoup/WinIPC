namespace WinIPC;

/// <summary>Information about the process on the other end of a connection.</summary>
public sealed class IpcPeerInfo
{
    /// <summary>Creates peer information.</summary>
    /// <param name="processId">The peer process ID, if the transport knows it.</param>
    /// <param name="description">A short description for logs, such as the transport and endpoint.</param>
    /// <param name="identity">The peer's OS identity, once known.</param>
    public IpcPeerInfo(int? processId, string description, PeerIdentity? identity = null)
    {
        ProcessId = processId;
        Description = description ?? string.Empty;
        Identity = identity ?? PeerIdentity.Unknown;
    }

    /// <summary>The peer's process ID, or null if the transport can't tell.</summary>
    public int? ProcessId { get; }

    /// <summary>A short description for logs.</summary>
    public string Description { get; }

    /// <summary>
    /// The peer's identity as read from the operating system (user, integrity level, package, image path...).
    /// On a host it is collected during the handshake; fields the OS doesn't provide are null.
    /// </summary>
    public PeerIdentity Identity { get; }

    /// <inheritdoc />
    public override string ToString() => ProcessId is int pid ? $"{Description} (pid {pid})" : Description;
}
