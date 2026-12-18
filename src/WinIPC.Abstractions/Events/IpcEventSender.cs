namespace WinIPC;

/// <summary>
/// Who published an event, as stamped by the host from the publisher's OS-verified session. A publisher can't set or
/// change these fields.
/// </summary>
public sealed class IpcEventSender
{
    /// <summary>Creates sender information.</summary>
    public IpcEventSender(bool isHost, long sessionId, int? processId, string? packageFamilyName, string appName)
    {
        IsHost = isHost;
        SessionId = sessionId;
        ProcessId = processId;
        PackageFamilyName = packageFamilyName;
        AppName = appName ?? string.Empty;
    }

    /// <summary>True when the host itself published the event.</summary>
    public bool IsHost { get; }

    /// <summary>The publisher's session ID on the host (0 for the host).</summary>
    public long SessionId { get; }

    /// <summary>The publisher's process ID, from the OS.</summary>
    public int? ProcessId { get; }

    /// <summary>The publisher's MSIX package family name, from its token, or null.</summary>
    public string? PackageFamilyName { get; }

    /// <summary>The app name the publisher sent in its handshake. Informational only: the publisher chose it.</summary>
    public string AppName { get; }

    /// <inheritdoc />
    public override string ToString() => IsHost ? $"host '{AppName}'" : $"session {SessionId} (pid {ProcessId?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "?"}, '{AppName}')";
}
