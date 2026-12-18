using System;
using System.Text;

namespace WinIPC;

/// <summary>Windows mandatory integrity level of a process.</summary>
public enum IpcIntegrityLevel
{
    /// <summary>Not known, for example because the token could not be read.</summary>
    Unknown = 0,
    /// <summary>Untrusted (anonymous).</summary>
    Untrusted = 1,
    /// <summary>Low: sandboxed processes and AppContainers.</summary>
    Low = 2,
    /// <summary>Medium: normal user processes.</summary>
    Medium = 3,
    /// <summary>Medium plus (UIAccess).</summary>
    MediumPlus = 4,
    /// <summary>High: elevated (administrator) processes.</summary>
    High = 5,
    /// <summary>System: services running as LocalSystem.</summary>
    System = 6,
    /// <summary>Protected process.</summary>
    Protected = 7,
}

/// <summary>
/// The identity of the process on the other end of a connection, read from the operating system — never sent by the peer.
/// Fields are null when the OS doesn't provide them (for example a token that can't be opened across users)
/// or when the transport can't know them (the in-memory transport).
/// </summary>
public sealed class PeerIdentity
{
    /// <summary>Creates an identity. Transports call this; applications normally only read identities.</summary>
    public PeerIdentity(
        int? processId = null,
        DateTimeOffset? processStartTime = null,
        string? imagePath = null,
        string? userSid = null,
        string? logonSid = null,
        int? sessionId = null,
        IpcIntegrityLevel integrityLevel = IpcIntegrityLevel.Unknown,
        bool? isElevated = null,
        bool? isAppContainer = null,
        string? appContainerSid = null,
        string? packageFamilyName = null,
        string? packageFullName = null,
        string? pipeOwnerSid = null)
    {
        ProcessId = processId;
        ProcessStartTime = processStartTime;
        ImagePath = imagePath;
        UserSid = userSid;
        LogonSid = logonSid;
        SessionId = sessionId;
        IntegrityLevel = integrityLevel;
        IsElevated = isElevated;
        IsAppContainer = isAppContainer;
        AppContainerSid = appContainerSid;
        PackageFamilyName = packageFamilyName;
        PackageFullName = packageFullName;
        PipeOwnerSid = pipeOwnerSid;
    }

    /// <summary>An identity with nothing known.</summary>
    public static PeerIdentity Unknown { get; } = new PeerIdentity();

    /// <summary>The process ID.</summary>
    public int? ProcessId { get; }

    /// <summary>When the process started. Together with <see cref="ProcessId"/> this identifies the process even if the PID is reused later.</summary>
    public DateTimeOffset? ProcessStartTime { get; }

    /// <summary>Full path of the process executable.</summary>
    public string? ImagePath { get; }

    /// <summary>The user account SID, for example S-1-5-21-…</summary>
    public string? UserSid { get; }

    /// <summary>The logon session SID (S-1-5-5-…), unique per interactive logon.</summary>
    public string? LogonSid { get; }

    /// <summary>The Windows session ID (Remote Desktop / terminal session).</summary>
    public int? SessionId { get; }

    /// <summary>The integrity level.</summary>
    public IpcIntegrityLevel IntegrityLevel { get; }

    /// <summary>Whether the process runs elevated (as administrator).</summary>
    public bool? IsElevated { get; }

    /// <summary>Whether the process runs in an AppContainer sandbox.</summary>
    public bool? IsAppContainer { get; }

    /// <summary>The AppContainer SID (S-1-15-2-…), for AppContainer processes.</summary>
    public string? AppContainerSid { get; }

    /// <summary>The MSIX package family name, for example Contoso.App_8wekyb3d8bbwe, if the process has package identity.</summary>
    public string? PackageFamilyName { get; }

    /// <summary>The MSIX package full name, if the process has package identity.</summary>
    public string? PackageFullName { get; }

    /// <summary>Only on the client, about the host: the owner SID of the pipe the host created.</summary>
    public string? PipeOwnerSid { get; }

    /// <inheritdoc />
    public override string ToString()
    {
        var text = new StringBuilder();
        Append(text, "pid", ProcessId?.ToString(System.Globalization.CultureInfo.InvariantCulture));
        Append(text, "image", ImagePath);
        Append(text, "user", UserSid);
        Append(text, "session", SessionId?.ToString(System.Globalization.CultureInfo.InvariantCulture));
        Append(text, "integrity", IntegrityLevel == IpcIntegrityLevel.Unknown ? null : IntegrityLevel.ToString());
        Append(text, "elevated", IsElevated?.ToString());
        Append(text, "package", PackageFamilyName);
        return text.Length == 0 ? "unknown" : text.ToString();
    }

    private static void Append(StringBuilder text, string name, string? value)
    {
        if (value is null)
        {
            return;
        }

        if (text.Length > 0)
        {
            text.Append(", ");
        }

        text.Append(name).Append('=').Append(value);
    }
}
