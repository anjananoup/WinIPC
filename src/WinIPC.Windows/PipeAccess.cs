using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace WinIPC.Windows;

/// <summary>
/// Who may open the host's pipe. This is the pipe's security descriptor (DACL and integrity label), checked by the
/// kernel before a client gets a handle. Set it with <see cref="NamedPipeTransportOptions.Access"/>; it only matters on the host.
/// </summary>
/// <remarks>
/// <para>
/// The default is <see cref="NamedPipeDefault"/>, the security descriptor Windows gives a pipe when none is passed.
/// Every mode WinIPC builds denies network logons (<c>NU</c>), in addition to the remote-client rejection that is always on.
/// Instances are immutable; <see cref="AllowPackages"/> and <see cref="MinimumIntegrity"/> return new instances.
/// </para>
/// <para>
/// <b>Recommendation:</b> for apps of one user, use <see cref="CurrentUser"/> (or <see cref="CurrentSession"/> when a
/// second sign-in of the same account must not connect). For a service that serves signed-in users, use
/// <see cref="Users"/>. Pipe access only decides who can open the pipe; add peer rules
/// (<c>IpcHostBuilder.AllowApps</c>) to decide which apps may talk to the host. docs/SECURITY.md, "Choosing security
/// settings", compares every option.
/// </para>
/// </remarks>
public sealed class PipeAccess
{
    /// <summary>
    /// FILE_GENERIC_READ | FILE_GENERIC_WRITE without FILE_CREATE_PIPE_INSTANCE: enough to talk to the host, not enough to
    /// create a competing instance of its pipe.
    /// </summary>
    internal const string ClientRights = "0x12019b";

    private static readonly Regex SidPattern = new("^(S-1-[0-9]+(-[0-9]+)+|[A-Z]{2})$", RegexOptions.CultureInvariant);

    private readonly Mode _mode;
    private readonly string[] _clientSids;
    private readonly string? _sddl;
    private readonly string[] _packages;
    private readonly IpcIntegrityLevel? _minimumIntegrity;

    private PipeAccess(Mode mode, string[] clientSids, string? sddl, string[] packages, IpcIntegrityLevel? minimumIntegrity)
    {
        _mode = mode;
        _clientSids = clientSids;
        _sddl = sddl;
        _packages = packages;
        _minimumIntegrity = minimumIntegrity;
    }

    internal enum Mode
    {
        NamedPipeDefault,
        CurrentUser,
        CurrentSession,
        Users,
        Sddl,
    }

    /// <summary>
    /// The Windows default for named pipes: full control for LocalSystem, Administrators and the creator; read access for
    /// Everyone and Anonymous. Clients of other users can read but not write, so they cannot talk to the host.
    /// </summary>
    /// <remarks>
    /// <para><b>Behaviour:</b> the same as a plain .NET <c>NamedPipeServerStream</c>. Processes of the host's user, and
    /// administrators, can connect; everyone else can open the pipe for reading only.</para>
    /// <para><b>Risks:</b> other users and anonymous logons can open a read-only handle. They can't send frames, so they
    /// can't call the host, but the access is broader than needed. Elevated processes and SYSTEM can always connect.
    /// No integrity label is set, so Windows treats the pipe as Medium: Low-integrity and sandboxed clients can't write.</para>
    /// <para><b>Use it when</b> you want Windows' behaviour unchanged, for example while migrating from plain pipes.
    /// Prefer <see cref="CurrentUser"/> otherwise; it costs nothing.</para>
    /// </remarks>
    public static PipeAccess NamedPipeDefault { get; } = new(Mode.NamedPipeDefault, Array.Empty<string>(), null, Array.Empty<string>(), null);

    /// <summary>Only processes running as the host's user account, in any logon session. Network logons are denied.</summary>
    /// <remarks>
    /// <para><b>Risks:</b> every process of that user can connect, including other sign-ins of the same account (a second
    /// RDP session, a scheduled task) and unrelated programs the user runs. Add peer rules to limit which apps.
    /// Administrators don't get access through this descriptor, but they can change it.</para>
    /// <para><b>Recommended</b> for apps that run as the signed-in user.</para>
    /// </remarks>
    public static PipeAccess CurrentUser() => new(Mode.CurrentUser, Array.Empty<string>(), null, Array.Empty<string>(), null);

    /// <summary>
    /// Only processes in the host's logon session (same user, same sign-in). Stricter than <see cref="CurrentUser"/>:
    /// another sign-in of the same account (for example a second RDP session or a scheduled task) is denied.
    /// </summary>
    /// <remarks>
    /// <para><b>Risks:</b> processes started in another logon session can't connect, even for the same user: a scheduled
    /// task, a <c>runas</c> process, or an elevated process with a split token on some setups. Test those cases before you choose it.</para>
    /// <para><b>Use it when</b> host and clients always start in the same interactive sign-in.</para>
    /// </remarks>
    public static PipeAccess CurrentSession() => new(Mode.CurrentSession, Array.Empty<string>(), null, Array.Empty<string>(), null);

    /// <summary>
    /// The host's account gets full control; each listed account or group gets read/write access. Use it for a service host
    /// that serves the interactive user (for example <c>"IU"</c> or a specific user SID).
    /// </summary>
    /// <param name="sids">SID strings (<c>S-1-5-…</c>) or two-letter SDDL aliases (<c>IU</c>, <c>AU</c>, <c>BU</c>, …).</param>
    /// <remarks>
    /// <para><b>Behaviour:</b> listed accounts get read/write access without the right to create pipe instances, so they
    /// can't put their own server on the pipe name.</para>
    /// <para><b>Risks:</b> broad groups such as <c>AU</c> (authenticated users) or <c>BU</c> let every local user connect.
    /// Pair them with peer rules and per-action permissions, and treat every request as coming from a less trusted user.</para>
    /// <para><b>Recommended</b> for a service or elevated host that serves normal users; prefer <c>IU</c> or explicit SIDs over <c>AU</c>.</para>
    /// </remarks>
    public static PipeAccess Users(params string[] sids)
    {
        if (sids is null || sids.Length == 0)
        {
            throw new ArgumentException("Name at least one SID.", nameof(sids));
        }

        foreach (string sid in sids)
        {
            ValidateSid(sid, nameof(sids));
        }

        return new(Mode.Users, sids.ToArray(), null, Array.Empty<string>(), null);
    }

    /// <summary>
    /// A security descriptor you write yourself, in SDDL. WinIPC uses it exactly as given: no deny ACEs or labels are added.
    /// Invalid SDDL makes the host fail to start.
    /// </summary>
    /// <remarks>
    /// <para><b>Risks:</b> it is easy to write a descriptor that is too open. WinIPC adds nothing to it: no deny ACE for
    /// network logons and no integrity label, and a client given <c>GA</c> or <c>FILE_CREATE_PIPE_INSTANCE</c> can create
    /// competing pipe instances. Start from the SDDL another mode builds (see DESIGN.md §4.3) and grant clients <c>0x12019b</c>.</para>
    /// <para><b>Use it when</b> no other mode fits, for example to combine several groups with different rights.</para>
    /// </remarks>
    public static PipeAccess Sddl(string sddl)
    {
        if (string.IsNullOrWhiteSpace(sddl))
        {
            throw new ArgumentException("The SDDL string is empty.", nameof(sddl));
        }

        return new(Mode.Sddl, Array.Empty<string>(), sddl, Array.Empty<string>(), null);
    }

    /// <summary>
    /// Also allows the AppContainer of each MSIX package family (for example a UWP or WinUI app running sandboxed).
    /// Adds read/write access for each package's AppContainer SID and lowers the pipe's integrity label to Low, which
    /// sandboxed apps need. Not available with <see cref="NamedPipeDefault"/> or <see cref="Sddl"/>.
    /// </summary>
    /// <remarks>
    /// <para>This only lets those packages reach the pipe. Checking who connected is the job of the peer rules
    /// (<c>IpcAppRule.Package</c>).</para>
    /// <para><b>Risks:</b> the label drops to Low, so any Low-integrity process that the DACL admits (for example a
    /// browser sandbox running as the same user) can also open the pipe. Always add package peer rules with it; the
    /// <c>PackagedApps</c> preset does.</para>
    /// </remarks>
    public PipeAccess AllowPackages(params string[] packageFamilyNames)
    {
        if (_mode is Mode.NamedPipeDefault or Mode.Sddl)
        {
            throw new InvalidOperationException("AllowPackages can't be combined with NamedPipeDefault or Sddl. Put the package SIDs in your SDDL instead.");
        }

        if (packageFamilyNames is null || packageFamilyNames.Length == 0)
        {
            throw new ArgumentException("Name at least one package family name.", nameof(packageFamilyNames));
        }

        foreach (string name in packageFamilyNames)
        {
            if (string.IsNullOrWhiteSpace(name) || name.Length > 64 || name.Any(c => !(char.IsLetterOrDigit(c) || c is '.' or '-' or '_')))
            {
                throw new ArgumentException($"'{name}' is not a package family name (Name_PublisherId).", nameof(packageFamilyNames));
            }
        }

        if (_minimumIntegrity is IpcIntegrityLevel level && level > IpcIntegrityLevel.Low)
        {
            throw new InvalidOperationException("Sandboxed packages run at Low integrity; a minimum integrity above Low would lock them out.");
        }

        return new(_mode, _clientSids, _sddl, _packages.Concat(packageFamilyNames).Distinct(StringComparer.OrdinalIgnoreCase).ToArray(), _minimumIntegrity);
    }

    /// <summary>
    /// Blocks clients below an integrity level from reading or writing the pipe (mandatory label with no-write-up and
    /// no-read-up). Without it, Windows treats the pipe as Medium for writes. Not available with <see cref="NamedPipeDefault"/> or <see cref="Sddl"/>.
    /// </summary>
    /// <remarks>
    /// <b>Use it when</b> an elevated host must refuse non-elevated clients (<c>High</c>), or to keep Low-integrity
    /// processes from even reading. Clients below the level fail to open the pipe with "access denied".
    /// </remarks>
    public PipeAccess MinimumIntegrity(IpcIntegrityLevel level)
    {
        if (_mode is Mode.NamedPipeDefault or Mode.Sddl)
        {
            throw new InvalidOperationException("MinimumIntegrity can't be combined with NamedPipeDefault or Sddl. Put the label in your SDDL instead.");
        }

        if (LabelAlias(level) is null)
        {
            throw new ArgumentOutOfRangeException(nameof(level), level, "Choose Low, Medium, MediumPlus, High or System.");
        }

        if (_packages.Length > 0 && level > IpcIntegrityLevel.Low)
        {
            throw new InvalidOperationException("Sandboxed packages run at Low integrity; a minimum integrity above Low would lock them out.");
        }

        return new(_mode, _clientSids, _sddl, _packages, level);
    }

    internal Mode AccessMode => _mode;

    internal IReadOnlyList<string> Packages => _packages;

    /// <inheritdoc />
    public override string ToString() => _mode switch
    {
        Mode.Users => $"Users({string.Join(", ", _clientSids)})",
        Mode.Sddl => $"Sddl({_sddl})",
        _ => _mode.ToString(),
    } + (_packages.Length > 0 ? $" + Packages({string.Join(", ", _packages)})" : string.Empty)
      + (_minimumIntegrity is { } level ? $" + MinimumIntegrity({level})" : string.Empty);

    /// <summary>
    /// Builds the SDDL. Returns null for <see cref="NamedPipeDefault"/>. Pure: the caller supplies the host's SIDs and the
    /// package-to-SID mapping, so it can be tested on any OS.
    /// </summary>
    internal string? BuildSddl(string hostUserSid, string? hostLogonSid, Func<string, string> packageSid)
    {
        switch (_mode)
        {
            case Mode.NamedPipeDefault:
                return null;
            case Mode.Sddl:
                return _sddl;
        }

        var sb = new StringBuilder("D:P(D;;GA;;;NU)");
        switch (_mode)
        {
            case Mode.CurrentUser:
                sb.Append("(A;;GA;;;").Append(hostUserSid).Append(')');
                break;
            case Mode.CurrentSession:
                if (hostLogonSid is null)
                {
                    throw new IpcTransportException("CurrentSession needs the host's logon SID, but its token has none.");
                }

                // Only the logon SID: granting the user SID would let the same account's other sessions in.
                // Full control (not ClientRights) because the host's own token needs FILE_CREATE_PIPE_INSTANCE
                // for further instances, and it is matched through this same logon SID.
                sb.Append("(A;;GA;;;").Append(hostLogonSid).Append(')');
                break;
            case Mode.Users:
                sb.Append("(A;;GA;;;").Append(hostUserSid).Append(')');
                foreach (string sid in _clientSids)
                {
                    sb.Append("(A;;").Append(ClientRights).Append(";;;").Append(sid).Append(')');
                }

                break;
        }

        foreach (string package in _packages)
        {
            sb.Append("(A;;").Append(ClientRights).Append(";;;").Append(packageSid(package)).Append(')');
        }

        IpcIntegrityLevel? label = _packages.Length > 0 ? IpcIntegrityLevel.Low : _minimumIntegrity;
        if (label is IpcIntegrityLevel l)
        {
            sb.Append("S:(ML;;NWNR;;;").Append(LabelAlias(l)).Append(')');
        }

        return sb.ToString();
    }

    private static string? LabelAlias(IpcIntegrityLevel level) => level switch
    {
        IpcIntegrityLevel.Low => "LW",
        IpcIntegrityLevel.Medium => "ME",
        IpcIntegrityLevel.MediumPlus => "MP",
        IpcIntegrityLevel.High => "HI",
        IpcIntegrityLevel.System => "SI",
        _ => null,
    };

    private static void ValidateSid(string sid, string parameter)
    {
        if (sid is null || !SidPattern.IsMatch(sid))
        {
            throw new ArgumentException($"'{sid}' is not a SID string (S-1-…) or a two-letter SDDL alias.", parameter);
        }
    }
}
