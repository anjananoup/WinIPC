using System;
using System.Linq;

namespace WinIPC.Windows;

/// <summary>
/// A ready-made combination of pipe permissions (<see cref="PipeAccess"/>), peer rules and handshake mode for a host.
/// Use it with <see cref="NamedPipeTransportExtensions.UseNamedPipes(IpcHostBuilder, IpcSecurityPreset, Action{NamedPipeTransportOptions})"/>.
/// Per-frame HMAC stays on in every preset.
/// </summary>
public sealed class IpcSecurityPreset
{
    private readonly Action<IpcSecurityOptions> _apply;

    private IpcSecurityPreset(string name, PipeAccess access, Action<IpcSecurityOptions> apply)
    {
        Name = name;
        Access = access;
        _apply = apply;
    }

    /// <summary>The preset's name.</summary>
    public string Name { get; }

    /// <summary>The pipe permissions the preset uses.</summary>
    public PipeAccess Access { get; }

    /// <summary>Windows' default pipe permissions, no peer rules, OS-identity handshake. Same as not choosing a preset.</summary>
    public static IpcSecurityPreset Default { get; } = new("Default", PipeAccess.NamedPipeDefault, _ => { });

    /// <summary>
    /// Only processes in the host's logon session can open the pipe (<see cref="PipeAccess.CurrentSession"/>), and the
    /// peer rules check it again after connecting.
    /// </summary>
    public static IpcSecurityPreset SameUserSession()
        => new("SameUserSession", PipeAccess.CurrentSession(), s => s.AllowedApps(r => r.Add(IpcAppRule.AnyProcess().SameSession())));

    /// <summary>
    /// A host running as a service (or another account) that serves these accounts or groups, for example <c>"IU"</c>
    /// (interactive users). Add peer rules with <see cref="IpcHostBuilder.AllowApps"/> to narrow it to your apps.
    /// </summary>
    public static IpcSecurityPreset ServiceHost(params string[] clientSids)
        => new("ServiceHost", PipeAccess.Users(clientSids), _ => { });

    /// <summary>
    /// Sandboxed MSIX apps of these package families (and processes of the host's user) can open the pipe, and only those
    /// packages pass the peer rules.
    /// </summary>
    public static IpcSecurityPreset PackagedApps(params string[] packageFamilyNames)
    {
        PipeAccess access = PipeAccess.CurrentUser().AllowPackages(packageFamilyNames);
        string[] names = packageFamilyNames.ToArray();
        return new("PackagedApps", access, s => s.AllowedApps(r =>
        {
            foreach (string name in names)
            {
                r.Package(name);
            }
        }));
    }

    /// <summary>
    /// Only child processes the host starts with a secret from <see cref="IpcHost.PrepareChild"/> can connect, each once.
    /// The pipe is limited to the host's user.
    /// </summary>
    public static IpcSecurityPreset ParentChild()
        => new("ParentChild", PipeAccess.CurrentUser(), s => s.Handshake = IpcHandshake.ParentChild());

    internal void Apply(IpcSecurityOptions security) => _apply(security);

    /// <inheritdoc />
    public override string ToString() => $"{Name} ({Access})";
}
