using System;
using System.Linq;

namespace WinIPC.Windows;

/// <summary>
/// A ready-made combination of pipe permissions (<see cref="PipeAccess"/>), peer rules and handshake mode for a host.
/// Use it with <see cref="NamedPipeTransportExtensions.UseNamedPipes(IpcHostBuilder, IpcSecurityPreset, Action{NamedPipeTransportOptions})"/>.
/// Per-frame integrity (<see cref="IpcMessageIntegrity.Auto"/>) stays on in every preset.
/// </summary>
/// <remarks>
/// A preset is a starting point, not a complete policy: add peer rules and per-action permissions for what your host
/// exposes. docs/SECURITY.md, "Choosing security settings", says which preset fits which situation.
/// </remarks>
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
    /// <remarks>
    /// <b>Risks:</b> every process the default pipe permissions admit (the host's user, administrators, SYSTEM) is accepted
    /// with every permission. Fine for a prototype; for production add peer rules or choose another preset.
    /// </remarks>
    public static IpcSecurityPreset Default { get; } = new("Default", PipeAccess.NamedPipeDefault, _ => { });

    /// <summary>
    /// Only processes in the host's logon session can open the pipe (<see cref="PipeAccess.CurrentSession"/>), and the
    /// peer rules check it again after connecting.
    /// </summary>
    /// <remarks>
    /// <b>Recommended</b> for a desktop app and its helpers. Any program in that sign-in is still accepted; add
    /// <c>AllowApps</c> rules (signer or package) to narrow it to your own apps.
    /// </remarks>
    public static IpcSecurityPreset SameUserSession()
        => new("SameUserSession", PipeAccess.CurrentSession(), s => s.AllowedApps(r => r.Add(IpcAppRule.AnyProcess().SameSession())));

    /// <summary>
    /// A host running as a service (or another account) that serves these accounts or groups, for example <c>"IU"</c>
    /// (interactive users). Add peer rules with <see cref="IpcHostBuilder.AllowApps"/> to narrow it to your apps.
    /// </summary>
    /// <remarks>
    /// <b>Risks:</b> without peer rules, every process of the listed accounts can call the host, which usually runs with
    /// more rights than they have. Add <c>AllowApps</c> rules and <c>RequirePermission</c> for every privileged action,
    /// and validate all input as untrusted.
    /// </remarks>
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
    /// <remarks>
    /// <b>Recommended</b> for worker or plug-in processes the host starts itself. No other process can connect, even one
    /// of the same user, unless it steals the secret from the child before it connects.
    /// </remarks>
    public static IpcSecurityPreset ParentChild()
        => new("ParentChild", PipeAccess.CurrentUser(), s => s.Handshake = IpcHandshake.ParentChild());

    internal void Apply(IpcSecurityOptions security) => _apply(security);

    /// <inheritdoc />
    public override string ToString() => $"{Name} ({Access})";
}
