using System;
using System.Collections.Generic;
using System.Linq;

namespace WinIPC;

/// <summary>Who may connect and what each peer may do. Part of <see cref="IpcOptions.Security"/>.</summary>
public sealed class IpcSecurityOptions
{
    private readonly List<KeyValuePair<string, string>> _required = new();
    private volatile IIpcPeerValidator? _peerValidator;

    /// <summary>
    /// Checks the peer during the handshake. On a host it decides which clients may connect; on a client it decides
    /// whether to trust the host (checked before anything is sent). Null (default) admits any peer the transport lets
    /// through, with every permission.
    /// </summary>
    public IIpcPeerValidator? PeerValidator
    {
        get => _peerValidator;
        set => _peerValidator = value;
    }

    /// <summary>How the peers prove themselves during the handshake. Default <see cref="IpcHandshake.OsIdentity"/>. Must match on both sides.</summary>
    public IpcHandshake Handshake { get; set; } = IpcHandshake.OsIdentity;

    /// <summary>
    /// Checks on every frame after the handshake. Default <see cref="IpcMessageIntegrity.Auto"/>: AES-GCM when both sides
    /// support it, otherwise HMAC-SHA256. See <see cref="IpcMessageIntegrity"/> for which settings connect to which.
    /// </summary>
    public IpcMessageIntegrity MessageIntegrity { get; set; } = IpcMessageIntegrity.Auto;

    /// <summary>
    /// Close the session when frames keep arriving after the peer's process exited, which means another process holds its
    /// connection handle. Needs a transport that tracks the peer process (named pipes). Default true.
    /// </summary>
    public bool CheckPeerLiveness { get; set; } = true;

    /// <summary>
    /// How long after the peer exited its already-sent frames are still accepted (they may sit in the pipe buffer).
    /// Default 2 seconds.
    /// </summary>
    public TimeSpan PeerExitGracePeriod { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>Sets <see cref="PeerValidator"/> to a list of allowed-app rules.</summary>
    public IpcSecurityOptions AllowedApps(Action<IpcAppRules> configure)
    {
        if (configure is null)
        {
            throw new ArgumentNullException(nameof(configure));
        }

        var rules = new IpcAppRules();
        configure(rules);
        PeerValidator = rules;
        return this;
    }

    /// <summary>
    /// Requires a permission to call matching actions (requests and commands the peer sends to this side).
    /// <paramref name="actionPattern"/> is an exact action name, or a prefix ending in <c>*</c> (<c>"files.*"</c>, or <c>"*"</c> for every action).
    /// Peers without the permission get <see cref="IpcStatus.Denied"/>. An action matching several patterns needs all their permissions.
    /// </summary>
    public IpcSecurityOptions RequirePermission(string actionPattern, string permission)
    {
        if (string.IsNullOrWhiteSpace(actionPattern))
        {
            throw new ArgumentException("The action pattern is empty.", nameof(actionPattern));
        }

        if (actionPattern.IndexOf('*') is int star && star >= 0 && star != actionPattern.Length - 1)
        {
            throw new ArgumentException("Only a trailing '*' is supported.", nameof(actionPattern));
        }

        if (string.IsNullOrWhiteSpace(permission))
        {
            throw new ArgumentException("The permission is empty.", nameof(permission));
        }

        _required.Add(new KeyValuePair<string, string>(actionPattern, permission));
        return this;
    }

    /// <summary>The permission requirements, in the order they were added.</summary>
    public IReadOnlyList<KeyValuePair<string, string>> RequiredPermissions => _required;

    internal void Validate()
    {
        if (Handshake is null)
        {
            throw new ArgumentException("Security.Handshake must not be null.");
        }

        if (MessageIntegrity is not (IpcMessageIntegrity.None or IpcMessageIntegrity.Hmac or IpcMessageIntegrity.AesGcm or IpcMessageIntegrity.Auto))
        {
            throw new ArgumentException("Security.MessageIntegrity is not a known value.");
        }

        if (MessageIntegrity == IpcMessageIntegrity.AesGcm && !Protocol.FrameMac.AesGcmSupported)
        {
            throw new PlatformNotSupportedException("Security.MessageIntegrity AesGcm needs the .NET 8 build of WinIPC and a CPU with AES instructions. Use Auto to fall back to Hmac.");
        }

        if (PeerExitGracePeriod < TimeSpan.Zero || PeerExitGracePeriod > TimeSpan.FromMinutes(1))
        {
            throw new ArgumentException("Security.PeerExitGracePeriod must be between 0 and 1 minute.");
        }
    }

    /// <summary>The first permission the action needs that the check fails, or null if all pass.</summary>
    internal string? FindMissingPermission(string action, Func<string, bool> has)
    {
        foreach (KeyValuePair<string, string> rule in _required)
        {
            if (Matches(rule.Key, action) && !has(rule.Value))
            {
                return rule.Value;
            }
        }

        return null;
    }

    private static bool Matches(string pattern, string action)
        => pattern[pattern.Length - 1] == '*'
            ? action.StartsWith(pattern.Substring(0, pattern.Length - 1), StringComparison.Ordinal)
            : string.Equals(pattern, action, StringComparison.Ordinal);
}
