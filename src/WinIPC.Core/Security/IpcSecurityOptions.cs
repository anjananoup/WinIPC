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
