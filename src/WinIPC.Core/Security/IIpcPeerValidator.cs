using System;
using System.Collections.Generic;
using System.Linq;

namespace WinIPC;

/// <summary>Decides whether a peer may connect, and what it may do.</summary>
/// <remarks>Called during the handshake, on a thread-pool thread. Implementations must be thread-safe.</remarks>
public interface IIpcPeerValidator
{
    /// <summary>Checks a peer.</summary>
    IpcPeerDecision Validate(IpcPeerCheck peer);
}

/// <summary>The outcome of a peer check.</summary>
public sealed class IpcPeerDecision
{
    private static readonly string[] All = { "*" };

    private IpcPeerDecision(bool allowed, IReadOnlyCollection<string> permissions, string reason)
    {
        IsAllowed = allowed;
        Permissions = permissions;
        Reason = reason;
    }

    /// <summary>Whether the peer is allowed.</summary>
    public bool IsAllowed { get; }

    /// <summary>The permissions granted. <c>"*"</c> means every permission.</summary>
    public IReadOnlyCollection<string> Permissions { get; }

    /// <summary>Which rule matched, or why the peer was rejected. Goes to the local log only, never to the peer.</summary>
    public string Reason { get; }

    /// <summary>Allows the peer with every permission.</summary>
    public static IpcPeerDecision AllowAll(string reason = "allowed") => new(true, All, reason);

    /// <summary>Allows the peer with the given permissions only.</summary>
    public static IpcPeerDecision Allow(IEnumerable<string> permissions, string reason = "allowed")
        => new(true, (permissions ?? throw new ArgumentNullException(nameof(permissions))).ToArray(), reason);

    /// <summary>Rejects the peer.</summary>
    public static IpcPeerDecision Reject(string reason) => new(false, Array.Empty<string>(), reason ?? "rejected");

    /// <summary>Whether the decision grants a permission.</summary>
    public bool Grants(string permission) => IsAllowed && Permissions.Any(p => p == "*" || string.Equals(p, permission, StringComparison.Ordinal));
}
