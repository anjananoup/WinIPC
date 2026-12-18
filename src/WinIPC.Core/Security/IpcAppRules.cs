using System;
using System.Collections.Generic;
using System.Linq;

namespace WinIPC;

/// <summary>
/// A list of allowed-app rules. A peer is allowed when <b>any</b> rule matches; it then gets the union of the permissions
/// of every matching rule. An empty list allows nobody.
/// </summary>
/// <remarks>
/// A broad rule grants its permissions to everything it matches, whatever narrower rules say, because permissions add
/// up. Keep each rule as narrow as its grants.
/// </remarks>
public sealed class IpcAppRules : IIpcPeerValidator
{
    private readonly List<IpcAppRule> _rules = new();

    /// <summary>The rules, in the order they were added.</summary>
    public IReadOnlyList<IpcAppRule> Rules => _rules;

    /// <summary>Adds a rule.</summary>
    public IpcAppRules Add(IpcAppRule rule)
    {
        _rules.Add(rule ?? throw new ArgumentNullException(nameof(rule)));
        return this;
    }

    /// <summary>Adds a <see cref="IpcAppRule.Package"/> rule.</summary>
    public IpcAppRules Package(string familyNamePattern, params string[] permissions) => Add(WithGrants(IpcAppRule.Package(familyNamePattern), permissions));

    /// <summary>Adds an <see cref="IpcAppRule.Executable"/> rule.</summary>
    public IpcAppRules Executable(string pathPattern, params string[] permissions) => Add(WithGrants(IpcAppRule.Executable(pathPattern), permissions));

    /// <summary>Adds an <see cref="IpcAppRule.Publisher"/> rule.</summary>
    public IpcAppRules Publisher(string thumbprint, params string[] permissions) => Add(WithGrants(IpcAppRule.Publisher(thumbprint), permissions));

    /// <summary>Adds an <see cref="IpcAppRule.Custom"/> rule.</summary>
    public IpcAppRules Custom(string name, Func<IpcPeerCheck, bool> predicate, params string[] permissions) => Add(WithGrants(IpcAppRule.Custom(name, predicate), permissions));

    /// <inheritdoc />
    public IpcPeerDecision Validate(IpcPeerCheck peer)
    {
        if (peer is null)
        {
            throw new ArgumentNullException(nameof(peer));
        }

        var matched = new List<IpcAppRule>();
        var misses = new List<string>();
        foreach (IpcAppRule rule in _rules)
        {
            if (rule.Matches(peer, out string? failed))
            {
                matched.Add(rule);
            }
            else
            {
                misses.Add($"{rule.Name}: {failed}");
            }
        }

        if (matched.Count == 0)
        {
            return IpcPeerDecision.Reject(_rules.Count == 0 ? "no rules are configured" : "no rule matched (" + string.Join("; ", misses) + ")");
        }

        string reason = "matched " + string.Join(", ", matched.Select(r => r.Name));
        string[] permissions = matched.SelectMany(r => r.Permissions).Distinct(StringComparer.Ordinal).ToArray();
        return permissions.Contains("*") ? IpcPeerDecision.AllowAll(reason) : IpcPeerDecision.Allow(permissions, reason);
    }

    private static IpcAppRule WithGrants(IpcAppRule rule, string[] permissions) => permissions is { Length: > 0 } ? rule.Grant(permissions) : rule;
}
