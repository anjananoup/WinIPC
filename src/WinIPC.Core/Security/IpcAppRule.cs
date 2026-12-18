using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace WinIPC;

/// <summary>
/// One allowed-app rule. A rule starts with what identifies the app (a package, an executable, a publisher, or any process)
/// and can add conditions; <b>every condition must hold</b> for the rule to match. Rules are immutable: each method returns a new rule.
/// </summary>
/// <example>
/// <code>
/// IpcAppRule.Package("Contoso.Agent_8wekyb3d8bbwe").Grant("files.read");
/// IpcAppRule.Executable(@"C:\Program Files\Contoso\tool.exe").SignedBy("AB12...").SameUser();
/// </code>
/// </example>
/// <remarks>
/// <para>How strongly each way of identifying an app holds, from strongest:</para>
/// <list type="bullet">
/// <item><see cref="Package"/>: the package identity comes from the process token, and the publisher ID is a hash of
/// the signing certificate's subject, which Windows checks when it installs the package. Strong.</item>
/// <item><see cref="Publisher"/> or <see cref="SignedBy"/>: a trusted Authenticode signature from your certificate.
/// Strong, but every program you sign with it matches, including old versions with known bugs.</item>
/// <item><see cref="WithSha256"/>: exactly one build of the executable. Strong, but every update needs a new rule.</item>
/// <item><see cref="Executable"/> alone: only as strong as the folder's permissions. A path under
/// <c>%ProgramFiles%</c> needs admin rights to change; a path under the user's profile doesn't.</item>
/// <item><see cref="AnyProcess"/> with <see cref="SameUser"/> or <see cref="SameSession"/>: every program of that user.</item>
/// </list>
/// <para>Identity is read from the OS for the connected process, never from anything the peer sends. Same-user code
/// can still inject into an allowed process (docs/SECURITY.md, known limit 1).</para>
/// </remarks>
public sealed class IpcAppRule
{
    private readonly List<Condition> _conditions;
    private readonly string[] _permissions;

    private IpcAppRule(string name, List<Condition> conditions, string[] permissions)
    {
        Name = name;
        _conditions = conditions;
        _permissions = permissions;
    }

    /// <summary>A name for logs. Defaults to a description of the first condition.</summary>
    public string Name { get; }

    /// <summary>
    /// The permissions this rule grants. With no <see cref="Grant"/> call a rule grants every permission (<c>"*"</c>).
    /// </summary>
    public IReadOnlyCollection<string> Permissions => _permissions.Length == 0 ? new[] { "*" } : _permissions;

    /// <summary>
    /// Matches an MSIX or sparse-package app by package family name (<c>Name_PublisherId</c>). <c>*</c> matches any run of
    /// characters, for example <c>"Contoso.*_8wekyb3d8bbwe"</c>. The publisher ID is part of the name, so a pattern that
    /// keeps it pins the publisher. Case-insensitive.
    /// </summary>
    public static IpcAppRule Package(string familyNamePattern)
    {
        RequireText(familyNamePattern, nameof(familyNamePattern));
        return New($"package {familyNamePattern}", new Condition(
            $"package {familyNamePattern}",
            c => c.Identity.PackageFamilyName is string pfn && Glob.IsMatch(familyNamePattern, pfn)));
    }

    /// <summary>
    /// Matches an executable by its full path. <c>*</c> matches within one folder level, and environment variables such as
    /// <c>%ProgramFiles%</c> are expanded. Case-insensitive. A path alone proves little if non-admins can write to the
    /// folder; combine it with <see cref="WithSha256"/> or <see cref="SignedBy"/>.
    /// </summary>
    public static IpcAppRule Executable(string pathPattern)
    {
        RequireText(pathPattern, nameof(pathPattern));
        string expanded = Environment.ExpandEnvironmentVariables(pathPattern);
        return New($"executable {pathPattern}", new Condition(
            $"executable {pathPattern}",
            c => c.Identity.ImagePath is string path && Glob.IsMatch(expanded, path)));
    }

    /// <summary>Matches any executable with a trusted Authenticode signature from this certificate (SHA-1 or SHA-256 thumbprint).</summary>
    public static IpcAppRule Publisher(string thumbprint) => New($"publisher {thumbprint}").SignedBy(thumbprint);

    /// <summary>
    /// Matches any process. Use it with conditions such as <see cref="SameUser"/> or <see cref="User"/>.
    /// <b>Risk:</b> on its own it admits every process that can open the pipe.
    /// </summary>
    public static IpcAppRule AnyProcess() => New("any process");

    /// <summary>
    /// A rule decided by your own code. Return true to match. Runs during the handshake on a thread-pool thread; an
    /// exception counts as a mismatch. Decide only on <see cref="IpcPeerCheck"/> fields, which come from the OS.
    /// </summary>
    public static IpcAppRule Custom(string name, Func<IpcPeerCheck, bool> predicate)
    {
        RequireText(name, nameof(name));
        if (predicate is null)
        {
            throw new ArgumentNullException(nameof(predicate));
        }

        return New(name, new Condition(name, predicate));
    }

    /// <summary>The executable's SHA-256 must equal this value (hex, case-insensitive).</summary>
    public IpcAppRule WithSha256(string sha256)
    {
        string hex = NormalizeHex(sha256, 64, nameof(sha256));
        return With($"sha256 {hex}", c => c.ImageSha256 is string h && string.Equals(h, hex, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>The executable must carry a signature that Windows trusts.</summary>
    public IpcAppRule RequireSigned() => With("trusted signature", c => c.Signer is { IsTrusted: true });

    /// <summary>The executable must carry a trusted signature from this certificate (SHA-1 or SHA-256 thumbprint, hex).</summary>
    public IpcAppRule SignedBy(string thumbprint)
    {
        string hex = NormalizeHex(thumbprint, thumbprint?.Replace(" ", string.Empty).Length == 64 ? 64 : 40, nameof(thumbprint));
        return With($"signed by {hex}", c => c.Signer is { IsTrusted: true } s
            && (string.Equals(s.Thumbprint, hex, StringComparison.OrdinalIgnoreCase) || string.Equals(s.Sha256Thumbprint, hex, StringComparison.OrdinalIgnoreCase)));
    }

    /// <summary>The peer must run as the same user account as this process.</summary>
    public IpcAppRule SameUser() => With("same user", c => c.Identity.UserSid is string sid && sid == c.LocalIdentity.UserSid);

    /// <summary>The peer must run in the same logon session as this process (same user and same sign-in).</summary>
    public IpcAppRule SameSession() => With("same logon session", c => c.Identity.LogonSid is string sid && sid == c.LocalIdentity.LogonSid);

    /// <summary>The peer must run as this account (SID string).</summary>
    public IpcAppRule User(string sid)
    {
        RequireText(sid, nameof(sid));
        return With($"user {sid}", c => string.Equals(c.Identity.UserSid, sid, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>The peer must run at this integrity level or higher.</summary>
    public IpcAppRule MinimumIntegrity(IpcIntegrityLevel level)
        => With($"integrity >= {level}", c => c.Identity.IntegrityLevel != IpcIntegrityLevel.Unknown && c.Identity.IntegrityLevel >= level);

    /// <summary>The peer must be elevated (run as administrator).</summary>
    public IpcAppRule RequireElevated() => With("elevated", c => c.Identity.IsElevated == true);

    /// <summary>The peer must run in an AppContainer (sandboxed).</summary>
    public IpcAppRule AppContainerOnly() => With("AppContainer", c => c.Identity.IsAppContainer == true);

    /// <summary>An extra condition decided by your own code.</summary>
    public IpcAppRule Where(string description, Func<IpcPeerCheck, bool> predicate)
    {
        RequireText(description, nameof(description));
        return With(description, predicate ?? throw new ArgumentNullException(nameof(predicate)));
    }

    /// <summary>
    /// Grants these permissions to peers this rule admits, instead of every permission. <b>Recommended</b>: without it
    /// the rule grants <c>"*"</c>, which passes every <c>RequirePermission</c> check.
    /// </summary>
    public IpcAppRule Grant(params string[] permissions)
    {
        if (permissions is null || permissions.Length == 0 || permissions.Any(string.IsNullOrWhiteSpace))
        {
            throw new ArgumentException("Name at least one non-empty permission.", nameof(permissions));
        }

        return new IpcAppRule(Name, _conditions, _permissions.Concat(permissions).Distinct(StringComparer.Ordinal).ToArray());
    }

    /// <summary>Renames the rule (used in logs).</summary>
    public IpcAppRule Named(string name)
    {
        RequireText(name, nameof(name));
        return new IpcAppRule(name, _conditions, _permissions);
    }

    /// <inheritdoc />
    public override string ToString() => Name + (_conditions.Count > 0 ? " [" + string.Join(", ", _conditions.Select(c => c.Description)) + "]" : string.Empty);

    /// <summary>Checks every condition in order. A predicate that throws counts as a mismatch.</summary>
    internal bool Matches(IpcPeerCheck check, out string? failed)
    {
        foreach (Condition condition in _conditions)
        {
            bool ok;
            try
            {
                ok = condition.Predicate(check);
            }
#pragma warning disable CA1031 // A failing custom condition must reject, not crash the handshake.
            catch (Exception)
#pragma warning restore CA1031
            {
                ok = false;
            }

            if (!ok)
            {
                failed = condition.Description;
                return false;
            }
        }

        failed = null;
        return true;
    }

    private static IpcAppRule New(string name, params Condition[] conditions) => new(name, conditions.ToList(), Array.Empty<string>());

    private IpcAppRule With(string description, Func<IpcPeerCheck, bool> predicate)
    {
        var conditions = new List<Condition>(_conditions) { new Condition(description, predicate) };
        return new IpcAppRule(Name, conditions, _permissions);
    }

    private static void RequireText(string value, string name)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new ArgumentException("The value is empty.", name);
        }
    }

    private static string NormalizeHex(string value, int length, string name)
    {
        string hex = (value ?? string.Empty).Replace(" ", string.Empty).Replace(":", string.Empty);
        if (hex.Length != length || !hex.All(Uri.IsHexDigit))
        {
            throw new ArgumentException($"Expected {length} hex characters.", name);
        }

        return hex.ToUpperInvariant();
    }

    private sealed class Condition
    {
        public Condition(string description, Func<IpcPeerCheck, bool> predicate)
        {
            Description = description;
            Predicate = predicate;
        }

        public string Description { get; }

        public Func<IpcPeerCheck, bool> Predicate { get; }
    }
}

/// <summary>
/// Case-insensitive wildcard matching. <c>*</c> matches any run of characters except path separators, so
/// <c>C:\Apps\*.exe</c> doesn't match files in subfolders.
/// </summary>
internal static class Glob
{
    public static bool IsMatch(string pattern, string text)
    {
        // Normalize separators so "C:/x" and "C:\x" compare equal.
        pattern = pattern.Replace('/', Path.DirectorySeparatorChar == '\\' ? '\\' : '/');
        text = text.Replace('/', Path.DirectorySeparatorChar == '\\' ? '\\' : '/');

        int p = 0, t = 0, star = -1, mark = 0;
        while (t < text.Length)
        {
            if (p < pattern.Length && pattern[p] != '*' && char.ToUpperInvariant(pattern[p]) == char.ToUpperInvariant(text[t]))
            {
                p++;
                t++;
            }
            else if (p < pattern.Length && pattern[p] == '*')
            {
                star = p++;
                mark = t;
            }
            else if (star >= 0 && text[mark] != '\\' && text[mark] != '/')
            {
                p = star + 1;
                t = ++mark;
            }
            else
            {
                return false;
            }
        }

        while (p < pattern.Length && pattern[p] == '*')
        {
            p++;
        }

        return p == pattern.Length;
    }
}
