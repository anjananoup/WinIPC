using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace WinIPC;

/// <summary>How an app that handles an action is started when it isn't running.</summary>
public enum IpcActivationKind
{
    /// <summary>Not startable: the router only uses the app while it runs.</summary>
    None = 0,

    /// <summary>Run an executable (an absolute local path) with arguments, without the shell.</summary>
    Executable = 1,

    /// <summary>Open a URI through the shell: protocol activation of the app registered for its scheme.</summary>
    Uri = 2,

    /// <summary>Text for your own <see cref="IIpcActivator"/>.</summary>
    Custom = 3,
}

/// <summary>How to start an app that handles an action (<see cref="IpcActionRegistration.Activation"/>). Immutable.</summary>
/// <remarks>
/// <b>Security:</b> an activation entry is as trustworthy as the registry it is stored in. A per-user entry can be
/// written by any process of the user, so a process with more rights than the user (elevated, a service) must not start
/// what it names; <c>WindowsActivator</c> refuses that by default. Whatever starts, the router still checks the host it
/// connects to (<c>TrustHosts</c>, handshake) before sending anything.
/// </remarks>
public sealed class IpcActivation
{
    private const int MaxLength = 1024;
    private static readonly char[] Quote = { '"' };

    private IpcActivation(IpcActivationKind kind, string target, string? arguments)
    {
        Kind = kind;
        Target = target;
        Arguments = arguments;
    }

    /// <summary>The kind of activation.</summary>
    public IpcActivationKind Kind { get; }

    /// <summary>The executable path, the URI, or the custom text.</summary>
    public string Target { get; }

    /// <summary>Command-line arguments for <see cref="IpcActivationKind.Executable"/>; null otherwise.</summary>
    public string? Arguments { get; }

    /// <summary>Starts <paramref name="path"/> with <paramref name="arguments"/>.</summary>
    /// <param name="path">An absolute path on a local drive. Relative paths (searched on PATH) and network paths are refused.</param>
    /// <param name="arguments">The command line after the executable, passed as written; null for none.</param>
    /// <exception cref="ArgumentException">The path isn't absolute and local, or a value is too long.</exception>
    public static IpcActivation Executable(string path, string? arguments = null)
    {
        CheckExecutable(path);
        if (arguments is { Length: > MaxLength })
        {
            throw new ArgumentException($"The arguments are longer than {MaxLength} characters.", nameof(arguments));
        }

        return new(IpcActivationKind.Executable, path, string.IsNullOrEmpty(arguments) ? null : arguments);
    }

    /// <summary>Opens <paramref name="uri"/> through the shell, for apps registered for a URI scheme (for example <c>contoso-print:</c>).</summary>
    /// <exception cref="ArgumentException">Not an absolute URI, a <c>file:</c> URI, or too long.</exception>
    public static IpcActivation Uri(string uri)
    {
        CheckUri(uri);
        return new(IpcActivationKind.Uri, uri, null);
    }

    /// <summary>Text your own <see cref="IIpcActivator"/> understands.</summary>
    public static IpcActivation Custom(string data)
    {
        if (string.IsNullOrEmpty(data) || data.Length > MaxLength)
        {
            throw new ArgumentException($"Custom activation data is 1 to {MaxLength} characters.", nameof(data));
        }

        return new(IpcActivationKind.Custom, data, null);
    }

    /// <summary>
    /// Rebuilds an activation read from storage; null when <paramref name="kind"/> is <see cref="IpcActivationKind.None"/>.
    /// </summary>
    /// <exception cref="ArgumentException">The values don't form a valid activation.</exception>
    public static IpcActivation? From(IpcActivationKind kind, string? target, string? arguments) => kind switch
    {
        IpcActivationKind.None => null,
        IpcActivationKind.Executable => Executable(target!, arguments),
        IpcActivationKind.Uri => Uri(target!),
        IpcActivationKind.Custom => Custom(target!),
        _ => throw new ArgumentException($"Unknown activation kind {(int)kind}.", nameof(kind)),
    };

    /// <inheritdoc />
    public override string ToString() => Kind == IpcActivationKind.Executable && Arguments is not null ? $"{Kind} {Target} {Arguments}" : $"{Kind} {Target}";

    private static void CheckExecutable(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Length > MaxLength)
        {
            throw new ArgumentException($"The executable path is 1 to {MaxLength} characters.", nameof(path));
        }

        if (path.IndexOfAny(Path.GetInvalidPathChars()) >= 0 || path.IndexOfAny(Quote) >= 0)
        {
            throw new ArgumentException("The executable path contains characters a path can't have.", nameof(path));
        }

        bool unc = path.StartsWith(@"\\", StringComparison.Ordinal) || path.StartsWith("//", StringComparison.Ordinal);
        bool driveRooted = path.Length >= 3 && char.IsLetter(path[0]) && path[1] == ':' && (path[2] == '\\' || path[2] == '/');
        bool unixRooted = path[0] == '/' && !unc && !System.Runtime.InteropServices.RuntimeInformation.IsOSPlatform(System.Runtime.InteropServices.OSPlatform.Windows);
        if (unc || !(driveRooted || unixRooted))
        {
            throw new ArgumentException("The executable path must be absolute and on a local drive (no PATH search, no network share).", nameof(path));
        }
    }

    private static void CheckUri(string uri)
    {
        if (string.IsNullOrWhiteSpace(uri) || uri.Length > MaxLength)
        {
            throw new ArgumentException($"The URI is 1 to {MaxLength} characters.", nameof(uri));
        }

        if (!System.Uri.TryCreate(uri, UriKind.Absolute, out System.Uri? parsed) || parsed.IsFile || parsed.IsUnc || string.Equals(parsed.Scheme, "file", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Activation needs an absolute URI with an app's scheme; file: URIs and paths are refused.", nameof(uri));
        }
    }
}

/// <summary>
/// Starts an app that handles an action when the router finds none running (<c>IpcActionRouterOptions.Activator</c>).
/// WinIPC.Windows has <c>WindowsActivator</c> for <see cref="IpcActivationKind.Executable"/> and
/// <see cref="IpcActivationKind.Uri"/>.
/// </summary>
public interface IIpcActivator
{
    /// <summary>
    /// Starts the app for <paramref name="registration"/> (its <see cref="IpcActionRegistration.Activation"/> is set).
    /// Return once it has been launched; the router then waits for its endpoint. Throw to refuse or report a failure.
    /// </summary>
    Task ActivateAsync(IpcActionRegistration registration, CancellationToken cancellationToken);
}
