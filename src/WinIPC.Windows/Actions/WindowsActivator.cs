using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Windows.Security;

namespace WinIPC.Windows;

/// <summary>
/// Starts apps for <see cref="IpcActionRouter"/>: <see cref="IpcActivationKind.Executable"/> entries run the executable
/// directly (no shell, no PATH search), <see cref="IpcActivationKind.Uri"/> entries open the URI through the shell
/// (protocol activation, which also starts packaged apps), and <see cref="IpcActivationKind.Custom"/> entries go to the
/// activator you pass in.
/// </summary>
/// <remarks>
/// <para><b>Per-user entries and elevated processes:</b> any process of the user can write a per-user entry
/// (<see cref="IpcActionScope.CurrentUser"/>). Starting what it names from a process with more rights than the user (an
/// elevated process, a high-integrity process or a service account) would hand those rights to whatever wrote the entry.
/// So by default such processes refuse per-user entries and start only machine-wide ones, which only administrators can
/// write. A normal (medium-integrity, not elevated) process starts both: the program runs with the same rights its
/// writer already had.</para>
/// <para><b>Recommendation:</b> keep the default. Register machine-wide entries only for executables under a folder that
/// only administrators can change (such as Program Files). Started apps are still checked by the router's clients
/// (<c>TrustHosts</c>, handshake) before anything is sent.</para>
/// </remarks>
public sealed class WindowsActivator : IIpcActivator
{
    private readonly IIpcActivator? _custom;
    private readonly Lazy<bool> _allowPerUser;

    /// <summary>Creates an activator.</summary>
    /// <param name="allowPerUserEntries">
    /// Whether per-user entries may be started. Null (the default) decides from this process: allowed unless it is
    /// elevated, above medium integrity, or runs as SYSTEM, LocalService or NetworkService. <b>Risk:</b> true in such a
    /// process lets any program of the user run code with its rights.
    /// </param>
    /// <param name="custom">Handles <see cref="IpcActivationKind.Custom"/> entries; null to refuse them.</param>
    public WindowsActivator(bool? allowPerUserEntries = null, IIpcActivator? custom = null)
    {
        _custom = custom;
        _allowPerUser = new Lazy<bool>(() => allowPerUserEntries ?? !IsPrivileged());
    }

    /// <summary>An activator with the default settings and no custom activator.</summary>
    public static WindowsActivator Default { get; } = new();

    /// <summary>Whether this activator starts per-user entries.</summary>
    public bool AllowsPerUserEntries => _allowPerUser.Value;

    /// <inheritdoc />
    /// <exception cref="UnauthorizedAccessException">A per-user entry, refused in a privileged process.</exception>
    /// <exception cref="FileNotFoundException">The executable doesn't exist.</exception>
    /// <exception cref="NotSupportedException">A custom entry and no custom activator.</exception>
    public Task ActivateAsync(IpcActionRegistration registration, CancellationToken cancellationToken)
    {
        if (registration is null)
        {
            throw new ArgumentNullException(nameof(registration));
        }

        cancellationToken.ThrowIfCancellationRequested();
        IpcActivation activation = registration.Activation ?? throw new InvalidOperationException($"'{registration.Endpoint}' has no activation entry.");
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            throw new PlatformNotSupportedException("WindowsActivator needs Windows.");
        }

        if (registration.Scope == IpcActionScope.CurrentUser && !AllowsPerUserEntries)
        {
            throw new UnauthorizedAccessException("This process runs with more rights than its user (elevated, high integrity or a service), so it doesn't start programs named in per-user registrations. Register the app machine-wide.");
        }

        switch (activation.Kind)
        {
            case IpcActivationKind.Executable:
                StartExecutable(activation);
                return Task.CompletedTask;
            case IpcActivationKind.Uri:
                StartShell(activation.Target);
                return Task.CompletedTask;
            case IpcActivationKind.Custom:
                return _custom?.ActivateAsync(registration, cancellationToken)
                    ?? throw new NotSupportedException("A custom activation entry needs a custom activator (WindowsActivator's custom parameter).");
            default:
                throw new NotSupportedException($"Activation kind {activation.Kind} is not supported.");
        }
    }

    private static void StartExecutable(IpcActivation activation)
    {
        string path = activation.Target;
        if (!File.Exists(path))
        {
            throw new FileNotFoundException("The registered executable doesn't exist.", path);
        }

        var start = new ProcessStartInfo(path, activation.Arguments ?? string.Empty)
        {
            UseShellExecute = false,
            WorkingDirectory = Path.GetDirectoryName(path) ?? string.Empty,
        };
        using Process process = Process.Start(start) ?? throw new InvalidOperationException("The process didn't start.");
    }

    private static void StartShell(string uri)
    {
        // The shell starts whatever is registered for the scheme; it may hand off to a running process and return none.
        using Process? process = Process.Start(new ProcessStartInfo(uri) { UseShellExecute = true });
    }

    /// <summary>True when this process has more rights than an ordinary process of its user.</summary>
    private static bool IsPrivileged()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            return false;
        }

        TokenFacts token = WindowsSecurity.ReadCurrentProcessToken();
        return token.IsElevated != false // unknown counts as elevated
            || token.IntegrityLevel > IpcIntegrityLevel.Medium
            || token.UserSid is "S-1-5-18" or "S-1-5-19" or "S-1-5-20";
    }
}
