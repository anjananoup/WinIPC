using System;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Windows.Pipes;
using WinIPC.Windows.Security;

namespace WinIPC.Windows;

/// <summary>
/// Named pipe transport. Pipes and client handles are created through P/Invoke so the baseline protections can be applied:
/// remote clients rejected, the host limited to identifying (not impersonating) clients, clients never asking for the right
/// to create pipe instances, and detection of a pipe name taken by another process.
/// Works on Windows only.
/// </summary>
public sealed class NamedPipeTransport : IIpcTransport
{
    private readonly NamedPipeTransportOptions _options;

    /// <summary>Creates the transport.</summary>
    /// <remarks>
    /// On the netstandard2.0 build (.NET Framework), creating the transport also makes AES-GCM frame tags available
    /// through Windows CNG, so <see cref="IpcMessageIntegrity.Auto"/> can agree on AES-GCM as the .NET 8 build does.
    /// </remarks>
    public NamedPipeTransport(NamedPipeTransportOptions? options = null)
    {
        _options = options ?? new NamedPipeTransportOptions();
        _options.Validate();
        CngAesGcm.Register();
    }

    /// <inheritdoc />
    public IIpcListener Listen(string endpoint)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            throw new PlatformNotSupportedException("The named pipe transport requires Windows.");
        }

        return NamedPipeListener.Start(endpoint, _options);
    }

    /// <inheritdoc />
    public Task<IIpcConnection> ConnectAsync(string endpoint, TimeSpan timeout, CancellationToken cancellationToken)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            throw new PlatformNotSupportedException("The named pipe transport requires Windows.");
        }

        return NamedPipeConnector.ConnectAsync(endpoint, _options, timeout, cancellationToken);
    }

    internal static string PipePath(string endpoint) => @"\\.\pipe\" + endpoint;
}

/// <summary>Extension methods to use <see cref="NamedPipeTransport"/>.</summary>
public static class NamedPipeTransportExtensions
{
    /// <summary>Uses named pipes. The pipe name is the builder's endpoint.</summary>
    public static IpcHostBuilder UseNamedPipes(this IpcHostBuilder builder, Action<NamedPipeTransportOptions>? configure = null)
    {
        if (builder is null)
        {
            throw new ArgumentNullException(nameof(builder));
        }

        return builder.UseTransport(new NamedPipeTransport(Configure(configure)));
    }

    /// <summary>
    /// Uses named pipes with a security preset: its pipe permissions, peer rules and handshake mode. <paramref name="configure"/>
    /// runs after the preset, so it can change any transport setting.
    /// </summary>
    public static IpcHostBuilder UseNamedPipes(this IpcHostBuilder builder, IpcSecurityPreset preset, Action<NamedPipeTransportOptions>? configure = null)
    {
        if (builder is null)
        {
            throw new ArgumentNullException(nameof(builder));
        }

        if (preset is null)
        {
            throw new ArgumentNullException(nameof(preset));
        }

        builder.Configure(o => preset.Apply(o.Security));
        return builder.UseNamedPipes(o =>
        {
            o.Access = preset.Access;
            configure?.Invoke(o);
        });
    }

    /// <summary>Uses named pipes. The pipe name is the builder's endpoint.</summary>
    public static IpcClientBuilder UseNamedPipes(this IpcClientBuilder builder, Action<NamedPipeTransportOptions>? configure = null)
    {
        if (builder is null)
        {
            throw new ArgumentNullException(nameof(builder));
        }

        return builder.UseTransport(new NamedPipeTransport(Configure(configure)));
    }

    private static NamedPipeTransportOptions Configure(Action<NamedPipeTransportOptions>? configure)
    {
        var options = new NamedPipeTransportOptions();
        configure?.Invoke(options);
        return options;
    }
}
