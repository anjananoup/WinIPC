using System;
using Microsoft.Extensions.Logging;

namespace WinIPC;

/// <summary>An <see cref="IIpcLogger"/> that writes to a Microsoft.Extensions.Logging <see cref="ILogger"/>. WinIPC event IDs become <see cref="EventId"/>s.</summary>
public sealed class IpcMicrosoftLogger : IIpcLogger
{
    /// <summary>The category used by the builder extensions.</summary>
    public const string Category = "WinIPC";

    private static readonly Func<string, Exception?, string> Format = static (message, _) => message;

    private readonly ILogger _logger;

    /// <summary>Wraps a logger.</summary>
    public IpcMicrosoftLogger(ILogger logger)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>Creates a logger with the <see cref="Category"/> category.</summary>
    public IpcMicrosoftLogger(ILoggerFactory factory)
        : this((factory ?? throw new ArgumentNullException(nameof(factory))).CreateLogger(Category))
    {
    }

    /// <inheritdoc />
    public bool IsEnabled(IpcLogLevel level)
    {
        if (level == IpcLogLevel.None)
        {
            return false;
        }

        try
        {
            return _logger.IsEnabled(Map(level));
        }
#pragma warning disable CA1031 // IIpcLogger implementations must not throw.
        catch
        {
            return false;
        }
#pragma warning restore CA1031
    }

    /// <inheritdoc />
    public void Log(IpcLogLevel level, int eventId, string message, Exception? exception = null)
    {
        if (level == IpcLogLevel.None)
        {
            return;
        }

        try
        {
            _logger.Log(Map(level), new EventId(eventId), message, exception, Format);
        }
#pragma warning disable CA1031 // IIpcLogger implementations must not throw.
        catch
        {
        }
#pragma warning restore CA1031
    }

    private static LogLevel Map(IpcLogLevel level) => level switch
    {
        IpcLogLevel.Trace => LogLevel.Trace,
        IpcLogLevel.Debug => LogLevel.Debug,
        IpcLogLevel.Information => LogLevel.Information,
        IpcLogLevel.Warning => LogLevel.Warning,
        IpcLogLevel.Error => LogLevel.Error,
        IpcLogLevel.Critical => LogLevel.Critical,
        _ => LogLevel.None,
    };
}

/// <summary>Builder extensions for Microsoft.Extensions.Logging.</summary>
public static class IpcLoggingBuilderExtensions
{
    /// <summary>Sends the host's logs to <paramref name="factory"/> under the "WinIPC" category.</summary>
    public static IpcHostBuilder UseMicrosoftLogging(this IpcHostBuilder builder, ILoggerFactory factory)
        => (builder ?? throw new ArgumentNullException(nameof(builder))).UseLogger(new IpcMicrosoftLogger(factory));

    /// <summary>Sends the client's logs to <paramref name="factory"/> under the "WinIPC" category.</summary>
    public static IpcClientBuilder UseMicrosoftLogging(this IpcClientBuilder builder, ILoggerFactory factory)
        => (builder ?? throw new ArgumentNullException(nameof(builder))).UseLogger(new IpcMicrosoftLogger(factory));
}
