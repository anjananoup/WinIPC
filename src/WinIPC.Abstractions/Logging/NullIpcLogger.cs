using System;

namespace WinIPC;

/// <summary>A logger that discards everything. This is the default.</summary>
public sealed class NullIpcLogger : IIpcLogger
{
    /// <summary>The shared instance.</summary>
    public static NullIpcLogger Instance { get; } = new NullIpcLogger();

    private NullIpcLogger()
    {
    }

    /// <inheritdoc />
    public bool IsEnabled(IpcLogLevel level) => false;

    /// <inheritdoc />
    public void Log(IpcLogLevel level, int eventId, string message, Exception? exception = null)
    {
    }
}
