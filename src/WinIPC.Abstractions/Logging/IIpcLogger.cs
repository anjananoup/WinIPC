using System;

namespace WinIPC;

/// <summary>
/// Receives log entries from WinIPC. Implement it to route library logs into your own logging system.
/// Implementations must be thread-safe and must not throw.
/// </summary>
public interface IIpcLogger
{
    /// <summary>Returns whether entries of <paramref name="level"/> are wanted. Called before building a message.</summary>
    bool IsEnabled(IpcLogLevel level);

    /// <summary>Writes one log entry.</summary>
    /// <param name="level">Severity.</param>
    /// <param name="eventId">Stable event ID from <see cref="IpcEventIds"/>.</param>
    /// <param name="message">Human-readable message. Never contains message payloads.</param>
    /// <param name="exception">Related exception, if any.</param>
    void Log(IpcLogLevel level, int eventId, string message, Exception? exception = null);
}
