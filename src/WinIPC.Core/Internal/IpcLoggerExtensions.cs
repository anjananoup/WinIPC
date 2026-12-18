using System;

namespace WinIPC;

internal static class IpcLoggerExtensions
{
    public static void Write(this IIpcLogger logger, IpcLogLevel level, int eventId, string message, Exception? exception = null)
    {
        if (!logger.IsEnabled(level))
        {
            return;
        }

        try
        {
            logger.Log(level, eventId, message, exception);
        }
#pragma warning disable CA1031 // A faulty user logger must never break IPC.
        catch
        {
        }
#pragma warning restore CA1031
    }
}
