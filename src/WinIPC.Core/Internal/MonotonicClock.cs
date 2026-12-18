using System.Diagnostics;

namespace WinIPC.Internal;

internal static class MonotonicClock
{
    private static readonly double TicksToMs = 1000.0 / Stopwatch.Frequency;

    public static long NowMs => (long)(Stopwatch.GetTimestamp() * TicksToMs);
}
