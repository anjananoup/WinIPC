namespace WinIPC;

/// <summary>Severity of a WinIPC log entry.</summary>
public enum IpcLogLevel
{
    /// <summary>Very detailed diagnostics, such as individual frames.</summary>
    Trace = 0,
    /// <summary>Diagnostics useful while developing.</summary>
    Debug = 1,
    /// <summary>Normal operation: connections, disconnections.</summary>
    Information = 2,
    /// <summary>Something unexpected that the library recovered from.</summary>
    Warning = 3,
    /// <summary>An operation failed.</summary>
    Error = 4,
    /// <summary>The host or client can no longer work.</summary>
    Critical = 5,
    /// <summary>Logging is turned off.</summary>
    None = 6,
}
