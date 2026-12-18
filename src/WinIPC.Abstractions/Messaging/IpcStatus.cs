namespace WinIPC;

/// <summary>The outcome of a request or an acknowledged command. Values are part of the wire protocol.</summary>
public enum IpcStatus : byte
{
    /// <summary>The operation succeeded.</summary>
    Success = 0,
    /// <summary>The handler reported an error; see the error code and message.</summary>
    Error = 1,
    /// <summary>No handler is registered for the action.</summary>
    NotFound = 2,
    /// <summary>The peer refused the operation.</summary>
    Denied = 3,
    /// <summary>The operation did not finish within its timeout.</summary>
    Timeout = 4,
    /// <summary>The operation was cancelled.</summary>
    Cancelled = 5,
    /// <summary>The peer is handling too many operations; try again later.</summary>
    Busy = 6,
    /// <summary>The connection closed before a result arrived. Never sent on the wire.</summary>
    Disconnected = 7,
}
