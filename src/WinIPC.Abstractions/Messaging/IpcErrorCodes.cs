namespace WinIPC;

/// <summary>Error codes reserved by WinIPC. Codes from <see cref="FirstUserCode"/> upwards are free for applications.</summary>
public static class IpcErrorCodes
{
    /// <summary>No specific code.</summary>
    public const int None = 0;
    /// <summary>A handler threw an exception that was not an <see cref="IpcHandlerException"/>.</summary>
    public const int HandlerFailed = 1;
    /// <summary>A payload could not be deserialized.</summary>
    public const int InvalidPayload = 2;
    /// <summary>A response could not be serialized.</summary>
    public const int SerializationFailed = 3;
    /// <summary>The first code applications may use.</summary>
    public const int FirstUserCode = 1000;
}
