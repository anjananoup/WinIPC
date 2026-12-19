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
    /// <summary>A stream is larger than the receiver allows.</summary>
    public const int StreamTooLarge = 10;
    /// <summary>The received data doesn't match the sender's SHA-256.</summary>
    public const int StreamHashMismatch = 11;
    /// <summary>The target file exists and the overwrite policy is Fail.</summary>
    public const int FileExists = 12;
    /// <summary>The receiver doesn't have enough free disk space.</summary>
    public const int DiskFull = 13;
    /// <summary>Reading or writing the file failed.</summary>
    public const int StreamIoFailed = 14;
    /// <summary>The source changed size while it was sent, or can't seek for a resume.</summary>
    public const int StreamSourceChanged = 15;
    /// <summary>The receiver doesn't accept handles of this kind from this peer (<c>IpcSecurityOptions.AcceptedHandles</c>, <c>HandlePermission</c>).</summary>
    public const int HandleNotAccepted = 20;
    /// <summary>Duplicating the handle failed: neither process may duplicate handles into or out of the other, or the peer exited.</summary>
    public const int HandleTransferFailed = 21;
    /// <summary>The handle isn't the kind of object it was offered as, or a push couldn't be verified.</summary>
    public const int HandleRejected = 22;
    /// <summary>The receiver already holds the most handles that were sent but not yet taken (<c>MaxPendingHandles</c>).</summary>
    public const int TooManyPendingHandles = 23;
    /// <summary>The first code applications may use.</summary>
    public const int FirstUserCode = 1000;
}
