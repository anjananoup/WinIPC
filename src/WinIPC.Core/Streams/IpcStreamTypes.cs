using System;
using System.IO;

namespace WinIPC;

/// <summary>What to do when the target file already exists.</summary>
public enum IpcOverwritePolicy
{
    /// <summary>Refuse the transfer (before any data arrives, and again when renaming into place).</summary>
    Fail = 0,
    /// <summary>Replace the existing file. <b>Risk:</b> a peer can overwrite earlier files in the folder by sending the same name.</summary>
    Overwrite = 1,
    /// <summary>Pick a free name: "report (1).pdf", "report (2).pdf", ...</summary>
    AutoRename = 2,
}

/// <summary>Limits and defaults for files received on one action.</summary>
/// <remarks>
/// The sender's suggested file name is always sanitized (no folders, no device names). A path your code passes to
/// <c>Accept(path)</c> is used as given, so never build it from the sender's data without checking it.
/// <b>Recommendation:</b> a dedicated folder that only this process's user can write, a <see cref="MaxFileSize"/> that
/// fits your use, and <see cref="IpcOverwritePolicy.AutoRename"/> or <see cref="IpcOverwritePolicy.Fail"/>.
/// </remarks>
public sealed class IpcFileReceiveOptions
{
    /// <summary>
    /// Where <see cref="IpcFileOffer{T}.Accept()"/> puts files. Default: %TEMP%\WinIPC\Received. Every process of the
    /// user can read and change files there, so move a file somewhere safer before you trust its contents.
    /// </summary>
    public string DefaultFolder { get; set; } = Path.Combine(Path.GetTempPath(), "WinIPC", "Received");

    /// <summary>The largest file accepted, in bytes. Default 1 GB.</summary>
    public long MaxFileSize { get; set; } = 1L << 30;

    /// <summary>What to do when the target file exists. Default <see cref="IpcOverwritePolicy.AutoRename"/>.</summary>
    public IpcOverwritePolicy Overwrite { get; set; } = IpcOverwritePolicy.AutoRename;

    /// <summary>Whether to accept streams whose size the sender doesn't know in advance. Default true; <see cref="MaxFileSize"/> still applies.</summary>
    public bool AllowUnknownSize { get; set; } = true;

    /// <summary>
    /// How long a partial file from an interrupted transfer is kept, so the sender can resume it. Default 10 minutes.
    /// <see cref="TimeSpan.Zero"/> turns resume off: partial files are deleted at once.
    /// </summary>
    public TimeSpan ResumeWindow { get; set; } = TimeSpan.FromMinutes(10);

    internal IpcFileReceiveOptions Copy() => (IpcFileReceiveOptions)MemberwiseClone();

    internal void Validate()
    {
        if (string.IsNullOrEmpty(DefaultFolder))
        {
            throw new ArgumentException("DefaultFolder must be set.");
        }

        if (MaxFileSize < 0 || ResumeWindow < TimeSpan.Zero || !Enum.IsDefined(typeof(IpcOverwritePolicy), Overwrite))
        {
            throw new ArgumentException("MaxFileSize and ResumeWindow must not be negative, and Overwrite must be a known value.");
        }
    }
}

/// <summary>An incoming file, shown to the receiver's decide callback before any data arrives.</summary>
/// <typeparam name="T">The type of the message sent with the file.</typeparam>
public sealed class IpcFileOffer<T>
{
    internal IpcFileOffer(string action, string fileName, string originalFileName, long? totalSize, T message, IIpcSession session, long transferId)
    {
        Action = action;
        FileName = fileName;
        OriginalFileName = originalFileName;
        TotalSize = totalSize;
        Message = message;
        Session = session;
        TransferId = transferId;
    }

    /// <summary>The stream action.</summary>
    public string Action { get; }

    /// <summary>The sender's file name, cleaned up: a single safe name without folders, drive letters or reserved names.</summary>
    public string FileName { get; }

    /// <summary>The file name exactly as the sender wrote it. Never use it as a path.</summary>
    public string OriginalFileName { get; }

    /// <summary>The size in bytes, or null when the sender doesn't know it.</summary>
    public long? TotalSize { get; }

    /// <summary>The message sent with the file.</summary>
    public T Message { get; }

    /// <summary>The session the file comes from; <c>Session.Peer</c> is the OS-verified sender.</summary>
    public IIpcSession Session { get; }

    /// <summary>The transfer's ID, the same on both sides.</summary>
    public long TransferId { get; }

    /// <summary>Accepts into the action's default folder under <see cref="FileName"/>.</summary>
    public IpcFileDecision Accept() => new(IpcFileDecision.Kind.File, null, null, false, null);

    /// <summary>Accepts into a path of your choice. The path is used as given (it is not cleaned up); folders are created.</summary>
    public IpcFileDecision Accept(string path)
    {
        if (string.IsNullOrEmpty(path))
        {
            throw new ArgumentException("The path must not be empty.", nameof(path));
        }

        return new(IpcFileDecision.Kind.File, path, null, false, null);
    }

    /// <summary>Writes the data to a stream of your choice. Such transfers can't be resumed.</summary>
    public IpcFileDecision AcceptToStream(Stream destination, bool leaveOpen = false)
    {
        if (destination is null)
        {
            throw new ArgumentNullException(nameof(destination));
        }

        if (!destination.CanWrite)
        {
            throw new ArgumentException("The stream must be writable.", nameof(destination));
        }

        return new(IpcFileDecision.Kind.Stream, null, destination, leaveOpen, null);
    }

    /// <summary>Refuses the file. The sender gets <see cref="IpcStatus.Denied"/> with this reason.</summary>
    public IpcFileDecision Reject(string reason) => new(IpcFileDecision.Kind.Reject, null, null, false, reason ?? "rejected");
}

/// <summary>The receiver's answer to an <see cref="IpcFileOffer{T}"/>. Create it with the offer's methods.</summary>
public sealed class IpcFileDecision
{
    internal IpcFileDecision(Kind kind, string? path, Stream? stream, bool leaveOpen, string? reason)
    {
        Decision = kind;
        Path = path;
        Stream = stream;
        LeaveOpen = leaveOpen;
        Reason = reason;
    }

    internal enum Kind
    {
        File,
        Stream,
        Reject,
    }

    internal Kind Decision { get; }

    internal string? Path { get; }

    internal Stream? Stream { get; }

    internal bool LeaveOpen { get; }

    internal string? Reason { get; }
}

/// <summary>A file received completely and verified.</summary>
public sealed class IpcReceivedFile
{
    internal IpcReceivedFile(string action, string fileName, string? path, long size, string sha256, IIpcSession session, TimeSpan duration, long transferId, bool resumed)
    {
        Action = action;
        FileName = fileName;
        Path = path;
        Size = size;
        Sha256 = sha256;
        Session = session;
        Duration = duration;
        TransferId = transferId;
        Resumed = resumed;
    }

    /// <summary>The stream action.</summary>
    public string Action { get; }

    /// <summary>The cleaned-up file name the sender gave.</summary>
    public string FileName { get; }

    /// <summary>The final path, or null when the data went to a stream.</summary>
    public string? Path { get; }

    /// <summary>The size in bytes.</summary>
    public long Size { get; }

    /// <summary>The SHA-256 of the data, as lower-case hex.</summary>
    public string Sha256 { get; }

    /// <summary>The session the file came from.</summary>
    public IIpcSession Session { get; }

    /// <summary>How long the transfer took on this side (the last attempt, when resumed).</summary>
    public TimeSpan Duration { get; }

    /// <summary>The transfer's ID.</summary>
    public long TransferId { get; }

    /// <summary>Whether the transfer continued an interrupted one.</summary>
    public bool Resumed { get; }
}

/// <summary>Progress of an outgoing stream.</summary>
public readonly struct IpcStreamProgress
{
    /// <summary>Creates a progress value.</summary>
    public IpcStreamProgress(long transferId, long bytesTransferred, long? totalBytes)
    {
        TransferId = transferId;
        BytesTransferred = bytesTransferred;
        TotalBytes = totalBytes;
    }

    /// <summary>The transfer's ID.</summary>
    public long TransferId { get; }

    /// <summary>Bytes sent so far, including any resumed part.</summary>
    public long BytesTransferred { get; }

    /// <summary>The total, or null when unknown.</summary>
    public long? TotalBytes { get; }

    /// <summary>0 to 100, or null when the total is unknown.</summary>
    public double? Percent => TotalBytes is long total ? (total == 0 ? 100 : 100.0 * BytesTransferred / total) : null;
}

/// <summary>Settings for one outgoing stream.</summary>
public sealed class IpcStreamSendOptions
{
    /// <summary>Receives progress after each chunk.</summary>
    public IProgress<IpcStreamProgress>? Progress { get; set; }

    /// <summary>
    /// The <see cref="IpcStreamResult.TransferId"/> of an interrupted transfer to continue. The source must be the same
    /// data and seekable; the receiver resumes if it still has the partial file, and starts over otherwise.
    /// </summary>
    public long? ResumeTransferId { get; set; }

    /// <summary>How long to wait for the receiver to accept or reject. Default: the request timeout.</summary>
    public TimeSpan? AcceptTimeout { get; set; }
}

/// <summary>The outcome of an outgoing stream.</summary>
public sealed class IpcStreamResult
{
    internal IpcStreamResult(long transferId, IpcStatus status, int errorCode, string? errorMessage, long bytesTransferred)
    {
        TransferId = transferId;
        Status = status;
        ErrorCode = errorCode;
        ErrorMessage = errorMessage ?? string.Empty;
        BytesTransferred = bytesTransferred;
    }

    /// <summary>The transfer's ID; pass it as <see cref="IpcStreamSendOptions.ResumeTransferId"/> to continue after a disconnect.</summary>
    public long TransferId { get; }

    /// <summary>The outcome. <see cref="IpcStatus.Disconnected"/> means the transfer may be resumed.</summary>
    public IpcStatus Status { get; }

    /// <summary>Whether the receiver stored and verified everything.</summary>
    public bool IsSuccess => Status == IpcStatus.Success;

    /// <summary>The error code, such as <see cref="IpcErrorCodes.StreamTooLarge"/>.</summary>
    public int ErrorCode { get; }

    /// <summary>A description of the failure, or an empty string.</summary>
    public string ErrorMessage { get; }

    /// <summary>Bytes the receiver has, including any resumed part.</summary>
    public long BytesTransferred { get; }

    /// <inheritdoc />
    public override string ToString() => IsSuccess ? $"Success ({BytesTransferred} bytes)" : $"{Status} ({ErrorCode}): {ErrorMessage}";
}
