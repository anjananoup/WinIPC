using System;

namespace WinIPC;

/// <summary>
/// Kinds of Windows handles that can be passed to a peer with the handle-passing API in WinIPC.Windows
/// (<c>IpcHandles</c>). A receiver accepts only the kinds listed in <see cref="IpcSecurityOptions.AcceptedHandles"/>.
/// </summary>
[Flags]
public enum IpcHandleKinds
{
    /// <summary>No handles (the default for <see cref="IpcSecurityOptions.AcceptedHandles"/>).</summary>
    None = 0,

    /// <summary>A file on disk (a file object whose type is <c>FILE_TYPE_DISK</c>). Pipes, consoles and devices are refused.</summary>
    File = 1,

    /// <summary>A section object: shared memory (<c>IpcSharedMemory</c>).</summary>
    SharedMemory = 2,

    /// <summary>An event (<c>EventWaitHandle</c>).</summary>
    Event = 4,

    /// <summary>A mutex (<c>Mutex</c>).</summary>
    Mutex = 8,

    /// <summary>A semaphore (<c>Semaphore</c>).</summary>
    Semaphore = 16,

    /// <summary>Every kind above.</summary>
    All = File | SharedMemory | Event | Mutex | Semaphore,
}
