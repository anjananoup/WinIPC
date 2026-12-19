using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;
using WinIPC.Sessions;
using WinIPC.Windows.Handles;
using WinIPC.Windows.Pipes;
using static WinIPC.Windows.Interop.HandleNativeMethods;

namespace WinIPC.Windows;

/// <summary>
/// Passes Windows handles (files, shared memory, events, mutexes, semaphores) to the peer of a named-pipe session.
/// </summary>
/// <remarks>
/// <para><b>How it works:</b> <c>Share…Async</c> moves a copy of the handle, with only the access you choose, into the
/// peer's process and returns a token. Send the token in an ordinary request or command; the receiving handler takes the
/// handle with <c>Take…</c> on the same session. The receiver must accept the kind first
/// (<see cref="IpcSecurityOptions.AcceptedHandles"/>, off by default). Handle values are never sent in messages, so a
/// token only works on the session it arrived on and never names one of the receiver's own handles.</para>
/// <para><b>Who can send to whom:</b> one of the two processes must be allowed by Windows to duplicate handles of the
/// other (<c>PROCESS_DUP_HANDLE</c>): normally same user and integrity level, or a more privileged receiver (for example
/// an elevated host or a service receiving from a user's client), or a more privileged sender that proves its right.
/// Between two processes that can't open each other, sending fails with <see cref="IpcErrorCodes.HandleTransferFailed"/>.
/// docs/SECURITY.md, "Handle passing", has the details and the risks.</para>
/// <para><b>Lifetime:</b> your own handle stays yours; dispose it whenever you like after the share completes. A handle
/// that the receiver doesn't take within <see cref="IpcOptions.PendingHandleTimeout"/> (30 s) is closed, and so is every
/// untaken handle when the session ends.</para>
/// </remarks>
/// <example>
/// <code>
/// // Host: accept files from clients holding the "files" permission.
/// options.Security.AcceptedHandles = IpcHandleKinds.File;
/// options.Security.HandlePermission = "files";
/// host.Requests.Handle("file.size", IpcSerializers.Int64, IpcSerializers.Int64, (token, ctx) =>
/// {
///     using SafeFileHandle file = ctx.Session.TakeFile(token);
///     using var stream = new FileStream(file, FileAccess.Read);
///     return stream.Length;
/// });
///
/// // Client: share a file read-only and send its token.
/// using FileStream log = File.OpenRead(path);
/// long token = (await client.ShareFileAsync(log.SafeFileHandle, FileAccess.Read)).GetValueOrThrow();
/// long size = (await client.Requests.SendAsync("file.size", token, IpcSerializers.Int64, IpcSerializers.Int64)).GetValueOrThrow();
/// </code>
/// </example>
#if NET8_0_OR_GREATER
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
#endif
public static class IpcHandles
{
    // ---------------------------------------------------------------- sending (sessions)

    /// <summary>Shares a file on disk. <paramref name="access"/> is the access the peer gets (read, write or both).</summary>
    public static Task<IpcResult<long>> ShareFileAsync(this IIpcSession session, SafeFileHandle file, FileAccess access, CancellationToken cancellationToken = default)
    {
        if (file is null)
        {
            throw new ArgumentNullException(nameof(file));
        }

        if (GetFileType(file.DangerousGetHandle()) != FILE_TYPE_DISK)
        {
            throw new ArgumentException("Only files on disk can be shared (not pipes, consoles or devices).", nameof(file));
        }

        uint rights = access switch
        {
            FileAccess.Read => FILE_GENERIC_READ,
            FileAccess.Write => FILE_GENERIC_WRITE,
            FileAccess.ReadWrite => FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            _ => throw new ArgumentOutOfRangeException(nameof(access)),
        };
        return ShareAsync(session, file, IpcHandleKinds.File, rights, 0, cancellationToken);
    }

    /// <summary>Shares shared memory, read-only unless <paramref name="writable"/>.</summary>
    public static Task<IpcResult<long>> ShareMemoryAsync(this IIpcSession session, IpcSharedMemory memory, bool writable = false, CancellationToken cancellationToken = default)
    {
        if (memory is null)
        {
            throw new ArgumentNullException(nameof(memory));
        }

        if (writable && !memory.IsWritable)
        {
            throw new UnauthorizedAccessException("This shared memory is read-only here, so it can't be shared writable.");
        }

        uint rights = SECTION_QUERY | SECTION_MAP_READ | (writable ? SECTION_MAP_WRITE : 0);
        return ShareAsync(session, memory.Handle, IpcHandleKinds.SharedMemory, rights, memory.Size, cancellationToken);
    }

    /// <summary>Shares an event. The peer can always wait on it; with <paramref name="allowSignal"/> it can also set and reset it.</summary>
    public static Task<IpcResult<long>> ShareEventAsync(this IIpcSession session, EventWaitHandle waitHandle, bool allowSignal = false, CancellationToken cancellationToken = default)
        => ShareAsync(session, WaitHandleOf(waitHandle), IpcHandleKinds.Event, SYNCHRONIZE | (allowSignal ? EVENT_MODIFY_STATE : 0), 0, cancellationToken);

    /// <summary>Shares a mutex; the peer can wait on (acquire) and release it.</summary>
    public static Task<IpcResult<long>> ShareMutexAsync(this IIpcSession session, Mutex mutex, CancellationToken cancellationToken = default)
        => ShareAsync(session, WaitHandleOf(mutex), IpcHandleKinds.Mutex, SYNCHRONIZE, 0, cancellationToken);

    /// <summary>Shares a semaphore. The peer can always wait on it; with <paramref name="allowRelease"/> it can also release it.</summary>
    public static Task<IpcResult<long>> ShareSemaphoreAsync(this IIpcSession session, Semaphore semaphore, bool allowRelease = false, CancellationToken cancellationToken = default)
        => ShareAsync(session, WaitHandleOf(semaphore), IpcHandleKinds.Semaphore, SYNCHRONIZE | (allowRelease ? SEMAPHORE_MODIFY_STATE : 0), 0, cancellationToken);

    // ---------------------------------------------------------------- sending (clients)

    /// <inheritdoc cref="ShareFileAsync(IIpcSession, SafeFileHandle, FileAccess, CancellationToken)"/>
    public static Task<IpcResult<long>> ShareFileAsync(this IpcClient client, SafeFileHandle file, FileAccess access, CancellationToken cancellationToken = default)
        => SessionOf(client) is IIpcSession s ? s.ShareFileAsync(file, access, cancellationToken) : NotConnected;

    /// <inheritdoc cref="ShareMemoryAsync(IIpcSession, IpcSharedMemory, bool, CancellationToken)"/>
    public static Task<IpcResult<long>> ShareMemoryAsync(this IpcClient client, IpcSharedMemory memory, bool writable = false, CancellationToken cancellationToken = default)
        => SessionOf(client) is IIpcSession s ? s.ShareMemoryAsync(memory, writable, cancellationToken) : NotConnected;

    /// <inheritdoc cref="ShareEventAsync(IIpcSession, EventWaitHandle, bool, CancellationToken)"/>
    public static Task<IpcResult<long>> ShareEventAsync(this IpcClient client, EventWaitHandle waitHandle, bool allowSignal = false, CancellationToken cancellationToken = default)
        => SessionOf(client) is IIpcSession s ? s.ShareEventAsync(waitHandle, allowSignal, cancellationToken) : NotConnected;

    /// <inheritdoc cref="ShareMutexAsync(IIpcSession, Mutex, CancellationToken)"/>
    public static Task<IpcResult<long>> ShareMutexAsync(this IpcClient client, Mutex mutex, CancellationToken cancellationToken = default)
        => SessionOf(client) is IIpcSession s ? s.ShareMutexAsync(mutex, cancellationToken) : NotConnected;

    /// <inheritdoc cref="ShareSemaphoreAsync(IIpcSession, Semaphore, bool, CancellationToken)"/>
    public static Task<IpcResult<long>> ShareSemaphoreAsync(this IpcClient client, Semaphore semaphore, bool allowRelease = false, CancellationToken cancellationToken = default)
        => SessionOf(client) is IIpcSession s ? s.ShareSemaphoreAsync(semaphore, allowRelease, cancellationToken) : NotConnected;

    // ---------------------------------------------------------------- receiving

    /// <summary>Takes a file the peer shared. The caller owns the handle. Throws <see cref="InvalidOperationException"/> for an unknown token or another kind.</summary>
    /// <remarks>The handle may have been opened for asynchronous I/O; on .NET Framework pass the right <c>isAsync</c> to <see cref="FileStream"/>.</remarks>
    public static SafeFileHandle TakeFile(this IIpcSession session, long token)
        => new(Release(Exchange(session).Take(token, IpcHandleKinds.File, out _)), true);

    /// <summary>Takes shared memory the peer shared.</summary>
    public static IpcSharedMemory TakeSharedMemory(this IIpcSession session, long token)
    {
        SafeKernelHandle section = Exchange(session).Take(token, IpcHandleKinds.SharedMemory, out long size);
        return IpcSharedMemory.FromReceived(section, size);
    }

    /// <summary>Takes an event the peer shared.</summary>
    public static EventWaitHandle TakeEvent(this IIpcSession session, long token)
        => Wrap(new EventWaitHandle(false, EventResetMode.ManualReset), Exchange(session).Take(token, IpcHandleKinds.Event, out _));

    /// <summary>Takes a mutex the peer shared.</summary>
    public static Mutex TakeMutex(this IIpcSession session, long token)
        => Wrap(new Mutex(false), Exchange(session).Take(token, IpcHandleKinds.Mutex, out _));

    /// <summary>Takes a semaphore the peer shared.</summary>
    public static Semaphore TakeSemaphore(this IIpcSession session, long token)
        => Wrap(new Semaphore(0, 1), Exchange(session).Take(token, IpcHandleKinds.Semaphore, out _));

    // ---------------------------------------------------------------- helpers

    private static readonly Task<IpcResult<long>> NotConnected =
        Task.FromResult(IpcResult<long>.Failure(IpcStatus.Disconnected, IpcErrorCodes.None, "The client isn't connected."));

    private static Task<IpcResult<long>> ShareAsync(IIpcSession session, SafeHandle handle, IpcHandleKinds kind, uint access, long size, CancellationToken cancellationToken)
    {
        if (handle.IsInvalid || handle.IsClosed)
        {
            throw new ArgumentException("The handle is closed or invalid.", nameof(handle));
        }

        IpcSession ipc = SessionOf(session);
        return Channel(ipc).ShareAsync(ipc, handle, kind, access, size, cancellationToken);
    }

    private static IIpcSession? SessionOf(IpcClient client)
        => client is null ? throw new ArgumentNullException(nameof(client)) : client.Session;

    private static IpcSession SessionOf(IIpcSession session) => session switch
    {
        null => throw new ArgumentNullException(nameof(session)),
        IpcSession ipc => ipc,
        _ => throw new NotSupportedException("Handle passing works only on WinIPC sessions."),
    };

    private static HandleExchange Channel(IpcSession session)
        => session.Connection is NamedPipeConnection pipe
            ? pipe.Handles
            : throw new NotSupportedException("Handle passing needs the named-pipe transport from WinIPC.Windows.");

    private static HandleExchange Exchange(IIpcSession session) => Channel(SessionOf(session));

    private static SafeWaitHandle WaitHandleOf(WaitHandle waitHandle)
        => waitHandle is null ? throw new ArgumentNullException(nameof(waitHandle)) : waitHandle.SafeWaitHandle;

    /// <summary>Hands the raw handle over without closing it.</summary>
    private static IntPtr Release(SafeKernelHandle handle)
    {
        IntPtr raw = handle.DangerousGetHandle();
        handle.SetHandleAsInvalid();
        return raw;
    }

    private static T Wrap<T>(T waitHandle, SafeKernelHandle received)
        where T : WaitHandle
    {
        SafeWaitHandle placeholder = waitHandle.SafeWaitHandle;
        waitHandle.SafeWaitHandle = new SafeWaitHandle(Release(received), true);
        placeholder.Dispose();
        return waitHandle;
    }
}
