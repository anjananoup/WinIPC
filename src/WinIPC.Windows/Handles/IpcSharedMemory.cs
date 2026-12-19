using System;
using System.IO;
using System.Runtime.InteropServices;
using WinIPC.Windows.Handles;
using static WinIPC.Windows.Interop.HandleNativeMethods;

namespace WinIPC.Windows;

/// <summary>
/// A block of shared memory (an unnamed, page-file-backed section) that can be passed to a peer with
/// <see cref="IpcHandles.ShareMemoryAsync(IIpcSession, IpcSharedMemory, bool, System.Threading.CancellationToken)"/>.
/// </summary>
/// <remarks>
/// <para><b>Behaviour:</b> the section has no name, so no other process can open it; only a process you pass its handle
/// to can map it. Sharing it read-only gives the peer a handle that can't be mapped for writing (enforced by Windows).</para>
/// <para><b>Risks:</b> both sides see each other's writes as they happen. A writable peer can change data while you read
/// it, so validating in place and then using it is a race (time of check to time of use).</para>
/// <para><b>Recommendation:</b> share read-only unless the peer must write, copy data out before validating it, and
/// signal "ready" with a message or an event rather than a flag inside the memory.</para>
/// </remarks>
#if NET8_0_OR_GREATER
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
#endif
public sealed class IpcSharedMemory : IDisposable
{
    private readonly SafeKernelHandle _section;

    private IpcSharedMemory(SafeKernelHandle section, long size, bool writable)
    {
        _section = section;
        Size = size;
        IsWritable = writable;
    }

    /// <summary>The size in bytes.</summary>
    public long Size { get; }

    /// <summary>Whether this handle may be mapped for writing.</summary>
    public bool IsWritable { get; }

    internal SafeKernelHandle Handle => _section;

    /// <summary>Creates shared memory of <paramref name="size"/> bytes, filled with zeros, readable and writable.</summary>
    public static IpcSharedMemory Create(long size)
    {
        if (size <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(size), "The size must be positive.");
        }

        IntPtr section = CreateFileMapping(new IntPtr(-1), IntPtr.Zero, PAGE_READWRITE, (uint)((ulong)size >> 32), unchecked((uint)size), IntPtr.Zero);
        if (section == IntPtr.Zero)
        {
            throw new IOException($"Creating shared memory of {size} bytes failed (error {Marshal.GetLastWin32Error()}).");
        }

        return new IpcSharedMemory(new SafeKernelHandle(section), size, writable: true);
    }

    /// <summary>Wraps a received section. The size was checked against the section when it arrived.</summary>
    internal static IpcSharedMemory FromReceived(SafeKernelHandle section, long size)
    {
        uint access = HandleObjects.GrantedAccess(section.DangerousGetHandle()) ?? 0;
        return new IpcSharedMemory(section, size, (access & SECTION_MAP_WRITE) != 0);
    }

    /// <summary>Maps the whole block into this process. Dispose the view to unmap it.</summary>
    /// <param name="writable">Map for writing. Throws <see cref="UnauthorizedAccessException"/> when <see cref="IsWritable"/> is false.</param>
    public IpcSharedMemoryView Map(bool writable = false)
    {
        if (writable && !IsWritable)
        {
            throw new UnauthorizedAccessException("This shared memory was shared read-only.");
        }

        if ((ulong)Size > (ulong)(IntPtr.Size == 8 ? long.MaxValue : uint.MaxValue))
        {
            throw new IOException("The shared memory is too large to map in this process.");
        }

        bool added = false;
        try
        {
            _section.DangerousAddRef(ref added);
            IntPtr address = MapViewOfFile(_section.DangerousGetHandle(), writable ? FILE_MAP_WRITE : FILE_MAP_READ, 0, 0, checked((UIntPtr)(ulong)Size));
            if (address == IntPtr.Zero)
            {
                throw new IOException($"Mapping the shared memory failed (error {Marshal.GetLastWin32Error()}).");
            }

            return new IpcSharedMemoryView(address, Size, writable);
        }
        finally
        {
            if (added)
            {
                _section.DangerousRelease();
            }
        }
    }

    /// <summary>Closes this handle to the memory. Views stay valid until they are disposed; the memory lives while any handle or view does.</summary>
    public void Dispose() => _section.Dispose();
}

/// <summary>A mapped view of <see cref="IpcSharedMemory"/>.</summary>
/// <remarks>Memory obtained from <see cref="Address"/> or <see cref="GetSpan"/> must not be used after the view is disposed.</remarks>
#if NET8_0_OR_GREATER
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
#endif
public sealed unsafe class IpcSharedMemoryView : IDisposable
{
    private IntPtr _address;

    internal IpcSharedMemoryView(IntPtr address, long length, bool writable)
    {
        _address = address;
        Length = length;
        IsWritable = writable;
    }

    /// <summary>The number of bytes mapped.</summary>
    public long Length { get; }

    /// <summary>Whether the view is mapped for writing.</summary>
    public bool IsWritable { get; }

    /// <summary>The start of the view.</summary>
    public IntPtr Address => _address != IntPtr.Zero ? _address : throw new ObjectDisposedException(nameof(IpcSharedMemoryView));

    /// <summary>The view as a span. Writing to a read-only view crashes the process with an access violation, so use <see cref="GetReadOnlySpan"/> there.</summary>
    public Span<byte> GetSpan()
    {
        if (!IsWritable)
        {
            throw new InvalidOperationException("The view is read-only; use GetReadOnlySpan.");
        }

        return new Span<byte>((void*)Address, checked((int)Length));
    }

    /// <summary>The view as a read-only span (views up to 2 GB).</summary>
    public ReadOnlySpan<byte> GetReadOnlySpan() => new((void*)Address, checked((int)Length));

    /// <summary>A stream over the view. Dispose the stream before the view.</summary>
    public UnmanagedMemoryStream CreateStream()
        => new((byte*)Address, Length, Length, IsWritable ? FileAccess.ReadWrite : FileAccess.Read);

    /// <summary>Unmaps the view.</summary>
    public void Dispose()
    {
        IntPtr address = System.Threading.Interlocked.Exchange(ref _address, IntPtr.Zero);
        if (address != IntPtr.Zero)
        {
            _ = UnmapViewOfFile(address);
        }
    }
}
