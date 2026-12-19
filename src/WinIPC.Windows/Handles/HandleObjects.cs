using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using static WinIPC.Windows.Interop.HandleNativeMethods;

namespace WinIPC.Windows.Handles;

/// <summary>A kernel object handle closed with CloseHandle.</summary>
internal sealed class SafeKernelHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    public SafeKernelHandle()
        : base(true)
    {
    }

    public SafeKernelHandle(IntPtr handle)
        : base(true)
    {
        SetHandle(handle);
    }

    protected override bool ReleaseHandle() => CloseHandle(handle) != 0;
}

/// <summary>What the receiver checks about a handle: its object type, access and, for files and sections, more.</summary>
internal static unsafe class HandleObjects
{
    /// <summary>True for exactly one known kind.</summary>
    public static bool IsSingleKind(IpcHandleKinds kind)
        => kind is IpcHandleKinds.File or IpcHandleKinds.SharedMemory or IpcHandleKinds.Event or IpcHandleKinds.Mutex or IpcHandleKinds.Semaphore;

    /// <summary>The object type name Windows reports for a kind.</summary>
    public static string TypeName(IpcHandleKinds kind) => kind switch
    {
        IpcHandleKinds.File => "File",
        IpcHandleKinds.SharedMemory => "Section",
        IpcHandleKinds.Event => "Event",
        IpcHandleKinds.Mutex => "Mutant",
        IpcHandleKinds.Semaphore => "Semaphore",
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };

    /// <summary>The access a handle grants, or null if it isn't a valid handle in this process.</summary>
    public static uint? GrantedAccess(IntPtr handle)
    {
        OBJECT_BASIC_INFORMATION info;
        return NtQueryObject(handle, ObjectBasicInformation, &info, (uint)sizeof(OBJECT_BASIC_INFORMATION), out _) >= 0 ? info.GrantedAccess : null;
    }

    /// <summary>The object type name of a handle ("File", "Section", "Event", ...), or null if it can't be read.</summary>
    public static string? ObjectType(IntPtr handle)
    {
        // A UNICODE_STRING followed by the name and 22 reserved ULONGs; type names are short.
        const int Size = 1024;
        byte* buffer = stackalloc byte[Size];
        if (NtQueryObject(handle, ObjectTypeInformation, buffer, Size, out _) < 0)
        {
            return null;
        }

        var name = (UNICODE_STRING*)buffer;
        long start = (long)name->Buffer - (long)buffer;
        if (name->Buffer == IntPtr.Zero || start < sizeof(UNICODE_STRING) || start + name->Length > Size || name->Length % 2 != 0)
        {
            return null;
        }

        return new string((char*)name->Buffer, 0, name->Length / 2);
    }

    /// <summary>The size of a section, or null if it can't be queried (the handle needs SECTION_QUERY).</summary>
    public static long? SectionSize(IntPtr section)
    {
        SECTION_BASIC_INFORMATION info;
        return NtQuerySection(section, SectionBasicInformation, &info, (UIntPtr)(uint)sizeof(SECTION_BASIC_INFORMATION), out _) >= 0 ? info.MaximumSize : null;
    }

    /// <summary>
    /// Checks a handle the receiver now holds against what the sender offered: object type, exact access and, for files,
    /// that it is a file on disk; for sections, that the section is at least <paramref name="size"/> bytes.
    /// Returns null when it matches, or the reason it doesn't.
    /// </summary>
    public static string? Check(IntPtr handle, IpcHandleKinds kind, uint access, long size)
    {
        string expected = TypeName(kind);
        string? type = ObjectType(handle);
        if (!string.Equals(type, expected, StringComparison.Ordinal))
        {
            return $"the object is a {type ?? "(unknown)"}, not a {expected}";
        }

        uint? granted = GrantedAccess(handle);
        if (granted != access)
        {
            return $"the handle grants access 0x{granted ?? 0:X}, not the offered 0x{access:X}";
        }

        if (kind == IpcHandleKinds.File && GetFileType(handle) != FILE_TYPE_DISK)
        {
            return "the file is not a file on disk";
        }

        if (kind == IpcHandleKinds.SharedMemory && (SectionSize(handle) is not long actual || actual < size))
        {
            return "the section is smaller than the offered size";
        }

        return null;
    }

    /// <summary>Duplicates a handle within this process with exactly <paramref name="access"/>; throws when the source lacks it.</summary>
    public static SafeKernelHandle Restrict(SafeHandle source, uint access)
    {
        bool added = false;
        try
        {
            source.DangerousAddRef(ref added);
            IntPtr self = GetCurrentProcess();
            if (DuplicateHandle(self, source.DangerousGetHandle(), self, out IntPtr copy, access, 0, 0) == 0)
            {
                int error = Marshal.GetLastWin32Error();
                throw new UnauthorizedAccessException($"The handle can't be shared with access 0x{access:X} (error {error}). Open it with at least the access you share.");
            }

            return new SafeKernelHandle(copy);
        }
        finally
        {
            if (added)
            {
                source.DangerousRelease();
            }
        }
    }
}
