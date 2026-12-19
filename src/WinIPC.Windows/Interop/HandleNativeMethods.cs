using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace WinIPC.Windows.Interop;

/// <summary>Win32 and native declarations for handle passing and shared memory. Blittable signatures only.</summary>
internal static unsafe class HandleNativeMethods
{
    private const string Kernel32 = "kernel32.dll";
    private const string Ntdll = "ntdll.dll";

    public const uint PROCESS_DUP_HANDLE = 0x0040;
    public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    public const uint DUPLICATE_CLOSE_SOURCE = 0x1;
    public const uint DUPLICATE_SAME_ACCESS = 0x2;

    public const uint SYNCHRONIZE = 0x00100000;
    public const uint EVENT_MODIFY_STATE = 0x0002;
    public const uint SEMAPHORE_MODIFY_STATE = 0x0002;
    public const uint FILE_GENERIC_READ = 0x00120089;
    public const uint FILE_GENERIC_WRITE = 0x00120116;
    public const uint SECTION_QUERY = 0x0001;
    public const uint SECTION_MAP_WRITE = 0x0002;
    public const uint SECTION_MAP_READ = 0x0004;

    public const uint FILE_MAP_WRITE = 0x0002;
    public const uint FILE_MAP_READ = 0x0004;
    public const uint PAGE_READWRITE = 0x04;
    public const uint FILE_TYPE_DISK = 0x0001;
    public const uint WAIT_OBJECT_0 = 0;

    public const int ObjectBasicInformation = 0;
    public const int ObjectTypeInformation = 2;
    public const int SectionBasicInformation = 0;

    /// <summary>PUBLIC_OBJECT_BASIC_INFORMATION.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct OBJECT_BASIC_INFORMATION
    {
        public uint Attributes;
        public uint GrantedAccess;
        public uint HandleCount;
        public uint PointerCount;
        public fixed uint Reserved[10];
    }

    /// <summary>The start of PUBLIC_OBJECT_TYPE_INFORMATION: a UNICODE_STRING whose buffer points into the same output.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct UNICODE_STRING
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    /// <summary>SECTION_BASIC_INFORMATION.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct SECTION_BASIC_INFORMATION
    {
        public IntPtr BaseAddress;
        public uint AllocationAttributes;
        public long MaximumSize;
    }

    [DllImport(Kernel32, ExactSpelling = true)]
    public static extern IntPtr GetCurrentProcess();

    [DllImport(Kernel32, ExactSpelling = true, SetLastError = true)]
    public static extern SafeProcessHandle OpenProcess(uint desiredAccess, int inheritHandle, uint processId);

    [DllImport(Kernel32, ExactSpelling = true, SetLastError = true)]
    public static extern int DuplicateHandle(IntPtr sourceProcess, IntPtr sourceHandle, IntPtr targetProcess, out IntPtr targetHandle, uint desiredAccess, int inheritHandle, uint options);

    [DllImport(Kernel32, ExactSpelling = true, SetLastError = true)]
    public static extern int CloseHandle(IntPtr handle);

    [DllImport(Kernel32, EntryPoint = "CreateEventW", ExactSpelling = true, SetLastError = true)]
    public static extern IntPtr CreateEvent(IntPtr attributes, int manualReset, int initialState, IntPtr name);

    [DllImport(Kernel32, ExactSpelling = true, SetLastError = true)]
    public static extern int SetEvent(IntPtr handle);

    [DllImport(Kernel32, ExactSpelling = true, SetLastError = true)]
    public static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

    [DllImport(Kernel32, ExactSpelling = true, SetLastError = true)]
    public static extern uint GetFileType(IntPtr file);

    [DllImport(Kernel32, EntryPoint = "CreateFileMappingW", ExactSpelling = true, SetLastError = true)]
    public static extern IntPtr CreateFileMapping(IntPtr file, IntPtr attributes, uint protect, uint maximumSizeHigh, uint maximumSizeLow, IntPtr name);

    [DllImport(Kernel32, ExactSpelling = true, SetLastError = true)]
    public static extern IntPtr MapViewOfFile(IntPtr section, uint desiredAccess, uint offsetHigh, uint offsetLow, UIntPtr bytesToMap);

    [DllImport(Kernel32, ExactSpelling = true, SetLastError = true)]
    public static extern int UnmapViewOfFile(IntPtr address);

    [DllImport(Ntdll, ExactSpelling = true)]
    public static extern int NtQueryObject(IntPtr handle, int informationClass, void* information, uint length, out uint returnLength);

    [DllImport(Ntdll, ExactSpelling = true)]
    public static extern int NtQuerySection(IntPtr section, int informationClass, void* information, UIntPtr length, out UIntPtr returnLength);
}
