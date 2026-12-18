using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace WinIPC.Windows.Interop;

/// <summary>
/// Win32 declarations. All signatures use blittable types, strings and SafeHandles only,
/// which Native AOT precompiles without runtime marshalling code generation.
/// </summary>
internal static class NativeMethods
{
    private const string Kernel32 = "kernel32.dll";

    // CreateNamedPipe dwOpenMode
    public const uint PIPE_ACCESS_DUPLEX = 0x00000003;
    public const uint FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000;
    public const uint FILE_FLAG_OVERLAPPED = 0x40000000;

    // CreateNamedPipe dwPipeMode
    public const uint PIPE_TYPE_BYTE = 0x00000000;
    public const uint PIPE_READMODE_BYTE = 0x00000000;
    public const uint PIPE_WAIT = 0x00000000;
    public const uint PIPE_REJECT_REMOTE_CLIENTS = 0x00000008;
    public const uint PIPE_UNLIMITED_INSTANCES = 255;

    // CreateFile
    public const uint OPEN_EXISTING = 3;
    public const uint SECURITY_SQOS_PRESENT = 0x00100000;
    public const uint SECURITY_IDENTIFICATION = 0x00010000;

    /// <summary>
    /// FILE_GENERIC_READ | FILE_GENERIC_WRITE without FILE_APPEND_DATA (which, for pipes, is FILE_CREATE_PIPE_INSTANCE).
    /// The client asks only for what it needs to read and write data.
    /// </summary>
    public const uint ClientAccess = 0x0012019B;

    // Error codes
    public const int ERROR_FILE_NOT_FOUND = 2;
    public const int ERROR_ACCESS_DENIED = 5;
    public const int ERROR_PIPE_BUSY = 231;

    [DllImport(Kernel32, EntryPoint = "CreateNamedPipeW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    public static extern SafePipeHandle CreateNamedPipe(
        string name,
        uint openMode,
        uint pipeMode,
        uint maxInstances,
        uint outBufferSize,
        uint inBufferSize,
        uint defaultTimeout,
        IntPtr securityAttributes);

    [DllImport(Kernel32, EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    public static extern SafePipeHandle CreateFile(
        string fileName,
        uint desiredAccess,
        uint shareMode,
        IntPtr securityAttributes,
        uint creationDisposition,
        uint flagsAndAttributes,
        IntPtr templateFile);

    [DllImport(Kernel32, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint clientProcessId);

    [DllImport(Kernel32, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint serverProcessId);
}
