using System;
using System.Runtime.InteropServices;

namespace WinIPC.Windows.Interop;

/// <summary>Declarations for process hardening. Blittable signatures only.</summary>
internal static unsafe class HardeningNativeMethods
{
    private const string Kernel32 = "kernel32.dll";
    private const string Advapi32 = "advapi32.dll";

    public const uint DACL_SECURITY_INFORMATION = 0x4;
    public const uint LOAD_LIBRARY_SEARCH_DEFAULT_DIRS = 0x00001000;

    // PROCESS_MITIGATION_POLICY
    public const int ProcessStrictHandleCheckPolicy = 3;
    public const int ProcessExtensionPointDisablePolicy = 6;
    public const int ProcessSignaturePolicy = 8;
    public const int ProcessImageLoadPolicy = 10;

    // Flags of the policy structures (each a single DWORD).
    public const uint ImageLoadNoRemoteImages = 0x1;
    public const uint ImageLoadNoLowMandatoryLabelImages = 0x2;
    public const uint ImageLoadPreferSystem32Images = 0x4;
    public const uint ExtensionPointDisable = 0x1;
    public const uint StrictHandleRaiseException = 0x1;
    public const uint StrictHandleExceptionsPermanentlyEnabled = 0x2;
    public const uint SignatureMicrosoftSignedOnly = 0x1;

    [DllImport(Kernel32, ExactSpelling = true)]
    public static extern IntPtr GetCurrentProcess();

    [DllImport(Advapi32, ExactSpelling = true, SetLastError = true)]
    public static extern int SetKernelObjectSecurity(IntPtr handle, uint securityInformation, IntPtr securityDescriptor);

    [DllImport(Kernel32, ExactSpelling = true, SetLastError = true)]
    public static extern int SetDefaultDllDirectories(uint directoryFlags);

    [DllImport(Kernel32, EntryPoint = "SetDllDirectoryW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    public static extern int SetDllDirectory(string pathName);

    [DllImport(Kernel32, ExactSpelling = true, SetLastError = true)]
    public static extern int SetProcessMitigationPolicy(int policy, uint* buffer, UIntPtr length);

    [DllImport(Kernel32, ExactSpelling = true, SetLastError = true)]
    public static extern int GetProcessMitigationPolicy(IntPtr process, int policy, uint* buffer, UIntPtr length);
}
