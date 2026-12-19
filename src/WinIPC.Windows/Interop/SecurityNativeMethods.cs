using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace WinIPC.Windows.Interop;

/// <summary>Win32 security declarations (tokens, SIDs, security descriptors). Blittable signatures only.</summary>
internal static unsafe class SecurityNativeMethods
{
    private const string Kernel32 = "kernel32.dll";
    private const string Advapi32 = "advapi32.dll";
    private const string Userenv = "userenv.dll";

    public const uint TOKEN_QUERY = 0x0008;
    public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    public const uint SYNCHRONIZE = 0x00100000;

    public const uint SDDL_REVISION_1 = 1;
    public const int SE_FILE_OBJECT = 1;
    public const int SE_KERNEL_OBJECT = 6;
    public const uint OWNER_SECURITY_INFORMATION = 0x1;
    public const uint DACL_SECURITY_INFORMATION = 0x4;
    public const uint LABEL_SECURITY_INFORMATION = 0x10;

    public const uint SE_GROUP_LOGON_ID = 0xC0000000;

    public const int ERROR_SUCCESS = 0;
    public const int ERROR_INSUFFICIENT_BUFFER = 122;

    // TOKEN_INFORMATION_CLASS
    public const int TokenUser = 1;
    public const int TokenGroups = 2;
    public const int TokenSessionId = 12;
    public const int TokenElevation = 20;
    public const int TokenIntegrityLevel = 25;
    public const int TokenIsAppContainer = 29;
    public const int TokenAppContainerSid = 31;

    [StructLayout(LayoutKind.Sequential)]
    public struct SECURITY_ATTRIBUTES
    {
        public uint nLength;
        public IntPtr lpSecurityDescriptor;
        public int bInheritHandle;
    }

    [DllImport(Kernel32, ExactSpelling = true)]
    public static extern IntPtr GetCurrentThread();

    [DllImport(Kernel32, EntryPoint = "CreateMutexW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    public static extern SafeWaitHandle CreateMutex(IntPtr attributes, int initialOwner, string name);

    [DllImport(Kernel32, ExactSpelling = true)]
    public static extern IntPtr GetCurrentProcess();

    [DllImport(Kernel32, ExactSpelling = true, SetLastError = true)]
    public static extern SafeProcessHandle OpenProcess(uint desiredAccess, int inheritHandle, uint processId);

    [DllImport(Kernel32, ExactSpelling = true, SetLastError = true)]
    public static extern int CloseHandle(IntPtr handle);

    public const uint WAIT_OBJECT_0 = 0;

    [DllImport(Kernel32, ExactSpelling = true, SetLastError = true)]
    public static extern uint WaitForSingleObject(SafeProcessHandle handle, uint milliseconds);

    [DllImport(Kernel32, ExactSpelling = true)]
    public static extern IntPtr LocalFree(IntPtr memory);

    [DllImport(Kernel32, EntryPoint = "QueryFullProcessImageNameW", ExactSpelling = true, SetLastError = true)]
    public static extern int QueryFullProcessImageName(SafeProcessHandle process, uint flags, char* exeName, ref uint size);

    [DllImport(Kernel32, ExactSpelling = true, SetLastError = true)]
    public static extern int GetProcessTimes(SafeProcessHandle process, out long creationTime, out long exitTime, out long kernelTime, out long userTime);

    [DllImport(Kernel32, ExactSpelling = true)]
    public static extern int GetPackageFamilyNameFromToken(IntPtr token, ref uint length, char* packageFamilyName);

    [DllImport(Kernel32, ExactSpelling = true)]
    public static extern int GetPackageFullNameFromToken(IntPtr token, ref uint length, char* packageFullName);

    [DllImport(Advapi32, ExactSpelling = true, SetLastError = true)]
    public static extern int ImpersonateNamedPipeClient(SafePipeHandle pipe);

    [DllImport(Advapi32, ExactSpelling = true, SetLastError = true)]
    public static extern int RevertToSelf();

    [DllImport(Advapi32, ExactSpelling = true, SetLastError = true)]
    public static extern int OpenThreadToken(IntPtr thread, uint desiredAccess, int openAsSelf, out IntPtr token);

    [DllImport(Advapi32, ExactSpelling = true, SetLastError = true)]
    public static extern int OpenProcessToken(IntPtr process, uint desiredAccess, out IntPtr token);

    [DllImport(Advapi32, ExactSpelling = true, SetLastError = true)]
    public static extern int GetTokenInformation(IntPtr token, int informationClass, byte* information, uint length, out uint returnLength);

    [DllImport(Advapi32, EntryPoint = "ConvertSidToStringSidW", ExactSpelling = true, SetLastError = true)]
    public static extern int ConvertSidToStringSid(IntPtr sid, out IntPtr stringSid);

    [DllImport(Advapi32, EntryPoint = "ConvertStringSecurityDescriptorToSecurityDescriptorW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    public static extern int ConvertStringSecurityDescriptorToSecurityDescriptor(string sddl, uint revision, out IntPtr securityDescriptor, IntPtr size);

    [DllImport(Advapi32, EntryPoint = "ConvertSecurityDescriptorToStringSecurityDescriptorW", ExactSpelling = true, SetLastError = true)]
    public static extern int ConvertSecurityDescriptorToStringSecurityDescriptor(IntPtr securityDescriptor, uint revision, uint information, out IntPtr sddl, IntPtr length);

    [DllImport(Advapi32, ExactSpelling = true)]
    public static extern int GetSecurityInfo(SafeHandle handle, int objectType, uint securityInfo, out IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl, out IntPtr securityDescriptor);

    [DllImport(Advapi32, ExactSpelling = true)]
    public static extern IntPtr FreeSid(IntPtr sid);

    [DllImport(Userenv, CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int DeriveAppContainerSidFromAppContainerName(string appContainerName, out IntPtr sid);
}
