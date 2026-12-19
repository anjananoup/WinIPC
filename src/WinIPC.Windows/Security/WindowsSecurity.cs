using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using WinIPC.Windows.Interop;
using static WinIPC.Windows.Interop.SecurityNativeMethods;

namespace WinIPC.Windows.Security;

/// <summary>What one access token says about its owner. Every field is null when it could not be read.</summary>
internal sealed class TokenFacts
{
    public string? UserSid;
    public string? LogonSid;
    public int? SessionId;
    public IpcIntegrityLevel IntegrityLevel;
    public bool? IsElevated;
    public bool? IsAppContainer;
    public string? AppContainerSid;
    public string? PackageFamilyName;
    public string? PackageFullName;
}

/// <summary>Reads tokens, processes and security descriptors. No reflection and no runtime marshalling of structs.</summary>
#if NET8_0_OR_GREATER
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
#endif
internal static unsafe class WindowsSecurity
{
    /// <summary>Reads the token of the client on the other end of a server pipe.</summary>
    /// <remarks>
    /// Windows allows this only after the server has read data from the pipe. The calling thread impersonates the client
    /// for the shortest possible time: no await and no callback happens before <c>RevertToSelf</c>.
    /// </remarks>
    public static TokenFacts? ReadPipeClientToken(SafePipeHandle pipe)
    {
        IntPtr token = IntPtr.Zero;
        if (ImpersonateNamedPipeClient(pipe) == 0)
        {
            return null;
        }

        try
        {
            // openAsSelf = true: the access check uses the host's own token, not the (identification-only) client token.
            if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, out token) == 0)
            {
                token = IntPtr.Zero;
            }
        }
        finally
        {
            if (RevertToSelf() == 0)
            {
                // Running on as the client would be a privilege confusion bug. Stop the process instead.
                Environment.FailFast("WinIPC: RevertToSelf failed after reading a pipe client's token.");
            }
        }

        if (token == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            return ReadToken(token);
        }
        finally
        {
            _ = CloseHandle(token);
        }
    }

    /// <summary>Reads the token of another process. Returns null when the host is not allowed to (for example, an elevated peer).</summary>
    public static TokenFacts? ReadProcessToken(SafeProcessHandle process)
    {
        bool added = false;
        try
        {
            process.DangerousAddRef(ref added);
            if (OpenProcessToken(process.DangerousGetHandle(), TOKEN_QUERY, out IntPtr token) == 0)
            {
                return null;
            }

            try
            {
                return ReadToken(token);
            }
            finally
            {
                _ = CloseHandle(token);
            }
        }
        finally
        {
            if (added)
            {
                process.DangerousRelease();
            }
        }
    }

    /// <summary>Reads this process's own token.</summary>
    public static TokenFacts ReadCurrentProcessToken()
    {
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, out IntPtr token) == 0)
        {
            int error = Marshal.GetLastWin32Error();
            throw new IpcTransportException($"Reading this process's token failed (Win32 error {error}).", new Win32Exception(error));
        }

        try
        {
            return ReadToken(token);
        }
        finally
        {
            _ = CloseHandle(token);
        }
    }

    /// <summary>Opens a process for queries and for waiting on its exit. Returns null on failure.</summary>
    public static SafeProcessHandle? OpenProcessForQuery(int processId)
    {
        SafeProcessHandle handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, (uint)processId);
        if (handle.IsInvalid)
        {
            handle.Dispose();
            return null;
        }

        return handle;
    }

    public static string? GetImagePath(SafeProcessHandle process)
    {
        // Most paths fit in MAX_PATH; long paths get one retry with the largest size Windows allows.
        foreach (int capacity in new[] { 260, 32768 })
        {
            char[] buffer = new char[capacity];
            uint size = (uint)capacity;
            fixed (char* p = buffer)
            {
                if (QueryFullProcessImageName(process, 0, p, ref size) != 0)
                {
                    return new string(p, 0, (int)size);
                }
            }

            if (Marshal.GetLastWin32Error() != ERROR_INSUFFICIENT_BUFFER)
            {
                return null;
            }
        }

        return null;
    }

    /// <summary>When the process exited, or null while it runs.</summary>
    public static DateTimeOffset? GetExitTime(SafeProcessHandle process)
    {
        if (WaitForSingleObject(process, 0) != WAIT_OBJECT_0)
        {
            return null;
        }

        return GetProcessTimes(process, out _, out long exited, out _, out _) != 0 ? DateTimeOffset.FromFileTime(exited) : DateTimeOffset.UtcNow;
    }

    public static DateTimeOffset? GetStartTime(SafeProcessHandle process)
        => GetProcessTimes(process, out long created, out _, out _, out _) != 0 ? DateTimeOffset.FromFileTime(created) : null;

    /// <summary>The owner SID of a kernel object (for a pipe: the account that created it).</summary>
    public static string? GetOwnerSid(SafeHandle handle, int objectType = SE_FILE_OBJECT)
    {
        if (GetSecurityInfo(handle, objectType, OWNER_SECURITY_INFORMATION, out IntPtr owner, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out IntPtr descriptor) != ERROR_SUCCESS)
        {
            return null;
        }

        try
        {
            return SidToString(owner);
        }
        finally
        {
            _ = LocalFree(descriptor);
        }
    }

    /// <summary>The DACL and mandatory label of a kernel object as SDDL. Used by tests to check what was applied.</summary>
    public static string? GetSecurityDescriptorSddl(SafeHandle handle)
    {
        const uint Info = DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION;
        if (GetSecurityInfo(handle, SE_FILE_OBJECT, Info, out _, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out IntPtr descriptor) != ERROR_SUCCESS)
        {
            return null;
        }

        try
        {
            if (ConvertSecurityDescriptorToStringSecurityDescriptor(descriptor, SDDL_REVISION_1, Info, out IntPtr text, IntPtr.Zero) == 0)
            {
                return null;
            }

            try
            {
                return Marshal.PtrToStringUni(text);
            }
            finally
            {
                _ = LocalFree(text);
            }
        }
        finally
        {
            _ = LocalFree(descriptor);
        }
    }

    /// <summary>The AppContainer SID of a package family name, as a string.</summary>
    public static string DerivePackageSid(string packageFamilyName)
    {
        int hr = DeriveAppContainerSidFromAppContainerName(packageFamilyName, out IntPtr sid);
        if (hr < 0 || sid == IntPtr.Zero)
        {
            throw new IpcTransportException($"Deriving the AppContainer SID of package '{packageFamilyName}' failed (HRESULT 0x{hr:X8}).");
        }

        try
        {
            return SidToString(sid) ?? throw new IpcTransportException($"Converting the AppContainer SID of package '{packageFamilyName}' failed.");
        }
        finally
        {
            _ = FreeSid(sid);
        }
    }

    /// <summary>Converts SDDL to a self-relative security descriptor. Free the result with <see cref="LocalFree"/>.</summary>
    public static IntPtr SddlToSecurityDescriptor(string sddl)
    {
        if (ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, SDDL_REVISION_1, out IntPtr descriptor, IntPtr.Zero) == 0)
        {
            int error = Marshal.GetLastWin32Error();
            throw new IpcTransportException($"The pipe security descriptor '{sddl}' is not valid SDDL (Win32 error {error}).", new Win32Exception(error));
        }

        return descriptor;
    }

    private static TokenFacts ReadToken(IntPtr token)
    {
        var facts = new TokenFacts();

        byte[]? user = Query(token, TokenUser);
        if (user is not null)
        {
            fixed (byte* p = user)
            {
                facts.UserSid = SidToString(*(IntPtr*)p);
            }
        }

        byte[]? groups = Query(token, TokenGroups);
        if (groups is not null)
        {
            fixed (byte* p = groups)
            {
                // TOKEN_GROUPS: DWORD GroupCount, then SID_AND_ATTRIBUTES[] aligned to pointer size.
                uint count = *(uint*)p;
                int entrySize = 2 * IntPtr.Size;
                byte* entries = p + IntPtr.Size;
                for (uint i = 0; i < count && (IntPtr.Size + ((i + 1) * entrySize)) <= groups.Length; i++)
                {
                    byte* entry = entries + (i * entrySize);
                    uint attributes = *(uint*)(entry + IntPtr.Size);
                    if ((attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID)
                    {
                        facts.LogonSid = SidToString(*(IntPtr*)entry);
                        break;
                    }
                }
            }
        }

        facts.SessionId = QueryUInt32(token, TokenSessionId) is uint session ? (int)session : null;
        facts.IsElevated = QueryUInt32(token, TokenElevation) is uint elevated ? elevated != 0 : null;
        facts.IsAppContainer = QueryUInt32(token, TokenIsAppContainer) is uint container ? container != 0 : null;

        byte[]? label = Query(token, TokenIntegrityLevel);
        if (label is not null)
        {
            fixed (byte* p = label)
            {
                facts.IntegrityLevel = IntegrityFromSid(*(IntPtr*)p);
            }
        }

        if (facts.IsAppContainer == true)
        {
            byte[]? containerSid = Query(token, TokenAppContainerSid);
            if (containerSid is not null)
            {
                fixed (byte* p = containerSid)
                {
                    IntPtr sid = *(IntPtr*)p;
                    facts.AppContainerSid = sid == IntPtr.Zero ? null : SidToString(sid);
                }
            }
        }

        facts.PackageFamilyName = ReadPackageString(token, fullName: false);
        facts.PackageFullName = ReadPackageString(token, fullName: true);
        return facts;
    }

    private static string? ReadPackageString(IntPtr token, bool fullName)
    {
        try
        {
            const int Capacity = 512;
            char* buffer = stackalloc char[Capacity];
            uint length = Capacity;
            int result = fullName
                ? GetPackageFullNameFromToken(token, ref length, buffer)
                : GetPackageFamilyNameFromToken(token, ref length, buffer);

            // length includes the terminating null. APPMODEL_ERROR_NO_PACKAGE (15700) means an unpackaged process.
            return result == ERROR_SUCCESS && length > 1 ? new string(buffer, 0, (int)length - 1) : null;
        }
        catch (EntryPointNotFoundException)
        {
            return null; // Windows 7: no package APIs.
        }
    }

    private static IpcIntegrityLevel IntegrityFromSid(IntPtr sid)
    {
        if (sid == IntPtr.Zero)
        {
            return IpcIntegrityLevel.Unknown;
        }

        // SID layout: BYTE Revision, BYTE SubAuthorityCount, BYTE[6] IdentifierAuthority, DWORD SubAuthority[].
        byte* p = (byte*)sid;
        byte count = p[1];
        if (count == 0)
        {
            return IpcIntegrityLevel.Unknown;
        }

        uint rid = *(uint*)(p + 8 + ((count - 1) * 4));
        return rid switch
        {
            >= 0x5000 => IpcIntegrityLevel.Protected,
            >= 0x4000 => IpcIntegrityLevel.System,
            >= 0x3000 => IpcIntegrityLevel.High,
            >= 0x2100 => IpcIntegrityLevel.MediumPlus,
            >= 0x2000 => IpcIntegrityLevel.Medium,
            >= 0x1000 => IpcIntegrityLevel.Low,
            _ => IpcIntegrityLevel.Untrusted,
        };
    }

    private static byte[]? Query(IntPtr token, int informationClass)
    {
        _ = GetTokenInformation(token, informationClass, null, 0, out uint needed);
        if (needed == 0)
        {
            return null;
        }

        byte[] buffer = new byte[needed];
        fixed (byte* p = buffer)
        {
            return GetTokenInformation(token, informationClass, p, needed, out _) != 0 ? buffer : null;
        }
    }

    private static uint? QueryUInt32(IntPtr token, int informationClass)
    {
        uint value;
        return GetTokenInformation(token, informationClass, (byte*)&value, sizeof(uint), out _) != 0 ? value : null;
    }

    private static string? SidToString(IntPtr sid)
    {
        if (sid == IntPtr.Zero || ConvertSidToStringSid(sid, out IntPtr text) == 0)
        {
            return null;
        }

        try
        {
            return Marshal.PtrToStringUni(text);
        }
        finally
        {
            _ = LocalFree(text);
        }
    }
}
