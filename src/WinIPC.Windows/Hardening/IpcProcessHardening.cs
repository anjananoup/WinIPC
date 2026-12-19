using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using WinIPC.Windows.Security;
using static WinIPC.Windows.Interop.HardeningNativeMethods;

namespace WinIPC.Windows;

/// <summary>Which hardening steps <see cref="IpcProcessHardening.Apply"/> takes. Each is opt-in or opt-out on its own.</summary>
/// <remarks>
/// The defaults are the steps that rarely break an app. The ones that are off by default can break features (input
/// methods, accessibility tools, third-party or unsigned native DLLs); turn them on only after testing your app with them.
/// </remarks>
public sealed class IpcHardeningOptions
{
    /// <summary>
    /// Replaces this process's DACL so other processes of the same user can only query, wait on and end it: no
    /// <c>PROCESS_DUP_HANDLE</c>, <c>PROCESS_VM_WRITE</c>, <c>PROCESS_VM_OPERATION</c> or <c>PROCESS_CREATE_THREAD</c>. An
    /// <c>OWNER RIGHTS</c> entry stops the owner from simply changing the DACL back. Default on.
    /// </summary>
    /// <remarks>
    /// <para><b>Risks:</b> tools that inject into or duplicate handles out of the process (debuggers without debug
    /// privilege, some accessibility and screen-reader hooks, crash reporters that read memory from outside) stop working.
    /// WinIPC peers can no longer pull handles from this process (they push instead; docs/SECURITY.md, "Handle
    /// passing").</para>
    /// <para><b>Limits:</b> administrators with debug privilege and SYSTEM are unaffected. Thread objects keep their own
    /// default DACL, and same-user code can still read this process's files and registry, or start before it; this raises
    /// the bar for same-user attackers but doesn't remove known limit 1 in docs/SECURITY.md.</para>
    /// </remarks>
    public bool RestrictProcessAccess { get; set; } = true;

    /// <summary>
    /// The DACL for <see cref="RestrictProcessAccess"/>, in SDDL, or null for the default: query, synchronize and terminate
    /// for this user and Administrators, everything for SYSTEM, read-control for <c>OWNER RIGHTS</c>.
    /// </summary>
    public string? ProcessAccessSddl { get; set; }

    /// <summary>
    /// Loads DLLs by name only from the application folder, System32 and folders added with <c>AddDllDirectory</c>: not
    /// from the current directory or <c>PATH</c> (<c>SetDefaultDllDirectories</c>, <c>SetDllDirectory("")</c>). Default on.
    /// </summary>
    /// <remarks><b>Risk:</b> code that loads a native DLL by name from another folder (a plugin folder on <c>PATH</c>) must use a full path or <c>AddDllDirectory</c>.</remarks>
    public bool SafeDllSearchOrder { get; set; } = true;

    /// <summary>Refuses images (DLLs) from network shares and from files with a low mandatory label. Default on.</summary>
    public bool BlockRemoteAndLowLabelImages { get; set; } = true;

    /// <summary>Loads system DLL names from System32 before the application folder, so a planted copy is ignored. Default on.</summary>
    /// <remarks><b>Risk:</b> an app that ships its own copy of a DLL that also exists in System32 gets the system one.</remarks>
    public bool PreferSystem32Images { get; set; } = true;

    /// <summary>
    /// Disables legacy extension points that load DLLs into every process: AppInit DLLs, legacy window hooks, Winsock
    /// layered providers and legacy input method editors. Default off.
    /// </summary>
    /// <remarks><b>Risk:</b> breaks legacy input methods (affects users typing in East Asian languages in UI apps) and some accessibility tools.</remarks>
    public bool DisableExtensionPoints { get; set; }

    /// <summary>Raises an exception, crashing the process, when code uses an invalid handle, instead of letting it fail quietly. Default off.</summary>
    /// <remarks><b>Risk:</b> a handle bug anywhere in the process, including in third-party code, ends it.</remarks>
    public bool StrictHandleChecks { get; set; }

    /// <summary>Loads only images signed by Microsoft (or the Windows Store). Default off.</summary>
    /// <remarks><b>Risk:</b> your own native DLLs and third-party ones fail to load unless Microsoft signed them. Test thoroughly; it can't be turned off again.</remarks>
    public bool MicrosoftSignedImagesOnly { get; set; }
}

/// <summary>The outcome of one hardening step.</summary>
public sealed class IpcHardeningStep
{
    internal IpcHardeningStep(string name, bool applied, string? error)
    {
        Name = name;
        Applied = applied;
        Error = error;
    }

    /// <summary>The step, named like its option.</summary>
    public string Name { get; }

    /// <summary>Whether the step took effect.</summary>
    public bool Applied { get; }

    /// <summary>Why it didn't, or null.</summary>
    public string? Error { get; }

    /// <inheritdoc/>
    public override string ToString() => Applied ? Name + ": applied" : Name + ": failed (" + Error + ")";
}

/// <summary>What <see cref="IpcProcessHardening.Apply"/> did.</summary>
public sealed class IpcHardeningResult
{
    internal IpcHardeningResult(IReadOnlyList<IpcHardeningStep> steps) => Steps = steps;

    /// <summary>Every step that was asked for, in order.</summary>
    public IReadOnlyList<IpcHardeningStep> Steps { get; }

    /// <summary>True when every requested step took effect.</summary>
    public bool AllApplied
    {
        get
        {
            foreach (IpcHardeningStep step in Steps)
            {
                if (!step.Applied)
                {
                    return false;
                }
            }

            return true;
        }
    }

    /// <inheritdoc/>
    public override string ToString() => string.Join("; ", Steps);
}

/// <summary>
/// Opt-in hardening for a process that talks over WinIPC (usually a client app): makes it harder for other processes of
/// the same user to inject code, write its memory or steal its handles, and for planted DLLs to be loaded.
/// </summary>
/// <remarks>
/// <para><b>Behaviour:</b> call <see cref="Apply"/> once, early in <c>Main</c>, before loading plugins or starting
/// threads. Each step is independent: one that Windows refuses (an older Windows version, a conflicting policy) is
/// reported in the result and the others still run. Calling it again is harmless: policies already in place count as
/// applied. Nothing can be undone for the life of the process.</para>
/// <para><b>Recommendation:</b> apply the defaults in client apps that hold anything worth stealing (session keys,
/// tokens, user data), log the result, and test the off-by-default steps before turning them on. For real isolation from
/// same-user code, run the host as a service or elevated, or the client in an AppContainer (DESIGN.md §5.5).</para>
/// </remarks>
public static class IpcProcessHardening
{
    /// <summary>Applies the requested steps to the current process. Never throws for a step that fails; see the result.</summary>
    public static IpcHardeningResult Apply(IpcHardeningOptions? options = null)
    {
        options ??= new IpcHardeningOptions();
        var steps = new List<IpcHardeningStep>();
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            steps.Add(new IpcHardeningStep("All", false, "Process hardening is only available on Windows."));
            return new IpcHardeningResult(steps);
        }

#pragma warning disable CA1416 // Guarded by the Windows check above.
        if (options.RestrictProcessAccess)
        {
            steps.Add(Step(nameof(IpcHardeningOptions.RestrictProcessAccess), () => RestrictAccess(GetCurrentProcess(), options.ProcessAccessSddl)));
        }

        if (options.SafeDllSearchOrder)
        {
            steps.Add(Step(nameof(IpcHardeningOptions.SafeDllSearchOrder), () =>
                SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) != 0 && SetDllDirectory(string.Empty) != 0 ? null : LastError()));
        }

        uint imageFlags = (options.BlockRemoteAndLowLabelImages ? ImageLoadNoRemoteImages | ImageLoadNoLowMandatoryLabelImages : 0)
            | (options.PreferSystem32Images ? ImageLoadPreferSystem32Images : 0);
        if (imageFlags != 0)
        {
            steps.Add(Step("ImageLoadPolicy", () => SetPolicy(ProcessImageLoadPolicy, imageFlags)));
        }

        if (options.DisableExtensionPoints)
        {
            steps.Add(Step(nameof(IpcHardeningOptions.DisableExtensionPoints), () => SetPolicy(ProcessExtensionPointDisablePolicy, ExtensionPointDisable)));
        }

        if (options.StrictHandleChecks)
        {
            steps.Add(Step(nameof(IpcHardeningOptions.StrictHandleChecks), () => SetPolicy(ProcessStrictHandleCheckPolicy, StrictHandleRaiseException | StrictHandleExceptionsPermanentlyEnabled)));
        }

        if (options.MicrosoftSignedImagesOnly)
        {
            steps.Add(Step(nameof(IpcHardeningOptions.MicrosoftSignedImagesOnly), () => SetPolicy(ProcessSignaturePolicy, SignatureMicrosoftSignedOnly)));
        }

#pragma warning restore CA1416
        return new IpcHardeningResult(steps);
    }

    /// <summary>The default process DACL for a user SID.</summary>
    internal static string DefaultProcessSddl(string userSid)
        => "D:P(A;;0x121001;;;" + userSid + ")(A;;0x121001;;;BA)(A;;0x1FFFFF;;;SY)(A;;0x20000;;;OW)";

    /// <summary>Sets the restrictive DACL on a process handle (the current process, or a child in tests). Returns an error or null.</summary>
#if NET8_0_OR_GREATER
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
#endif
    internal static string? RestrictAccess(IntPtr process, string? sddl)
    {
        string? user = WindowsSecurity.ReadCurrentProcessToken().UserSid;
        if (user is null && sddl is null)
        {
            return "this process's user can't be read";
        }

        IntPtr descriptor = WindowsSecurity.SddlToSecurityDescriptor(sddl ?? DefaultProcessSddl(user!));
        try
        {
            return SetKernelObjectSecurity(process, DACL_SECURITY_INFORMATION, descriptor) != 0 ? null : LastError();
        }
        finally
        {
            _ = Interop.SecurityNativeMethods.LocalFree(descriptor);
        }
    }

    /// <summary>Reads a mitigation policy's flags for the current process, or null.</summary>
    internal static unsafe uint? ReadPolicy(int policy)
    {
        uint flags = 0;
        return GetProcessMitigationPolicy(GetCurrentProcess(), policy, &flags, (UIntPtr)sizeof(uint)) != 0 ? flags : null;
    }

    /// <summary>Sets a policy's flags, or does nothing when they are already set (a second Apply, or a policy set at launch).</summary>
    private static unsafe string? SetPolicy(int policy, uint flags)
    {
        if (ReadPolicy(policy) is uint current && (current & flags) == flags)
        {
            return null;
        }

        return SetProcessMitigationPolicy(policy, &flags, (UIntPtr)sizeof(uint)) != 0 ? null : LastError();
    }

    private static string LastError() => "Win32 error " + Marshal.GetLastWin32Error();

    private static IpcHardeningStep Step(string name, Func<string?> run)
    {
        try
        {
            string? error = run();
            return new IpcHardeningStep(name, error is null, error);
        }
        catch (Exception ex) when (ex is EntryPointNotFoundException or DllNotFoundException or IpcTransportException or InvalidOperationException)
        {
            return new IpcHardeningStep(name, false, ex.Message);
        }
    }

    /// <summary>Tests: restricts a child process.</summary>
#if NET8_0_OR_GREATER
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
#endif
    internal static string? RestrictAccess(SafeProcessHandle process, string? sddl) => RestrictAccess(process.DangerousGetHandle(), sddl);
}
