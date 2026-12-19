using System;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;
using WinIPC.Windows.Interop;
using WinIPC.Windows.Security;

namespace WinIPC.Windows;

/// <summary>Where the members of a bus can be.</summary>
public enum IpcBusScope
{
    /// <summary>Processes in the same sign-in session (a <c>Local\</c> mutex). The default.</summary>
    Session,

    /// <summary>Processes in any session of the machine (a <c>Global\</c> mutex), such as a service and its users' apps.</summary>
    Machine,
}

/// <summary>
/// Elects the broker of an <see cref="IpcBus"/> with a named mutex: the member that owns <c>Local\WinIPC.Bus.&lt;name&gt;</c>
/// (or <c>Global\</c>) is the broker. When its process exits, Windows abandons the mutex and the next waiting member gets it.
/// </summary>
/// <remarks>
/// <para><b>Behaviour:</b> the mutex is created with a descriptor that, by default, gives only this process's user access,
/// and a mutex that already exists is used only if its owner is this user, Administrators or SYSTEM. Each wait runs on its
/// own background thread, because a mutex belongs to the thread that acquired it.</para>
/// <para><b>Risks:</b> any process that can open the mutex can hold it and never host the bus, so the bus has no broker
/// (denial of service). With the default descriptor only this user's processes can; with <see cref="IpcBusScope.Machine"/>
/// and a wider <c>mutexSddl</c>, every account it admits can. Holding the mutex doesn't let a process read or inject events
/// when members check the broker with trusted-host rules.</para>
/// <para><b>Recommendation:</b> keep the default descriptor, and check the broker with <c>TrustHosts</c> in
/// <see cref="IpcBusOptions.ConfigureClient"/>. For a bus shared by a service and users' apps, use
/// <see cref="IpcBusScope.Machine"/> with a descriptor that grants only the accounts that take part.</para>
/// </remarks>
#if NET8_0_OR_GREATER
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
#endif
public sealed class WindowsBusElection : IIpcBusElection
{
    private const string Administrators = "S-1-5-32-544";
    private const string LocalSystem = "S-1-5-18";
    private static readonly char[] Backslash = { (char)92 };

    private readonly string? _sddl;

    /// <summary>Creates an election.</summary>
    /// <param name="scope">Session (default) or machine-wide.</param>
    /// <param name="mutexSddl">
    /// The mutex's security descriptor, or null for full access by this process's user only. Every member must be granted
    /// <c>SYNCHRONIZE</c> and <c>MUTEX_MODIFY_STATE</c> (<c>GA</c> covers both). <b>Risk:</b> every account granted access
    /// can hold the mutex and stop the bus.
    /// </param>
    public WindowsBusElection(IpcBusScope scope = IpcBusScope.Session, string? mutexSddl = null)
    {
        if (scope is not (IpcBusScope.Session or IpcBusScope.Machine))
        {
            throw new ArgumentOutOfRangeException(nameof(scope));
        }

        if (mutexSddl is not null && string.IsNullOrWhiteSpace(mutexSddl))
        {
            throw new ArgumentException("The SDDL is empty.", nameof(mutexSddl));
        }

        Scope = scope;
        _sddl = mutexSddl;
    }

    /// <summary>The election for buses within one sign-in session, with the default descriptor.</summary>
    public static WindowsBusElection Session { get; } = new();

    /// <summary>Session or machine-wide.</summary>
    public IpcBusScope Scope { get; }

    /// <summary>The mutex name for a bus.</summary>
    public string MutexName(string busName) => (Scope == IpcBusScope.Machine ? @"Global\" : @"Local\") + "WinIPC.Bus." + busName;

    /// <inheritdoc/>
    public Task<IDisposable> AcquireAsync(string busName, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(busName) || busName.IndexOfAny(Backslash) >= 0)
        {
            throw new ArgumentException("The bus name is empty or contains a backslash.", nameof(busName));
        }

        SafeWaitHandle handle = OpenMutex(MutexName(busName));
        var lease = new Lease(handle, cancellationToken);
        lease.Start();
        return lease.Acquired;
    }

    private unsafe SafeWaitHandle OpenMutex(string name)
    {
        string user = WindowsSecurity.ReadCurrentProcessToken().UserSid
            ?? throw new UnauthorizedAccessException("This process's user can't be read, so the bus mutex can't be secured.");
        string sddl = _sddl ?? "D:P(A;;GA;;;" + user + ")";
        IntPtr descriptor = WindowsSecurity.SddlToSecurityDescriptor(sddl);
        SafeWaitHandle handle;
        try
        {
            var attributes = new SecurityNativeMethods.SECURITY_ATTRIBUTES
            {
                nLength = (uint)sizeof(SecurityNativeMethods.SECURITY_ATTRIBUTES),
                lpSecurityDescriptor = descriptor,
                bInheritHandle = 0,
            };
            handle = SecurityNativeMethods.CreateMutex((IntPtr)(&attributes), 0, name);
        }
        finally
        {
            _ = SecurityNativeMethods.LocalFree(descriptor);
        }

        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            handle.Dispose();
            throw new UnauthorizedAccessException($"The bus mutex '{name}' can't be opened (error {error}). Another account may have created it first.");
        }

        // A mutex created first by another account (a squatter) keeps that account's descriptor: refuse it.
        string? owner = WindowsSecurity.GetOwnerSid(handle, SecurityNativeMethods.SE_KERNEL_OBJECT);
        if (owner != user && owner != Administrators && owner != LocalSystem && _sddl is null)
        {
            handle.Dispose();
            throw new UnauthorizedAccessException($"The bus mutex '{name}' is owned by {owner ?? "an unknown account"}, not by this user. Another account may be squatting on the bus name.");
        }

        return handle;
    }

    /// <summary>Waits for the mutex on its own thread, then holds it on that thread until disposed.</summary>
    private sealed class Lease : IDisposable
    {
        private readonly TaskCompletionSource<IDisposable> _acquired = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly ManualResetEvent _cancel = new(false);
        private readonly ManualResetEvent _release = new(false);
        private readonly Mutex _mutex;
        private readonly CancellationToken _cancellationToken;
        private readonly Thread _thread;
        private CancellationTokenRegistration _registration;

        public Lease(SafeWaitHandle handle, CancellationToken cancellationToken)
        {
            _mutex = new Mutex(false);
            SafeWaitHandle placeholder = _mutex.SafeWaitHandle;
            _mutex.SafeWaitHandle = handle;
            placeholder.Dispose();
            _cancellationToken = cancellationToken;
            _thread = new Thread(Run) { IsBackground = true, Name = "WinIPC bus election" };
        }

        public Task<IDisposable> Acquired => _acquired.Task;

        public void Start()
        {
            _registration = _cancellationToken.Register(static state => ((ManualResetEvent)state!).Set(), _cancel);
            _thread.Start();
        }

        private void Run()
        {
            bool owned = false;
            try
            {
                int index;
                try
                {
                    index = WaitHandle.WaitAny(new WaitHandle[] { _mutex, _cancel });
                }
                catch (AbandonedMutexException)
                {
                    // The previous broker's process exited while holding it; the mutex is ours now.
                    index = 0;
                }

                if (index != 0)
                {
                    _acquired.TrySetCanceled(_cancellationToken);
                    return;
                }

                owned = true;
                _acquired.TrySetResult(this);
                _release.WaitOne();
            }
#pragma warning disable CA1031 // Reported through the task; the thread must not crash the process.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                _acquired.TrySetException(ex);
            }
            finally
            {
                if (owned)
                {
                    _mutex.ReleaseMutex();
                }

                _registration.Dispose();
                _mutex.Dispose();
                _cancel.Dispose();
            }
        }

        /// <summary>Steps down: the owning thread releases the mutex. Waits briefly so the next member can take over at once.</summary>
        public void Dispose()
        {
            try
            {
                _release.Set();
            }
            catch (ObjectDisposedException)
            {
                return;
            }

            _ = _thread.Join(TimeSpan.FromSeconds(5));
            _release.Dispose();
        }
    }
}

/// <summary>Named-pipe setup for <see cref="IpcBus"/>.</summary>
#if NET8_0_OR_GREATER
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
#endif
public static class IpcBusNamedPipes
{
    /// <summary>
    /// Uses named pipes for the bus and a <see cref="WindowsBusElection"/> for the broker. Add your own host and client
    /// settings afterwards with <c>+=</c> (<c>o.ConfigureClient += c => c.TrustHosts(...)</c>), so the transport stays set.
    /// </summary>
    /// <param name="options">The bus options.</param>
    /// <param name="scope">Session (default) or machine-wide election.</param>
    /// <param name="configurePipes">Pipe settings for the broker's host and the members' clients, such as <c>Access</c>.</param>
    public static IpcBusOptions UseNamedPipes(this IpcBusOptions options, IpcBusScope scope = IpcBusScope.Session, Action<NamedPipeTransportOptions>? configurePipes = null)
    {
        if (options is null)
        {
            throw new ArgumentNullException(nameof(options));
        }

        options.Election = scope == IpcBusScope.Session ? WindowsBusElection.Session : new WindowsBusElection(scope);
        options.ConfigureHost += h => h.UseNamedPipes(configurePipes);
        options.ConfigureClient += c => c.UseNamedPipes(configurePipes);
        return options;
    }
}
