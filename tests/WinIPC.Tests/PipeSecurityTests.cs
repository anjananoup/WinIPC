using System;
using System.Diagnostics;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;
using WinIPC.Windows;
using WinIPC.Windows.Interop;
using WinIPC.Windows.Security;
using Xunit;

namespace WinIPC.Tests;

/// <summary>Pipe permissions and peer identity over real named pipes. Windows only.</summary>
public class PipeSecurityTests
{
    private static readonly IIpcSerializer<string> Str = IpcSerializers.Utf8String;

    internal static string NewPipeName() => "winipc-sec-" + Guid.NewGuid().ToString("N");

#pragma warning disable CA1416 // Guarded by WindowsFact.
    private static string SelfSid() => WindowsSecurity.ReadCurrentProcessToken().UserSid!;

    private static PipeAccess AccessFor(string mode) => mode switch
    {
        "default" => PipeAccess.NamedPipeDefault,
        "user" => PipeAccess.CurrentUser(),
        "session" => PipeAccess.CurrentSession(),
        "users" => PipeAccess.Users(SelfSid()),
        "sddl" => PipeAccess.Sddl($"D:P(A;;GA;;;{SelfSid()})"),
        "integrity" => PipeAccess.CurrentUser().MinimumIntegrity(IpcIntegrityLevel.Medium),
        _ => throw new ArgumentOutOfRangeException(nameof(mode)),
    };

    /// <summary>SDDL output uses aliases for well-known accounts, such as LA for the built-in Administrator (RID 500).</summary>
    private static bool GrantsSelf(string sddl)
    {
        string sid = SelfSid();
        string? alias = sid.EndsWith("-500", StringComparison.Ordinal) ? "LA" : sid == "S-1-5-18" ? "SY" : null;
        return sddl.IndexOf(";;;" + sid + ")", StringComparison.Ordinal) >= 0
            || (alias is not null && sddl.IndexOf(";;;" + alias + ")", StringComparison.Ordinal) >= 0);
    }

    internal static async Task<IpcHost> StartHostAsync(string name, PipeAccess access)
    {
        IpcHost host = new IpcHostBuilder(name).UseNamedPipes(o => o.Access = access).Build();
        host.Requests.Handle("echo", Str, Str, (string s, IpcRequestContext ctx) => s);
        await host.StartAsync();
        return host;
    }

    /// <summary>Opens a raw client handle and reads the pipe's DACL and label as SDDL.</summary>
    private static string ReadPipeSddl(string name)
    {
        // Retry while the only waiting instance is busy (the host creates the next one right after an accept).
        var stopwatch = Stopwatch.StartNew();
        while (true)
        {
            using SafePipeHandle handle = NativeMethods.CreateFile(@"\\.\pipe\" + name, NativeMethods.ClientAccess, 0, IntPtr.Zero, NativeMethods.OPEN_EXISTING, 0, IntPtr.Zero);
            if (!handle.IsInvalid)
            {
                return WindowsSecurity.GetSecurityDescriptorSddl(handle) ?? throw new InvalidOperationException("Reading the security descriptor failed.");
            }

            int error = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
            if (error != NativeMethods.ERROR_PIPE_BUSY || stopwatch.Elapsed > TimeSpan.FromSeconds(5))
            {
                throw new InvalidOperationException("Opening the pipe failed: " + error);
            }

            System.Threading.Thread.Sleep(10);
        }
    }

    [WindowsTheory]
    [InlineData("default")]
    [InlineData("user")]
    [InlineData("session")]
    [InlineData("users")]
    [InlineData("sddl")]
    [InlineData("integrity")]
    public async Task Each_access_mode_lets_the_same_user_connect(string mode)
    {
        string name = NewPipeName();
        using IpcHost host = await StartHostAsync(name, AccessFor(mode));
        using IpcClient client = new IpcClientBuilder(name).UseNamedPipes().Build();
        await client.ConnectAsync();
        Assert.Equal("ok", (await client.Requests.SendAsync("echo", "ok", Str, Str)).Value);
    }

    [WindowsFact]
    public async Task CurrentUser_applies_a_protected_dacl_that_denies_network_logons()
    {
        string name = NewPipeName();
        using IpcHost host = await StartHostAsync(name, PipeAccess.CurrentUser());
        string sddl = ReadPipeSddl(name);

        Assert.StartsWith("D:P", sddl, StringComparison.Ordinal);
        Assert.Matches(@"\(D;;[A-Z0-9x]+;;;NU\)", sddl);
        Assert.True(GrantsSelf(sddl), "The DACL doesn't name this user: " + sddl);
        Assert.DoesNotContain(";;;WD)", sddl, StringComparison.Ordinal); // no Everyone
        Assert.DoesNotContain(";;;AN)", sddl, StringComparison.Ordinal); // no Anonymous
    }

    [WindowsFact]
    public async Task AllowPackages_adds_the_package_sid_and_a_low_label()
    {
        string name = NewPipeName();
        using IpcHost host = await StartHostAsync(name, PipeAccess.CurrentUser().AllowPackages("WinIPC.Test_8wekyb3d8bbwe"));
        string sddl = ReadPipeSddl(name);

        Assert.Contains(WindowsSecurity.DerivePackageSid("WinIPC.Test_8wekyb3d8bbwe"), sddl, StringComparison.Ordinal);
        Assert.StartsWith("S-1-15-2-", WindowsSecurity.DerivePackageSid("WinIPC.Test_8wekyb3d8bbwe"), StringComparison.Ordinal);
        Assert.True(sddl.IndexOf("(ML;;NWNR;;;LW)", StringComparison.Ordinal) >= 0, "No Low label: " + sddl);
    }

    [WindowsFact]
    public async Task Invalid_sddl_stops_the_host_from_starting()
    {
        using IpcHost host = new IpcHostBuilder(NewPipeName()).UseNamedPipes(o => o.Access = PipeAccess.Sddl("not sddl")).Build();
        await Assert.ThrowsAsync<IpcTransportException>(() => host.StartAsync());
    }

    [WindowsFact]
    public async Task A_client_the_dacl_does_not_allow_is_denied()
    {
        string name = NewPipeName();
        using IpcHost host = await StartHostAsync(name, PipeAccess.Sddl("D:P(A;;GA;;;SY)"));
        using IpcClient client = new IpcClientBuilder(name).UseNamedPipes().Configure(o => o.ConnectTimeout = TimeSpan.FromSeconds(2)).Build();

        IpcTransportException ex = await Assert.ThrowsAsync<IpcTransportException>(() => client.ConnectAsync());
        Assert.Contains("denied", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [WindowsTheory]
    [InlineData("default", false)]
    [InlineData("user", false)]
    [InlineData("low", true)]
    [InlineData("packages", false)] // Windows denies plain Low-IL tokens once the DACL names a real package SID.
    public async Task Low_integrity_clients_are_admitted_only_when_the_label_allows_it(string mode, bool admitted)
    {
        string name = NewPipeName();
        PipeAccess access = mode switch
        {
            "low" => PipeAccess.CurrentUser().MinimumIntegrity(IpcIntegrityLevel.Low),
            "packages" => PipeAccess.CurrentUser().AllowPackages("WinIPC.Test_8wekyb3d8bbwe"),
            _ => AccessFor(mode),
        };
        using IpcHost host = await StartHostAsync(name, access);

        int error = LowIntegrityProbe.TryOpen(name);
        if (error != (admitted ? 0 : NativeMethods.ERROR_ACCESS_DENIED))
        {
            Assert.Fail($"Win32 error {error} for {mode}; pipe security: {(mode == "default" ? "(default)" : ReadPipeSddl(name))}");
        }
    }

    [WindowsTheory]
    [InlineData("WinIPC.Test_8wekyb3d8bbwe", true)]
    [InlineData("Other.App_8wekyb3d8bbwe", false)]
    [InlineData(null, false)]
    public async Task AppContainer_clients_are_admitted_only_for_allowed_packages(string? allowed, bool admitted)
    {
        string name = NewPipeName();
        PipeAccess access = allowed is null ? PipeAccess.CurrentUser() : PipeAccess.CurrentUser().AllowPackages(allowed);
        using IpcHost host = await StartHostAsync(name, access);

        int error = LowIntegrityProbe.TryOpenAsAppContainer(name, WindowsSecurity.DerivePackageSid("WinIPC.Test_8wekyb3d8bbwe"));
        if (error != (admitted ? 0 : NativeMethods.ERROR_ACCESS_DENIED))
        {
            Assert.Fail($"Win32 error {error}; pipe security: {ReadPipeSddl(name)}");
        }
    }

    [WindowsFact]
    public async Task Host_reads_an_AppContainer_client_identity()
    {
        string name = NewPipeName();
        string packageSid = WindowsSecurity.DerivePackageSid("WinIPC.Test_8wekyb3d8bbwe");
        using IpcHost host = new IpcHostBuilder(name).UseNamedPipes(o => o.Access = PipeAccess.CurrentUser().AllowPackages("WinIPC.Test_8wekyb3d8bbwe")).Build();
        var seen = new TaskCompletionSource<PeerIdentity>(TaskCreationOptions.RunContinuationsAsynchronously);
        host.PeerConnected += (_, e) => seen.TrySetResult(e.Session.Peer.Identity);
        await host.StartAsync();

        // The pipe is opened (and the client's identity captured) synchronously on the impersonating thread.
        using IpcClient client = new IpcClientBuilder(name).UseNamedPipes().Build();
        LowIntegrityProbe.RunImpersonating(packageSid, () =>
        {
            client.ConnectAsync().GetAwaiter().GetResult();
            return 0;
        });

        PeerIdentity id = await seen.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(id.IsAppContainer);
        Assert.Equal(packageSid, id.AppContainerSid);
        Assert.Equal(IpcIntegrityLevel.Low, id.IntegrityLevel);
    }

    [WindowsFact]
    public async Task Host_reads_the_client_identity()
    {
        string name = NewPipeName();
        using IpcHost host = new IpcHostBuilder(name).UseNamedPipes().Build();
        var seen = new TaskCompletionSource<PeerIdentity>(TaskCreationOptions.RunContinuationsAsynchronously);
        host.Requests.Handle("who", Str, Str, (string s, IpcRequestContext ctx) =>
        {
            seen.TrySetResult(ctx.Sender.Identity);
            return s;
        });
        await host.StartAsync();

        using IpcClient client = new IpcClientBuilder(name).UseNamedPipes().Build();
        await client.ConnectAsync();
        await client.Requests.SendAsync("who", "x", Str, Str);
        PeerIdentity id = await seen.Task.WaitAsync(TimeSpan.FromSeconds(5));

        using Process self = Process.GetCurrentProcess();
        Assert.Equal(self.Id, id.ProcessId);
        Assert.Equal(SelfSid(), id.UserSid);
        Assert.Equal(self.SessionId, id.SessionId);
        Assert.StartsWith("S-1-5-5-", id.LogonSid, StringComparison.Ordinal);
        Assert.NotEqual(IpcIntegrityLevel.Unknown, id.IntegrityLevel);
        Assert.NotNull(id.IsElevated);
        Assert.False(id.IsAppContainer);
        Assert.Null(id.PackageFamilyName);
        Assert.Equal(self.MainModule!.FileName, id.ImagePath, ignoreCase: true);
        Assert.NotNull(id.ProcessStartTime);
        Assert.True(Math.Abs((id.ProcessStartTime!.Value.UtcDateTime - self.StartTime.ToUniversalTime()).TotalSeconds) < 2);
        Assert.Null(id.PipeOwnerSid);
    }

    [WindowsFact]
    public async Task Client_reads_the_host_identity_and_pipe_owner()
    {
        string name = NewPipeName();
        using IpcHost host = await StartHostAsync(name, PipeAccess.CurrentUser());
        using IpcClient client = new IpcClientBuilder(name).UseNamedPipes().Build();
        await client.ConnectAsync();

        PeerIdentity id = client.Session!.Peer.Identity;
        using Process self = Process.GetCurrentProcess();
        Assert.Equal(self.Id, id.ProcessId);
        Assert.Equal(SelfSid(), id.UserSid);
        Assert.NotNull(id.ImagePath);
        Assert.NotNull(id.ProcessStartTime);

        // Objects created by an elevated administrator are owned by the Administrators group.
        Assert.True(id.PipeOwnerSid == SelfSid() || id.PipeOwnerSid == "S-1-5-32-544", "Unexpected pipe owner " + id.PipeOwnerSid);
    }

#pragma warning restore CA1416
}

/// <summary>Counts process-wide handles, so it must not run alongside other tests.</summary>
[CollectionDefinition("Serial", DisableParallelization = true)]
public sealed class SerialCollection
{
}

[Collection("Serial")]
public class HandleLeakTests
{
#pragma warning disable CA1416 // Guarded by WindowsFact.
    [WindowsFact]
    public async Task Disconnect_releases_the_peer_process_handle()
    {
        string name = PipeSecurityTests.NewPipeName();
        using IpcHost host = await PipeSecurityTests.StartHostAsync(name, PipeAccess.CurrentUser());
        using Process self = Process.GetCurrentProcess();

        // Warm up first: the thread pool and pipe I/O create handles on first use.
        await ConnectAndDisconnectAsync(name, 20);
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => host.Sessions.Count == 0));
        self.Refresh();
        int before = self.HandleCount;

        // Each connection opens two process handles (host -> client and client -> host). A leak would add 200 here.
        await ConnectAndDisconnectAsync(name, 100);
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => host.Sessions.Count == 0));
        GC.Collect();
        GC.WaitForPendingFinalizers();
        self.Refresh();
        Assert.True(self.HandleCount - before < 60, $"Handle count grew from {before} to {self.HandleCount}.");
    }

    private static async Task ConnectAndDisconnectAsync(string name, int count)
    {
        for (int i = 0; i < count; i++)
        {
            using IpcClient client = new IpcClientBuilder(name).UseNamedPipes().Build();
            await client.ConnectAsync();
            await client.DisconnectAsync();
        }
    }
#pragma warning restore CA1416
}
