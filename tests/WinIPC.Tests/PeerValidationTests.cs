using System;
using System.Diagnostics;
using System.Linq;
using System.Threading.Tasks;
using WinIPC.InMemory;
using Xunit;

namespace WinIPC.Tests;

/// <summary>Peer rules, trusted hosts, permissions and revocation over the in-memory transport.</summary>
public class PeerValidationTests
{
    private static readonly IIpcSerializer<string> Str = IpcSerializers.Utf8String;

    private static int SelfPid()
    {
        using Process self = Process.GetCurrentProcess();
        return self.Id;
    }

    private static IpcAppRule ThisProcess() => IpcAppRule.Custom("this process", c => c.Identity.ProcessId == SelfPid());

    private static void Echo(IpcHost host)
    {
        host.Requests.Handle("files.get", Str, Str, (string s, IpcRequestContext _) => s);
        host.Requests.Handle("admin.reset", Str, Str, (string s, IpcRequestContext _) => "reset");
        host.Commands.Handle("admin.cmd", Str, (string _, IpcCommandContext _) => { });
    }

    [Fact]
    public async Task A_client_that_matches_a_rule_connects()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(Echo, hostOptions: o => o.Security.AllowedApps(r => r.Add(ThisProcess())));
        Assert.Equal("x", (await pair.Client.Requests.SendAsync("files.get", "x", Str, Str)).Value);
        Assert.True(pair.HostSession.HasPermission("anything"));
    }

    [Fact]
    public async Task A_client_no_rule_matches_is_rejected_without_learning_why()
    {
        var transport = new InMemoryTransport();
        var log = new TestLogger();
        using IpcHost host = new IpcHostBuilder("rules").UseInMemory(transport).UseLogger(log)
            .AllowApps(r => r.Package("Contoso.Agent_8wekyb3d8bbwe"))
            .Build();
        var rejected = new TaskCompletionSource<IpcPeerRejectedEventArgs>(TaskCreationOptions.RunContinuationsAsynchronously);
        host.PeerRejected += (_, e) => rejected.TrySetResult(e);
        await host.StartAsync();

        using IpcClient client = new IpcClientBuilder("rules").UseInMemory(transport).Configure(o => o.AppName = "intruder").Build();
        IpcHandshakeException ex = await Assert.ThrowsAsync<IpcHandshakeException>(() => client.ConnectAsync());
        Assert.Contains("not allowed", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("Contoso", ex.Message, StringComparison.Ordinal);

        IpcPeerRejectedEventArgs e = await rejected.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal("intruder", e.ClaimedAppName);
        Assert.Contains("package Contoso.Agent_8wekyb3d8bbwe", e.Reason, StringComparison.Ordinal);
        Assert.True(log.Has(IpcEventIds.PeerRejected));
        Assert.Empty(host.Sessions);
    }

    [Fact]
    public async Task A_throwing_validator_rejects_and_the_host_keeps_running()
    {
        var transport = new InMemoryTransport();
        using IpcHost host = new IpcHostBuilder("throws").UseInMemory(transport)
            .Configure(o => o.Security.PeerValidator = new ThrowingValidator())
            .Build();
        await host.StartAsync();

        using IpcClient client = new IpcClientBuilder("throws").UseInMemory(transport).Build();
        await Assert.ThrowsAsync<IpcHandshakeException>(() => client.ConnectAsync());

        host.UpdatePeerValidator(null);
        using IpcClient second = new IpcClientBuilder("throws").UseInMemory(transport).Build();
        await second.ConnectAsync();
    }

    private sealed class ThrowingValidator : IIpcPeerValidator
    {
        public IpcPeerDecision Validate(IpcPeerCheck peer) => throw new InvalidOperationException("boom");
    }

    [Fact]
    public async Task Missing_permission_returns_Denied_before_NotFound()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(Echo, hostOptions: o => o.Security
            .AllowedApps(r => r.Add(ThisProcess().Grant("files")))
            .RequirePermission("admin.*", "admin")
            .RequirePermission("files.*", "files"));

        Assert.Equal("x", (await pair.Client.Requests.SendAsync("files.get", "x", Str, Str)).Value);
        Assert.Equal(IpcStatus.Denied, (await pair.Client.Requests.SendAsync("admin.reset", "x", Str, Str)).Status);
        Assert.Equal(IpcStatus.Denied, (await pair.Client.Requests.SendAsync("admin.unregistered", "x", Str, Str)).Status);
        Assert.Equal(IpcStatus.NotFound, (await pair.Client.Requests.SendAsync("other.unregistered", "x", Str, Str)).Status);
        Assert.Equal(IpcStatus.Denied, (await pair.Client.Commands.SendAsync("admin.cmd", "x", Str, requireAck: true)).Status);
        Assert.True(pair.HostLog.Has(IpcEventIds.PermissionDenied));
    }

    [Fact]
    public async Task Without_peer_rules_every_permission_is_held()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(Echo, hostOptions: o => o.Security.RequirePermission("admin.*", "admin"));
        Assert.Equal("reset", (await pair.Client.Requests.SendAsync("admin.reset", "x", Str, Str)).Value);
    }

    [Fact]
    public async Task Revoking_access_closes_the_session()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(Echo, hostOptions: o => o.Security.AllowedApps(r => r.Add(ThisProcess())));
        var reason = new TaskCompletionSource<IpcDisconnectReason>(TaskCreationOptions.RunContinuationsAsynchronously);
        pair.Host.PeerDisconnected += (_, e) => reason.TrySetResult(e.Reason);

        pair.Host.UpdateAllowedApps(r => r.Package("Nobody_x"));

        Assert.Equal(IpcDisconnectReason.AccessRevoked, await reason.Task.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => !pair.Client.IsConnected));
        Assert.True(pair.HostLog.Has(IpcEventIds.AccessRevoked));
    }

    [Fact]
    public async Task Updating_rules_changes_permissions_of_live_sessions()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(Echo, hostOptions: o => o.Security
            .AllowedApps(r => r.Add(ThisProcess().Grant("admin")))
            .RequirePermission("admin.*", "admin"));
        Assert.Equal(IpcStatus.Success, (await pair.Client.Requests.SendAsync("admin.reset", "x", Str, Str)).Status);

        pair.Host.UpdateAllowedApps(r => r.Add(ThisProcess().Grant("files")));

        Assert.Equal(IpcStatus.Denied, (await pair.Client.Requests.SendAsync("admin.reset", "x", Str, Str)).Status);
        Assert.True(pair.Client.IsConnected);
    }

    [Fact]
    public async Task A_client_refuses_an_untrusted_host_before_sending_anything()
    {
        var transport = new InMemoryTransport();
        var hostLog = new TestLogger();
        using IpcHost host = new IpcHostBuilder("trust").UseInMemory(transport).UseLogger(hostLog)
            .Configure(o => o.HandshakeTimeout = TimeSpan.FromSeconds(1)).Build();
        await host.StartAsync();

        var clientLog = new TestLogger();
        using IpcClient client = new IpcClientBuilder("trust").UseInMemory(transport).UseLogger(clientLog)
            .TrustHosts(r => r.Package("Contoso.Host_8wekyb3d8bbwe"))
            .Build();

        IpcHandshakeException ex = await Assert.ThrowsAsync<IpcHandshakeException>(() => client.ConnectAsync());
        Assert.Contains("not trusted", ex.Message, StringComparison.Ordinal);
        Assert.True(clientLog.Has(IpcEventIds.HostNotTrusted));

        // The host never got a Hello: its handshake ends because the client hung up.
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => hostLog.Has(IpcEventIds.HandshakeFailed)));
        Assert.Empty(host.Sessions);
    }

    [Fact]
    public async Task A_client_connects_to_a_trusted_host()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(Echo, clientOptions: o => o.Security.AllowedApps(r => r.Add(ThisProcess())));
        Assert.Equal("x", (await pair.Client.Requests.SendAsync("files.get", "x", Str, Str)).Value);
    }

    [Fact]
    public async Task Rules_are_checked_per_connection()
    {
        int calls = 0;
        using InMemoryPair pair = await InMemoryPair.StartAsync(Echo, hostOptions: o => o.Security.AllowedApps(r => r.Custom("count", _ =>
        {
            System.Threading.Interlocked.Increment(ref calls);
            return true;
        })));

        using IpcClient second = new IpcClientBuilder(pair.Host.Endpoint).UseInMemory(pair.Transport).Build();
        await second.ConnectAsync();
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => pair.Host.Sessions.Count == 2));
        Assert.Equal(2, calls);
        Assert.All(pair.Host.Sessions, s => Assert.True(s.IsConnected));
        _ = pair.Host.Sessions.First();
    }
}
