using System;
using System.Diagnostics;
using System.Threading.Tasks;
using WinIPC.Windows;
using WinIPC.Windows.Security;
using Xunit;

namespace WinIPC.Tests;

/// <summary>Security presets, parent-child and liveness over real named pipes. Windows only.</summary>
public class PresetTests
{
    private static readonly IIpcSerializer<string> Str = IpcSerializers.Utf8String;

    private static string NewPipeName() => "winipc-preset-" + Guid.NewGuid().ToString("N");

#pragma warning disable CA1416 // Guarded by WindowsFact.
    private static async Task<IpcHost> StartAsync(string name, IpcSecurityPreset preset)
    {
        IpcHost host = new IpcHostBuilder(name).UseNamedPipes(preset).Build();
        host.Requests.Handle("echo", Str, Str, (string s, IpcRequestContext _) => s);
        await host.StartAsync();
        return host;
    }

    [WindowsFact]
    public async Task SameUserSession_preset_admits_this_process()
    {
        string name = NewPipeName();
        using IpcHost host = await StartAsync(name, IpcSecurityPreset.SameUserSession());
        using IpcClient client = new IpcClientBuilder(name).UseNamedPipes().Build();
        await client.ConnectAsync();
        Assert.Equal("x", (await client.Requests.SendAsync("echo", "x", Str, Str)).Value);
    }

    [WindowsFact]
    public async Task PackagedApps_preset_rejects_an_unpackaged_process()
    {
        string name = NewPipeName();
        using IpcHost host = await StartAsync(name, IpcSecurityPreset.PackagedApps("Contoso.App_8wekyb3d8bbwe"));
        using IpcClient client = new IpcClientBuilder(name).UseNamedPipes().Build();
        IpcHandshakeException ex = await Assert.ThrowsAsync<IpcHandshakeException>(() => client.ConnectAsync());
        Assert.Contains("not allowed", ex.Message, StringComparison.Ordinal);
    }

    [WindowsFact]
    public async Task ParentChild_preset_admits_only_the_prepared_child()
    {
        string name = NewPipeName();
        using IpcHost host = await StartAsync(name, IpcSecurityPreset.ParentChild());

        using IpcClient stranger = new IpcClientBuilder(name).UseNamedPipes().Build();
        await Assert.ThrowsAsync<IpcSecurityMismatchException>(() => stranger.ConnectAsync());

        using IpcChildLaunch launch = host.PrepareChild();
        using IpcClient child = new IpcClientBuilder(name).UseNamedPipes().UseParentSecret(launch.HandleArgument).Build();
        using (Process self = Process.GetCurrentProcess())
        {
            launch.ChildStarted(self.Id);
        }

        await child.ConnectAsync();
        Assert.Equal("x", (await child.Requests.SendAsync("echo", "x", Str, Str)).Value);
    }

    [WindowsFact]
    public void Exit_time_is_reported_only_for_exited_processes()
    {
        using Process self = Process.GetCurrentProcess();
        Assert.Null(WindowsSecurity.GetExitTime(self.SafeHandle));

        using Process shortLived = Process.Start(new ProcessStartInfo("cmd.exe", "/c exit 0") { UseShellExecute = false, CreateNoWindow = true })!;
        shortLived.WaitForExit();
        DateTimeOffset? exited = WindowsSecurity.GetExitTime(shortLived.SafeHandle);
        Assert.NotNull(exited);
        Assert.True(Math.Abs((DateTimeOffset.UtcNow - exited!.Value).TotalMinutes) < 1);
    }

    [WindowsFact]
    public async Task A_live_peer_is_not_reported_as_exited()
    {
        string name = NewPipeName();
        using IpcHost host = await StartAsync(name, IpcSecurityPreset.Default);
        using IpcClient client = new IpcClientBuilder(name).UseNamedPipes().Build();
        await client.ConnectAsync();
        for (int i = 0; i < 20; i++)
        {
            Assert.Equal("x", (await client.Requests.SendAsync("echo", "x", Str, Str)).Value);
        }
    }
#pragma warning restore CA1416
}
