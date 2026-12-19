using System;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.Win32;
using WinIPC.Windows;
using Xunit;

namespace WinIPC.Tests;

#pragma warning disable CA1416 // Guarded by WindowsFact.

/// <summary><see cref="WindowsActionRegistry"/>, under a test key of the current user's hive.</summary>
public sealed class WindowsActionRegistryTests : IDisposable
{
    private readonly string _path = @"Software\WinIPC.Tests\" + Guid.NewGuid().ToString("N");

    public void Dispose()
    {
        if (System.Runtime.InteropServices.RuntimeInformation.IsOSPlatform(System.Runtime.InteropServices.OSPlatform.Windows))
        {
            Registry.CurrentUser.DeleteSubKeyTree(_path, throwOnMissingSubKey: false);
        }
    }

    [WindowsFact]
    public void Registrations_round_trip_through_the_registry()
    {
        WindowsActionRegistry registry = WindowsActionRegistry.ForTests(_path);
        var first = new IpcActionRegistration("com.contoso.Print", "contoso-printer") { AppName = "Contoso Printer", Priority = -3 };
        first.Properties["model"] = "x1";
        first.Properties["Model"] = "names are case-insensitive in the registry";
        registry.Register(new IpcActionRegistration("com.contoso.Print", "other-printer"));
        DateTimeOffset before = DateTimeOffset.UtcNow.AddSeconds(-1);
        registry.Register(new IpcActionRegistration("com.contoso.Print", "contoso-printer") { AppName = "old", Priority = 1 });
        registry.Register(first); // replaces the entry, properties included

        IpcActionRegistration[] found = registry.Find("com.contoso.Print").OrderBy(r => r.Endpoint, StringComparer.Ordinal).ToArray();
        Assert.Equal(new[] { "contoso-printer", "other-printer" }, found.Select(r => r.Endpoint));
        IpcActionRegistration entry = found[0];
        Assert.Equal("com.contoso.Print", entry.Action);
        Assert.Equal("Contoso Printer", entry.AppName);
        Assert.Equal(-3, entry.Priority);
        Assert.Equal(IpcActionScope.CurrentUser, entry.Scope);
        Assert.InRange(entry.RegisteredAt, before, DateTimeOffset.UtcNow.AddSeconds(1));
        Assert.Single(entry.Properties);
        Assert.Null(found[1].AppName);

        // Actions are case-sensitive even though registry keys aren't.
        Assert.Empty(registry.Find("com.contoso.print"));
        Assert.Empty(registry.Find("com.contoso.unknown"));

        Assert.True(registry.Unregister("com.contoso.Print", "other-printer"));
        Assert.False(registry.Unregister("com.contoso.Print", "other-printer"));
        Assert.True(registry.Unregister("com.contoso.Print", "contoso-printer"));
        Assert.Empty(registry.Find("com.contoso.Print"));
        using RegistryKey? actions = Registry.CurrentUser.OpenSubKey(_path);
        Assert.Empty(actions?.GetSubKeyNames() ?? Array.Empty<string>()); // the action's key went with its last entry
    }

    [WindowsFact]
    public void Action_names_with_any_characters_work()
    {
        WindowsActionRegistry registry = WindowsActionRegistry.ForTests(_path);
        const string Odd = @"files\open:*?""<>| ünïcødé";
        registry.Register(new IpcActionRegistration(Odd, @"pipe\with\backslashes"));
        Assert.Equal(@"pipe\with\backslashes", Assert.Single(registry.Find(Odd)).Endpoint);
    }

    [WindowsFact]
    public void Entries_that_do_not_match_their_key_are_ignored()
    {
        WindowsActionRegistry registry = WindowsActionRegistry.ForTests(_path);
        registry.Register(new IpcActionRegistration("a", "good"));
        registry.Register(new IpcActionRegistration("a", "tampered"));
        using (RegistryKey actions = Registry.CurrentUser.OpenSubKey(_path)!)
        {
            string actionKey = Assert.Single(actions.GetSubKeyNames());
            using RegistryKey action = actions.OpenSubKey(actionKey)!;
            foreach (string name in action.GetSubKeyNames())
            {
                using RegistryKey entry = action.OpenSubKey(name, writable: true)!;
                if ((string)entry.GetValue("Endpoint")! == "tampered")
                {
                    entry.SetValue("Endpoint", "redirected"); // no longer matches the key's hash
                }
            }
        }

        Assert.Equal("good", Assert.Single(registry.Find("a")).Endpoint);

        using (RegistryKey actions = Registry.CurrentUser.OpenSubKey(_path)!)
        {
            using RegistryKey action = actions.OpenSubKey(actions.GetSubKeyNames()[0], writable: true)!;
            action.SetValue("Action", "b"); // the key belongs to another action now
        }

        Assert.Empty(registry.Find("a"));
    }

    [WindowsFact]
    public void All_reads_both_hives_and_refuses_writes()
    {
        Assert.Throws<InvalidOperationException>(() => WindowsActionRegistry.All.Register(new IpcActionRegistration("a", "b")));
        Assert.Throws<InvalidOperationException>(() => WindowsActionRegistry.All.Unregister("a", "b"));
        Assert.Empty(WindowsActionRegistry.All.Find("winipc.tests." + Guid.NewGuid().ToString("N")));
    }

    [WindowsFact]
    public async Task A_named_pipe_host_advertises_and_a_router_finds_it()
    {
        WindowsActionRegistry registry = WindowsActionRegistry.ForTests(_path);
        string endpoint = "winipc-test-" + Guid.NewGuid().ToString("N");
        using IpcHost host = new IpcHostBuilder(endpoint).UseNamedPipes()
            .Advertise(registry, o => o.AppName = "Test host", "winipc.tests.echo")
            .Build();
        host.Requests.Handle("winipc.tests.echo", IpcSerializers.Utf8String, IpcSerializers.Utf8String, (string s, IpcRequestContext _) => "echo:" + s);
        await host.StartAsync();

        IpcActionRegistration registration = Assert.Single(registry.Find("winipc.tests.echo"));
        Assert.Equal(endpoint, registration.Endpoint);
        Assert.Equal("Test host", registration.AppName);

        using (var router = new IpcActionRouter(registry, r => new IpcClientBuilder(r.Endpoint).UseNamedPipes().Build()))
        {
            Assert.Equal("echo:hi", (await router.SendAsync("winipc.tests.echo", "hi", IpcSerializers.Utf8String, IpcSerializers.Utf8String)).Value);
        }

        await host.StopAsync();
        Assert.Empty(registry.Find("winipc.tests.echo"));
    }
}

#pragma warning restore CA1416
