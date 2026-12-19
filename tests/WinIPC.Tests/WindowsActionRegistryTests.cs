using System;
using System.Linq;
using System.Threading;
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
    public void Activation_entries_round_trip_and_bad_ones_are_dropped()
    {
        WindowsActionRegistry registry = WindowsActionRegistry.ForTests(_path);
        string exe = System.IO.Path.Combine(Environment.SystemDirectory, "cmd.exe");
        registry.Register(new IpcActionRegistration("a", "exe") { Activation = IpcActivation.Executable(exe, "/c exit 0") });
        registry.Register(new IpcActionRegistration("a", "uri") { Activation = IpcActivation.Uri("contoso-print:start") });
        registry.Register(new IpcActionRegistration("a", "custom") { Activation = IpcActivation.Custom("service:printer") });
        registry.Register(new IpcActionRegistration("a", "none"));

        IpcActionRegistration[] found = registry.Find("a").OrderBy(r => r.Endpoint, StringComparer.Ordinal).ToArray();
        Assert.Equal(new[] { "custom", "exe", "none", "uri" }, found.Select(r => r.Endpoint));
        Assert.Equal(IpcActivationKind.Custom, found[0].Activation!.Kind);
        Assert.Equal(exe, found[1].Activation!.Target);
        Assert.Equal("/c exit 0", found[1].Activation!.Arguments);
        Assert.Null(found[2].Activation);
        Assert.Equal("contoso-print:start", found[3].Activation!.Target);

        // Someone rewrites the entry to a relative path: the activation is dropped, the entry stays usable.
        using (RegistryKey actions = Registry.CurrentUser.OpenSubKey(_path)!)
        {
            using RegistryKey action = actions.OpenSubKey(actions.GetSubKeyNames()[0])!;
            foreach (string name in action.GetSubKeyNames())
            {
                using RegistryKey entry = action.OpenSubKey(name, writable: true)!;
                if ((string)entry.GetValue("Endpoint")! == "exe")
                {
                    entry.SetValue("ActivationTarget", "cmd.exe");
                }
            }
        }

        IpcActionRegistration rewritten = registry.Find("a").Single(r => r.Endpoint == "exe");
        Assert.Null(rewritten.Activation);

        // Registering again without an activation removes the old one.
        registry.Register(new IpcActionRegistration("a", "uri"));
        Assert.Null(registry.Find("a").Single(r => r.Endpoint == "uri").Activation);
    }

    [WindowsFact]
    public async Task The_activator_starts_executables_and_respects_its_policy()
    {
        string exe = System.IO.Path.Combine(Environment.SystemDirectory, "cmd.exe");
        var perUser = new IpcActionRegistration("a", "e") { Activation = IpcActivation.Executable(exe, "/c exit 0"), Scope = IpcActionScope.CurrentUser };
        var machine = new IpcActionRegistration("a", "e") { Activation = IpcActivation.Executable(exe, "/c exit 0"), Scope = IpcActionScope.Machine };

        await new WindowsActivator(allowPerUserEntries: true).ActivateAsync(perUser, CancellationToken.None);
        var strict = new WindowsActivator(allowPerUserEntries: false);
        Assert.False(strict.AllowsPerUserEntries);
        UnauthorizedAccessException refused = await Assert.ThrowsAsync<UnauthorizedAccessException>(() => strict.ActivateAsync(perUser, CancellationToken.None));
        Assert.Contains("machine-wide", refused.Message, StringComparison.Ordinal);
        await strict.ActivateAsync(machine, CancellationToken.None);

        var missing = new IpcActionRegistration("a", "e") { Activation = IpcActivation.Executable(@"C:\WinIPC\does-not-exist.exe"), Scope = IpcActionScope.Machine };
        await Assert.ThrowsAsync<System.IO.FileNotFoundException>(() => strict.ActivateAsync(missing, CancellationToken.None));

        var custom = new IpcActionRegistration("a", "e") { Activation = IpcActivation.Custom("x"), Scope = IpcActionScope.Machine };
        await Assert.ThrowsAsync<NotSupportedException>(() => strict.ActivateAsync(custom, CancellationToken.None));
        var recorder = new RecordingActivator();
        await new WindowsActivator(allowPerUserEntries: false, custom: recorder).ActivateAsync(custom, CancellationToken.None);
        Assert.Same(custom, recorder.Last);

        await Assert.ThrowsAsync<InvalidOperationException>(() => strict.ActivateAsync(new IpcActionRegistration("a", "e") { Scope = IpcActionScope.Machine }, CancellationToken.None));

        // The default decides from this process; CI runners are elevated, desktops usually aren't. Either way it answers.
        _ = WindowsActivator.Default.AllowsPerUserEntries;
    }

    private sealed class RecordingActivator : IIpcActivator
    {
        public IpcActionRegistration? Last { get; private set; }

        public Task ActivateAsync(IpcActionRegistration registration, CancellationToken cancellationToken)
        {
            Last = registration;
            return Task.CompletedTask;
        }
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
