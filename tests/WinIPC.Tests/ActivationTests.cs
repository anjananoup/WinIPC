using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace WinIPC.Tests;

/// <summary>Starting apps that handle an action (<see cref="IpcActivation"/>, <see cref="IIpcActivator"/>, the router's activation).</summary>
public sealed class ActivationTests : IDisposable
{
    private const string Print = "com.contoso.print";
    private static readonly IIpcSerializer<string> Str = IpcSerializers.Utf8String;
    private static readonly bool Windows = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);
    private readonly InMemoryTransport _transport = new();
    private readonly InMemoryActionRegistry _registry = new();
    private readonly List<IpcHost> _hosts = new();
    private readonly TestLogger _log = new();

    private static string AnExecutable => Windows ? @"C:\Program Files\Contoso\printer.exe" : "/opt/contoso/printer";

    public void Dispose()
    {
        lock (_hosts)
        {
            foreach (IpcHost host in _hosts)
            {
                host.Dispose();
            }
        }
    }

    private async Task<IpcHost> StartHostAsync(string endpoint, bool handler = true)
    {
        IpcHost host = new IpcHostBuilder(endpoint).UseInMemory(_transport).Configure(o => o.KeepAliveInterval = TimeSpan.Zero).Build();
        if (handler)
        {
            host.Requests.Handle(Print, Str, Str, (string s, IpcRequestContext _) => endpoint + ":" + s);
        }

        lock (_hosts)
        {
            _hosts.Add(host);
        }

        await host.StartAsync();
        return host;
    }

    private void Register(string endpoint, IpcActivation? activation, int priority = 0)
        => _registry.Register(new IpcActionRegistration(Print, endpoint) { Activation = activation, Priority = priority });

    private IpcActionRouter NewRouter(IIpcActivator? activator, TimeSpan? activationTimeout = null)
        => new(_registry, r => new IpcClientBuilder(r.Endpoint).UseInMemory(_transport).Configure(o =>
        {
            o.KeepAliveInterval = TimeSpan.Zero;
            o.ConnectTimeout = TimeSpan.FromMilliseconds(500);
        }).Build(), new IpcActionRouterOptions
        {
            Activator = activator,
            // Generous for a running host's handshake on a loaded test machine; a host that isn't running still fails
            // within the client's 500 ms ConnectTimeout, so this doesn't slow the "not running" cases.
            CandidateTimeout = TimeSpan.FromSeconds(5),
            ActivationTimeout = activationTimeout ?? TimeSpan.FromSeconds(10),
            Logger = _log,
        });

    // ------------------------------------------------------------------ activation entries

    [Fact]
    public void Executable_entries_must_be_absolute_local_paths()
    {
        IpcActivation exe = IpcActivation.Executable(AnExecutable, "--background");
        Assert.Equal(IpcActivationKind.Executable, exe.Kind);
        Assert.Equal(AnExecutable, exe.Target);
        Assert.Equal("--background", exe.Arguments);
        Assert.Null(IpcActivation.Executable(AnExecutable, string.Empty).Arguments);

        Assert.Throws<ArgumentException>(() => IpcActivation.Executable("printer.exe"));         // PATH search
        Assert.Throws<ArgumentException>(() => IpcActivation.Executable(@"bin\printer.exe"));    // relative
        Assert.Throws<ArgumentException>(() => IpcActivation.Executable(@"\\server\share\p.exe")); // network share
        Assert.Throws<ArgumentException>(() => IpcActivation.Executable("//server/share/p.exe"));
        Assert.Throws<ArgumentException>(() => IpcActivation.Executable(AnExecutable + "\" --evil"));
        Assert.Throws<ArgumentException>(() => IpcActivation.Executable(AnExecutable, new string('a', 1025)));
        Assert.Throws<ArgumentException>(() => IpcActivation.Executable(" "));
        if (Windows)
        {
            Assert.Throws<ArgumentException>(() => IpcActivation.Executable("/Windows/notepad.exe")); // relative to the current drive
        }
    }

    [Fact]
    public void Uri_and_custom_entries_are_checked()
    {
        Assert.Equal("contoso-print:open?doc=1", IpcActivation.Uri("contoso-print:open?doc=1").Target);
        Assert.Throws<ArgumentException>(() => IpcActivation.Uri("not a uri"));
        Assert.Throws<ArgumentException>(() => IpcActivation.Uri("file:///C:/Windows/notepad.exe"));
        Assert.Throws<ArgumentException>(() => IpcActivation.Uri(Windows ? @"C:\Windows\notepad.exe" : "/usr/bin/env"));
        Assert.Equal("service:printer", IpcActivation.Custom("service:printer").Target);
        Assert.Throws<ArgumentException>(() => IpcActivation.Custom(string.Empty));

        Assert.Null(IpcActivation.From(IpcActivationKind.None, null, null));
        Assert.Equal("--x", IpcActivation.From(IpcActivationKind.Executable, AnExecutable, "--x")!.Arguments);
        Assert.Equal(IpcActivationKind.Uri, IpcActivation.From(IpcActivationKind.Uri, "ab:c", null)!.Kind);
        Assert.Throws<ArgumentException>(() => IpcActivation.From((IpcActivationKind)9, "x", null));
        Assert.Throws<ArgumentException>(() => IpcActivation.From(IpcActivationKind.Executable, "relative.exe", null));

        var registration = new IpcActionRegistration(Print, "p") { Activation = IpcActivation.Uri("ab:c") };
        Assert.Same(registration.Activation, registration.Clone().Activation);
        _registry.Register(registration);
        Assert.Equal("ab:c", Assert.Single(_registry.Find(Print)).Activation!.Target);
        Assert.Throws<ArgumentException>(() => IpcActivation.Uri("c:foo")); // one letter: a drive, not a scheme
    }

    // ------------------------------------------------------------------ router

    [Fact]
    public async Task An_app_that_is_not_running_is_started_and_receives_the_request()
    {
        Register("printer", IpcActivation.Uri("contoso-print:start"));
        var activator = new FakeActivator(this, startDelay: TimeSpan.FromMilliseconds(300));
        using IpcActionRouter router = NewRouter(activator);

        // Several callers at once: the app is started once, every message arrives, and callers don't each wait out the
        // candidate timeout (1 s) of the app that isn't running yet.
        var clock = System.Diagnostics.Stopwatch.StartNew();
        IpcResult<string>[] results = await Task.WhenAll(Enumerable.Range(0, 5).Select(i => router.SendAsync(Print, "doc" + i, Str, Str)));
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(4), clock.Elapsed.ToString());
        Assert.Equal(Enumerable.Range(0, 5).Select(i => "printer:doc" + i), results.Select(r => r.Value));
        Assert.Equal(1, activator.Calls);
        Assert.True(_log.Has(IpcEventIds.ActionAppActivated));

        // Running now: no more starts.
        Assert.Equal("printer:again", (await router.SendAsync(Print, "again", Str, Str)).Value);
        Assert.Equal(1, activator.Calls);
    }

    [Fact]
    public async Task Running_apps_are_used_before_any_app_is_started()
    {
        await StartHostAsync("running");
        Register("startable", IpcActivation.Uri("contoso-print:start"), priority: 10);
        Register("running", activation: null);
        var activator = new FakeActivator(this);
        using IpcActionRouter router = NewRouter(activator);

        Assert.Equal("running:x", (await router.SendAsync(Print, "x", Str, Str)).Value);
        Assert.Equal(0, activator.Calls);
    }

    [Fact]
    public async Task A_failed_start_moves_on_to_the_next_startable_app()
    {
        Register("broken", IpcActivation.Custom("broken"), priority: 10);
        Register("silent", IpcActivation.Custom("silent"), priority: 5);
        Register("good", IpcActivation.Custom("good"));
        var activator = new FakeActivator(this) { Fail = "broken", NeverListen = "silent" };
        using IpcActionRouter router = NewRouter(activator, activationTimeout: TimeSpan.FromSeconds(1));

        Assert.True((await router.SendCommandAsync(Print, "x", Str, requireAck: true)).IsSuccess);
        Assert.Equal(new[] { "broken", "silent", "good" }, activator.Started);
        Assert.True(_log.Has(IpcEventIds.ActionActivationFailed));
        Assert.Contains("started but didn't answer within 1 s", _log.Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task When_nothing_starts_the_error_says_why()
    {
        Register("broken", IpcActivation.Custom("broken"));
        Register("plain", activation: null);
        using IpcActionRouter router = NewRouter(new FakeActivator(this) { Fail = "broken" });

        IpcRoutingException ex = await Assert.ThrowsAsync<IpcRoutingException>(() => router.ConnectAsync(Print));
        Assert.Contains("starting it failed: refused by test", ex.Message, StringComparison.Ordinal);
        Assert.Contains("'plain'", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_an_activator_nothing_is_started()
    {
        Register("printer", IpcActivation.Uri("contoso-print:start"));
        using IpcActionRouter router = NewRouter(activator: null);
        await Assert.ThrowsAsync<IpcRoutingException>(() => router.SendAsync(Print, "x", Str, Str));
    }

    [Fact]
    public async Task Broadcasts_and_hosts_without_the_handler_do_not_start_apps()
    {
        await StartHostAsync("stale", handler: false);
        Register("stale", activation: null, priority: 1);
        Register("startable", IpcActivation.Uri("contoso-print:start"));
        var activator = new FakeActivator(this);
        using IpcActionRouter router = NewRouter(activator);

        Assert.Equal(IpcStatus.NotFound, (await router.SendAsync(Print, "x", Str, Str)).Status);
        IReadOnlyList<KeyValuePair<IpcActionRegistration, IpcResult>> reached = await router.SendCommandToAllAsync(Print, "x", Str);
        Assert.DoesNotContain(reached, r => r.Key.Endpoint == "startable");
        Assert.Equal(0, activator.Calls);
    }

    [Fact]
    public async Task Advertised_registrations_carry_the_activation()
    {
        IpcActivation activation = IpcActivation.Executable(AnExecutable, "--background");
        IpcHost host = new IpcHostBuilder("printer").UseInMemory(_transport)
            .Advertise(_registry, o => { o.Activation = activation; o.KeepAfterStop = true; }, Print)
            .Build();
        _hosts.Add(host);
        await host.StartAsync();
        await host.StopAsync();

        Assert.Same(activation, Assert.Single(_registry.Find(Print)).Activation);
    }

    [Fact]
    public void Activation_timeouts_are_checked()
    {
        Assert.Throws<ArgumentException>(() => new IpcActionRouter(_registry, _ => null!, new IpcActionRouterOptions { ActivationTimeout = TimeSpan.FromMilliseconds(10) }));
        Assert.Throws<ArgumentException>(() => new IpcActionRouter(_registry, _ => null!, new IpcActionRouterOptions { ActivationTimeout = TimeSpan.FromHours(1) }));
    }

    /// <summary>Starts an in-memory host for the registration's endpoint, after a delay.</summary>
    private sealed class FakeActivator : IIpcActivator
    {
        private readonly ActivationTests _owner;
        private readonly TimeSpan _startDelay;
        private int _calls;

        public FakeActivator(ActivationTests owner, TimeSpan? startDelay = null)
        {
            _owner = owner;
            _startDelay = startDelay ?? TimeSpan.Zero;
        }

        public int Calls => Volatile.Read(ref _calls);

        public List<string> Started { get; } = new();

        public string? Fail { get; set; }

        public string? NeverListen { get; set; }

        public Task ActivateAsync(IpcActionRegistration registration, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _calls);
            lock (Started)
            {
                Started.Add(registration.Endpoint);
            }

            Assert.NotNull(registration.Activation);
            if (registration.Endpoint == Fail)
            {
                throw new InvalidOperationException("refused by test");
            }

            if (registration.Endpoint != NeverListen)
            {
                // Like a real app: it starts listening a little later, while the router waits.
                _ = Task.Run(async () =>
                {
                    await Task.Delay(_startDelay, CancellationToken.None);
                    IpcHost host = await _owner.StartHostAsync(registration.Endpoint);
                    host.Commands.Handle(Print, Str, (string _, IpcCommandContext _) => { });
                }, CancellationToken.None);
            }

            return Task.CompletedTask;
        }
    }
}
