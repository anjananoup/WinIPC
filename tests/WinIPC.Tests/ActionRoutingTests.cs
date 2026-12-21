using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace WinIPC.Tests;

/// <summary>Action registries, host advertising and <see cref="IpcActionRouter"/> over the in-memory transport.</summary>
public sealed class ActionRoutingTests : IDisposable
{
    private const string Print = "com.contoso.print";
    private static readonly IIpcSerializer<string> Str = IpcSerializers.Utf8String;
    private readonly InMemoryTransport _transport = new();
    private readonly InMemoryActionRegistry _registry = new();
    private readonly List<IpcHost> _hosts = new();
    private readonly TestLogger _routerLog = new();
    private int _clientsCreated;

    public void Dispose()
    {
        foreach (IpcHost host in _hosts)
        {
            host.Dispose();
        }
    }

    private async Task<IpcHost> StartHostAsync(string endpoint, string reply, Action<IpcHostBuilder>? configure = null, IpcHandshake? handshake = null, bool handler = true)
    {
        var builder = new IpcHostBuilder(endpoint).UseInMemory(_transport).Configure(o =>
        {
            o.KeepAliveInterval = TimeSpan.Zero;
            o.AppName = endpoint + "-app";
            if (handshake is not null)
            {
                o.Security.Handshake = handshake;
            }
        });
        configure?.Invoke(builder);
        IpcHost host = builder.Build();
        if (handler)
        {
            host.Requests.Handle(Print, Str, Str, (string s, IpcRequestContext _) => reply + ":" + s);
            host.Commands.Handle(Print, Str, (string s, IpcCommandContext _) => Received.Enqueue(reply + ":" + s));
        }

        _hosts.Add(host);
        await host.StartAsync();
        return host;
    }

    private System.Collections.Concurrent.ConcurrentQueue<string> Received { get; } = new();

    private IpcActionRouter NewRouter(Action<IpcActionRouterOptions>? configure = null, IpcHandshake? handshake = null)
    {
        var options = new IpcActionRouterOptions { CandidateTimeout = TimeSpan.FromSeconds(2), Logger = _routerLog };
        configure?.Invoke(options);
        return new IpcActionRouter(_registry, r =>
        {
            Interlocked.Increment(ref _clientsCreated);
            return new IpcClientBuilder(r.Endpoint).UseInMemory(_transport).Configure(o =>
            {
                o.KeepAliveInterval = TimeSpan.Zero;
                o.ConnectTimeout = TimeSpan.FromSeconds(5);
                if (handshake is not null)
                {
                    o.Security.Handshake = handshake;
                }
            }).Build();
        }, options);
    }

    private void Register(string endpoint, int priority = 0)
        => _registry.Register(new IpcActionRegistration(Print, endpoint) { Priority = priority });

    // ------------------------------------------------------------------ registries and ordering

    [Fact]
    public void Registrations_are_copied_replaced_and_removed()
    {
        var registration = new IpcActionRegistration(Print, "printer") { AppName = "Printer", Priority = 3 };
        registration.Properties["kind"] = "laser";
        _registry.Register(registration);
        registration.Priority = 99; // the registry kept a copy

        IpcActionRegistration found = Assert.Single(_registry.Find(Print));
        Assert.Equal("printer", found.Endpoint);
        Assert.Equal("Printer", found.AppName);
        Assert.Equal(3, found.Priority);
        Assert.Equal("laser", found.Properties["kind"]);
        Assert.Equal(IpcActionScope.CurrentUser, found.Scope);
        Assert.NotEqual(default, found.RegisteredAt);

        _registry.Register(new IpcActionRegistration(Print, "printer") { Priority = 5 });
        Assert.Equal(5, Assert.Single(_registry.Find(Print)).Priority);
        Assert.Empty(_registry.Find(Print.ToUpperInvariant())); // case-sensitive, like actions
        Assert.True(_registry.Unregister(Print, "printer"));
        Assert.False(_registry.Unregister(Print, "printer"));
        Assert.Empty(_registry.Find(Print));
    }

    [Fact]
    public void Registrations_check_their_values()
    {
        Assert.Throws<ArgumentException>(() => new IpcActionRegistration(string.Empty, "x"));
        Assert.Throws<ArgumentException>(() => new IpcActionRegistration(new string('a', 257), "x"));
        Assert.Throws<ArgumentException>(() => new IpcActionRegistration("a", " "));
        var tooMany = new IpcActionRegistration("a", "x");
        for (int i = 0; i < 33; i++)
        {
            tooMany.Properties["p" + i] = "v";
        }

        Assert.Throws<ArgumentException>(() => _registry.Register(tooMany));
        Assert.Throws<ArgumentException>(() => _registry.Register(new IpcActionRegistration("a", "x") { AppName = new string('n', 257) }));
    }

    [Fact]
    public void The_default_order_is_priority_then_machine_then_oldest()
    {
        DateTimeOffset t0 = DateTimeOffset.UtcNow;
        var candidates = new List<IpcActionRegistration>
        {
            new(Print, "user-new") { Scope = IpcActionScope.CurrentUser, RegisteredAt = t0.AddMinutes(5) },
            new(Print, "user-old") { Scope = IpcActionScope.CurrentUser, RegisteredAt = t0 },
            new(Print, "machine") { Scope = IpcActionScope.Machine, RegisteredAt = t0.AddMinutes(10) },
            new(Print, "preferred") { Scope = IpcActionScope.CurrentUser, Priority = 1, RegisteredAt = t0.AddMinutes(20) },
        };

        Assert.Equal(new[] { "preferred", "machine", "user-old", "user-new" }, IpcActionRouterOptions.DefaultOrder(candidates).Select(c => c.Endpoint));
    }

    [Fact]
    public void Resolve_applies_the_filter_and_custom_order()
    {
        Register("a");
        Register("b", priority: 5);
        Register("c");
        using IpcActionRouter router = NewRouter(o =>
        {
            o.Filter = r => r.Endpoint != "c";
            o.Order = list => list.OrderBy(r => r.Endpoint, StringComparer.Ordinal);
        });

        Assert.Equal(new[] { "a", "b" }, router.Resolve(Print).Select(r => r.Endpoint));
        Assert.Empty(router.Resolve("nothing.registered"));
        Assert.Throws<ArgumentException>(() => router.Resolve(string.Empty));
    }

    [Fact]
    public void Router_options_are_checked()
    {
        Assert.Throws<ArgumentException>(() => new IpcActionRouter(_registry, _ => null!, new IpcActionRouterOptions { CandidateTimeout = TimeSpan.Zero }));
        Assert.Throws<ArgumentNullException>(() => new IpcActionRouter(null!, _ => null!));
        Assert.Throws<ArgumentNullException>(() => new IpcActionRouter(_registry, null!));
    }

    // ------------------------------------------------------------------ routing

    [Fact]
    public async Task A_request_reaches_the_only_registered_app()
    {
        await StartHostAsync("printer", "p");
        Register("printer");
        using IpcActionRouter router = NewRouter();

        IpcResult<string> result = await router.SendAsync(Print, "doc", Str, Str);
        Assert.Equal("p:doc", result.Value);
        Assert.Equal("p:doc2", (await router.SendAsync(Print, "doc2", Str, Str)).Value);
        Assert.Equal(1, _clientsCreated); // the connection is reused
        Assert.True(_routerLog.Has(IpcEventIds.ActionRouted));
    }

    [Fact]
    public async Task Apps_that_are_not_running_are_skipped()
    {
        await StartHostAsync("running", "r");
        Register("gone", priority: 10); // ranks first but has no host
        Register("running");
        using IpcActionRouter router = NewRouter();

        Assert.Equal("r:x", (await router.SendAsync(Print, "x", Str, Str)).Value);
        Assert.True(_routerLog.Has(IpcEventIds.ActionCandidateSkipped));
        Assert.Contains("'gone'", _routerLog.Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Skipped_candidates_are_audited_by_the_router()
    {
        await StartHostAsync("running-a", "r");
        Register("gone-a", priority: 10);
        Register("running-a");
        var sink = new AuditTests.RecordingSink();
        using IpcActionRouter router = NewRouter(o => o.AuditSink = sink);

        Assert.Equal("r:x", (await router.SendAsync(Print, "x", Str, Str)).Value);
        IpcSecurityAuditEvent e = Assert.Single(sink.Events, x => x.EventId == IpcEventIds.ActionCandidateSkipped);
        Assert.Equal(IpcSecurityAuditSource.Router, e.Source);
        Assert.Equal(IpcSecurityAuditCategory.Activation, e.Category);
        Assert.Contains("'gone-a'", e.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(sink.Events, x => x.EventId == IpcEventIds.ActionRouted);   // ordinary routing isn't audited
        Assert.True(_routerLog.Has(IpcEventIds.ActionCandidateSkipped));
    }

    [Fact]
    public async Task Untrusted_hosts_are_skipped_before_the_client_sends_anything()
    {
        if (!Protocol.KeyAgreement.IsSupported)
        {
            return;
        }

        // An app of the same user registered itself first and with a higher priority; it can't sign with the pinned key.
        using IpcHostKey realKey = IpcHostKey.Create();
        using IpcHostKey squatterKey = IpcHostKey.Create();
        await StartHostAsync("squatter", "evil", handshake: IpcHandshake.HostKey(squatterKey));
        await StartHostAsync("real", "real", handshake: IpcHandshake.HostKey(realKey));
        Register("squatter", priority: 100);
        Register("real");
        using IpcActionRouter router = NewRouter(handshake: IpcHandshake.PinnedHostKey(realKey.PublicKey));

        Assert.Equal("real:secret", (await router.SendAsync(Print, "secret", Str, Str)).Value);
        Assert.Contains("is not pinned", _routerLog.Text, StringComparison.Ordinal);
        Assert.DoesNotContain(Received, r => r.StartsWith("evil", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_host_without_the_handler_is_a_stale_registration_and_is_skipped()
    {
        await StartHostAsync("stale", "s", handler: false);
        await StartHostAsync("fresh", "f");
        Register("stale", priority: 1);
        Register("fresh");
        using (IpcActionRouter router = NewRouter())
        {
            Assert.Equal("f:x", (await router.SendAsync(Print, "x", Str, Str)).Value);
            Assert.Contains("no handler", _routerLog.Text, StringComparison.Ordinal);
        }

        _registry.Unregister(Print, "fresh");
        using (IpcActionRouter router = NewRouter())
        {
            // Nothing better: the caller gets the NotFound answer.
            Assert.Equal(IpcStatus.NotFound, (await router.SendAsync(Print, "x", Str, Str)).Status);
        }

        using (IpcActionRouter router = NewRouter(o => o.SkipHostsWithoutHandler = false))
        {
            _registry.Register(new IpcActionRegistration(Print, "fresh"));
            Assert.Equal(IpcStatus.NotFound, (await router.SendAsync(Print, "x", Str, Str)).Status);
        }
    }

    [Fact]
    public async Task Routing_failures_say_what_was_tried()
    {
        using IpcActionRouter router = NewRouter();
        IpcRoutingException none = await Assert.ThrowsAsync<IpcRoutingException>(() => router.SendAsync(Print, "x", Str, Str));
        Assert.Contains("No app is registered", none.Message, StringComparison.Ordinal);

        Register("gone-1");
        Register("gone-2");
        IpcRoutingException unreachable = await Assert.ThrowsAsync<IpcRoutingException>(() => router.SendCommandAsync(Print, "x", Str));
        Assert.Contains("'gone-1'", unreachable.Message, StringComparison.Ordinal);
        Assert.Contains("'gone-2'", unreachable.Message, StringComparison.Ordinal);
        Assert.True(_routerLog.Has(IpcEventIds.ActionNotRouted));
    }

    [Fact]
    public async Task A_dropped_connection_is_made_again()
    {
        IpcHost first = await StartHostAsync("printer", "v1");
        Register("printer");
        using IpcActionRouter router = NewRouter();
        Assert.Equal("v1:x", (await router.SendAsync(Print, "x", Str, Str)).Value);
        IpcClient old = await router.ConnectAsync(Print);

        await first.StopAsync();
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => !old.IsConnected));
        await StartHostAsync("printer", "v2");
        IpcClient client = await router.ConnectAsync(Print);
        Assert.NotSame(old, client);
        Assert.True(client.IsConnected);
        Assert.Equal("v2:y", (await router.SendAsync(Print, "y", Str, Str)).Value);
        Assert.Equal(2, _clientsCreated);
    }

    [Fact]
    public async Task Commands_can_go_to_every_registered_app()
    {
        await StartHostAsync("a", "a");
        await StartHostAsync("b", "b");
        Register("a");
        Register("b");
        Register("gone");
        var counting = new CountingSerializer();
        using IpcActionRouter router = NewRouter();

        IReadOnlyList<KeyValuePair<IpcActionRegistration, IpcResult>> results = await router.SendCommandToAllAsync(Print, "hello", counting, requireAck: true);
        Assert.Equal(new[] { "a", "b" }, results.Select(r => r.Key.Endpoint).OrderBy(e => e, StringComparer.Ordinal));
        Assert.All(results, r => Assert.True(r.Value.IsSuccess));
        Assert.Equal(1, counting.Calls); // serialized once for every app
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => Received.Count == 2));
        Assert.Equal(new[] { "a:hello", "b:hello" }, Received.OrderBy(r => r, StringComparer.Ordinal));
    }

    [Fact]
    public async Task Pooled_payloads_are_taken_once_even_when_routing_retries_or_fails()
    {
        IpcHost stale = await StartHostAsync("stale", "s", handler: false);
        IpcHost fresh = await StartHostAsync("fresh", "f", handler: false);
        fresh.Requests.Handle(Print, IpcSerializers.Payload, IpcSerializers.Payload, (IpcPayload p, IpcRequestContext _) => p);
        Register("stale", priority: 1);
        Register("fresh");
        using IpcActionRouter router = NewRouter();

        IpcPayload request = IpcPayload.CopyOf(new byte[] { 1, 2, 3 });
        IpcResult<IpcPayload> echoed = await router.SendAsync(Print, request, IpcSerializers.Payload, IpcSerializers.Payload);
        using (IpcPayload response = echoed.Value!)
        {
            Assert.Equal(new byte[] { 1, 2, 3 }, response.Span.ToArray());
        }

        Assert.Throws<ObjectDisposedException>(() => request.Span.ToArray()); // handed over, as with any send

        IpcPayload unsent = IpcPayload.CopyOf(new byte[] { 9 });
        await Assert.ThrowsAsync<IpcRoutingException>(() => router.SendAsync("no.such.action", unsent, IpcSerializers.Payload, IpcSerializers.Payload));
        Assert.Throws<ObjectDisposedException>(() => unsent.Span.ToArray());
        _ = stale;
    }

    // ------------------------------------------------------------------ advertising

    [Fact]
    public async Task Hosts_advertise_while_they_run()
    {
        var log = new TestLogger();
        IpcHost host = await StartHostAsync("printer", "p", b => b
            .UseLogger(log)
            .Advertise(_registry, o => { o.Priority = 7; o.Properties["model"] = "x1"; }, Print, "com.contoso.missing"));

        IpcActionRegistration registration = Assert.Single(_registry.Find(Print));
        Assert.Equal("printer", registration.Endpoint);
        Assert.Equal("printer-app", registration.AppName);
        Assert.Equal(7, registration.Priority);
        Assert.Equal("x1", registration.Properties["model"]);
        Assert.Single(_registry.Find("com.contoso.missing"));
        Assert.Contains("has no request or command handler", log.Text, StringComparison.Ordinal);

        using (IpcActionRouter router = NewRouter())
        {
            Assert.Equal("p:x", (await router.SendAsync(Print, "x", Str, Str)).Value);
        }

        await host.StopAsync();
        Assert.Empty(_registry.Find(Print));
        Assert.Empty(_registry.Find("com.contoso.missing"));
    }

    [Fact]
    public async Task Registrations_can_outlive_the_host_and_disposal_withdraws_the_rest()
    {
        var kept = new InMemoryActionRegistry(IpcActionScope.Machine);
        IpcHost host = await StartHostAsync("printer", "p", b => b
            .Advertise(kept, o => { o.KeepAfterStop = true; o.AppName = "Printer"; }, Print)
            .Advertise(_registry, Print));
        Assert.Single(kept.Find(Print));
        Assert.Single(_registry.Find(Print));

        host.Dispose();
        IpcActionRegistration left = Assert.Single(kept.Find(Print));
        Assert.Equal("Printer", left.AppName);
        Assert.Equal(IpcActionScope.Machine, left.Scope);
        Assert.Empty(_registry.Find(Print));
    }

    [Fact]
    public async Task A_registry_that_refuses_stops_the_host_from_starting()
    {
        IpcHost host = new IpcHostBuilder("refused").UseInMemory(_transport)
            .Advertise(_registry, "first.action")
            .Advertise(new RefusingRegistry(), Print)
            .Build();
        _hosts.Add(host);

        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => host.StartAsync());
        Assert.False(host.IsRunning);
        Assert.Empty(_registry.Find("first.action")); // what was registered before the failure is removed
        await Assert.ThrowsAsync<TimeoutException>(() => _transport.ConnectAsync("refused", TimeSpan.FromMilliseconds(100), CancellationToken.None));
    }

    [Fact]
    public void Advertise_checks_its_arguments()
    {
        var builder = new IpcHostBuilder("x").UseInMemory(_transport);
        Assert.Throws<ArgumentNullException>(() => builder.Advertise(null!, Print));
        Assert.Throws<ArgumentException>(() => builder.Advertise(_registry));
        Assert.Throws<ArgumentException>(() => builder.Advertise(_registry, string.Empty));
        Assert.Throws<ArgumentException>(() => builder.Advertise(_registry, o => o.AppName = new string('n', 300), Print));
    }

    private sealed class RefusingRegistry : IIpcActionRegistry
    {
        public void Register(IpcActionRegistration registration) => throw new UnauthorizedAccessException("no");

        public bool Unregister(string action, string endpoint) => false;

        public IReadOnlyList<IpcActionRegistration> Find(string action) => Array.Empty<IpcActionRegistration>();
    }

    private sealed class CountingSerializer : IIpcSerializer<string>
    {
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        public byte[] Serialize(string value)
        {
            Interlocked.Increment(ref _calls);
            return System.Text.Encoding.UTF8.GetBytes(value);
        }

        public string Deserialize(ReadOnlySpan<byte> data) => System.Text.Encoding.UTF8.GetString(data.ToArray());
    }
}
