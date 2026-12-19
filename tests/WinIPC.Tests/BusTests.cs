using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.InMemory;
using WinIPC.Windows;
using Xunit;

#pragma warning disable CA1416 // Windows-only code runs only in [WindowsFact] tests.

namespace WinIPC.Tests;

public sealed class BusTests : IDisposable
{
    private static readonly IIpcSerializer<string> Str = IpcSerializers.Utf8String;
    private readonly InMemoryTransport _transport = new();
    private readonly List<IpcBus> _buses = new();

    private static string NewName() => "test-" + Guid.NewGuid().ToString("N");

    public void Dispose()
    {
        foreach (IpcBus bus in _buses)
        {
            bus.Dispose();
        }
    }

    private IpcBus Member(string name, Action<IpcBusOptions>? extra = null)
    {
        var bus = new IpcBus(name, o =>
        {
            o.Election = InMemoryBusElection.Shared;
            o.ConfigureHost = h => h.UseInMemory(_transport);
            o.ConfigureClient = c => c.UseInMemory(_transport).Configure(x => x.ConnectTimeout = TimeSpan.FromMilliseconds(500));
            o.RetryDelay = TimeSpan.FromMilliseconds(50);
            extra?.Invoke(o);
        });
        bus.Topic("news");
        _buses.Add(bus);
        return bus;
    }

    private static async Task StartAllAsync(params IpcBus[] buses)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await Task.WhenAll(buses.Select(b => b.StartAsync(timeout.Token)));
    }

    [Fact]
    public void Options_and_names_are_validated()
    {
        Assert.Throws<ArgumentException>(() => new IpcBus("ok", o => { }));
        Assert.Throws<ArgumentException>(() => new IpcBus("ok", o => o.Election = InMemoryBusElection.Shared));
        Assert.Throws<ArgumentException>(() => Member("bad name"));
        Assert.Throws<ArgumentException>(() => Member("bad\\name"));
        Assert.Throws<ArgumentException>(() => Member(new string('a', 101)));
        Assert.Throws<ArgumentException>(() => Member("ok", o => o.RetryDelay = TimeSpan.Zero));

        IpcBus bus = Member(NewName());
        Assert.Equal("winipc.bus." + bus.Name, bus.Endpoint);
        Assert.Throws<ArgumentException>(() => bus.Topic(" "));
    }

    [Fact]
    public async Task One_member_becomes_broker_and_every_member_gets_events()
    {
        string name = NewName();
        IpcBus a = Member(name), b = Member(name), c = Member(name);
        var received = new ConcurrentDictionary<string, ConcurrentBag<string>>();
        foreach ((string id, IpcBus bus) in new[] { ("a", a), ("b", b), ("c", c) })
        {
            ConcurrentBag<string> bag = received.GetOrAdd(id, _ => new ConcurrentBag<string>());
            await bus.SubscribeAsync<string>("news", Str, (s, _) => bag.Add(s)).ConfigureAwait(true);
        }

        await StartAllAsync(a, b, c);
        Assert.Equal(1, new[] { a, b, c }.Count(x => x.IsBroker));

        Assert.True((await c.PublishAsync("news", "hello", Str, requireAck: true)).IsSuccess);
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => received.Values.All(bag => bag.Contains("hello"))));
    }

    [Fact]
    public async Task Another_member_takes_over_when_the_broker_leaves()
    {
        string name = NewName();
        IpcBus a = Member(name), b = Member(name), c = Member(name);
        var bReceived = new ConcurrentBag<string>();
        var cReceived = new ConcurrentBag<string>();
        await b.SubscribeAsync<string>("news", Str, (s, _) => bReceived.Add(s));
        await c.SubscribeAsync<string>("news", Str, (s, _) => cReceived.Add(s));
        await StartAllAsync(a);
        Assert.True(a.IsBroker);
        await StartAllAsync(b, c);
        Assert.False(b.IsBroker || c.IsBroker);

        int tookOver = 0;
        b.BrokerChanged += (_, isBroker) => { if (isBroker) { Interlocked.Increment(ref tookOver); } };
        c.BrokerChanged += (_, isBroker) => { if (isBroker) { Interlocked.Increment(ref tookOver); } };
        a.Dispose();
        Assert.False(a.IsBroker);

        // IsBroker turns true just before BrokerChanged is raised, so wait for both.
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => (b.IsBroker || c.IsBroker) && Volatile.Read(ref tookOver) == 1, 10000));
        Assert.False(b.IsBroker && c.IsBroker);
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => b.IsConnected && c.IsConnected, 10000));

        // Subscriptions were renewed with the new broker. Publish until it is delivered: right after a failover the
        // publisher's own subscription may still be on its way.
        Assert.True(await TaskTestExtensions.EventuallyAsync(() =>
        {
            _ = b.PublishAsync("news", "after failover", Str).Result;
            return cReceived.Contains("after failover") && bReceived.Contains("after failover");
        }, 10000));
    }

    [Fact]
    public async Task A_throwing_BrokerChanged_handler_doesnt_stop_the_election()
    {
        string name = NewName();
        IpcBus a = Member(name), b = Member(name);
        a.BrokerChanged += (_, _) => throw new InvalidOperationException("app bug");
        b.BrokerChanged += (_, _) => throw new InvalidOperationException("app bug");
        await StartAllAsync(a);
        Assert.True(a.IsBroker);
        await StartAllAsync(b);

        a.Dispose();
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => b.IsBroker && b.IsConnected, 10000));
        Assert.True((await b.PublishAsync("news", "still here", Str, requireAck: true)).IsSuccess);
    }

    [Fact]
    public async Task Publishing_to_an_undeclared_topic_is_denied()
    {
        IpcBus a = Member(NewName());
        await StartAllAsync(a);

        IpcResult result = await a.PublishAsync("not-declared", "x", Str, requireAck: true);

        Assert.Equal(IpcStatus.Denied, result.Status);
    }

    [Fact]
    public async Task The_bus_must_be_started_before_use_and_topics_declared_before_start()
    {
        IpcBus a = Member(NewName());
        await Assert.ThrowsAsync<InvalidOperationException>(() => a.PublishAsync("news", "x", Str));
        await StartAllAsync(a);
        Assert.Throws<InvalidOperationException>(() => a.Topic("late"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => a.StartAsync());

        a.Dispose();
        await Assert.ThrowsAsync<InvalidOperationException>(() => a.StartAsync());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => a.PublishAsync("news", "x", Str));
        a.Dispose(); // twice is fine
    }

    [Fact]
    public async Task Publishing_without_a_broker_gives_up_after_the_wait()
    {
        string name = NewName();

        // Hold the election so no member can become broker.
        using IDisposable held = await InMemoryBusElection.Shared.AcquireAsync(name, CancellationToken.None);
        IpcBus a = Member(name, o => o.PublishWaitTimeout = TimeSpan.FromMilliseconds(300));
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => a.StartAsync(cts.Token));

        IpcResult result = await a.PublishAsync("news", "x", Str);
        Assert.Equal(IpcStatus.Disconnected, result.Status);
        Assert.False(a.IsBroker);
    }

    [Fact]
    public async Task In_memory_election_hands_over_and_honours_cancellation()
    {
        string name = NewName();
        IDisposable first = await InMemoryBusElection.Shared.AcquireAsync(name, CancellationToken.None);
        Task<IDisposable> second = InMemoryBusElection.Shared.AcquireAsync(name, CancellationToken.None);
        using var cts = new CancellationTokenSource(100);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => InMemoryBusElection.Shared.AcquireAsync(name, cts.Token));
        Assert.False(second.IsCompleted);

        first.Dispose();
        first.Dispose();
        (await second.WaitAsync(TimeSpan.FromSeconds(5))).Dispose();
    }

    // ---------------------------------------------------------------- Windows

    private static IpcBus PipeMember(string name)
    {
        var bus = new IpcBus(name, o =>
        {
            o.UseNamedPipes(configurePipes: p => p.Access = PipeAccess.CurrentUser());
            o.ConfigureClient += c => c.Configure(x => x.ConnectTimeout = TimeSpan.FromSeconds(1));
            o.RetryDelay = TimeSpan.FromMilliseconds(50);
        });
        bus.Topic("news");
        return bus;
    }

    [WindowsFact]
    public async Task Named_pipe_bus_fails_over_with_the_named_mutex()
    {
        string name = NewName();
        using IpcBus a = PipeMember(name);
        using IpcBus b = PipeMember(name);
        var received = new ConcurrentBag<string>();
        await b.SubscribeAsync<string>("news", Str, (s, _) => received.Add(s));
        using (var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20)))
        {
            await a.StartAsync(timeout.Token);
            await b.StartAsync(timeout.Token);
        }

        Assert.True(a.IsBroker);
        Assert.True((await a.PublishAsync("news", "one", Str, requireAck: true)).IsSuccess);
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => received.Contains("one")));

        a.Dispose();
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => b.IsBroker && b.IsConnected, 15000));
        Assert.True(await TaskTestExtensions.EventuallyAsync(() =>
        {
            _ = b.PublishAsync("news", "two", Str).Result;
            return received.Contains("two");
        }, 10000));
    }

    [WindowsFact]
    public async Task An_abandoned_mutex_is_taken_over()
    {
        string name = NewName();
        var election = new WindowsBusElection();

        // A "broker" thread that ends without releasing, as when its process dies.
        var thread = new Thread(() =>
        {
            var crashed = new Mutex(false, election.MutexName(name));
            crashed.WaitOne();
        });
        thread.Start();
        thread.Join();

        using IDisposable lease = await election.AcquireAsync(name, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));
    }

    [WindowsFact]
    public async Task Windows_election_waits_and_hands_over()
    {
        string name = NewName();
        var election = new WindowsBusElection();
        IDisposable first = await election.AcquireAsync(name, CancellationToken.None);
        Task<IDisposable> second = election.AcquireAsync(name, CancellationToken.None);
        using var cts = new CancellationTokenSource(200);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => election.AcquireAsync(name, cts.Token));
        await Task.Delay(100);
        Assert.False(second.IsCompleted);

        first.Dispose();
        (await second.WaitAsync(TimeSpan.FromSeconds(5))).Dispose();
        Assert.StartsWith(@"Local\WinIPC.Bus.", election.MutexName(name), StringComparison.Ordinal);
        Assert.StartsWith(@"Global\", new WindowsBusElection(IpcBusScope.Machine).MutexName(name), StringComparison.Ordinal);
    }

    [WindowsFact]
    public async Task A_mutex_this_user_cant_open_is_refused()
    {
        string name = NewName();

        // Another account created the mutex first, with a descriptor that grants this user nothing (only SYSTEM). The
        // creator's own handle has full access; everyone else is checked against the descriptor.
        var squatter = new WindowsBusElection(mutexSddl: "D:P(A;;GA;;;SY)");
        using IDisposable held = await squatter.AcquireAsync(name, CancellationToken.None);

        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => new WindowsBusElection().AcquireAsync(name, CancellationToken.None));
        Assert.Throws<ArgumentException>(() => new WindowsBusElection(mutexSddl: " "));
        Assert.Throws<ArgumentOutOfRangeException>(() => new WindowsBusElection((IpcBusScope)5));
    }
}
