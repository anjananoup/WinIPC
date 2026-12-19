using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Protocol;
using WinIPC.Sessions;
using Xunit;

namespace WinIPC.Tests;

public class EventTests
{
    private static readonly IIpcSerializer<string> Str = IpcSerializers.Utf8String;

    private static async Task<IpcClient> ConnectAnotherAsync(InMemoryPair pair, string appName = "second")
    {
        IpcClient client = new IpcClientBuilder(pair.Host.Endpoint).UseInMemory(pair.Transport).Configure(o => o.AppName = appName).Build();
        await client.ConnectAsync();
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => pair.Host.Sessions.Count >= 2));
        return client;
    }

    [Fact]
    public async Task Host_event_reaches_a_subscribed_client_with_a_host_stamp()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(host => host.Events.Topic("news"));
        var received = new TaskCompletionSource<(string, IpcEventContext)>(TaskCreationOptions.RunContinuationsAsynchronously);
        using IpcSubscription sub = await pair.Client.Events.SubscribeAsync("news", Str, (string s, IpcEventContext ctx) => received.TrySetResult((s, ctx)));

        Assert.Equal(1, pair.Host.Events.Publish("news", "hello", Str));

        (string text, IpcEventContext context) = await received.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal("hello", text);
        Assert.Equal("news", context.Topic);
        Assert.True(context.Sender.IsHost);
        Assert.Equal("test-host", context.Sender.AppName);
        Assert.Same(pair.Client.Session, context.Session);
    }

    [Fact]
    public async Task Events_arrive_in_order()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(host => host.Events.Topic("tick", t => t.MaxQueuedEvents = 1000));
        var received = new ConcurrentQueue<string>();
        using IpcSubscription sub = await pair.Client.Events.SubscribeAsync("tick", Str, (string s, IpcEventContext _) => received.Enqueue(s));

        for (int i = 0; i < 500; i++)
        {
            pair.Host.Events.Publish("tick", i.ToString(CultureInfo.InvariantCulture), Str);
        }

        Assert.True(await TaskTestExtensions.EventuallyAsync(() => received.Count == 500));
        Assert.Equal(Enumerable.Range(0, 500).Select(i => i.ToString(CultureInfo.InvariantCulture)), received);
    }

    [Fact]
    public async Task Undeclared_topic_is_refused_the_same_way_as_a_forbidden_one()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(host => host.Events.Topic("secret", t => t.Subscribe = IpcTopicAccess.HostOnly));

        IpcRequestFailedException unknown = await Assert.ThrowsAsync<IpcRequestFailedException>(() => pair.Client.Events.SubscribeAsync("nope", Str, (string _, IpcEventContext _) => { }));
        IpcRequestFailedException forbidden = await Assert.ThrowsAsync<IpcRequestFailedException>(() => pair.Client.Events.SubscribeAsync("secret", Str, (string _, IpcEventContext _) => { }));

        Assert.Equal(IpcStatus.Denied, unknown.Status);
        Assert.Equal(IpcStatus.Denied, forbidden.Status);
        Assert.Equal(unknown.Message.Replace("nope", "X"), forbidden.Message.Replace("secret", "X"));
        Assert.True(pair.HostLog.Has(IpcEventIds.EventDenied));
        Assert.True(pair.Client.IsConnected);
    }

    [Fact]
    public async Task Clients_cannot_publish_by_default()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(host => host.Events.Topic("news"));
        int local = 0;
        using IpcSubscription sub = pair.Host.Events.Subscribe("news", Str, (string _, IpcEventContext _) => Interlocked.Increment(ref local));

        IpcResult result = await pair.Client.Events.PublishAsync("news", "fake", Str, requireAck: true);

        Assert.Equal(IpcStatus.Denied, result.Status);
        await Task.Delay(100);
        Assert.Equal(0, Volatile.Read(ref local));
    }

    [Fact]
    public async Task Client_event_reaches_other_clients_and_the_host_with_a_verified_sender()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(host => host.Events.Topic("chat", t => t.Publish = IpcTopicAccess.AnyPeer));
        using IpcClient second = await ConnectAnotherAsync(pair);
        var atSecond = new TaskCompletionSource<IpcEventContext>(TaskCreationOptions.RunContinuationsAsynchronously);
        var atHost = new TaskCompletionSource<IpcEventContext>(TaskCreationOptions.RunContinuationsAsynchronously);
        var atPublisher = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        using IpcSubscription s1 = await second.Events.SubscribeAsync("chat", Str, (string _, IpcEventContext ctx) => atSecond.TrySetResult(ctx));
        using IpcSubscription s2 = await pair.Client.Events.SubscribeAsync("chat", Str, (string s, IpcEventContext _) => atPublisher.TrySetResult(s));
        using IpcSubscription s3 = pair.Host.Events.Subscribe("chat", Str, (string _, IpcEventContext ctx) => atHost.TrySetResult(ctx));

        IpcResult result = await pair.Client.Events.PublishAsync("chat", "hi", Str, requireAck: true);

        Assert.True(result.IsSuccess, result.ToString());
        IpcEventContext seen = await atSecond.Task.WaitAsync(TimeSpan.FromSeconds(5));
        IIpcSession publisherOnHost = pair.Host.Sessions.Single(s => s.PeerAppName == "test-client");
        Assert.False(seen.Sender.IsHost);
        Assert.Equal(publisherOnHost.Id, seen.Sender.SessionId);
        Assert.Equal("test-client", seen.Sender.AppName);
        Assert.Equal(publisherOnHost.Peer.ProcessId, seen.Sender.ProcessId);

        IpcEventContext hostSeen = await atHost.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Same(publisherOnHost, hostSeen.Session);
        Assert.Equal("hi", await atPublisher.Task.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task Handlers_on_one_topic_share_one_subscription_on_the_host()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(host => host.Events.Topic("news"));

        IpcSubscription a = await pair.Client.Events.SubscribeAsync("news", Str, (string _, IpcEventContext _) => { });
        IpcSubscription b = await pair.Client.Events.SubscribeAsync("news", Str, (string _, IpcEventContext _) => { });
        Assert.Equal(1, pair.Host.Events.SubscriberCount("news"));

        a.Dispose();
        await Task.Delay(100);
        Assert.Equal(1, pair.Host.Events.SubscriberCount("news"));

        b.Dispose();
        b.Dispose();
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => pair.Host.Events.SubscriberCount("news") == 0));
    }

    [Fact]
    public async Task Sticky_topic_sends_the_last_event_to_a_new_subscriber()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(host => host.Events.Topic("state", t => t.Sticky = true));
        pair.Host.Events.Publish("state", "old", Str);
        pair.Host.Events.Publish("state", "current", Str);

        var received = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        using IpcSubscription sub = await pair.Client.Events.SubscribeAsync("state", Str, (string s, IpcEventContext _) => received.TrySetResult(s));

        Assert.Equal("current", await received.Task.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task Permission_topics_check_the_grant_and_drop_subscribers_whose_access_is_revoked()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(
            host => host.Events.Topic("alerts", t =>
            {
                t.Subscribe = IpcTopicAccess.Permission;
                t.SubscribePermission = "alerts.read";
            }),
            hostOptions: o => o.Security.AllowedApps(r => r.Add(IpcAppRule.AnyProcess().Grant("alerts.read"))));
        int count = 0;
        using IpcSubscription sub = await pair.Client.Events.SubscribeAsync("alerts", Str, (string _, IpcEventContext _) => Interlocked.Increment(ref count));
        pair.Host.Events.Publish("alerts", "1", Str);
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => Volatile.Read(ref count) == 1));

        pair.Host.UpdateAllowedApps(r => r.Add(IpcAppRule.AnyProcess().Grant("other")));
        Assert.Equal(0, pair.Host.Events.Publish("alerts", "2", Str));
        Assert.Equal(0, pair.Host.Events.SubscriberCount("alerts"));
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => pair.ClientLog.Has(IpcEventIds.EventDenied)));
        await Assert.ThrowsAsync<IpcRequestFailedException>(() => pair.Client.Events.SubscribeAsync("alerts", Str, (string _, IpcEventContext _) => { }));
        Assert.Equal(1, Volatile.Read(ref count));
    }

    [Fact]
    public async Task Publishing_too_fast_or_too_large_is_refused()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(host => host.Events.Topic("chat", t =>
        {
            t.Publish = IpcTopicAccess.AnyPeer;
            t.PublishRatePerSecond = 1;
            t.PublishBurst = 2;
            t.MaxMessageSize = 16;
        }));

        Assert.Equal(IpcStatus.Error, (await pair.Client.Events.PublishAsync("chat", new string('x', 17), Str, requireAck: true)).Status);
        Assert.True((await pair.Client.Events.PublishAsync("chat", "1", Str, requireAck: true)).IsSuccess);
        Assert.True((await pair.Client.Events.PublishAsync("chat", "2", Str, requireAck: true)).IsSuccess);
        Assert.Equal(IpcStatus.Busy, (await pair.Client.Events.PublishAsync("chat", "3", Str, requireAck: true)).Status);
        Assert.Throws<IpcException>(() => pair.Host.Events.Publish("chat", new string('x', 17), Str));
    }

    [Fact]
    public async Task Subscriptions_per_session_are_limited()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(
            host => host.Events.Topic("a").Topic("b"),
            hostOptions: o => o.MaxSubscriptionsPerSession = 1);

        using IpcSubscription a = await pair.Client.Events.SubscribeAsync("a", Str, (string _, IpcEventContext _) => { });
        IpcRequestFailedException ex = await Assert.ThrowsAsync<IpcRequestFailedException>(() => pair.Client.Events.SubscribeAsync("b", Str, (string _, IpcEventContext _) => { }));
        Assert.Equal(IpcStatus.Busy, ex.Status);
    }

    [Fact]
    public async Task Disconnect_removes_the_sessions_subscriptions()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(host => host.Events.Topic("news"));
        using IpcSubscription sub = await pair.Client.Events.SubscribeAsync("news", Str, (string _, IpcEventContext _) => { });
        Assert.Equal(1, pair.Host.Events.SubscriberCount("news"));

        await pair.Client.DisconnectAsync();

        Assert.True(await TaskTestExtensions.EventuallyAsync(() => pair.Host.Events.SubscriberCount("news") == 0));
    }

    [Fact]
    public async Task Subscriptions_made_before_connecting_or_before_a_reconnect_are_sent_on_connect()
    {
        var transport = new InMemoryTransport();
        using IpcHost host = new IpcHostBuilder("re").UseInMemory(transport).Build();
        host.Events.Topic("news");
        await host.StartAsync();
        using IpcClient client = new IpcClientBuilder("re").UseInMemory(transport).Build();
        var received = new ConcurrentQueue<string>();
        using IpcSubscription sub = await client.Events.SubscribeAsync("news", Str, (string s, IpcEventContext _) => received.Enqueue(s));

        await client.ConnectAsync();
        Assert.Equal(1, host.Events.SubscriberCount("news"));
        host.Events.Publish("news", "first", Str);
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => received.Count == 1));

        await client.DisconnectAsync();
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => host.Events.SubscriberCount("news") == 0));
        await client.ConnectAsync();
        Assert.Equal(1, host.Events.SubscriberCount("news"));
        host.Events.Publish("news", "second", Str);
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => received.Count == 2));
    }

    [Fact]
    public async Task Failing_event_handler_is_logged_and_later_events_still_arrive()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(host => host.Events.Topic("news"));
        var good = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        using IpcSubscription sub = await pair.Client.Events.SubscribeAsync("news", Str, (string s, IpcEventContext _) =>
        {
            if (s == "bad")
            {
                throw new InvalidOperationException("oops");
            }

            good.TrySetResult(s);
        });

        pair.Host.Events.Publish("news", "bad", Str);
        pair.Host.Events.Publish("news", "good", Str);

        Assert.Equal("good", await good.Task.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.True(pair.ClientLog.Has(IpcEventIds.EventHandlerFailed));
    }

    [Fact]
    public async Task Received_events_are_bounded_by_bytes_while_handlers_are_slow()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(
            host => host.Events.Topic("big", t =>
            {
                t.MaxMessageSize = 32 * 1024;
                t.MaxQueuedEvents = 100;
            }),
            clientOptions: o => o.MaxQueuedReceivedEventBytes = 64 * 1024);
        var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var received = new ConcurrentQueue<string>();
        using IpcSubscription sub = await pair.Client.Events.SubscribeAsync("big", Str, async (string s, IpcEventContext _, CancellationToken _) =>
        {
            await gate.Task.ConfigureAwait(false);
            received.Enqueue(s.Substring(0, 2));
        });

        // 20 KB each: the first is held by the blocked handler (it still counts), the next two fit, the rest don't.
        string Body(int i) => i.ToString("D2", CultureInfo.InvariantCulture) + new string('x', 20_000);
        for (int i = 0; i < 10; i++)
        {
            Assert.Equal(1, pair.Host.Events.Publish("big", Body(i), Str));
        }

        Assert.True(await TaskTestExtensions.EventuallyAsync(() => pair.ClientLog.Entries.Count(e => e.EventId == IpcEventIds.EventDropped) == 7));
        Assert.Contains(pair.ClientLog.Entries, e => e.EventId == IpcEventIds.EventDropped && e.Message.IndexOf("bytes", StringComparison.Ordinal) >= 0);

        gate.SetResult(true);
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => received.Count == 3));
        Assert.Equal(new[] { "00", "01", "02" }, received);

        // Handled events give their bytes back: three more fit again.
        for (int i = 10; i < 13; i++)
        {
            pair.Host.Events.Publish("big", Body(i), Str);
            Assert.True(await TaskTestExtensions.EventuallyAsync(() => received.Count == i - 6));
        }

        Assert.Equal(new[] { "00", "01", "02", "10", "11", "12" }, received);
        Assert.Equal(7, pair.ClientLog.Entries.Count(e => e.EventId == IpcEventIds.EventDropped));
    }

    [Fact]
    public async Task An_event_larger_than_the_byte_budget_still_arrives_when_nothing_is_queued()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(
            host => host.Events.Topic("big", t => t.MaxMessageSize = 32 * 1024),
            clientOptions: o => o.MaxQueuedReceivedEventBytes = 1024);
        var received = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        using IpcSubscription sub = await pair.Client.Events.SubscribeAsync("big", Str, (string s, IpcEventContext _) => received.TrySetResult(s.Length));

        pair.Host.Events.Publish("big", new string('x', 20_000), Str);

        Assert.Equal(20_000, await received.Task.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.False(pair.ClientLog.Has(IpcEventIds.EventDropped));
    }

    [Fact]
    public void Event_byte_budget_must_be_positive()
    {
        Assert.Throws<ArgumentException>(() => new IpcClientBuilder("x").UseInMemory(new InMemoryTransport()).Configure(o => o.MaxQueuedReceivedEventBytes = 0).Build());
    }

    [Fact]
    public async Task Topic_declaration_is_validated()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(host => host.Events.Topic("news"));
        Assert.Throws<InvalidOperationException>(() => pair.Host.Events.Topic("news"));
        Assert.Throws<ArgumentException>(() => pair.Host.Events.Topic("p", t => t.Publish = IpcTopicAccess.Permission));
        Assert.Throws<ArgumentException>(() => pair.Host.Events.Topic("q", t => t.MaxQueuedEvents = 0));
        Assert.Throws<ArgumentException>(() => pair.Host.Events.Publish("undeclared", "x", Str));
        Assert.Throws<ArgumentException>(() => pair.Host.Events.Subscribe("undeclared", Str, (string _, IpcEventContext _) => { }));
    }

    [Fact]
    public async Task Slow_consumer_is_disconnected_when_the_topic_says_so()
    {
        var transport = new AbuseTests.StallingTransport(new InMemoryTransport());
        using IpcHost host = new IpcHostBuilder("slow").UseTransport(transport).Configure(o => o.KeepAliveInterval = TimeSpan.Zero).Build();
        host.Events.Topic("firehose", t =>
        {
            t.SlowConsumer = IpcSlowConsumerPolicy.Disconnect;
            t.MaxQueuedEvents = 8;
        });
        var disconnected = new TaskCompletionSource<IpcDisconnectReason>(TaskCreationOptions.RunContinuationsAsynchronously);
        host.PeerDisconnected += (_, e) => disconnected.TrySetResult(e.Reason);
        await host.StartAsync();
        using IpcClient client = new IpcClientBuilder("slow").UseTransport(transport).Configure(o => o.KeepAliveInterval = TimeSpan.Zero).Build();
        await client.ConnectAsync();
        using IpcSubscription sub = await client.Events.SubscribeAsync("firehose", Str, (string _, IpcEventContext _) => { });

        // The write loop batches queued frames (up to 64 KB) into its first, stalled write, so a fixed number of small
        // events may never fill the queue past its limit. Publish until the consumer is cut off.
        transport.StallWrites = true;
        var publishing = System.Diagnostics.Stopwatch.StartNew();
        for (int i = 0; !disconnected.Task.IsCompleted && publishing.Elapsed < TimeSpan.FromSeconds(5); i++)
        {
            host.Events.Publish("firehose", "x", Str);
            if (i % 100 == 99)
            {
                await Task.Delay(1);
            }
        }

        Assert.Equal(IpcDisconnectReason.SlowConsumer, await disconnected.Task.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task Event_frames_sent_to_the_host_are_a_protocol_violation()
    {
        var transport = new InMemoryTransport();
        using IpcHost host = new IpcHostBuilder("raw-ev").UseInMemory(transport).Build();
        host.Events.Topic("news");
        var disconnected = new TaskCompletionSource<IpcDisconnectReason>(TaskCreationOptions.RunContinuationsAsynchronously);
        host.PeerDisconnected += (_, e) => disconnected.TrySetResult(e.Reason);
        await host.StartAsync();

        using IIpcConnection raw = await transport.ConnectAsync("raw-ev", TimeSpan.FromSeconds(5), CancellationToken.None);
        (FrameMac? mac, long seq) = await RawHandshake.RunAsync(raw.Stream);
        byte[] payload = EventCodec.Encode(new IpcEventSender(true, 0, 1, null, "forged host"), new byte[] { 1 });
        byte[] frame = FrameCodec.Encode(FrameKind.Event, FrameFlags.None, ++seq, 0, 0, FrameCodec.EncodeAction("news"), payload, mac);
        await raw.Stream.WriteAsync(frame, 0, frame.Length);

        Assert.Equal(IpcDisconnectReason.ProtocolViolation, await disconnected.Task.WaitAsync(TimeSpan.FromSeconds(5)));
    }
}

public class EventInternalsTests
{
    [Fact]
    public void Event_sender_round_trips_and_rejects_garbage()
    {
        var sender = new IpcEventSender(false, 42, 1234, "Contoso.App_abc", "app");
        byte[] body = { 9, 8, 7 };
        byte[] payload = EventCodec.Encode(sender, body);

        IpcEventSender decoded = EventCodec.Decode(payload, out int offset);
        Assert.False(decoded.IsHost);
        Assert.Equal(42, decoded.SessionId);
        Assert.Equal(1234, decoded.ProcessId);
        Assert.Equal("Contoso.App_abc", decoded.PackageFamilyName);
        Assert.Equal("app", decoded.AppName);
        Assert.Equal(body, payload.Skip(offset).ToArray());

        Assert.Throws<IpcProtocolViolationException>(() => EventCodec.Decode(new byte[5], out _));
        byte[] truncated = payload.Take(16).ToArray();
        Assert.Throws<IpcProtocolViolationException>(() => EventCodec.Decode(truncated, out _));
        byte[] badFlags = (byte[])payload.Clone();
        badFlags[0] = 0x80;
        Assert.Throws<IpcProtocolViolationException>(() => EventCodec.Decode(badFlags, out _));
    }

    [Fact]
    public void Outbox_applies_the_slow_consumer_policies_per_topic()
    {
        var box = new EventOutbox();
        OutgoingFrame F(int n) => new OutgoingFrame(FrameKind.Event, n);

        Assert.Equal(EventEnqueueResult.Queued, box.Enqueue("a", F(1), 2, IpcSlowConsumerPolicy.DropOldest));
        Assert.Equal(EventEnqueueResult.Queued, box.Enqueue("b", F(2), 2, IpcSlowConsumerPolicy.DropNewest));
        Assert.Equal(EventEnqueueResult.Queued, box.Enqueue("a", F(3), 2, IpcSlowConsumerPolicy.DropOldest));
        Assert.Equal(EventEnqueueResult.QueuedDroppedOldest, box.Enqueue("a", F(4), 2, IpcSlowConsumerPolicy.DropOldest));
        Assert.Equal(EventEnqueueResult.Queued, box.Enqueue("b", F(5), 2, IpcSlowConsumerPolicy.DropNewest));
        Assert.Equal(EventEnqueueResult.DroppedNewest, box.Enqueue("b", F(6), 2, IpcSlowConsumerPolicy.DropNewest));
        Assert.Equal(EventEnqueueResult.Overflow, box.Enqueue("b", F(7), 2, IpcSlowConsumerPolicy.Disconnect));

        var order = new List<long>();
        while (box.TryDequeue(out OutgoingFrame f))
        {
            order.Add(f.CorrelationId);
        }

        Assert.Equal(new long[] { 2, 3, 4, 5 }, order);

        // Space frees up as events are written.
        Assert.Equal(EventEnqueueResult.Queued, box.Enqueue("a", F(8), 2, IpcSlowConsumerPolicy.Disconnect));
        box.Close();
        Assert.Equal(EventEnqueueResult.Closed, box.Enqueue("a", F(9), 2, IpcSlowConsumerPolicy.DropOldest));
        Assert.False(box.TryDequeue(out _));
    }
}

public class EventLoadTests
{
    [Fact]
    public async Task Hundred_clients_receive_ten_thousand_events_each_and_nothing_is_left_behind()
    {
        const int Clients = 100;
        const int Events = 10_000;
        var transport = new InMemoryTransport();
        using IpcHost host = new IpcHostBuilder("load").UseInMemory(transport).Configure(o => o.MaxConnections = Clients).Build();
        host.Events.Topic("tick", t =>
        {
            t.MaxQueuedEvents = Events;
            t.SlowConsumer = IpcSlowConsumerPolicy.Disconnect; // any loss would show up as a disconnect
        });
        await host.StartAsync();

        int[] counts = new int[Clients];
        var clients = new IpcClient[Clients];
        for (int i = 0; i < Clients; i++)
        {
            int index = i;
            clients[i] = new IpcClientBuilder("load").UseInMemory(transport).Configure(o => o.MaxQueuedReceivedEvents = Events).Build();
            await clients[i].ConnectAsync();
            await clients[i].Events.SubscribeAsync("tick", IpcSerializers.Bytes, (byte[] _, IpcEventContext _) => Interlocked.Increment(ref counts[index]));
        }

        var watch = System.Diagnostics.Stopwatch.StartNew();
        for (int e = 0; e < Events; e++)
        {
            Assert.Equal(Clients, host.Events.Publish("tick", BitConverter.GetBytes(e), IpcSerializers.Bytes));
        }

        Assert.True(await TaskTestExtensions.EventuallyAsync(() => Enumerable.Range(0, Clients).All(i => Volatile.Read(ref counts[i]) == Events), 60_000), $"received: min {counts.Min()}, max {counts.Max()}");
        watch.Stop();
        Assert.True(clients.All(c => c.IsConnected));

        foreach (IpcClient client in clients)
        {
            client.Dispose();
        }

        Assert.True(await TaskTestExtensions.EventuallyAsync(() => host.Sessions.Count == 0 && host.Events.SubscriberCount("tick") == 0, 10_000));
    }
}
