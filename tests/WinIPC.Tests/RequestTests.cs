using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace WinIPC.Tests;

public class RequestTests
{
    private static readonly IIpcSerializer<string> Str = IpcSerializers.Utf8String;

    [Fact]
    public async Task Request_returns_the_handler_response()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(host =>
            host.Requests.Handle("echo", Str, Str, (string s, IpcRequestContext ctx) => "echo:" + s));

        IpcResult<string> result = await pair.Client.Requests.SendAsync("echo", "hi", Str, Str);

        Assert.True(result.IsSuccess, result.ToString());
        Assert.Equal("echo:hi", result.Value);
    }

    [Fact]
    public async Task Handler_sees_the_sender_and_action()
    {
        IpcRequestContext? seen = null;
        using InMemoryPair pair = await InMemoryPair.StartAsync(host =>
            host.Requests.Handle("who", IpcSerializers.Void, Str, (IpcVoid _, IpcRequestContext ctx) =>
            {
                seen = ctx;
                return ctx.Session.PeerAppName;
            }));

        IpcResult<string> result = await pair.Client.Requests.SendAsync("who", IpcVoid.Value, IpcSerializers.Void, Str);

        Assert.Equal("test-client", result.Value);
        Assert.Equal("who", seen!.Action);
        Assert.NotNull(seen.Sender.ProcessId);
        Assert.Equal("test-host", pair.Client.Session!.PeerAppName);
    }

    [Fact]
    public async Task Unknown_action_returns_NotFound()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync();

        IpcResult<string> result = await pair.Client.Requests.SendAsync("missing", "x", Str, Str);

        Assert.Equal(IpcStatus.NotFound, result.Status);
        Assert.Throws<IpcRequestFailedException>(() => result.GetValueOrThrow());
    }

    [Fact]
    public async Task IpcHandlerException_returns_its_code_and_message()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(host =>
            host.Requests.Handle<string, string>("fail", Str, Str, (s, ctx) => throw new IpcHandlerException(1042, "user not found")));

        IpcResult<string> result = await pair.Client.Requests.SendAsync("fail", "x", Str, Str);

        Assert.Equal(IpcStatus.Error, result.Status);
        Assert.Equal(1042, result.ErrorCode);
        Assert.Equal("user not found", result.ErrorMessage);
    }

    [Fact]
    public async Task Unexpected_exception_details_are_hidden_by_default()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(host =>
            host.Requests.Handle<string, string>("boom", Str, Str, (s, ctx) => throw new InvalidOperationException("secret connection string")));

        IpcResult<string> result = await pair.Client.Requests.SendAsync("boom", "x", Str, Str);

        Assert.Equal(IpcStatus.Error, result.Status);
        Assert.Equal(IpcErrorCodes.HandlerFailed, result.ErrorCode);
        Assert.DoesNotContain("secret", result.ErrorMessage, StringComparison.Ordinal);
        Assert.True(pair.HostLog.Has(IpcEventIds.RequestHandlerFailed));
    }

    [Fact]
    public async Task Exception_details_are_sent_when_enabled()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(
            host => host.Requests.Handle<string, string>("boom", Str, Str, (s, ctx) => throw new InvalidOperationException("detail")),
            hostOptions: o => o.IncludeExceptionDetails = true);

        IpcResult<string> result = await pair.Client.Requests.SendAsync("boom", "x", Str, Str);

        Assert.Contains("detail", result.ErrorMessage, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Invalid_request_payload_returns_InvalidPayload()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(host =>
            host.Requests.Handle("num", new ThrowingSerializer(), Str, (int n, IpcRequestContext ctx) => n.ToString(System.Globalization.CultureInfo.InvariantCulture)));

        IpcResult<string> result = await pair.Client.Requests.SendAsync("num", "not a number", Str, Str);

        Assert.Equal(IpcStatus.Error, result.Status);
        Assert.Equal(IpcErrorCodes.InvalidPayload, result.ErrorCode);
    }

    [Fact]
    public async Task Caller_timeout_returns_Timeout_and_cancels_the_handler()
    {
        var handlerCancelled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using InMemoryPair pair = await InMemoryPair.StartAsync(host =>
            host.Requests.Handle("slow", Str, Str, async (string s, IpcRequestContext ctx, CancellationToken ct) =>
            {
                await WaitUntilCancelledAsync(ct, handlerCancelled);
                return s;
            }));

        IpcResult<string> result = await pair.Client.Requests.SendAsync("slow", "x", Str, Str, timeout: TimeSpan.FromMilliseconds(200));

        Assert.Equal(IpcStatus.Timeout, result.Status);
        Assert.True(await handlerCancelled.Task.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task Per_action_timeout_applies_when_no_call_timeout_is_given()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(
            host => host.Requests.Handle("slow", Str, Str, async (string s, IpcRequestContext ctx, CancellationToken ct) =>
            {
                await Task.Delay(Timeout.Infinite, ct);
                return s;
            }),
            clientOptions: o => o.ActionTimeouts["slow"] = TimeSpan.FromMilliseconds(150));

        IpcResult<string> result = await pair.Client.Requests.SendAsync("slow", "x", Str, Str);

        Assert.Equal(IpcStatus.Timeout, result.Status);
    }

    [Fact]
    public async Task Handler_timeout_returns_Timeout_from_the_host()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(host =>
            host.Requests.Handle(
                "slow",
                Str,
                Str,
                async (string s, IpcRequestContext ctx, CancellationToken ct) =>
                {
                    await Task.Delay(Timeout.Infinite, ct);
                    return s;
                },
                timeout: TimeSpan.FromMilliseconds(100)));

        IpcResult<string> result = await pair.Client.Requests.SendAsync("slow", "x", Str, Str, timeout: TimeSpan.FromSeconds(10));

        Assert.Equal(IpcStatus.Timeout, result.Status);
        Assert.Contains("handler", result.ErrorMessage, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Caller_cancellation_throws_and_cancels_the_handler()
    {
        var started = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var handlerCancelled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using InMemoryPair pair = await InMemoryPair.StartAsync(host =>
            host.Requests.Handle("slow", Str, Str, async (string s, IpcRequestContext ctx, CancellationToken ct) =>
            {
                started.TrySetResult(true);
                await WaitUntilCancelledAsync(ct, handlerCancelled);
                return s;
            }));

        using var cts = new CancellationTokenSource();
        Task<IpcResult<string>> call = pair.Client.Requests.SendAsync("slow", "x", Str, Str, cancellationToken: cts.Token);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call);
        Assert.True(await handlerCancelled.Task.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task Too_many_concurrent_requests_returns_Busy()
    {
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var started = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using InMemoryPair pair = await InMemoryPair.StartAsync(
            host => host.Requests.Handle("hold", Str, Str, async (string s, IpcRequestContext ctx, CancellationToken ct) =>
            {
                started.TrySetResult(true);
                await release.Task;
                return s;
            }),
            hostOptions: o => o.MaxConcurrentRequests = 1);

        Task<IpcResult<string>> first = pair.Client.Requests.SendAsync("hold", "1", Str, Str);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        IpcResult<string> second = await pair.Client.Requests.SendAsync("hold", "2", Str, Str);
        release.SetResult(true);

        Assert.Equal(IpcStatus.Busy, second.Status);
        Assert.True((await first).IsSuccess);
    }

    [Fact]
    public async Task Many_concurrent_requests_all_complete()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(host =>
            host.Requests.Handle("echo", Str, Str, async (string s, IpcRequestContext ctx, CancellationToken ct) =>
            {
                await Task.Yield();
                return s;
            }),
            hostOptions: o => o.MaxConcurrentRequests = 1000);

        IpcResult<string>[] results = await Task.WhenAll(
            Enumerable.Range(0, 500).Select(i => pair.Client.Requests.SendAsync("echo", i.ToString(System.Globalization.CultureInfo.InvariantCulture), Str, Str)));

        for (int i = 0; i < results.Length; i++)
        {
            Assert.Equal(i.ToString(System.Globalization.CultureInfo.InvariantCulture), results[i].Value);
        }
    }

    [Fact]
    public async Task Host_can_send_requests_to_the_client()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(registerClient: client =>
            client.Requests.Handle("client.ping", Str, Str, (string s, IpcRequestContext ctx) => "pong:" + s));

        IpcResult<string> result = await pair.HostSession.Requests.SendAsync("client.ping", "1", Str, Str);

        Assert.Equal("pong:1", result.Value);
    }

    [Fact]
    public async Task Message_larger_than_the_peer_limit_is_refused_before_sending()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(hostOptions: o => o.MaxMessageSize = 4096);

        await Assert.ThrowsAsync<IpcException>(() => pair.Client.Requests.SendAsync("x", new byte[5000], IpcSerializers.Bytes, IpcSerializers.Bytes));
        Assert.True(pair.Client.IsConnected);
    }

    [Fact]
    public async Task Large_message_within_the_limit_round_trips()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(host =>
            host.Requests.Handle("len", IpcSerializers.Bytes, IpcSerializers.Bytes, (byte[] b, IpcRequestContext ctx) => b));
        byte[] data = new byte[4 * 1024 * 1024];
        new Random(1).NextBytes(data);

        IpcResult<byte[]> result = await pair.Client.Requests.SendAsync("len", data, IpcSerializers.Bytes, IpcSerializers.Bytes);

        Assert.Equal(data, result.Value);
    }

    [Fact]
    public async Task Pending_request_returns_Disconnected_when_the_host_stops()
    {
        var started = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using InMemoryPair pair = await InMemoryPair.StartAsync(host =>
            host.Requests.Handle("hang", Str, Str, async (string s, IpcRequestContext ctx, CancellationToken ct) =>
            {
                started.TrySetResult(true);
                await Task.Delay(Timeout.Infinite, ct);
                return s;
            }));

        Task<IpcResult<string>> call = pair.Client.Requests.SendAsync("hang", "x", Str, Str);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await pair.Host.StopAsync();

        IpcResult<string> result = await call.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(IpcStatus.Disconnected, result.Status);
    }

    [Fact]
    public async Task Sending_without_a_connection_returns_Disconnected()
    {
        IpcClient client = new IpcClientBuilder("nobody").UseInMemory(new InMemoryTransport()).Build();
        IpcResult<string> result = await client.Requests.SendAsync("x", "y", Str, Str);
        Assert.Equal(IpcStatus.Disconnected, result.Status);
        client.Dispose();
    }

    [Fact]
    public async Task Handlers_run_on_the_configured_synchronization_context()
    {
        var context = new RecordingSynchronizationContext();
        using InMemoryPair pair = await InMemoryPair.StartAsync(
            host => host.Requests.Handle("ctx", Str, Str, (string s, IpcRequestContext ctx) =>
                SynchronizationContext.Current == context ? "on-context" : "elsewhere"),
            hostOptions: o => o.HandlerSynchronizationContext = context);

        IpcResult<string> result = await pair.Client.Requests.SendAsync("ctx", "x", Str, Str);

        Assert.Equal("on-context", result.Value);
        Assert.True(context.PostCount > 0);
    }

    /// <summary>Waits until <paramref name="ct"/> fires, signals <paramref name="cancelled"/>, and rethrows.</summary>
    private static async Task WaitUntilCancelledAsync(CancellationToken ct, TaskCompletionSource<bool> cancelled)
    {
        try
        {
            await Task.Delay(Timeout.Infinite, ct);
        }
        catch (OperationCanceledException)
        {
            cancelled.TrySetResult(true);
            throw;
        }
    }

    private sealed class ThrowingSerializer : IIpcSerializer<int>
    {
        public byte[] Serialize(int value) => BitConverter.GetBytes(value);

        public int Deserialize(ReadOnlySpan<byte> data) => throw new FormatException("bad");
    }

    private sealed class RecordingSynchronizationContext : SynchronizationContext
    {
        private int _postCount;

        public int PostCount => Volatile.Read(ref _postCount);

        public override void Post(SendOrPostCallback d, object? state)
        {
            Interlocked.Increment(ref _postCount);
            ThreadPool.QueueUserWorkItem(_ =>
            {
                SynchronizationContext? previous = Current;
                SetSynchronizationContext(this);
                try
                {
                    d(state);
                }
                finally
                {
                    SetSynchronizationContext(previous);
                }
            });
        }
    }
}
