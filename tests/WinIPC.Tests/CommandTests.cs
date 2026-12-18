using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Threading.Tasks;
using Xunit;

namespace WinIPC.Tests;

public class CommandTests
{
    private static readonly IIpcSerializer<string> Str = IpcSerializers.Utf8String;

    [Fact]
    public async Task Commands_are_delivered_in_order()
    {
        var received = new ConcurrentQueue<string>();
        using InMemoryPair pair = await InMemoryPair.StartAsync(host =>
            host.Commands.Handle("log", Str, async (string s, IpcCommandContext ctx, System.Threading.CancellationToken ct) =>
            {
                await Task.Yield();
                received.Enqueue(s);
            }));

        for (int i = 0; i < 200; i++)
        {
            IpcResult sent = await pair.Client.Commands.SendAsync("log", i.ToString(System.Globalization.CultureInfo.InvariantCulture), Str);
            Assert.True(sent.IsSuccess);
        }

        Assert.True(await TaskTestExtensions.EventuallyAsync(() => received.Count == 200));
        Assert.Equal(Enumerable.Range(0, 200).Select(i => i.ToString(System.Globalization.CultureInfo.InvariantCulture)), received);
    }

    [Fact]
    public async Task Acknowledged_command_succeeds_when_a_handler_exists()
    {
        var received = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        using InMemoryPair pair = await InMemoryPair.StartAsync(host =>
            host.Commands.Handle("show", Str, (string s, IpcCommandContext ctx) => received.TrySetResult(s)));

        IpcResult result = await pair.Client.Commands.SendAsync("show", "settings", Str, requireAck: true);

        Assert.True(result.IsSuccess, result.ToString());
        Assert.Equal("settings", await received.Task.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task Acknowledged_command_without_a_handler_returns_NotFound()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync();

        IpcResult result = await pair.Client.Commands.SendAsync("nobody", "x", Str, requireAck: true);

        Assert.Equal(IpcStatus.NotFound, result.Status);
    }

    [Fact]
    public async Task Failing_command_handler_is_logged_and_the_session_continues()
    {
        var second = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using InMemoryPair pair = await InMemoryPair.StartAsync(host =>
        {
            host.Commands.Handle<string>("bad", Str, (s, ctx) => throw new InvalidOperationException("oops"));
            host.Commands.Handle<string>("good", Str, (s, ctx) => second.TrySetResult(true));
        });

        await pair.Client.Commands.SendAsync("bad", "x", Str);
        await pair.Client.Commands.SendAsync("good", "x", Str);

        Assert.True(await second.Task.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.True(pair.HostLog.Has(IpcEventIds.CommandHandlerFailed));
        Assert.True(pair.Client.IsConnected);
    }

    [Fact]
    public async Task Host_can_send_commands_to_the_client()
    {
        var received = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        using InMemoryPair pair = await InMemoryPair.StartAsync(registerClient: client =>
            client.Commands.Handle("notify", Str, (string s, IpcCommandContext ctx) => received.TrySetResult(s)));

        IpcResult result = await pair.HostSession.Commands.SendAsync("notify", "hello", Str, requireAck: true);

        Assert.True(result.IsSuccess);
        Assert.Equal("hello", await received.Task.WaitAsync(TimeSpan.FromSeconds(5)));
    }
}
