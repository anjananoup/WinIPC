using System;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using WinIPC.Windows;
using Xunit;

namespace WinIPC.Tests;

/// <summary>Real named pipe tests. They run on Windows only (CI: windows-latest).</summary>
public class NamedPipeTests
{
    private static readonly IIpcSerializer<string> Str = IpcSerializers.Utf8String;

    private static string NewPipeName() => "winipc-test-" + Guid.NewGuid().ToString("N");

    [WindowsFact]
    public async Task Request_round_trips_over_a_named_pipe()
    {
        string name = NewPipeName();
        using IpcHost host = new IpcHostBuilder(name).UseNamedPipes().Build();
        host.Requests.Handle("echo", Str, Str, (string s, IpcRequestContext ctx) => s + "@" + ctx.Sender.ProcessId);
        await host.StartAsync();

        using IpcClient client = new IpcClientBuilder(name).UseNamedPipes().Build();
        await client.ConnectAsync();
        IpcResult<string> result = await client.Requests.SendAsync("echo", "hi", Str, Str);

        using Process self = Process.GetCurrentProcess();
        Assert.Equal("hi@" + self.Id, result.Value);
        Assert.Equal(self.Id, client.Session!.Peer.ProcessId);
    }

    [WindowsFact]
    public async Task Several_clients_can_connect_at_once()
    {
        string name = NewPipeName();
        using IpcHost host = new IpcHostBuilder(name).UseNamedPipes().Build();
        host.Requests.Handle("echo", Str, Str, (string s, IpcRequestContext ctx) => s);
        await host.StartAsync();

        var clients = new IpcClient[5];
        try
        {
            for (int i = 0; i < clients.Length; i++)
            {
                clients[i] = new IpcClientBuilder(name).UseNamedPipes().Build();
                await clients[i].ConnectAsync();
            }

            for (int i = 0; i < clients.Length; i++)
            {
                string text = i.ToString(System.Globalization.CultureInfo.InvariantCulture);
                Assert.Equal(text, (await clients[i].Requests.SendAsync("echo", text, Str, Str)).Value);
            }

            Assert.True(await TaskTestExtensions.EventuallyAsync(() => host.Sessions.Count == clients.Length));
        }
        finally
        {
            foreach (IpcClient? c in clients)
            {
                c?.Dispose();
            }
        }
    }

    [WindowsFact]
    public async Task Second_host_on_the_same_pipe_name_is_detected()
    {
        string name = NewPipeName();
        using IpcHost first = new IpcHostBuilder(name).UseNamedPipes().Build();
        using IpcHost second = new IpcHostBuilder(name).UseNamedPipes().Build();
        await first.StartAsync();

        await Assert.ThrowsAsync<IpcEndpointInUseException>(() => second.StartAsync());
    }

    [WindowsFact]
    public async Task Client_waits_for_a_host_that_starts_late()
    {
        string name = NewPipeName();
        using IpcClient client = new IpcClientBuilder(name).UseNamedPipes().Configure(o => o.ConnectTimeout = TimeSpan.FromSeconds(5)).Build();
        Task connect = client.ConnectAsync();

        await Task.Delay(300);
        using IpcHost host = new IpcHostBuilder(name).UseNamedPipes().Build();
        await host.StartAsync();

        await connect.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.True(client.IsConnected);
    }

    [WindowsFact]
    public async Task Connect_times_out_without_a_host()
    {
        using IpcClient client = new IpcClientBuilder(NewPipeName()).UseNamedPipes().Configure(o => o.ConnectTimeout = TimeSpan.FromMilliseconds(200)).Build();
        await Assert.ThrowsAsync<TimeoutException>(() => client.ConnectAsync());
    }

    [WindowsFact]
    public async Task Disconnect_is_seen_by_the_host()
    {
        string name = NewPipeName();
        using IpcHost host = new IpcHostBuilder(name).UseNamedPipes().Build();
        var disconnected = new TaskCompletionSource<IpcDisconnectReason>(TaskCreationOptions.RunContinuationsAsynchronously);
        host.PeerDisconnected += (_, e) => disconnected.TrySetResult(e.Reason);
        await host.StartAsync();

        using IpcClient client = new IpcClientBuilder(name).UseNamedPipes().Build();
        await client.ConnectAsync();
        await client.DisconnectAsync();

        Assert.Equal(IpcDisconnectReason.RemoteClose, await disconnected.Task.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [WindowsFact]
    public async Task A_rejected_client_receives_the_reason_before_the_pipe_closes()
    {
        // The host writes its refusal and closes at once; the client must still read the refusal.
        string name = NewPipeName();
        using IpcHost host = new IpcHostBuilder(name).UseNamedPipes().AllowApps(r => r.Package("Contoso.Agent_8wekyb3d8bbwe")).Build();
        await host.StartAsync();

        for (int i = 0; i < 20; i++)
        {
            using IpcClient client = new IpcClientBuilder(name).UseNamedPipes().Build();
            IpcHandshakeException ex = await Assert.ThrowsAsync<IpcHandshakeException>(() => client.ConnectAsync());
            Assert.Contains("not allowed", ex.Message, StringComparison.Ordinal);
        }
    }

    [WindowsFact]
    public async Task Frames_written_just_before_a_close_still_arrive()
    {
        string name = NewPipeName();
        using IpcHost host = new IpcHostBuilder(name).UseNamedPipes().Build();
        host.Commands.Handle("bye", Str, (string text, IpcCommandContext ctx) => { _ = ctx.Session.CloseAsync(); });
        await host.StartAsync();

        for (int i = 0; i < 20; i++)
        {
            using IpcClient client = new IpcClientBuilder(name).UseNamedPipes().Build();
            var reason = new TaskCompletionSource<IpcDisconnectReason>(TaskCreationOptions.RunContinuationsAsynchronously);
            client.Disconnected += (_, e) => reason.TrySetResult(e.Reason);
            await client.ConnectAsync();
            await client.Commands.SendAsync("bye", "now", Str);

            // Goodbye is the host's last frame; the client sees a clean close, not a broken pipe.
            Assert.Equal(IpcDisconnectReason.RemoteClose, await reason.Task.WaitAsync(TimeSpan.FromSeconds(5)));
        }
    }

    [WindowsFact]
    public async Task Many_small_frames_flow_without_a_round_trip_each()
    {
        // Regression: a flush after every frame made each pipe write wait for the reader (about 16k frames/s per session).
        string name = NewPipeName();
        var log = new TestLogger();

        // Room for every command: unacknowledged commands beyond MaxQueuedCommands are dropped by design.
        using IpcHost host = new IpcHostBuilder(name).UseNamedPipes().UseLogger(log).Configure(o => o.MaxQueuedCommands = 100_000).Build();
        int received = 0;
        var all = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        host.Commands.Handle("n", Str, (string _, IpcCommandContext _) =>
        {
            if (Interlocked.Increment(ref received) == 50_000)
            {
                all.TrySetResult(true);
            }
        });
        await host.StartAsync();

        using IpcClient client = new IpcClientBuilder(name).UseNamedPipes().Configure(o => o.MaxQueuedOutgoingFrames = 100_000).Build();
        await client.ConnectAsync();
        // Many sends in flight, as a busy app has: queued frames share pipe writes. (One awaited send at a time measures the
        // latency of a single pipe write instead, which this test doesn't cover.)
        var watch = Stopwatch.StartNew();
        for (int batch = 0; batch < 50; batch++)
        {
            var sends = new Task<IpcResult>[1000];
            for (int i = 0; i < sends.Length; i++)
            {
                sends[i] = client.Commands.SendAsync("n", "x", Str);
            }

            foreach (IpcResult r in await Task.WhenAll(sends))
            {
                Assert.True(r.IsSuccess, r.ToString());
            }
        }

        await Task.WhenAny(all.Task, Task.Delay(TimeSpan.FromSeconds(30)));
        Assert.False(log.Has(IpcEventIds.CommandHandlerFailed), "The host dropped commands.");
        Assert.True(all.Task.IsCompleted, $"Only {Volatile.Read(ref received)} of 50000 commands arrived.");
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(10), $"50k commands took {watch.Elapsed}.");
    }

    [Fact]
    public void Named_pipes_report_PlatformNotSupported_off_Windows()
    {
        if (System.Runtime.InteropServices.RuntimeInformation.IsOSPlatform(System.Runtime.InteropServices.OSPlatform.Windows))
        {
            return;
        }

        var transport = new NamedPipeTransport();
        Assert.Throws<PlatformNotSupportedException>(() => transport.Listen("x"));
    }

    [WindowsFact]
    public async Task Files_travel_both_ways_over_a_named_pipe_stream_connection()
    {
        string name = NewPipeName();
        string folder = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "winipc-pipe-" + Guid.NewGuid().ToString("N"));
        System.IO.Directory.CreateDirectory(folder);
        try
        {
            byte[] data = new byte[(5 * 1024 * 1024) + 321]; // three 2 MB chunks, the last one short
            new Random(7).NextBytes(data);
            string source = System.IO.Path.Combine(folder, "source.bin");
            System.IO.File.WriteAllBytes(source, data);

            using IpcHost host = new IpcHostBuilder(name).UseNamedPipes().Build();
            host.Streams.OnFile("up", offer => offer.Accept(System.IO.Path.Combine(folder, "at-host.bin")));
            await host.StartAsync();
            using IpcClient client = new IpcClientBuilder(name).UseNamedPipes().Build();
            client.Streams.OnFile("down", offer => offer.Accept(System.IO.Path.Combine(folder, "at-client.bin")));
            await client.ConnectAsync();

            IpcStreamResult up = await client.Streams.SendFileAsync("up", source);
            Assert.True(up.IsSuccess, up.ToString());
            Assert.True(await TaskTestExtensions.EventuallyAsync(() => host.Sessions.Count == 1));
            IpcStreamResult down = await host.Streams.SendFileAsync(System.Linq.Enumerable.Single(host.Sessions), "down", source);
            Assert.True(down.IsSuccess, down.ToString());

            Assert.Equal(data, System.IO.File.ReadAllBytes(System.IO.Path.Combine(folder, "at-host.bin")));
            Assert.Equal(data, System.IO.File.ReadAllBytes(System.IO.Path.Combine(folder, "at-client.bin")));
        }
        finally
        {
            System.IO.Directory.Delete(folder, recursive: true);
        }
    }
}
