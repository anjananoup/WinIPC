using System;
using System.Diagnostics;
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
