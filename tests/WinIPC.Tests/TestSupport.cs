using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace WinIPC.Tests;

/// <summary>Collects log entries so tests can assert on them.</summary>
internal sealed class TestLogger : IIpcLogger
{
    public ConcurrentQueue<(IpcLogLevel Level, int EventId, string Message)> Entries { get; } = new();

    public bool IsEnabled(IpcLogLevel level) => true;

    public void Log(IpcLogLevel level, int eventId, string message, Exception? exception = null)
        => Entries.Enqueue((level, eventId, message));

    public bool Has(int eventId) => Entries.Any(e => e.EventId == eventId);
}

/// <summary>A fact that runs only on Windows.</summary>
public sealed class WindowsFactAttribute : FactAttribute
{
    public WindowsFactAttribute()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            Skip = "Requires Windows.";
        }
    }
}

/// <summary>A theory that runs only on Windows.</summary>
public sealed class WindowsTheoryAttribute : TheoryAttribute
{
    public WindowsTheoryAttribute()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            Skip = "Requires Windows.";
        }
    }
}

/// <summary>A started host and a connected client over an in-memory transport.</summary>
internal sealed class InMemoryPair : IDisposable
{
    private InMemoryPair(InMemoryTransport transport, IpcHost host, IpcClient client, TestLogger hostLog, TestLogger clientLog)
    {
        Transport = transport;
        Host = host;
        Client = client;
        HostLog = hostLog;
        ClientLog = clientLog;
    }

    public InMemoryTransport Transport { get; }

    public IpcHost Host { get; }

    public IpcClient Client { get; }

    public TestLogger HostLog { get; }

    public TestLogger ClientLog { get; }

    public IIpcSession HostSession => Host.Sessions.Single();

    public static async Task<InMemoryPair> StartAsync(
        Action<IpcHost>? registerHost = null,
        Action<IpcClient>? registerClient = null,
        Action<IpcHostOptions>? hostOptions = null,
        Action<IpcClientOptions>? clientOptions = null)
    {
        var transport = new InMemoryTransport();
        var hostLog = new TestLogger();
        var clientLog = new TestLogger();
        string endpoint = "test-" + Guid.NewGuid().ToString("N");

        IpcHost host = new IpcHostBuilder(endpoint)
            .UseInMemory(transport)
            .UseLogger(hostLog)
            .Configure(o =>
            {
                o.AppName = "test-host";
                hostOptions?.Invoke(o);
            })
            .Build();
        registerHost?.Invoke(host);

        var connected = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        host.PeerConnected += (_, _) => connected.TrySetResult(true);
        await host.StartAsync();

        IpcClient client = new IpcClientBuilder(endpoint)
            .UseInMemory(transport)
            .UseLogger(clientLog)
            .Configure(o =>
            {
                o.AppName = "test-client";
                clientOptions?.Invoke(o);
            })
            .Build();
        registerClient?.Invoke(client);
        await client.ConnectAsync();
        await connected.Task.WaitAsync(TimeSpan.FromSeconds(5));
        return new InMemoryPair(transport, host, client, hostLog, clientLog);
    }

    public void Dispose()
    {
        Client.Dispose();
        Host.Dispose();
    }
}

internal static class TaskTestExtensions
{
    public static async Task<T> WaitAsync<T>(this Task<T> task, TimeSpan timeout)
    {
        if (await Task.WhenAny(task, Task.Delay(timeout)) != task)
        {
            throw new TimeoutException("The test waited too long.");
        }

        return await task;
    }

    public static async Task WaitAsync(this Task task, TimeSpan timeout)
    {
        if (await Task.WhenAny(task, Task.Delay(timeout)) != task)
        {
            throw new TimeoutException("The test waited too long.");
        }

        await task;
    }

    public static async Task<bool> EventuallyAsync(Func<bool> condition, int timeoutMs = 5000)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (DateTime.UtcNow < deadline)
        {
            if (condition())
            {
                return true;
            }

            await Task.Delay(10, CancellationToken.None);
        }

        return condition();
    }
}
