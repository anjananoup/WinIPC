using System;
using System.Diagnostics;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using WinIPC;
using WinIPC.Windows;

// Broadcast (publish/subscribe) to one subscriber in another endpoint of the same process, 256-byte messages:
//   rate     messages published back to back in batches of BatchSize, each batch waited for, so no library has to queue
//            more than one batch; delivered messages per second
//   latency  one message at a time, publish to receipt, p50 and p99
// Shared by WinIPC.Comparison and WinIPC.Comparison.TinyIpc (which needs packages that would change the main harness).

internal interface IBroadcastSubject : IAsyncDisposable
{
    string Name { get; }

    string Setup { get; }

    /// <summary>Connects a publisher and one subscriber; <paramref name="received"/> gets each delivered body's length.</summary>
    Task StartAsync(string channel, Action<int> received);

    Task PublishAsync(byte[] body);
}

internal static class Broadcast
{
    public const int BodySize = 256;
    private const int BatchSize = 500;
    private const int RateMessages = 20_000;
    private const int LatencyMessages = 2_000;

    public static void PrintHeader()
    {
        Console.WriteLine();
        Console.WriteLine($"Broadcast to one subscriber, {BodySize}-byte messages:");
        Console.WriteLine();
        Console.WriteLine("| Library | Setup | Messages/s | Latency p50 | Latency p99 |");
        Console.WriteLine("|---|---|---|---|---|");
    }

    /// <summary>Measures one subject (two passes, the second reported) and prints its row.</summary>
    public static async Task RunAsync(IBroadcastSubject subject)
    {
        var counter = new Counter();
        try
        {
            await subject.StartAsync("cmp-bc-" + Guid.NewGuid().ToString("N")[..12], counter.Add);
            byte[] body = new byte[BodySize];
            new Random(BodySize).NextBytes(body);
            string rate = "";
            (double P50, double P99) latency = default;
            for (int pass = 0; pass < 2; pass++)
            {
                latency = await LatencyAsync(subject, counter, body);
                try
                {
                    rate = (await RateAsync(subject, counter, body)).ToString("N0", CultureInfo.InvariantCulture) + "/s";
                }
                catch (TimeoutException)
                {
                    // Report it and stop: a library that loses messages in a burst can't be timed this way.
                    rate = $"lost messages: {counter.Value - counter.BurstStart} of {counter.BurstExpected} sent back to back arrived";
                    break;
                }
            }

            Console.WriteLine($"| {subject.Name} | {subject.Setup} | {rate} | {Us(latency.P50)} | {Us(latency.P99)} |");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"| {subject.Name} | {subject.Setup} | failed: {ex.GetType().Name}: {ex.Message.Replace('|', '/').Split('\n')[0]} | | |");
        }
        finally
        {
            await subject.DisposeAsync();
        }
    }

    private static async Task<double> RateAsync(IBroadcastSubject subject, Counter counter, byte[] body)
    {
        await SendAsync(RateMessages / 10); // warm-up
        var watch = Stopwatch.StartNew();
        await SendAsync(RateMessages);
        return RateMessages / watch.Elapsed.TotalSeconds;

        async Task SendAsync(int total)
        {
            for (int sent = 0; sent < total; sent += BatchSize)
            {
                long target = counter.Value + BatchSize;
                counter.BurstStart = counter.Value;
                counter.BurstExpected = BatchSize;
                for (int i = 0; i < BatchSize; i++)
                {
                    await subject.PublishAsync(body).ConfigureAwait(false);
                }

                await counter.WaitForAsync(target).ConfigureAwait(false);
            }
        }
    }

    private static async Task<(double P50, double P99)> LatencyAsync(IBroadcastSubject subject, Counter counter, byte[] body)
    {
        double[] samples = new double[LatencyMessages];
        for (int i = -LatencyMessages / 10; i < LatencyMessages; i++)
        {
            long target = counter.Value + 1;
            long start = Stopwatch.GetTimestamp();
            await subject.PublishAsync(body).ConfigureAwait(false);
            await counter.WaitForAsync(target).ConfigureAwait(false);
            if (i >= 0)
            {
                samples[i] = Stopwatch.GetElapsedTime(start).TotalMicroseconds;
            }
        }

        Array.Sort(samples);
        return (samples[LatencyMessages / 2], samples[(int)(LatencyMessages * 0.99)]);
    }

    private static string Us(double us) => us >= 1000 ? (us / 1000).ToString("F2", CultureInfo.InvariantCulture) + " ms" : us.ToString("F0", CultureInfo.InvariantCulture) + " µs";

    /// <summary>Counts deliveries and wakes a waiter when a target count is reached. Checks the body size.</summary>
    private sealed class Counter
    {
        private readonly object _lock = new();
        private long _value;
        private long _target = long.MaxValue;
        private TaskCompletionSource<bool>? _waiter;

        public long Value => Interlocked.Read(ref _value);

        /// <summary>The count when the current burst started, and how many it sends; for reporting a loss.</summary>
        public long BurstStart { get; set; }

        public int BurstExpected { get; set; }

        public void Add(int length)
        {
            if (length != BodySize)
            {
                throw new InvalidOperationException($"Received {length} bytes instead of {BodySize}.");
            }

            long value = Interlocked.Increment(ref _value);
            lock (_lock)
            {
                if (_waiter is not null && value >= _target)
                {
                    _waiter.TrySetResult(true);
                    _waiter = null;
                }
            }
        }

        public Task WaitForAsync(long target)
        {
            lock (_lock)
            {
                if (Value >= target)
                {
                    return Task.CompletedTask;
                }

                _target = target;
                _waiter = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                return _waiter.Task.WaitAsync(TimeSpan.FromSeconds(10));
            }
        }
    }
}

/// <summary>WinIPC events: the host publishes on a topic, a connected client subscribes.</summary>
internal sealed class WinIpcBroadcastSubject : IBroadcastSubject
{
    private IpcHost? _host;
    private IpcClient? _client;
    private string _topic = "bench";

    public string Name => "WinIPC 1.0.0-rc.2";

    public string Setup => "events (host publishes, client subscribes); defaults incl. per-frame AES-GCM tag";

    public async Task StartAsync(string channel, Action<int> received)
    {
        _host = new IpcHostBuilder(channel).UseNamedPipes().Build();
        _host.Events.Topic(_topic, t => t.MaxQueuedEvents = 1024);
        await _host.StartAsync();
        _client = new IpcClientBuilder(channel).UseNamedPipes().Build();
        await _client.ConnectAsync();
        await _client.Events.SubscribeAsync(_topic, IpcSerializers.Bytes, (byte[] body, IpcEventContext _) => received(body.Length));
    }

    public Task PublishAsync(byte[] body)
    {
        _host!.Events.Publish(_topic, body, IpcSerializers.Bytes);
        return Task.CompletedTask;
    }

    public async ValueTask DisposeAsync()
    {
        _client?.Dispose();
        if (_host is not null)
        {
            await _host.StopAsync();
            _host.Dispose();
        }
    }
}
