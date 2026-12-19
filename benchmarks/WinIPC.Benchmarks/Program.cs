using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using WinIPC;
using WinIPC.Windows;

// WinIPC benchmarks. A plain console app with no benchmark framework, so it also runs as a Native AOT binary.
//
//   WinIPC.Benchmarks [all|latency|throughput|events|transfer|crypto] [--pipes] [--hmac|--gcm|--no-hmac] [--encrypt] [--payload] [--size 10GB] [--chunk 2MB]
//
// --pipes uses named pipes (Windows); the default is the in-memory transport, which measures the library itself.
// Results are indicative: run on an idle machine, Release build, and compare runs on the same machine only.

var settings = Settings.Parse(args);
Console.WriteLine($"WinIPC benchmarks: {settings.TransportName}, integrity {settings.Integrity}{(settings.Encryption == IpcEncryption.Required ? ", encrypted" : "")}, {RuntimeInformation.OSDescription}, {RuntimeInformation.FrameworkDescription}, {Environment.ProcessorCount} CPUs");

switch (settings.Mode)
{
    case "latency":
        await Benchmarks.LatencyAsync(settings);
        break;
    case "throughput":
        await Benchmarks.ThroughputAsync(settings);
        break;
    case "events":
        await Benchmarks.EventsAsync(settings);
        break;
    case "transfer":
        await Benchmarks.TransferAsync(settings);
        break;
    case "crypto":
        Benchmarks.Crypto();
        break;
    case "all":
        await Benchmarks.LatencyAsync(settings);
        await Benchmarks.ThroughputAsync(settings);
        await Benchmarks.EventsAsync(settings);
        await Benchmarks.TransferAsync(settings);
        break;
    default:
        Console.WriteLine("Usage: WinIPC.Benchmarks [all|latency|throughput|events|transfer|crypto] [--pipes] [--hmac|--gcm|--no-hmac] [--encrypt] [--payload] [--size 1GB] [--chunk 2MB]");
        return 1;
}

return 0;

internal sealed class Settings
{
    public string Mode { get; private set; } = "all";

    public bool Pipes { get; private set; }

    public IpcMessageIntegrity Integrity { get; private set; } = IpcMessageIntegrity.Auto;

    /// <summary><c>--encrypt</c>: <see cref="IpcEncryption.Required"/> on both sides.</summary>
    public IpcEncryption Encryption { get; private set; } = IpcEncryption.Off;

    public long TransferSize { get; private set; } = 1L << 30;

    /// <summary>Latency with <see cref="IpcSerializers.Payload"/> (pooled, no copies) instead of byte arrays.</summary>
    public bool Payload { get; private set; }

    public int ChunkSize { get; private set; } = 2 * 1024 * 1024;

    public string TransportName => Pipes ? "named pipes" : "in-memory transport";

    public static Settings Parse(string[] args)
    {
        var s = new Settings();
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--pipes":
                    s.Pipes = true;
                    break;
                case "--hmac":
                    s.Integrity = IpcMessageIntegrity.Hmac;
                    break;
                case "--gcm":
                    s.Integrity = IpcMessageIntegrity.AesGcm;
                    break;
                case "--no-hmac":
                    s.Integrity = IpcMessageIntegrity.None;
                    break;
                case "--encrypt":
                    s.Encryption = IpcEncryption.Required;
                    break;
                case "--payload":
                    s.Payload = true;
                    break;
                case "--size" when i + 1 < args.Length:
                    s.TransferSize = ParseSize(args[++i]);
                    break;
                case "--chunk" when i + 1 < args.Length:
                    s.ChunkSize = checked((int)ParseSize(args[++i]));
                    break;
                default:
                    s.Mode = args[i];
                    break;
            }
        }

        if (s.Pipes && !RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            throw new PlatformNotSupportedException("--pipes needs Windows.");
        }

        return s;
    }

    public IIpcTransport CreateTransport() => Pipes ? new NamedPipeTransport() : new InMemoryTransport();

    private static long ParseSize(string text)
    {
        string t = text.Trim().ToUpperInvariant();
        long unit = 1;
        foreach ((string suffix, long size) in new[] { ("GB", 1L << 30), ("MB", 1L << 20), ("KB", 1L << 10), ("B", 1L) })
        {
            if (t.EndsWith(suffix, StringComparison.Ordinal))
            {
                unit = size;
                t = t.Substring(0, t.Length - suffix.Length);
                break;
            }
        }

        return (long)(double.Parse(t, CultureInfo.InvariantCulture) * unit);
    }
}

internal static class Benchmarks
{
    /// <summary>Cost of one frame tag with each algorithm, by frame size, using the same .NET APIs as the library.</summary>
    public static void Crypto()
    {
        Console.WriteLine($"AES-GCM supported: {AesGcm.IsSupported}, AES-NI: {System.Runtime.Intrinsics.X86.Aes.IsSupported}");
        Console.WriteLine();
        Console.WriteLine("| Frame | HMAC-SHA256 per frame | AES-GCM per frame | HMAC MB/s | AES-GCM MB/s |");
        Console.WriteLine("|---|---|---|---|---|");
        byte[] key = new byte[32];
        using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
        using var gcm = new AesGcm(key, 16);
        byte[] tag = new byte[32];
        byte[] nonce = new byte[12];
        byte[] discarded = new byte[64];
        foreach (int size in new[] { 64, 300, 4096, 64 * 1024, 1024 * 1024 })
        {
            byte[] frame = new byte[size];
            int iterations = Math.Max(20, (int)(200L * 1024 * 1024 / size));
            double hmacUs = Time(() =>
            {
                hmac.AppendData(frame);
                hmac.TryGetHashAndReset(tag, out _);
            });
            double gcmUs = Time(() => gcm.Encrypt(nonce, frame.AsSpan(0, 33), discarded.AsSpan(0, 33), tag.AsSpan(0, 16), frame.AsSpan(33)));
            Console.WriteLine($"| {Size(size)} | {hmacUs:F2} µs | {gcmUs:F2} µs | {size / hmacUs:F0} | {size / gcmUs:F0} |");

            double Time(Action tagOnce)
            {
                for (int i = 0; i < Math.Max(5, iterations / 10); i++)
                {
                    tagOnce();
                }

                var watch = Stopwatch.StartNew();
                for (int i = 0; i < iterations; i++)
                {
                    tagOnce();
                }

                return watch.Elapsed.TotalMilliseconds * 1000 / iterations;
            }
        }

        // Four threads at once, each with its own keys, as in a process that hosts and connects several sessions.
        Console.WriteLine();
        Console.WriteLine("| Frame | 4 threads: HMAC per frame | 4 threads: AES-GCM per frame |");
        Console.WriteLine("|---|---|---|");
        foreach (int size in new[] { 64, 300, 4096 })
        {
            double hmacUs = Parallel4(size, gcm: false);
            double gcmUs = Parallel4(size, gcm: true);
            Console.WriteLine($"| {Size(size)} | {hmacUs:F2} µs | {gcmUs:F2} µs |");
        }

        static double Parallel4(int size, bool gcm)
        {
            const int Iterations = 400_000;
            var ready = new Barrier(4);
            double[] perThread = new double[4];
            Thread[] threads = Enumerable.Range(0, 4).Select(t => new Thread(() =>
            {
                byte[] frame = new byte[size];
                byte[] key = new byte[32];
                key[0] = (byte)t;
                byte[] tag = new byte[32];
                byte[] nonce = new byte[12];
                byte[] discarded = new byte[64];
                using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
                using var aes = new AesGcm(key, 16);
                for (int i = 0; i < Iterations / 10; i++)
                {
                    Once();
                }

                ready.SignalAndWait();
                var watch = Stopwatch.StartNew();
                for (int i = 0; i < Iterations; i++)
                {
                    Once();
                }

                perThread[t] = watch.Elapsed.TotalMilliseconds * 1000 / Iterations;

                void Once()
                {
                    if (gcm)
                    {
                        aes.Encrypt(nonce, frame.AsSpan(0, 33), discarded.AsSpan(0, 33), tag.AsSpan(0, 16), frame.AsSpan(33));
                    }
                    else
                    {
                        hmac.AppendData(frame);
                        hmac.TryGetHashAndReset(tag, out _);
                    }
                }
            })).ToArray();
            foreach (Thread thread in threads)
            {
                thread.Start();
            }

            foreach (Thread thread in threads)
            {
                thread.Join();
            }

            return perThread.Average();
        }

        // The library's frame MACs, including the CNG AES-GCM that the .NET Framework build uses (same native code).
        if (OperatingSystem.IsWindows() && WinIPC.Windows.Security.CngAesGcm.IsAvailable)
        {
            Console.WriteLine();
            Console.WriteLine("Frame tags through the library (FrameMac.Sign); CNG AES-GCM is what the .NET Framework build uses:");
            Console.WriteLine();
            Console.WriteLine("| Frame | HMAC-SHA256 | AES-GCM (.NET 8) | AES-GCM (CNG) | Encrypted (.NET 8) | Encrypted (CNG) |");
            Console.WriteLine("|---|---|---|---|---|---|");
            byte[] frameKey = new byte[32];
            using WinIPC.Protocol.FrameMac hmacMac = WinIPC.Protocol.FrameMac.Create(IpcMessageIntegrity.Hmac, frameKey, frameKey);
            using WinIPC.Protocol.FrameMac managedMac = new WinIPC.Protocol.GcmFrameMac(frameKey, frameKey);
            using WinIPC.Protocol.FrameMac cngMac = WinIPC.Windows.Security.CngAesGcm.Create(frameKey, frameKey);
            using WinIPC.Protocol.FrameMac managedCipher = new WinIPC.Protocol.GcmFrameCipher(frameKey, frameKey);
            using WinIPC.Protocol.FrameMac cngCipher = WinIPC.Windows.Security.CngAesGcm.CreateCipher(frameKey, frameKey);
            foreach (int size in new[] { 64, 300, 4096, 64 * 1024, 1024 * 1024 })
            {
                // A zeroed header means no action; the tag goes in the 16 bytes after the frame.
                byte[] frame = new byte[size + WinIPC.Protocol.FrameMac.TagSize];
                int iterations = Math.Max(20, (int)(200L * 1024 * 1024 / size));
                Console.WriteLine($"| {Size(size)} | {Cost(hmacMac)} | {Cost(managedMac)} | {Cost(cngMac)} | {Cost(managedCipher)} | {Cost(cngCipher)} |");

                string Cost(WinIPC.Protocol.FrameMac mac)
                {
                    for (int i = 0; i < Math.Max(5, iterations / 10); i++)
                    {
                        mac.Sign(frame, size);
                    }

                    var watch = Stopwatch.StartNew();
                    for (int i = 0; i < iterations; i++)
                    {
                        mac.Sign(frame, size);
                    }

                    double us = watch.Elapsed.TotalMilliseconds * 1000 / iterations;
                    return $"{us:F2} µs ({size / us:F0} MB/s)";
                }
            }
        }

        static string Size(int bytes) => bytes >= 1024 * 1024 ? $"{bytes / (1024 * 1024)} MB" : bytes >= 1024 ? $"{bytes / 1024} KB" : $"{bytes} B";
    }

    private const int Batch = 512;

    private static int _endpointCounter;

    public static async Task LatencyAsync(Settings settings)
    {
        Console.WriteLine();
        Console.WriteLine(settings.Payload
            ? "== Request latency (one request at a time, IpcPayload: pooled buffers, no copies)"
            : "== Request latency (one request at a time)");
        IIpcBufferSerializer<IpcPayload> payloads = IpcSerializers.Payload;
        await using Pair pair = await Pair.StartAsync(settings, host =>
        {
            host.Requests.Handle("echo", IpcSerializers.Bytes, IpcSerializers.Bytes, (byte[] b, IpcRequestContext _) => b);
            host.Requests.Handle("payload.echo", payloads, payloads, (IpcPayload p, IpcRequestContext _) => p);
        });

        foreach (int size in new[] { 16, 1024, 64 * 1024, 1024 * 1024 })
        {
            byte[] body = new byte[size];
            int count = size >= 1024 * 1024 ? 200 : size >= 64 * 1024 ? 2_000 : 20_000;
            for (int i = 0; i < Math.Min(count / 10, 1000); i++)
            {
                await EchoAsync();
            }

            double[] samples = new double[count];
            long allocated = GC.GetTotalAllocatedBytes(precise: true);
            var total = Stopwatch.StartNew();
            for (int i = 0; i < count; i++)
            {
                long start = Stopwatch.GetTimestamp();
                await EchoAsync();
                samples[i] = (Stopwatch.GetTimestamp() - start) * 1_000_000.0 / Stopwatch.Frequency;
            }

            total.Stop();
            double perRequest = (GC.GetTotalAllocatedBytes(precise: true) - allocated) / (double)count;
            Array.Sort(samples);
            Console.WriteLine(string.Create(CultureInfo.InvariantCulture,
                $"  {Size(size),8}: p50 {samples[count / 2],8:F1} µs   p99 {samples[(int)(count * 0.99)],8:F1} µs   {count / total.Elapsed.TotalSeconds,9:F0} req/s   {perRequest / 1024,8:F1} KB allocated/req"));

            async Task EchoAsync()
            {
                if (settings.Payload)
                {
                    // Wrap doesn't copy; WinIPC writes the array as it is, and the response arrives in a pooled buffer.
                    IpcResult<IpcPayload> result = await pair.Client.Requests.SendAsync("payload.echo", IpcPayload.Wrap(body), payloads, payloads);
                    if (!result.IsSuccess)
                    {
                        throw new InvalidOperationException(result.ToString());
                    }

                    result.Value.Dispose();
                }
                else
                {
                    IpcResult<byte[]> result = await pair.Client.Requests.SendAsync("echo", body, IpcSerializers.Bytes, IpcSerializers.Bytes);
                    if (!result.IsSuccess)
                    {
                        throw new InvalidOperationException(result.ToString());
                    }
                }
            }
        }
    }

    public static async Task ThroughputAsync(Settings settings)
    {
        Console.WriteLine();
        Console.WriteLine("== Request throughput (many in flight, 256-byte bodies)");
        await using Pair pair = await Pair.StartAsync(settings, host =>
            host.Requests.Handle("echo", IpcSerializers.Bytes, IpcSerializers.Bytes, (byte[] b, IpcRequestContext _) => b));
        byte[] body = new byte[256];

        foreach (int concurrency in new[] { 8, 64 })
        {
            int perWorker = 200_000 / concurrency;
            var watch = Stopwatch.StartNew();
            await Task.WhenAll(Enumerable.Range(0, concurrency).Select(async _ =>
            {
                for (int i = 0; i < perWorker; i++)
                {
                    IpcResult<byte[]> r = await pair.Client.Requests.SendAsync("echo", body, IpcSerializers.Bytes, IpcSerializers.Bytes).ConfigureAwait(false);
                    if (!r.IsSuccess)
                    {
                        throw new InvalidOperationException(r.ToString());
                    }
                }
            }));
            watch.Stop();
            Console.WriteLine(string.Create(CultureInfo.InvariantCulture,
                $"  {concurrency,3} in flight: {perWorker * concurrency / watch.Elapsed.TotalSeconds,9:F0} req/s"));
        }

        int commands = 500_000;
        var cw = Stopwatch.StartNew();
        int received = 0;
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        pair.Host.Commands.Handle("cmd2", IpcSerializers.Bytes, (byte[] _, IpcCommandContext _) => { });
        pair.Host.Commands.Handle("cmd", IpcSerializers.Bytes, (byte[] _, IpcCommandContext _) =>
        {
            if (Interlocked.Increment(ref received) == commands)
            {
                done.TrySetResult();
            }
        });
        // 256 sends in flight at a time. A send completes once its frame is written, so awaiting one send at a time would
        // measure the latency of a single write instead (see the serial line below).
        var sends = new Task<IpcResult>[256];
        for (int sent = 0; sent < commands; sent += sends.Length)
        {
            for (int i = 0; i < sends.Length; i++)
            {
                sends[i] = pair.Client.Commands.SendAsync("cmd", body, IpcSerializers.Bytes);
            }

            await Task.WhenAll(sends);
        }

        await done.Task.WaitAsync(TimeSpan.FromMinutes(2));
        cw.Stop();
        Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"  commands (no ack, 256 in flight): {commands / cw.Elapsed.TotalSeconds,9:F0} msg/s"));

        const int serial = 20_000;
        var sw = Stopwatch.StartNew();
        for (int i = 0; i < serial; i++)
        {
            await pair.Client.Commands.SendAsync("cmd2", body, IpcSerializers.Bytes);
        }

        sw.Stop();
        Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"  commands (no ack, one at a time): {serial / sw.Elapsed.TotalSeconds,9:F0} msg/s ({sw.Elapsed.TotalMilliseconds * 1000 / serial:F1} µs per send)"));
    }

    public static async Task EventsAsync(Settings settings)
    {
        Console.WriteLine();
        Console.WriteLine("== Event fan-out (host publishes 64-byte events)");
        foreach (int subscribers in new[] { 1, 10, 100 })
        {
            int events = subscribers >= 100 ? 10_000 : 100_000;
            string endpoint = NextEndpoint();
            IIpcTransport transport = settings.CreateTransport();
            using IpcHost host = new IpcHostBuilder(endpoint).UseTransport(transport).Configure(o =>
            {
                o.Security.MessageIntegrity = settings.Integrity;
                o.Security.Encryption = settings.Encryption;
                o.MaxConnections = Math.Max(o.MaxConnections, subscribers + 4);
            }).Build();
            host.Events.Topic("tick", t => t.MaxQueuedEvents = 2 * Batch);
            await host.StartAsync();

            var clients = new List<IpcClient>();
            var subs = new List<IpcSubscription>();
            long received = 0;
            long expected = (long)events * subscribers;
            var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            try
            {
                for (int c = 0; c < subscribers; c++)
                {
                    IpcClient client = new IpcClientBuilder(endpoint).UseTransport(transport)
                        .Configure(o =>
                        {
                            o.Security.MessageIntegrity = settings.Integrity;
                            o.Security.Encryption = settings.Encryption;
                            o.MaxQueuedReceivedEvents = 4 * Batch;
                        }).Build();
                    clients.Add(client);
                    await client.ConnectAsync();
                    subs.Add(await client.Events.SubscribeAsync("tick", IpcSerializers.Bytes, (byte[] _, IpcEventContext _) =>
                    {
                        if (Interlocked.Increment(ref received) == expected)
                        {
                            done.TrySetResult();
                        }
                    }));
                }

                byte[] body = new byte[64];
                var watch = Stopwatch.StartNew();
                // Publish in batches no larger than the per-subscriber queue, waiting for each batch to arrive, so the
                // number measures sustained delivery with nothing dropped.
                for (int sent = 0; sent < events; sent += Batch)
                {
                    int n = Math.Min(Batch, events - sent);
                    for (int i = 0; i < n; i++)
                    {
                        host.Events.Publish("tick", body, IpcSerializers.Bytes);
                    }

                    long target = (long)(sent + n) * subscribers;
                    while (Interlocked.Read(ref received) < target)
                    {
                        await Task.Yield();
                        if (watch.Elapsed > TimeSpan.FromMinutes(5))
                        {
                            throw new TimeoutException($"Only {Interlocked.Read(ref received)} of {target} events arrived; events were dropped.");
                        }
                    }
                }

                await done.Task.WaitAsync(TimeSpan.FromMinutes(5));
                watch.Stop();
                Console.WriteLine(string.Create(CultureInfo.InvariantCulture,
                    $"  {subscribers,3} subscribers: {events / watch.Elapsed.TotalSeconds,9:F0} events/s published, {expected / watch.Elapsed.TotalSeconds,10:F0} deliveries/s"));
            }
            finally
            {
                subs.ForEach(s => s.Dispose());
                clients.ForEach(c => c.Dispose());
            }
        }
    }

    public static async Task TransferAsync(Settings settings)
    {
        Console.WriteLine();
        Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"== File transfer ({Size(settings.TransferSize)}, {Size(settings.ChunkSize)} chunks, SHA-256 verified)"));
        string folder = Path.Combine(Path.GetTempPath(), "winipc-bench-" + Guid.NewGuid().ToString("N"));
        var received = new TaskCompletionSource<IpcReceivedFile>(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            await using Pair pair = await Pair.StartAsync(settings, host => host.Streams.OnFile("bulk", offer => offer.Accept(), f => received.TrySetResult(f), o =>
            {
                o.DefaultFolder = folder;
                o.MaxFileSize = long.MaxValue;
            }));

            using var source = new PatternStream(settings.TransferSize);
            var watch = Stopwatch.StartNew();
            long lastReport = 0;
            IpcStreamResult result = await pair.Client.Streams.SendAsync("bulk", source, "bulk.bin", new IpcStreamSendOptions
            {
                Progress = new SyncProgress(p =>
                {
                    long now = watch.ElapsedMilliseconds;
                    if (now - Interlocked.Read(ref lastReport) >= 5000)
                    {
                        Interlocked.Exchange(ref lastReport, now);
                        Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"    {Size(p.BytesTransferred)} after {now / 1000.0:F0} s"));
                    }
                }),
            });
            IpcReceivedFile file = await received.Task.WaitAsync(TimeSpan.FromMinutes(5));
            watch.Stop();
            if (!result.IsSuccess || file.Size != settings.TransferSize || file.Sha256 != source.Sha256Hex)
            {
                throw new InvalidOperationException($"Transfer failed: {result}, received {file.Size} bytes, hash match {file.Sha256 == source.Sha256Hex}");
            }

            Console.WriteLine(string.Create(CultureInfo.InvariantCulture,
                $"  {Size(settings.TransferSize)} in {watch.Elapsed.TotalSeconds:F1} s: {settings.TransferSize / watch.Elapsed.TotalSeconds / (1 << 20),7:F0} MB/s (receiver writes to disk), hash verified, peak working set {Environment.WorkingSet / (1 << 20)} MB"));
        }
        finally
        {
            try
            {
                Directory.Delete(folder, recursive: true);
            }
            catch (DirectoryNotFoundException)
            {
            }
        }
    }

    private static string NextEndpoint() => $"winipc.bench.{Environment.ProcessId}.{Interlocked.Increment(ref _endpointCounter)}";

    private static string Size(long bytes) => bytes >= 1L << 30 ? string.Create(CultureInfo.InvariantCulture, $"{bytes / (double)(1L << 30):0.#} GB")
        : bytes >= 1 << 20 ? string.Create(CultureInfo.InvariantCulture, $"{bytes / (double)(1 << 20):0.#} MB")
        : bytes >= 1024 ? string.Create(CultureInfo.InvariantCulture, $"{bytes / 1024.0:0.#} KB")
        : string.Create(CultureInfo.InvariantCulture, $"{bytes} B");

    private sealed class Pair : IAsyncDisposable
    {
        private Pair(IpcHost host, IpcClient client)
        {
            Host = host;
            Client = client;
        }

        public IpcHost Host { get; }

        public IpcClient Client { get; }

        public static async Task<Pair> StartAsync(Settings settings, Action<IpcHost> register)
        {
            string endpoint = NextEndpoint();
            IIpcTransport transport = settings.CreateTransport();
            IpcMessageIntegrity integrity = settings.Integrity;
            IpcHost host = new IpcHostBuilder(endpoint).UseTransport(transport).Configure(o =>
            {
                o.Security.MessageIntegrity = integrity;
                o.Security.Encryption = settings.Encryption;
                o.StreamChunkSize = settings.ChunkSize;
                o.MaxConcurrentRequests = 1024;
                o.MaxQueuedCommands = 65536;
            }).Build();
            register(host);
            await host.StartAsync();
            IpcClient client = new IpcClientBuilder(endpoint).UseTransport(transport).Configure(o =>
            {
                o.Security.MessageIntegrity = integrity;
                o.Security.Encryption = settings.Encryption;
                o.StreamChunkSize = settings.ChunkSize;
            }).Build();
            await client.ConnectAsync();
            return new Pair(host, client);
        }

        public async ValueTask DisposeAsync()
        {
            await Client.DisconnectAsync();
            Client.Dispose();
            await Host.StopAsync();
            Host.Dispose();
        }
    }

    private sealed class SyncProgress : IProgress<IpcStreamProgress>
    {
        private readonly Action<IpcStreamProgress> _report;

        public SyncProgress(Action<IpcStreamProgress> report) => _report = report;

        public void Report(IpcStreamProgress value) => _report(value);
    }
}

/// <summary>A read-only stream of pseudo-random bytes of a given length, hashed as it is read. Not seekable, so the size is sent as unknown.</summary>
internal sealed class PatternStream : Stream
{
    private readonly long _length;
    private readonly IncrementalHash _hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
    private readonly byte[] _pattern;
    private long _position;

    public PatternStream(long length)
    {
        _length = length;
        _pattern = new byte[(1 << 20) + 7];
        new Random(12345).NextBytes(_pattern);
    }

    public string Sha256Hex { get; private set; } = string.Empty;

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override int Read(byte[] buffer, int offset, int count)
    {
        int n = (int)Math.Min(count, _length - _position);
        int written = 0;
        while (written < n)
        {
            int at = (int)(_position % _pattern.Length);
            int take = Math.Min(n - written, _pattern.Length - at);
            Buffer.BlockCopy(_pattern, at, buffer, offset + written, take);
            written += take;
            _position += take;
        }

        _hash.AppendData(buffer, offset, n);
        if (_position == _length && Sha256Hex.Length == 0)
        {
            Sha256Hex = Convert.ToHexString(_hash.GetHashAndReset()).ToLowerInvariant();
        }

        return n;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => Task.FromResult(Read(buffer, offset, count));

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _hash.Dispose();
        }

        base.Dispose(disposing);
    }
}
