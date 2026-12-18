using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Grpc.Core;
using GrpcDotNetNamedPipes;
using H.Formatters;
using H.Pipes;
using MessagePipe;
using MessagePipe.Interprocess.Workers;
using Microsoft.Extensions.DependencyInjection;
using ServiceWire.NamedPipes;
using StreamJsonRpc;
using WinIPC;
using WinIPC.Windows;

// The same echo workload for every library, over named pipes, host and client in one process:
//   latency     one request at a time, 1 KB, 64 KB and 1 MB bodies, p50 and p99
//   throughput  64 requests in flight, 256-byte bodies (libraries that support concurrent calls)
// Each library is used with the defaults its README shows, except where a default is unsafe or unavailable on .NET 8
// (noted in the output).

AppDomain.CurrentDomain.UnhandledException += (_, e) => Console.Error.WriteLine("Unhandled exception in a library's background work: " + e.ExceptionObject);
bool pipes = RuntimeInformation.IsOSPlatform(OSPlatform.Windows) || args.Contains("--unix-pipes");
string? only = args.FirstOrDefault(a => !a.StartsWith("--", StringComparison.Ordinal));
Console.WriteLine($"IPC comparison: {RuntimeInformation.OSDescription}, {RuntimeInformation.FrameworkDescription}, {Environment.ProcessorCount} CPUs");
Console.WriteLine();
Console.WriteLine("| Library | Setup | 1 KB p50 | 1 KB p99 | 64 KB p50 | 1 MB p50 | 64 in flight |");
Console.WriteLine("|---|---|---|---|---|---|---|");

var subjects = new List<ISubject>();
if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
{
    subjects.Add(new WinIpcSubject(IpcMessageIntegrity.Auto));
    subjects.Add(new WinIpcSubject(IpcMessageIntegrity.Hmac));
    subjects.Add(new WinIpcSubject(IpcMessageIntegrity.None));
}

subjects.Add(new RawPipeSubject());
subjects.Add(new HPipesSubject());
subjects.Add(new StreamJsonRpcSubject());
subjects.Add(new GrpcNamedPipesSubject());
subjects.Add(new ServiceWireSubject());
subjects.Add(new MessagePipeSubject());

// An unreported warm-up run first. Whatever runs first in a process is slower (JIT, thread pool growth), and in an
// interleaved run that effect was larger than the differences being measured.
if (only is null)
{
    await using ISubject warmUp = RuntimeInformation.IsOSPlatform(OSPlatform.Windows) ? new WinIpcSubject(IpcMessageIntegrity.Hmac) : new RawPipeSubject();
    await warmUp.StartAsync("cmp-warmup-" + Guid.NewGuid().ToString("N")[..8]);
    await Latency(warmUp, 1024, 5000);
    await Latency(warmUp, 64 * 1024, 1000);
    await Latency(warmUp, 1024 * 1024, 100);
    if (warmUp.SupportsConcurrency)
    {
        await Throughput(warmUp);
    }
}

foreach (ISubject subject in subjects.Where(s => only is null || s.Name.Contains(only, StringComparison.OrdinalIgnoreCase)))
{
    try
    {
        await subject.StartAsync("cmp-" + Guid.NewGuid().ToString("N")[..12]);

        // Two full passes; the second is reported. The first lets the JIT, the thread pool and the OS settle, so the
        // library measured first in the process isn't at a disadvantage.
        (double p50, double p99) small = default;
        (double p50, double _) medium = default;
        (double p50, double _) large = default;
        string throughput = "n/a (one call at a time)";
        for (int pass = 0; pass < 2; pass++)
        {
            small = await Latency(subject, 1024, 5000);
            medium = await Latency(subject, 64 * 1024, 1000);
            large = await Latency(subject, 1024 * 1024, 100);
            if (subject.SupportsConcurrency)
            {
                Task<double> run = Throughput(subject);
                if (await Task.WhenAny(run, Task.Delay(TimeSpan.FromSeconds(60))) != run)
                {
                    // Report it and stop: calls still pending would distort another pass.
                    throughput = "did not complete: concurrent calls hung (60 s)";
                    break;
                }

                throughput = Rate(await run);
            }
        }

        Console.WriteLine($"| {subject.Name} | {subject.Setup} | {Us(small.p50)} | {Us(small.p99)} | {Us(medium.p50)} | {Us(large.p50)} | {throughput} |");
    }
    catch (Exception ex)
    {
        Console.WriteLine($"| {subject.Name} | {subject.Setup} | failed: {ex.GetType().Name}: {ex.Message.Replace('|', '/').Split('\n')[0]} | | | | |");
    }
    finally
    {
        await subject.DisposeAsync();
    }
}

// Broadcast to one subscriber. TinyIpc is measured by WinIPC.Comparison.TinyIpc: its packages would change this one's.
if (only is null || only.Contains("event", StringComparison.OrdinalIgnoreCase) || only.Contains("broadcast", StringComparison.OrdinalIgnoreCase))
{
    Broadcast.PrintHeader();
    if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
    {
        await Broadcast.RunAsync(new WinIpcBroadcastSubject());
    }

    await Broadcast.RunAsync(new MessagePipeBroadcastSubject());
}

static async Task<(double P50, double P99)> Latency(ISubject subject, int size, int count)
{
    byte[] body = new byte[size];
    new Random(size).NextBytes(body);
    for (int i = 0; i < Math.Max(20, count / 10); i++)
    {
        Check(await subject.EchoAsync(body), size);
    }

    double[] samples = new double[count];
    for (int i = 0; i < count; i++)
    {
        long start = Stopwatch.GetTimestamp();
        byte[] reply = await subject.EchoAsync(body);
        samples[i] = Stopwatch.GetElapsedTime(start).TotalMicroseconds;
        Check(reply, size);
    }

    Array.Sort(samples);
    return (samples[count / 2], samples[(int)(count * 0.99)]);
}

static async Task<double> Throughput(ISubject subject)
{
    byte[] body = new byte[256];
    const int workers = 64;
    const int perWorker = 1000;
    await Run(perWorker / 10); // warm-up
    var watch = Stopwatch.StartNew();
    await Run(perWorker);
    return workers * perWorker / watch.Elapsed.TotalSeconds;

    Task Run(int calls) => Task.WhenAll(Enumerable.Range(0, workers).Select(async _ =>
    {
        for (int i = 0; i < calls; i++)
        {
            Check(await subject.EchoAsync(body).ConfigureAwait(false), body.Length);
        }
    }));
}

static void Check(byte[] reply, int size)
{
    if (reply.Length != size)
    {
        throw new InvalidOperationException($"Echo returned {reply.Length} bytes instead of {size}.");
    }
}

static string Us(double us) => us >= 1000 ? (us / 1000).ToString("F2", CultureInfo.InvariantCulture) + " ms" : us.ToString("F0", CultureInfo.InvariantCulture) + " µs";

static string Rate(double perSecond) => perSecond.ToString("N0", CultureInfo.InvariantCulture) + "/s";

internal interface ISubject : IAsyncDisposable
{
    string Name { get; }

    string Setup { get; }

    bool SupportsConcurrency { get; }

    Task StartAsync(string pipeName);

    Task<byte[]> EchoAsync(byte[] body);
}

// ---------------------------------------------------------------- WinIPC

internal sealed class WinIpcSubject : ISubject
{
    private readonly IpcMessageIntegrity _integrity;
    private IpcHost? _host;
    private IpcClient? _client;

    public WinIpcSubject(IpcMessageIntegrity integrity) => _integrity = integrity;

    public string Name => "WinIPC 1.0.0-rc.2";

    public string Setup => _integrity switch
    {
        IpcMessageIntegrity.Auto => "defaults (handshake, peer checks, per-frame AES-GCM tag)",
        IpcMessageIntegrity.Hmac => "per-frame HMAC-SHA256 (the .NET Framework build's default)",
        _ => "per-frame integrity off",
    };

    public bool SupportsConcurrency => true;

    public async Task StartAsync(string pipeName)
    {
        IpcMessageIntegrity integrity = _integrity;
        _host = new IpcHostBuilder(pipeName).UseNamedPipes().Configure(o =>
        {
            o.Security.MessageIntegrity = integrity;
            o.MaxConcurrentRequests = 256;
        }).Build();
        _host.Requests.Handle("echo", IpcSerializers.Bytes, IpcSerializers.Bytes, (byte[] b, IpcRequestContext _) => b);
        await _host.StartAsync();
        _client = new IpcClientBuilder(pipeName).UseNamedPipes().Configure(o => o.Security.MessageIntegrity = integrity).Build();
        await _client.ConnectAsync();
    }

    public async Task<byte[]> EchoAsync(byte[] body)
    {
        IpcResult<byte[]> r = await _client!.Requests.SendAsync("echo", body, IpcSerializers.Bytes, IpcSerializers.Bytes).ConfigureAwait(false);
        return r.IsSuccess ? r.Value : throw new InvalidOperationException(r.ToString());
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

// ---------------------------------------------------------------- raw pipe (the floor: length prefix, no protocol)

internal sealed class RawPipeSubject : ISubject
{
    private NamedPipeServerStream? _server;
    private NamedPipeClientStream? _client;
    private Task? _serverLoop;
    private readonly SemaphoreSlim _lock = new(1, 1);

    public string Name => "Raw NamedPipeStream";

    public string Setup => "length prefix + echo loop, no protocol (lower bound)";

    public bool SupportsConcurrency => false;

    public async Task StartAsync(string pipeName)
    {
        _server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        Task accept = _server.WaitForConnectionAsync();
        _client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await _client.ConnectAsync(5000);
        await accept;
        _serverLoop = Task.Run(async () =>
        {
            while (true)
            {
                byte[]? message = await ReadMessage(_server);
                if (message is null)
                {
                    return;
                }

                await WriteMessage(_server, message);
            }
        });
    }

    public async Task<byte[]> EchoAsync(byte[] body)
    {
        await _lock.WaitAsync();
        try
        {
            await WriteMessage(_client!, body);
            return await ReadMessage(_client!) ?? throw new EndOfStreamException();
        }
        finally
        {
            _lock.Release();
        }
    }

    private static async Task WriteMessage(Stream stream, byte[] body)
    {
        byte[] frame = new byte[4 + body.Length];
        BinaryPrimitives.WriteInt32LittleEndian(frame, body.Length);
        body.CopyTo(frame, 4);
        await stream.WriteAsync(frame);
    }

    private static async Task<byte[]?> ReadMessage(Stream stream)
    {
        byte[] header = new byte[4];
        if (!await ReadExactly(stream, header))
        {
            return null;
        }

        byte[] body = new byte[BinaryPrimitives.ReadInt32LittleEndian(header)];
        return await ReadExactly(stream, body) ? body : null;
    }

    private static async Task<bool> ReadExactly(Stream stream, byte[] buffer)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(total));
            if (n == 0)
            {
                return false;
            }

            total += n;
        }

        return true;
    }

    public async ValueTask DisposeAsync()
    {
        _client?.Dispose();
        _server?.Dispose();
        if (_serverLoop is not null)
        {
            try
            {
                await _serverLoop;
            }
            catch (Exception)
            {
            }
        }
    }
}

// ---------------------------------------------------------------- H.Pipes (message based: echo = send, then wait for the next message)

public sealed class EchoMessage
{
    public byte[] Data { get; set; } = Array.Empty<byte>();
}

internal sealed class HPipesSubject : ISubject
{
    private PipeServer<EchoMessage>? _server;
    private PipeClient<EchoMessage>? _client;
    private TaskCompletionSource<byte[]>? _pending;
    private readonly SemaphoreSlim _lock = new(1, 1);

    public string Name => "H.Pipes 15.0.0";

    public string Setup => "System.Text.Json formatter (the default BinaryFormatter is disabled on .NET 8); no request/response, so one message at a time";

    public bool SupportsConcurrency => false;

    public async Task StartAsync(string pipeName)
    {
        _server = new PipeServer<EchoMessage>(pipeName, new H.Formatters.SystemTextJsonFormatter());
        _server.MessageReceived += async (_, e) =>
        {
            if (e.Message is not null)
            {
                await e.Connection.WriteAsync(e.Message);
            }
        };
        await _server.StartAsync();
        _client = new PipeClient<EchoMessage>(pipeName, formatter: new H.Formatters.SystemTextJsonFormatter());
        _client.MessageReceived += (_, e) => _pending?.TrySetResult(e.Message?.Data ?? Array.Empty<byte>());
        await _client.ConnectAsync();
    }

    public async Task<byte[]> EchoAsync(byte[] body)
    {
        await _lock.WaitAsync();
        try
        {
            _pending = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
            await _client!.WriteAsync(new EchoMessage { Data = body });
            return await _pending.Task.WaitAsync(TimeSpan.FromSeconds(30));
        }
        finally
        {
            _lock.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_client is not null)
        {
            await _client.DisposeAsync();
        }

        if (_server is not null)
        {
            await _server.DisposeAsync();
        }
    }
}

// ---------------------------------------------------------------- StreamJsonRpc (JSON-RPC over the pipe)

public sealed class EchoTarget
{
    public byte[] Echo(byte[] data) => data;
}

internal sealed class StreamJsonRpcSubject : ISubject
{
    private NamedPipeServerStream? _serverPipe;
    private NamedPipeClientStream? _clientPipe;
    private JsonRpc? _server;
    private JsonRpc? _client;

    public string Name => "StreamJsonRpc 2.26.154";

    public string Setup => "defaults: JSON-RPC, header-delimited, JsonMessageFormatter";

    public bool SupportsConcurrency => true;

    public async Task StartAsync(string pipeName)
    {
        _serverPipe = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        Task accept = _serverPipe.WaitForConnectionAsync();
        _clientPipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await _clientPipe.ConnectAsync(5000);
        await accept;
        _server = JsonRpc.Attach(_serverPipe, new EchoTarget());
        _client = JsonRpc.Attach(_clientPipe);
    }

    public Task<byte[]> EchoAsync(byte[] body) => _client!.InvokeAsync<byte[]>("Echo", body);

    public ValueTask DisposeAsync()
    {
        _client?.Dispose();
        _server?.Dispose();
        _clientPipe?.Dispose();
        _serverPipe?.Dispose();
        return ValueTask.CompletedTask;
    }
}

// ---------------------------------------------------------------- gRPC over named pipes (GrpcDotNetNamedPipes)

internal sealed class GrpcNamedPipesSubject : ISubject
{
    private static readonly Marshaller<byte[]> Bytes = Marshallers.Create(b => b, b => b);
    private static readonly Method<byte[], byte[]> Echo = new(MethodType.Unary, "bench.Echo", "Echo", Bytes, Bytes);
    private NamedPipeServer? _server;
    private NamedPipeChannel? _channel;

    public string Name => "GrpcDotNetNamedPipes 3.1.0";

    public string Setup => "unary gRPC call, raw byte marshaller (no Protobuf encoding cost)";

    public bool SupportsConcurrency => true;

    public Task StartAsync(string pipeName)
    {
        _server = new NamedPipeServer(pipeName);
        _server.ServiceBinder.AddMethod(Echo, (byte[] request, ServerCallContext _) => Task.FromResult(request));
        _server.Start();
        _channel = new NamedPipeChannel(".", pipeName);
        return Task.CompletedTask;
    }

    public async Task<byte[]> EchoAsync(byte[] body)
        => await _channel!.AsyncUnaryCall(Echo, null, new CallOptions(), body).ResponseAsync.ConfigureAwait(false);

    public ValueTask DisposeAsync()
    {
        _server?.Dispose();
        return ValueTask.CompletedTask;
    }
}

// ---------------------------------------------------------------- ServiceWire (interface RPC, synchronous proxy)

public interface IEchoService
{
    byte[] Echo(byte[] data);
}

public sealed class EchoService : IEchoService
{
    public byte[] Echo(byte[] data) => data;
}

internal sealed class ServiceWireSubject : ISubject
{
    private NpHost? _host;
    private NpClient<IEchoService>? _client;
    private readonly SemaphoreSlim _lock = new(1, 1);

    public string Name => "ServiceWire 7.0.0";

    public string Setup => "NpHost/NpClient defaults (synchronous proxy, one call at a time per client)";

    public bool SupportsConcurrency => false;

    public Task StartAsync(string pipeName)
    {
        _host = new NpHost(pipeName);
        _host.AddService<IEchoService>(new EchoService());
        _host.Open();
        _client = new NpClient<IEchoService>(new NpEndPoint(pipeName));
        return Task.CompletedTask;
    }

    public async Task<byte[]> EchoAsync(byte[] body)
    {
        await _lock.WaitAsync();
        try
        {
            return _client!.Proxy.Echo(body);
        }
        finally
        {
            _lock.Release();
        }
    }

    public ValueTask DisposeAsync()
    {
        _client?.Dispose();
        _host?.Close();
        return ValueTask.CompletedTask;
    }
}

// ---------------------------------------------------------------- MessagePipe.Interprocess (DI-based; named pipe worker)

/// <summary>The request handler MessagePipe's server resolves for remote requests.</summary>
public sealed class MessagePipeEchoHandler : IAsyncRequestHandler<byte[], byte[]>
{
    public ValueTask<byte[]> InvokeAsync(byte[] request, CancellationToken cancellationToken = default) => new(request);
}

internal static class MessagePipeSetup
{
    // Disposing a container stops its NamedPipeWorker, whose receive loop then fails with an OperationCanceledException
    // that nothing observes, and that crashed the process on Windows (MessagePipe.Interprocess 1.8.2). So containers stay
    // open until the process exits, referenced here so the GC can't finalize their pipes either.
    private static readonly List<ServiceProvider> KeptOpen = new();

    /// <summary>One DI container per side, as two processes would have; the server side listens on the pipe.</summary>
    public static ServiceProvider Create(string pipeName, bool server)
    {
        var services = new ServiceCollection();
        // Remote requests find their handler only through MessagePipe's assembly scan (its default), not through
        // AddAsyncRequestHandler, so the defaults are kept.
        services.AddMessagePipe().AddNamedPipeInterprocess(pipeName, o => o.HostAsServer = server);
        ServiceProvider provider = services.BuildServiceProvider();
        lock (KeptOpen)
        {
            KeptOpen.Add(provider);
        }

        if (server)
        {
            _ = provider.GetRequiredService<NamedPipeWorker>(); // starts the receiver
        }

        return provider;
    }
}

internal sealed class MessagePipeSubject : ISubject
{
    private ServiceProvider? _server;
    private ServiceProvider? _client;
    private IRemoteRequestHandler<byte[], byte[]>? _remote;

    public string Name => "MessagePipe.Interprocess 1.8.2";

    public string Setup => "IRemoteRequestHandler over a named pipe, MessagePack (its only serializer), handlers found by its default assembly scan";

    public bool SupportsConcurrency => true;

    public Task StartAsync(string pipeName)
    {
        _server = MessagePipeSetup.Create(pipeName, server: true);
        _client = MessagePipeSetup.Create(pipeName, server: false);
        _remote = _client.GetRequiredService<IRemoteRequestHandler<byte[], byte[]>>();
        return Task.CompletedTask;
    }

    public async Task<byte[]> EchoAsync(byte[] body) => await _remote!.InvokeAsync(body).ConfigureAwait(false);

    public ValueTask DisposeAsync() => ValueTask.CompletedTask; // see MessagePipeSetup: containers stay open
}

internal sealed class MessagePipeBroadcastSubject : IBroadcastSubject
{
    private ServiceProvider? _server;
    private ServiceProvider? _client;
    private IDistributedPublisher<string, byte[]>? _publisher;
    private IAsyncDisposable? _subscription;

    public string Name => "MessagePipe.Interprocess 1.8.2";

    public string Setup => "IDistributedPublisher/Subscriber over a named pipe (the client publishes, the server side subscribes), MessagePack";

    public async Task StartAsync(string channel, Action<int> received)
    {
        _server = MessagePipeSetup.Create(channel, server: true);
        _client = MessagePipeSetup.Create(channel, server: false);
        IDistributedSubscriber<string, byte[]> subscriber = _server.GetRequiredService<IDistributedSubscriber<string, byte[]>>();
        _subscription = await subscriber.SubscribeAsync("bench", (byte[] body) => received(body.Length));
        _publisher = _client.GetRequiredService<IDistributedPublisher<string, byte[]>>();
    }

    public async Task PublishAsync(byte[] body) => await _publisher!.PublishAsync("bench", body).ConfigureAwait(false);

    public async ValueTask DisposeAsync()
    {
        // Only the subscription; the containers stay open (see MessagePipeSetup).
        if (_subscription is not null)
        {
            await _subscription.DisposeAsync();
        }
    }
}
