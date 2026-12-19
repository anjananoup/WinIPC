using System;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using WinIPC;
using WinIPC.Windows;

// WinIPC echo sample. Published with Native AOT in CI to prove the library needs no reflection.
//
//   WinIPC.Samples.Echo host     start a host on a named pipe (Windows)
//   WinIPC.Samples.Echo client   connect to that host and send a request and a command (Windows)
//   WinIPC.Samples.Echo demo     run host and client in one process (named pipes on Windows, in-memory elsewhere)
//   WinIPC.Samples.Echo harden   apply IpcProcessHardening, check it, then run the demo (Windows)

const string Endpoint = "winipc.samples.echo";
string mode = args.Length > 0 ? args[0] : "demo";
bool windows = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);
var logger = new ConsoleLogger();
IIpcSerializer<SumRequest> SumJson = IpcJson.Serializer(SampleJson.Default.SumRequest);
// For typed contracts: built-in serializers for string and byte[], System.Text.Json (source-generated) for the rest.
IIpcSerializerResolver serializers = IpcJson.Resolver(SampleJson.Default);
// Where the host advertises its actions: the user's registry across processes, an in-memory one for the demo.
IIpcActionRegistry actions = mode == "demo" ? new InMemoryActionRegistry() : WindowsActionRegistry.CurrentUser;

switch (mode)
{
    case "host":
        await RunHostAsync(new NamedPipeTransport(), waitForEnter: true);
        break;
    case "client":
        await RunClientAsync(new NamedPipeTransport());
        break;
    case "harden":
        if (!windows)
        {
            Console.WriteLine("Process hardening is only available on Windows.");
            return 1;
        }

        IpcHardeningResult hardening = IpcProcessHardening.Apply();
        foreach (IpcHardeningStep step in hardening.Steps)
        {
            Console.WriteLine($"hardening: {step}");
        }

        Console.WriteLine(hardening.AllApplied ? "hardening: all applied" : "hardening: some steps failed");
        Console.WriteLine($"hardening: second apply {(IpcProcessHardening.Apply().AllApplied ? "harmless" : "failed")}");

        // Another process of this user would open us by PID like this; the new DACL must refuse handle duplication.
        Console.WriteLine($"hardening: dup-handle access by PID {(SelfCheck.CanDuplicateHandles() ? "allowed" : "denied")}");
        goto case "demo";
    case "demo":
        IIpcTransport transport = windows ? new NamedPipeTransport() : new InMemoryTransport();
        Console.WriteLine($"Demo over {(windows ? "named pipes" : "the in-memory transport")}.");
        using (IpcHost host = await RunHostAsync(transport, waitForEnter: false))
        {
            await RunClientAsync(transport);
            await host.StopAsync();
        }

        break;
    default:
        Console.WriteLine("Usage: WinIPC.Samples.Echo [host|client|demo|harden]");
        return 1;
}

return 0;

async Task<IpcHost> RunHostAsync(IIpcTransport transport, bool waitForEnter)
{
    IpcHost host = new IpcHostBuilder(Endpoint)
        .UseTransport(transport)
        .UseLogger(logger)
        .Configure(o =>
        {
            o.AppName = "echo-host";
            o.Security.Encryption = IpcEncryption.Preferred; // encrypt when the client allows it too (it does, below)
        })
        .Advertise(actions, "echo") // clients can find this host by its action (IpcActionRouter)
        .Build();

    host.Requests.Handle("echo", IpcSerializers.Utf8String, IpcSerializers.Utf8String,
        (string text, IpcRequestContext ctx) => $"echo from host: {text} (you are pid {ctx.Sender.ProcessId})");
    // Typed messages: System.Text.Json with source generation, so no reflection under Native AOT.
    host.Requests.Handle("sum", SumJson, SumJson,
        (SumRequest req, IpcRequestContext _) => new SumRequest { Numbers = req.Numbers, Total = req.Numbers.Sum() });
    host.Commands.Handle("print", IpcSerializers.Utf8String,
        (string text, IpcCommandContext ctx) => Console.WriteLine($"[host] command from '{ctx.Session.PeerAppName}': {text}"));

    // A typed contract: the generator writes GreeterIpc.Register and GreeterClient from the IGreeter interface.
    GreeterIpc.Register(host, new Greeter(), serializers);

    // Clients may publish to "chat"; only the host publishes to "status", which new subscribers get right away.
    host.Events.Topic("status", t => t.Sticky = true)
        .Topic("chat", t => t.Publish = IpcTopicAccess.AnyPeer);
    host.Events.Subscribe("chat", IpcSerializers.Utf8String,
        (string text, IpcEventContext ctx) => Console.WriteLine($"[host] chat from {ctx.Sender}: {text}"));
    host.Events.Publish("status", "ready", IpcSerializers.Utf8String);

    // Files: the receiver decides once, before any data arrives; the library does the rest.
    host.Streams.OnFile("upload", IpcSerializers.Utf8String,
        offer => offer.Message == "allowed" ? offer.Accept() : offer.Reject("no tag"),
        file =>
        {
            Console.WriteLine($"[host] stored {file.Size} bytes at {file.Path} (sha256 {file.Sha256[..12]}...)");
            File.Delete(file.Path!);
        });

    await host.StartAsync();
    Console.WriteLine($"[host] listening on '{Endpoint}'.");
    if (waitForEnter)
    {
        Console.WriteLine("[host] press Enter to stop.");
        Console.ReadLine();
        await host.StopAsync();
    }

    return host;
}

async Task RunClientAsync(IIpcTransport transport)
{
    using IpcClient client = new IpcClientBuilder(Endpoint)
        .UseTransport(transport)
        .UseLogger(logger)
        .Configure(o =>
        {
            o.AppName = "echo-client";
            o.Security.Encryption = IpcEncryption.Preferred;
        })
        .Build();

    await client.ConnectAsync();
    IpcResult<string> reply = await client.Requests.SendAsync("echo", "hello", IpcSerializers.Utf8String, IpcSerializers.Utf8String,
        timeout: TimeSpan.FromSeconds(5));
    Console.WriteLine($"[client] {reply.Status}: {(reply.IsSuccess ? reply.Value : reply.ErrorMessage)}");

    IpcResult<SumRequest> sum = await client.Requests.SendAsync("sum", new SumRequest { Numbers = new[] { 1, 2, 3, 4 } }, SumJson, SumJson);
    Console.WriteLine($"[client] sum: {(sum.IsSuccess ? sum.Value.Total.ToString(System.Globalization.CultureInfo.InvariantCulture) : sum.ToString())}");

    IpcResult ack = await client.Commands.SendAsync("print", "hi from the client", IpcSerializers.Utf8String, requireAck: true);
    Console.WriteLine($"[client] command acknowledged: {ack.Status}");

    IGreeter greeter = new GreeterClient(client, serializers);
    Console.WriteLine($"[client] typed contract: {await greeter.GreetAsync("Ada")}, total {await greeter.TotalAsync(new SumRequest { Numbers = new[] { 5, 6 } })}");

    // Implicit routing: name the action, not the endpoint.
    using (var router = new IpcActionRouter(actions, r => new IpcClientBuilder(r.Endpoint).UseTransport(transport).Configure(o => o.AppName = "echo-router").Build()))
    {
        IpcResult<string> routed = await router.SendAsync("echo", "by action", IpcSerializers.Utf8String, IpcSerializers.Utf8String);
        Console.WriteLine($"[client] routed by action: {routed.Value}");
    }

    IpcResult<string> missing = await client.Requests.SendAsync("nope", "x", IpcSerializers.Utf8String, IpcSerializers.Utf8String);
    Console.WriteLine($"[client] unknown action: {missing.Status}");

    var status = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
    using (IpcSubscription sub = await client.Events.SubscribeAsync("status", IpcSerializers.Utf8String,
        (string text, IpcEventContext ctx) => status.TrySetResult($"{text} (from {ctx.Sender})")))
    {
        Console.WriteLine($"[client] status event: {await status.Task.WaitAsync(TimeSpan.FromSeconds(5))}");
    }

    IpcResult published = await client.Events.PublishAsync("chat", "hello everyone", IpcSerializers.Utf8String, requireAck: true);
    Console.WriteLine($"[client] chat published: {published.Status}");

    string upload = Path.Combine(Path.GetTempPath(), "winipc-sample-upload.txt");
    File.WriteAllText(upload, string.Concat(Enumerable.Repeat("WinIPC streams the file in chunks.\n", 50_000)));
    IpcStreamResult sent = await client.Streams.SendFileAsync("upload", upload, "allowed", IpcSerializers.Utf8String);
    Console.WriteLine($"[client] file sent: {sent}");
    File.Delete(upload);

    await client.DisconnectAsync();
}

[IpcContract]
interface IGreeter
{
    Task<string> GreetAsync(string name);

    Task<int> TotalAsync(SumRequest request, System.Threading.CancellationToken cancellationToken = default);
}

static class SelfCheck
{
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, int inherit, uint processId);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern int CloseHandle(IntPtr handle);

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenPrivilege
    {
        public uint Count;
        public uint LuidLow;
        public int LuidHigh;
        public uint Attributes;
    }

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern int OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", EntryPoint = "LookupPrivilegeValueW", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int LookupPrivilegeValue(string? system, string name, out long luid);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern int AdjustTokenPrivileges(IntPtr token, int disableAll, ref TokenPrivilege state, uint length, IntPtr previous, IntPtr returnLength);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern IntPtr GetCurrentProcess();

    /// <summary>
    /// Opens this process by PID (a real access check, unlike the pseudo-handle) for PROCESS_DUP_HANDLE. SeDebugPrivilege
    /// is disabled first: an elevated admin that holds it enabled bypasses every process DACL (a documented limit).
    /// </summary>
    public static bool CanDuplicateHandles()
    {
        if (OpenProcessToken(GetCurrentProcess(), 0x0020 /* TOKEN_ADJUST_PRIVILEGES */, out IntPtr token) != 0)
        {
            if (LookupPrivilegeValue(null, "SeDebugPrivilege", out long luid) != 0)
            {
                var state = new TokenPrivilege { Count = 1, LuidLow = (uint)luid, LuidHigh = (int)(luid >> 32), Attributes = 0 };
                _ = AdjustTokenPrivileges(token, 0, ref state, 0, IntPtr.Zero, IntPtr.Zero);
            }

            _ = CloseHandle(token);
        }

        IntPtr handle = OpenProcess(0x0040, 0, (uint)Environment.ProcessId);
        if (handle == IntPtr.Zero)
        {
            return false;
        }

        _ = CloseHandle(handle);
        return true;
    }
}

sealed class Greeter : IGreeter
{
    public Task<string> GreetAsync(string name) => Task.FromResult($"hello, {name}");

    public Task<int> TotalAsync(SumRequest request, System.Threading.CancellationToken cancellationToken = default) => Task.FromResult(request.Numbers.Sum());
}

sealed class SumRequest
{
    public int[] Numbers { get; set; } = Array.Empty<int>();

    public int Total { get; set; }
}

[System.Text.Json.Serialization.JsonSerializable(typeof(SumRequest))]
[System.Text.Json.Serialization.JsonSerializable(typeof(int))]
sealed partial class SampleJson : System.Text.Json.Serialization.JsonSerializerContext
{
}

sealed class ConsoleLogger : IIpcLogger
{
    public bool IsEnabled(IpcLogLevel level) => level >= IpcLogLevel.Information;

    public void Log(IpcLogLevel level, int eventId, string message, Exception? exception = null)
        => Console.WriteLine($"  log {level} {eventId}: {message}{(exception is null ? "" : " - " + exception.Message)}");
}
