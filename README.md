# WinIPC

A secure, Native-AOT-friendly inter-process communication library for Windows, targeting .NET Standard 2.0 (plus net8.0).

- Host and Client roles in one library; both sides can send and handle messages
- Four message types: **Request** (await a response with a timeout), **Command** (one-way), **Event** (broadcast) and **Stream** (file transfer handled by the library)
- Security set by the caller: named-pipe defaults with a safe baseline, or allowlists of trusted apps (MSIX package family, publisher, signed executable) with verification of every message
- Pluggable logging (`IIpcLogger`) with no logging dependency
- No reflection: works with Native AOT and trimming

Documentation:

- [docs/DESIGN.md](docs/DESIGN.md): design, API overview and roadmap
- [docs/SECURITY.md](docs/SECURITY.md): threat model, known limits, choosing security settings and the security review
- [docs/VERIFYING.md](docs/VERIFYING.md): how to check that a package was built from this repository
- [docs/PROTOCOL.md](docs/PROTOCOL.md): the wire protocol, byte by byte
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md): measured latency, throughput and file transfer speed
- [docs/COMPARISON.md](docs/COMPARISON.md): comparison with H.Pipes, StreamJsonRpc, GrpcDotNetNamedPipes, ServiceWire and others

## Status

Release candidate for 1.0 (`1.0.0-rc.3`, not yet on NuGet). **All v1 phases (0–7) and most of the v2 roadmap are done**. Still planned: a MessagePack adapter, metrics and tracing hooks, and batch file transfer (docs/DESIGN.md §13).

- **Core:** framing, sessions, Request and Command, keep-alive, logging, the in-memory transport.
- **Transport and identity:** the named pipe transport with baseline protections, pipe permissions (`PipeAccess`), OS-verified peer identity (`PeerIdentity`).
- **Security:** allowed-app rules, trusted hosts, per-action permissions, handshake modes (OS identity, pre-shared key, parent-child, pinned host key, custom), per-frame integrity tags (AES-GCM, through Windows CNG on .NET Framework, or HMAC-SHA256), optional payload encryption (AES-256-GCM with ECDH P-256), security presets.
- **Events:** topics with per-topic access, sticky values, slow-consumer policies and rate limits.
- **File transfer:** a separate stream connection, 2 MB chunks, flow control, SHA-256 verification, safe file names, overwrite policies, resume.
- **Adapters:** System.Text.Json (source-generated), Protobuf and Microsoft.Extensions.Logging.
- **Typed contracts:** a source generator turns `[IpcContract]` interfaces into client proxies and handler registrations, with no reflection.
- **Process hardening:** `IpcProcessHardening.Apply()` denies handle duplication, memory writes and remote threads to other processes of the user and tightens DLL loading (opt-in, step by step).
- **Broker mode:** `IpcBus` broadcasts between apps with no dedicated host; a named mutex elects a broker, and another member takes over when it exits.
- **Handle passing:** files, shared memory, events, mutexes and semaphores passed to the peer with least access, verified on arrival, off by default (`IpcHandles`, `IpcSharedMemory`).
- **Implicit routing:** hosts advertise actions in a registry (the Windows registry, per user or machine-wide), and `IpcActionRouter` sends to an action without knowing the endpoint. With an activator it starts the app first if none is running.
- **Security audit:** `IpcOptions.AuditSink` receives every security decision (refused peers, failed handshakes, denied permissions, integrity failures, limits, handle passing) apart from debug logging; off by default.
- **Hardening:** fuzzing in CI, benchmarks, a wire protocol spec and a security review.

| Package | Contents |
|---|---|
| `WinIPC.Abstractions` | Contracts: logger, serializers, transports, results, contexts |
| `WinIPC.Core` | Protocol, host, client, request and command dispatch, in-memory transport |
| `WinIPC.Windows` | Named pipe transport (Windows only) |
| `WinIPC.Serialization.SystemTextJson` | `IpcJson.Serializer(...)` from source-generated `JsonTypeInfo<T>` |
| `WinIPC.Serialization.Protobuf` | `IpcProtobuf.Serializer(...)` from a generated `MessageParser<T>` |
| `WinIPC.Extensions.Logging` | `UseMicrosoftLogging(loggerFactory)` |
| `WinIPC.Generators` | Source generator: typed clients and handler registration from `[IpcContract]` interfaces |

## Quick start

```csharp
using WinIPC;
using WinIPC.Windows;

// Host
using IpcHost host = new IpcHostBuilder("com.contoso.agent")
    .UseNamedPipes()
    .Build();
host.Requests.Handle("echo", IpcSerializers.Utf8String, IpcSerializers.Utf8String,
    (string text, IpcRequestContext ctx) => $"echo: {text} (from pid {ctx.Sender.ProcessId})");
await host.StartAsync();

// Client (normally another process)
using IpcClient client = new IpcClientBuilder("com.contoso.agent")
    .UseNamedPipes()
    .Build();
await client.ConnectAsync();

IpcResult<string> reply = await client.Requests.SendAsync("echo", "hello",
    IpcSerializers.Utf8String, IpcSerializers.Utf8String, timeout: TimeSpan.FromSeconds(5));

if (reply.IsSuccess)
    Console.WriteLine(reply.Value);
else
    Console.WriteLine($"{reply.Status}: {reply.ErrorMessage}");   // Timeout, NotFound, Error, Busy, Disconnected...
```

Requests return an `IpcResult<T>` instead of throwing for timeouts, remote errors and disconnects.
Handlers can throw `IpcHandlerException(code, message)` to send a specific error back.
For typed messages, use an adapter package or write your own `IIpcSerializer<T>`:

```csharp
// WinIPC.Serialization.SystemTextJson: source-generated, so no reflection under Native AOT
IIpcSerializer<Order> orders = IpcJson.Serializer(AppJson.Default.Order);
// WinIPC.Serialization.Protobuf
IIpcSerializer<OrderMsg> orderMsgs = IpcProtobuf.Serializer(OrderMsg.Parser);
// WinIPC.Extensions.Logging: library logs go to your ILoggerFactory
var host = new IpcHostBuilder("my-app").UseMicrosoftLogging(loggerFactory).Build();
```

### Typed contracts

With the `WinIPC.Generators` package, an interface becomes a typed client and a one-line registration. The generated code calls the same API as above, so it works with Native AOT:

```csharp
[IpcContract]
public interface IGreeter
{
    Task<string> GreetAsync(string name, CancellationToken cancellationToken = default);   // action "Greeter.Greet"
    [IpcCommand] Task LogAsync(string line);                                                // one-way command
}

IIpcSerializerResolver serializers = IpcJson.Resolver(AppJson.Default);   // or new IpcSerializerResolver()
GreeterIpc.Register(host, new Greeter(), serializers);                    // host
IGreeter greeter = new GreeterClient(client, serializers);                // client
string text = await greeter.GreetAsync("Ada");                            // throws IpcRequestFailedException on failure
```

Return `Task<IpcResult<T>>` instead to get failures as values. The implementation doesn't see the caller; register an action by hand when the handler needs `ctx.Sender`. See docs/DESIGN.md §9.5.

### Sending to an action (implicit routing)

Like Android's implicit intents, a client can name an action and let WinIPC find the app that handles it:

```csharp
// Host: register the action for this endpoint while the host runs.
IpcHost host = new IpcHostBuilder("contoso.printer").UseNamedPipes()
    .Advertise(WindowsActionRegistry.CurrentUser, "com.contoso.print")
    .Build();

// Client: find a running, trusted app for the action and send to it.
using var router = new IpcActionRouter(WindowsActionRegistry.All, r => new IpcClientBuilder(r.Endpoint)
    .UseNamedPipes()
    .TrustHosts(rules => rules.Publisher(ContosoCertThumbprint))   // registrations are claims: check who answers
    .Build());
IpcResult<string> result = await router.SendAsync("com.contoso.print", "report.pdf", IpcSerializers.Utf8String, IpcSerializers.Utf8String);
```

Apps that aren't running, aren't trusted, or have no handler are skipped. `SendCommandToAllAsync` reaches every registered app. To start an app that isn't running, the host registers an activation (`o.Activation = IpcActivation.Executable(Environment.ProcessPath!, "--background")` with `o.KeepAfterStop = true`) and the router gets `Activator = WindowsActivator.Default`. See docs/DESIGN.md §9.6–9.7.

### Hardening a client process

```csharp
// First thing in Main: report what applied, then carry on.
IpcHardeningResult hardening = IpcProcessHardening.Apply();
logger.LogInformation("Process hardening: {Result}", hardening);
```

The defaults are the steps that rarely break apps; `IpcHardeningOptions` turns each one on or off. See docs/DESIGN.md §9.10.

### A bus without a host (broker mode)

Every app runs the same code; one of them hosts the bus, and another takes over when it exits:

```csharp
using var bus = new IpcBus("contoso.updates", o =>
{
    o.UseNamedPipes(configurePipes: p => p.Access = PipeAccess.CurrentUser());
    o.ConfigureClient += c => c.TrustHosts(rules => rules.Publisher(ContosoCertThumbprint));   // the broker is whoever won the election
});
bus.Topic("price");
await bus.SubscribeAsync<string>("price", IpcSerializers.Utf8String, (price, ctx) => Console.WriteLine(price));
await bus.StartAsync();
await bus.PublishAsync("price", "42", IpcSerializers.Utf8String);
```

See docs/DESIGN.md §9.9.

### Passing handles

A named-pipe session can pass a file, shared memory, an event, a mutex or a semaphore to its peer. The receiver opts in, and the message carries only a token:

```csharp
// Host: accept files from clients.
var host = new IpcHostBuilder("contoso.viewer").UseNamedPipes()
    .Configure(o => o.Security.AcceptedHandles = IpcHandleKinds.File).Build();
host.Requests.Handle("file.size", IpcSerializers.Int64, IpcSerializers.Int64, (token, ctx) =>
{
    using SafeFileHandle file = ctx.Session.TakeFile(token);
    using var stream = new FileStream(file, FileAccess.Read);
    return stream.Length;
});

// Client: share a file read-only and send its token.
long token = (await client.ShareFileAsync(log.SafeFileHandle, FileAccess.Read)).GetValueOrThrow();
long size = (await client.Requests.SendAsync("file.size", token, IpcSerializers.Int64, IpcSerializers.Int64)).GetValueOrThrow();
```

Both peers need 1.0.0-rc.3 or later. Toward an older peer, sharing fails with `HandleNotAccepted` and the session stays up. See docs/DESIGN.md §9.8 and docs/SECURITY.md §4 for who can pass handles to whom and the risks.

## Build and test

```
dotnet build WinIPC.sln
dotnet test WinIPC.sln
dotnet run --project samples/WinIPC.Samples.Echo -- demo
dotnet run -c Release --project benchmarks/WinIPC.Benchmarks -- all            # add --pipes on Windows
```

Named pipe tests and .NET Framework 4.8 tests run on Windows only; CI runs them on `windows-latest`.
CI also publishes the sample with Native AOT, with trim and AOT warnings treated as errors.

## License

WinIPC is open source under the [MIT License](LICENSE). Contributions are welcome: open an issue or a pull request. Please report security problems privately, as described in [docs/SECURITY.md](docs/SECURITY.md#7-reporting-a-vulnerability).
