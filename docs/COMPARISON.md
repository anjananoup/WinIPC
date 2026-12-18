# WinIPC compared with other .NET IPC libraries

How WinIPC compares with the open-source .NET IPC libraries people most often reach for, on performance, security, compatibility and the other things that decide a choice. The comparison was made in December 2026 against each library's latest stable NuGet package.

**Where the facts come from.**
- Versions, target frameworks, dependencies and licenses: read from the NuGet registry and the packages' `.nuspec` files.
- AOT and trim readiness: whether the shipped net8+ assembly declares itself trimmable (the flag `IsAotCompatible` sets), plus each project's own documentation.
- Security features: the public APIs in the shipped assemblies and the READMEs.
- Performance: measured on one machine with one harness (`benchmarks/WinIPC.Comparison`), in two runs.

Where a claim is a judgement rather than a measurement, it says so. Corrections are welcome.

## Libraries

| Library | Version | Model | License |
|---|---|---|---|
| **WinIPC** | 1.0.0-rc.1 | Request, Command, Event (pub/sub), file Stream; host and client | *not yet chosen* |
| [H.Pipes](https://github.com/HavenDV/H.Pipes) | 15.0.0 | Typed messages over a pipe; server with many clients | MIT |
| [StreamJsonRpc](https://github.com/microsoft/vs-streamjsonrpc) | 2.26.154 | JSON-RPC 2.0 over any stream, calls both ways | MIT |
| [GrpcDotNetNamedPipes](https://github.com/cyanfish/grpc-dotnet-namedpipes) | 3.1.0 | gRPC (unary and streaming) over named pipes, without ASP.NET Core | Apache-2.0 |
| [ServiceWire](https://www.nuget.org/packages/ServiceWire) | 7.0.0 | Interface RPC with dynamic proxies, named pipes or TCP | see package |
| [UiPath.Ipc (CoreIpc)](https://github.com/UiPath/coreipc) | 2.5 (pre-release) | WCF-like interface RPC, calls both ways; pipes, TCP, WebSockets | see repo |
| [MessagePipe.Interprocess](https://github.com/Cysharp/MessagePipe) | 1.8.2 | Pub/sub and RPC across processes, DI-centred | MIT |
| [TinyIpc](https://github.com/steamcore/TinyIpc) | 6.0.0 | Serverless broadcast bus on memory-mapped files | MIT |

UiPath.Ipc, MessagePipe.Interprocess and TinyIpc are in the feature tables but weren't benchmarked. UiPath.Ipc has no stable nuget.org release. MessagePipe needs a DI container setup. TinyIpc broadcasts through shared memory rather than doing request/response.

## Compatibility

| | WinIPC | H.Pipes | StreamJsonRpc | GrpcDotNetNamedPipes | ServiceWire | MessagePipe.Interprocess | TinyIpc |
|---|---|---|---|---|---|---|---|
| netstandard2.0 (.NET Framework 4.6.1+) | ✅ | ✅ (+ net462) | ✅ | ✅ (+ net462) | ✅ | ✅ | ✅ |
| Modern .NET targets | net8.0 | net8/9/10 | net8/9 | net6/8 | net8 | net6 | net10/11 |
| Marked trimmable/AOT-compatible (net8+ assembly) | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ (netstandard only) | ✅ |
| Native AOT in practice | ✅ no reflection; sample published with AOT and warnings as errors in CI | Depends on the formatter. The README's default is BinaryFormatter, which is disabled on .NET 8+ and unsafe | Partial, by its own docs: needs proxy declarations and the Nerdbank.MessagePack formatter | Not marked | No: `System.Reflection.Emit` proxies | Not marked; MessagePack needs generated resolvers | Marked |
| Third-party dependencies of the core package | none | 3 | 12 (MessagePack, Newtonsoft.Json, VS Threading…) | Grpc.Core.Api, Google.Protobuf | 4 | MessagePack, MessagePipe… | MessagePack, MS.Extensions.* |
| Cross-platform | Windows pipes; in-memory transport anywhere | Yes (.NET pipes) | Yes (any stream) | Yes | Yes | Yes (pipes/TCP/UDP) | Windows (named memory-mapped files) |

## Security

| | WinIPC | H.Pipes | StreamJsonRpc | GrpcDotNetNamedPipes | ServiceWire | UiPath.Ipc | MessagePipe / TinyIpc |
|---|---|---|---|---|---|---|---|
| Pipe permissions (DACL) | ✅ built-in modes (current user, session, users, packages, integrity label, SDDL) | ✅ via H.Pipes.AccessControl | You create the pipe | `CurrentUserOnly` option | ❌ | ✅ | ❌ |
| Rejects remote clients by default | ✅ | ❌ | You create the pipe | ❌ | ❌ | ❌ | n/a |
| Detects pipe-name squatting (first instance) | ✅ | ❌ | You create the pipe | ❌ | ❌ | ❌ | n/a |
| Limits server impersonation of the client | ✅ identification-only by default | ❌ | You create the pipe | Impersonation level available | ❌ | Impersonation supported | n/a |
| OS-verified peer identity (PID, user, package, signer, image) | ✅ | Impersonated user name | ❌ | Client PID, `RunAsClient` | ❌ | Client identity | ❌ |
| Allowlist of apps (package family, publisher, signed exe, hash) | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Client verifies the host before sending | ✅ `TrustHosts` | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Mutual authentication with a secret | ✅ pre-shared key, parent-child, custom | ❌ | ❌ | ❌ | ✅ zero-knowledge password (with encryption) | ❌ | ❌ |
| Per-message integrity, replay protection | ✅ HMAC-SHA256 with sequence numbers | ❌ | ❌ | ❌ | Encryption when Zk is on | ❌ | ❌ |
| Per-action permissions, runtime revocation | ✅ | ❌ | ❌ | (your interceptors) | ❌ | ❌ | ❌ |
| PID reuse and handle theft checks | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Resource limits against a hostile peer | ✅ sizes, byte budget, counts, rate limits, handshake limits | Partial | Partial | gRPC limits | Partial | Partial | ❌ |
| Safe default serialization | ✅ you bring an AOT-safe serializer | ⚠️ README default is BinaryFormatter | ✅ | ✅ | ✅ | ✅ | ✅ |
| Fuzzed, published threat model | ✅ (SECURITY.md) | ❌ | Microsoft SDL process | ❌ | ❌ | ❌ | ❌ |

"You create the pipe" means StreamJsonRpc only takes a stream. Every pipe protection is up to the app, and you can apply WinIPC-style protections to it yourself.

## Performance

Same echo workload for every library over real named pipes. Host and client run in one process on a GitHub Actions `windows-latest` runner (4 CPUs, Windows 10.0.26100, .NET 8). Each library uses the defaults its README shows, with the exceptions listed below. The table gives the range over two runs (`.github/workflows/comparison.yml`).

| Library | Setup | 1 KB p50 | 1 KB p99 | 64 KB p50 | 1 MB p50 | Throughput, 64 in flight (256 B) |
|---|---|---|---|---|---|---|
| **WinIPC** | defaults: handshake, peer checks, per-frame HMAC | 113–114 µs | 200–245 µs | 527–540 µs | 4.7–5.0 ms | **65,000–119,000/s** |
| **WinIPC** | per-frame HMAC off | 44–69 µs | 110–134 µs | 154–218 µs | 1.8–2.3 ms | **162,000–190,000/s** |
| Raw `NamedPipeStream` | length prefix, async, no protocol (reference) | 75–81 µs | 144–167 µs | 115–177 µs | 1.2–1.4 ms | n/a |
| H.Pipes | System.Text.Json formatter; message-based, so one echo at a time | 144–145 µs | 274–368 µs | 350–357 µs | 5.8 ms | n/a |
| StreamJsonRpc | defaults (JSON, header-delimited) | 356–373 µs | 627–629 µs | 2.5 ms | 33 ms | 38,600–42,200/s |
| GrpcDotNetNamedPipes | unary call, raw byte marshaller | 193–208 µs | 376–728 µs | 264–307 µs | **1.4–1.5 ms** | 9,800–10,000/s |
| ServiceWire | synchronous proxy | **43 µs** | **88–89 µs** | **130–139 µs** | **1.2–1.7 ms** | n/a (one call at a time per client) |

Not shown in the table: WinIPC's file streams move about 370 MB/s over pipes with SHA-256 verification, and its events reach about 300k/s to one subscriber (BENCHMARKS.md). None of the other request/response libraries has an equivalent.

**Reading the numbers.**
- **Many calls in flight:** WinIPC has the highest throughput, about 3× StreamJsonRpc and 10× gRPC over pipes. Batched writes, read-ahead and one pipe per session pay off here.
- **Small calls one at a time:** ServiceWire is fastest. It uses blocking synchronous I/O with no async hops, at the cost of concurrency and AOT. WinIPC without HMAC is about as fast. With HMAC, WinIPC is in the same range as H.Pipes and faster than gRPC and StreamJsonRpc.
- **Large single requests (64 KB–1 MB):** WinIPC with its default HMAC is slower than gRPC and ServiceWire, about 5 ms vs 1.2–1.7 ms at 1 MB. Two costs add up. HMAC-SHA256 runs over the payload in both directions, about 4 × 1 MB per round trip. On top of that, payloads are copied on the large object heap. WinIPC's answer for bulk data is its stream API, but this is a real weakness of the request path and the first thing to improve (see below).
- **The raw-pipe row is a reference, not a floor.** It uses plain async reads, and both ServiceWire (synchronous) and WinIPC (batching, read-ahead) beat it in places.

## Other factors

| | WinIPC | H.Pipes | StreamJsonRpc | GrpcDotNetNamedPipes | ServiceWire | UiPath.Ipc | MessagePipe | TinyIpc |
|---|---|---|---|---|---|---|---|---|
| Request/response with timeouts and cancellation | ✅ per call, per action, global | ❌ (DIY) | ✅ cancellation | ✅ deadlines | ❌ timeouts | ✅ | ✅ | ❌ |
| One-way messages | ✅ with optional ack | ✅ | ✅ notifications | ❌ (empty reply) | ❌ | ✅ | ✅ | ✅ |
| Broadcast / pub-sub | ✅ topics, access rules, sticky values, slow-consumer policies | Server loops over clients | ❌ | Server streaming | ❌ | ❌ | ✅ | ✅ (small messages) |
| File transfer | ✅ resumable, verified, safe names | ❌ | ❌ (streams via Nerdbank.Streams) | Client/server streaming (DIY) | ❌ | ✅ stream parameters | ❌ | ❌ |
| Calls both ways | ✅ | ✅ | ✅ | ❌ | ❌ | ✅ | ✅ | ✅ |
| Typed interface proxies | ❌ (v2: source generator) | ❌ | ✅ | ✅ generated | ✅ | ✅ | ✅ | ❌ |
| Cross-language peers | Spec published (PROTOCOL.md), no other implementations | ❌ | ✅ any JSON-RPC peer | ✅ gRPC ecosystem (over pipes: few) | ❌ | Node.js, Python | ❌ | ❌ |
| Logging hook | ✅ `IIpcLogger`, MEL adapter | Events | TraceSource | gRPC logging | ❌ | MEL | MEL | MEL |
| Maturity | New (rc) | Mature, widely used | Mature, used inside Visual Studio | Stable | Long-lived | Used in UiPath products | Mature | Mature |

## Summary

**Choose WinIPC when** the peer must be verified rather than trusted:
- allowlisted apps, verified hosts and per-message integrity;
- MSIX or service scenarios;
- Native AOT on .NET 8+ with netstandard2.0 reach;
- events and file transfer next to requests, without assembling several libraries;
- high throughput with many calls in flight.

**Choose something else when:**
- you need typed interface proxies today: StreamJsonRpc, UiPath.Ipc, ServiceWire;
- you need cross-language peers: StreamJsonRpc, or gRPC;
- the lowest single-call latency for large payloads matters more than security and AOT: ServiceWire or gRPC;
- you need a dead-simple message channel between your own trusted apps: H.Pipes;
- you need serverless broadcast of small messages: TinyIpc.

**Improvements this comparison points to for WinIPC:**
1. A pooled, copy-free request path for large payloads, plus a faster MAC option, to close the 64 KB–1 MB gap.
2. Typed proxies through the planned source generator.
3. A license before the 1.0 release.
