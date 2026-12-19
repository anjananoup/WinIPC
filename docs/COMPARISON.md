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
| **WinIPC** | 1.0.0-rc.3 | Request, Command, Event (pub/sub), file Stream; host and client | MIT |
| [H.Pipes](https://github.com/HavenDV/H.Pipes) | 15.0.0 | Typed messages over a pipe; server with many clients | MIT |
| [StreamJsonRpc](https://github.com/microsoft/vs-streamjsonrpc) | 2.26.154 | JSON-RPC 2.0 over any stream, calls both ways | MIT |
| [GrpcDotNetNamedPipes](https://github.com/cyanfish/grpc-dotnet-namedpipes) | 3.1.0 | gRPC (unary and streaming) over named pipes, without ASP.NET Core | Apache-2.0 |
| [ServiceWire](https://www.nuget.org/packages/ServiceWire) | 7.0.0 | Interface RPC with dynamic proxies, named pipes or TCP | see package |
| [UiPath.Ipc (CoreIpc)](https://github.com/UiPath/coreipc) | 2.5 (pre-release) | WCF-like interface RPC, calls both ways; pipes, TCP, WebSockets | see repo |
| [MessagePipe.Interprocess](https://github.com/Cysharp/MessagePipe) | 1.8.2 | Pub/sub and RPC across processes, DI-centred | MIT |
| [TinyIpc](https://github.com/steamcore/TinyIpc) | 6.0.0 | Serverless broadcast bus on memory-mapped files | MIT |

UiPath.Ipc is in the feature tables but isn't benchmarked: it isn't on nuget.org at all, only on UiPath's own package feed, and the harness doesn't add third-party feeds to CI. MessagePipe.Interprocess is in the echo table and the broadcast table. TinyIpc has no request/response, so it is only in the broadcast table.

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
| Client verifies the host before sending | ✅ `TrustHosts`, or a pinned host key | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Mutual authentication with a secret | ✅ pre-shared key, parent-child, pinned host key, custom | ❌ | ❌ | ❌ | ✅ zero-knowledge password (with encryption) | ❌ | ❌ |
| Per-message integrity, replay protection | ✅ AES-GCM or HMAC-SHA256 tags with sequence numbers | ❌ | ❌ | ❌ | Encryption when Zk is on | ❌ | ❌ |
| Payload encryption | ✅ opt-in AES-256-GCM with an ECDH session key | ❌ | ❌ | ❌ | ✅ with Zk | ❌ | ❌ |
| Per-action permissions, runtime revocation | ✅ | ❌ | ❌ | (your interceptors) | ❌ | ❌ | ❌ |
| PID reuse and handle theft checks | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Process hardening helper (process DACL, DLL loading) | ✅ opt-in, step by step | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Resource limits against a hostile peer | ✅ sizes, byte budget, counts, rate limits, handshake limits | Partial | Partial | gRPC limits | Partial | Partial | ❌ |
| Safe default serialization | ✅ you bring an AOT-safe serializer | ⚠️ README default is BinaryFormatter | ✅ | ✅ | ✅ | ✅ | ✅ |
| Fuzzed, published threat model | ✅ (SECURITY.md) | ❌ | Microsoft SDL process | ❌ | ❌ | ❌ | ❌ |

"You create the pipe" means StreamJsonRpc only takes a stream. Every pipe protection is up to the app, and you can apply WinIPC-style protections to it yourself.

## Performance

Same echo workload for every library over real named pipes. Host and client run in one process on a GitHub Actions `windows-latest` runner (4 CPUs, Windows 10.0.26100, .NET 8). Each library uses the defaults its README shows, with the exceptions listed below. The harness first does an unreported warm-up run, then measures each library twice and reports the second pass. The table gives the range over two such runs (`.github/workflows/comparison.yml`). Runner speed varies between runs, so compare rows, not these numbers with other tables.

The WinIPC rows were measured on rc.2-era code (the pull requests that added each library). rc.3 doesn't slow down any measured path. It made event fan-out about 2× faster and added the pooled `IpcPayload` path. For rc.3's own figures, see BENCHMARKS.md, or re-run `.github/workflows/comparison.yml`.

| Library | Setup | 1 KB p50 | 1 KB p99 | 64 KB p50 | 1 MB p50 | Throughput, 64 in flight (256 B) |
|---|---|---|---|---|---|---|
| **WinIPC** | defaults: handshake, peer checks, per-frame AES-GCM tag | 49–55 µs | 106–115 µs | 248–358 µs | 1.93 ms | **134,000–154,000/s** |
| **WinIPC** | per-frame HMAC-SHA256 (what the .NET Framework build uses) | 47–48 µs | 92–129 µs | 406–409 µs | 2.8 ms | **160,000–181,000/s** |
| **WinIPC** | per-frame integrity off | 43–44 µs | 120–122 µs | 171–179 µs | **1.14–1.15 ms** | **220,000–222,000/s** |
| Raw `NamedPipeStream` | length prefix, async, no protocol (reference) | 73–74 µs | 160–170 µs | 167–173 µs | 0.89–0.92 ms | n/a |
| H.Pipes | System.Text.Json formatter; message-based, so one echo at a time | 90–142 µs | 157–244 µs | 354–370 µs | 4.3–5.2 ms | n/a |
| StreamJsonRpc | defaults (JSON, header-delimited) | 214–218 µs | 292–302 µs | 2.5 ms | 32 ms | 42,700–44,400/s |
| GrpcDotNetNamedPipes | unary call, raw byte marshaller | 137–139 µs | 234–241 µs | 238–244 µs | 1.25–1.27 ms | 11,900–12,300/s |
| ServiceWire | synchronous proxy | **36 µs** | **62–69 µs** | **89–105 µs** | 1.2–1.6 ms | n/a (one call at a time per client) |
| MessagePipe.Interprocess | `IRemoteRequestHandler` over a named pipe, MessagePack, one DI container per side | 73–107 µs | 155–169 µs | 134–153 µs | 1.17–1.31 ms | 9,800–10,200/s |

The MessagePipe row comes from a later pair of runs than the others (the pull request that added it), on a runner of similar speed. In those runs WinIPC's default row measured 48–76 µs, 1.82–1.87 ms and 183,000–188,000/s.

Not shown in the table: WinIPC's file streams move 400–550 MB/s over pipes with SHA-256 verification (BENCHMARKS.md). None of the other request/response libraries has an equivalent.

**Broadcast to one subscriber** (256-byte messages). Messages are published back to back in batches of 500, and each batch is waited for, so no library has to queue more than one batch. Latency is publish to receipt, one message at a time. Two runs each. TinyIpc runs in its own process (`benchmarks/WinIPC.Comparison.TinyIpc`) with a WinIPC reference row; WinIPC measured 200,000–235,000/s there.

| Library | Setup | Messages/s | Latency p50 | Latency p99 |
|---|---|---|---|---|
| **WinIPC** | events: host publishes, client subscribes; per-frame AES-GCM tag | **358,000–367,000/s** | 32–33 µs | 65–82 µs |
| MessagePipe.Interprocess | `IDistributedPublisher`/`IDistributedSubscriber` over a named pipe, MessagePack | 41,600/s | **24 µs** | **54–55 µs** |
| TinyIpc | `TinyMessageBus` defaults: memory-mapped file, named sync objects, no server | 670–680/s | 1.37–1.39 ms | 2.0–2.1 ms |


**Reading the numbers.**
- **Broadcast:** WinIPC delivers about 9× MessagePipe's rate and over 500× TinyIpc's, because it batches events into few pipe writes. MessagePipe has the lowest one-at-a-time latency, about 8 µs less than WinIPC: it has no per-frame tag and no handshake-derived session. TinyIpc trades speed for having no server at all: every message goes through a memory-mapped file guarded by named, cross-process synchronization objects.
- **MessagePipe.Interprocess requests** are close to gRPC: decent single-call latency, about 10,000 calls/s with many in flight. Its server handles remote requests one at a time.
- **Cross-platform note (not in the tables).** On Linux, where .NET named pipes are Unix sockets, MessagePipe.Interprocess 1.8.2's pipe transport lost most messages published back to back and hung with two concurrent remote requests. On Windows it did neither. Disposing its container can crash the process: the pipe worker's receive loop throws an `OperationCanceledException` that nothing observes, seen in a Windows CI run. The harness keeps its containers open until exit.
- **TinyIpc's dependencies:** version 6.0.0 targets net10.0, net11.0 and netstandard2.0. A net8.0 app gets the netstandard2.0 build together with the 11.0 `Microsoft.Extensions.*` and `System.*` packages, which warn that they aren't tested on net8.0. That is why it is benchmarked in a separate project.
- **Many calls in flight:** WinIPC has the highest throughput, about 3–4× StreamJsonRpc and over 10× gRPC over pipes. Batched writes, read-ahead and one pipe per session pay off here. The gap between WinIPC's AES-GCM and HMAC rows here comes from the order they ran in: in a run that interleaved the variants twice each, AES-GCM reached 179–186k/s and HMAC 170–181k/s.
- **Small calls one at a time:** ServiceWire is fastest. It uses blocking synchronous I/O with no async hops, at the cost of concurrency and AOT. WinIPC comes next with every integrity setting, ahead of H.Pipes, gRPC and StreamJsonRpc.
- **Large single requests (64 KB–1 MB):** rc.1 was 3.5–4× slower than the raw pipe at 1 MB, and behind gRPC and ServiceWire. In rc.2 the default is about 2.1× the raw pipe (1.9 ms), within about 0.7 ms of gRPC and ServiceWire. With integrity off it matches them. The remaining cost is the AES-GCM tag (about 0.1 ms per MB per side) and the two arrays the byte serializer hands to user code. The other copies and allocations are gone (BENCHMARKS.md).
- **The raw-pipe row is a reference, not a floor.** It uses plain async reads, and both ServiceWire (synchronous) and WinIPC (batching, read-ahead) beat it in places.

## Other factors

| | WinIPC | H.Pipes | StreamJsonRpc | GrpcDotNetNamedPipes | ServiceWire | UiPath.Ipc | MessagePipe | TinyIpc |
|---|---|---|---|---|---|---|---|---|
| Request/response with timeouts and cancellation | ✅ per call, per action, global | ❌ (DIY) | ✅ cancellation | ✅ deadlines | ❌ timeouts | ✅ | ✅ | ❌ |
| One-way messages | ✅ with optional ack | ✅ | ✅ notifications | ❌ (empty reply) | ❌ | ✅ | ✅ | ✅ |
| Broadcast / pub-sub | ✅ topics, access rules, sticky values, slow-consumer policies; a broker-elected bus with no dedicated host (`IpcBus`) | Server loops over clients | ❌ | Server streaming | ❌ | ❌ | ✅ | ✅ (small messages) |
| File transfer | ✅ resumable, verified, safe names | ❌ | ❌ (streams via Nerdbank.Streams) | Client/server streaming (DIY) | ❌ | ✅ stream parameters | ❌ | ❌ |
| Calls both ways | ✅ | ✅ | ✅ | ❌ | ❌ | ✅ | ✅ | ✅ |
| Send to an action without naming the host, start it if needed | ✅ action registry, routing, activation | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Pass Windows handles (files, shared memory, events) | ✅ checked on arrival | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Typed interface proxies | ✅ source generator, AOT-safe | ❌ | ✅ | ✅ generated | ✅ | ✅ | ✅ | ❌ |
| Cross-language peers | Spec published (PROTOCOL.md), no other implementations | ❌ | ✅ any JSON-RPC peer | ✅ gRPC ecosystem (over pipes: few) | ❌ | Node.js, Python | ❌ | ❌ |
| Logging hook | ✅ `IIpcLogger`, MEL adapter | Events | TraceSource | gRPC logging | ❌ | MEL | MEL | MEL |
| Maturity | New (rc) | Mature, widely used | Mature, used inside Visual Studio | Stable | Long-lived | Used in UiPath products | Mature | Mature |

## Summary

**Choose WinIPC when** the peer must be verified rather than trusted:
- allowlisted apps, verified hosts and per-message integrity;
- MSIX or service scenarios;
- Native AOT on .NET 8+ with netstandard2.0 reach;
- events and file transfer next to requests, without assembling several libraries;
- Android-style routing: send to an action, and let the library find or start the app that handles it;
- typed interface contracts without reflection;
- high throughput with many calls in flight.

**Choose something else when:**
- you need cross-language peers: StreamJsonRpc, or gRPC;
- the lowest single-call latency matters more than security, concurrency and AOT: ServiceWire;
- you need a dead-simple message channel between your own trusted apps: H.Pipes;
- you need broadcast with no pipe at all, between processes that come and go constantly: TinyIpc. WinIPC's `IpcBus` always has one member hosting, and it hands over when that member exits.

**Improvements this comparison points to for WinIPC:**
1. ~~A pooled, copy-free request path for large payloads, plus a faster MAC option~~: done in rc.2 (pooled buffers, no-copy writes, AES-GCM tags), and in rc.3 `IIpcBufferSerializer<T>` and `IpcPayload` remove the last two copies (BENCHMARKS.md).
2. ~~Typed proxies through the planned source generator~~: done in rc.3 (`[IpcContract]`, package WinIPC.Generators).
3. ~~A license before the 1.0 release~~: MIT.
4. Still open: metrics and tracing hooks, and a MessagePack adapter, which several of the other libraries use by default.
