# Changelog

## Unreleased

- **Security audit sink.** This is the last v1 item from DESIGN.md §9 that was missing.
  - Set `IpcOptions.AuditSink` (hosts and clients) or `IpcActionRouterOptions.AuditSink` to an `IIpcSecurityAuditSink`. It receives an `IpcSecurityAuditEvent` for each security decision, apart from debug logging: connections, peer identity, refused peers, failed handshakes, denied permissions, integrity failures, limits, activation, handle passing and broker changes.
  - `IpcSecurityAudit.CategoryOf(eventId)` lists which event IDs are audited.
  - Off by default. The logger gets exactly the same entries as before, and with no sink nothing changes. Sink exceptions are caught.
  - See docs/DESIGN.md §9.11 and docs/SECURITY.md §4.
- **Docs:** DESIGN.md §10–11 no longer describe frame kinds and APIs from the early plan.
- **Tests:** the activation tests allow a running host 5 s instead of 1 s to answer, which removes a failure seen once under a loaded full-suite run.

## 1.0.0-rc.3

**Everything planned for v2 except three small items, plus the v1 improvements found after rc.2.** Typed contracts from a source generator, payload encryption, pinned host keys, Android-style action routing with activation, secure handle passing, a broker-elected broadcast bus, and a client process hardening helper. Every new security option is off or set to the Windows default unless documented otherwise, and docs/SECURITY.md gives each one's behaviour, risks and a recommendation. Still planned: a MessagePack adapter, metrics and tracing hooks, and batch file transfer (docs/DESIGN.md §13).

Wire compatibility: rc.3 hosts and clients talk to rc.2 peers. Handshake mode `PinnedHostKey` and encryption are used only when both sides opt in. Handle-passing frames go only to a peer that announces the new handshake feature bit 3. Toward an older peer, sharing fails locally with `HandleNotAccepted` and the session stays up (docs/PROTOCOL.md §4).

- **Client process hardening.** `IpcProcessHardening.Apply(IpcHardeningOptions)` (WinIPC.Windows) hardens the current process step by step and reports each step in `IpcHardeningResult`.
  - On by default:
    - a protected process DACL: other processes of the user can only query, wait on and end the process, and an `OWNER RIGHTS` entry keeps the DACL from being rewritten;
    - a safe DLL search order;
    - blocking remote and low-label images;
    - System32 first for system DLL names.
  - Off by default, since each can break apps: disabling extension points, strict handle checks, and Microsoft-signed images only.
  - The Native AOT sample's new `harden` mode applies the defaults, checks the DACL and runs the demo; CI runs it on Windows.
  - See docs/DESIGN.md §9.10 and docs/SECURITY.md §3–4.
- **Broker mode.** `IpcBus` is a broadcast bus between apps with no dedicated host process.
  - Every member declares the same topics, subscribes and publishes.
  - An election picks one member to host the endpoint: `WindowsBusElection` (a named mutex, per session or machine-wide), or `InMemoryBusElection` for tests.
  - When the broker exits, another member takes over, and the others reconnect and renew their subscriptions. Delivery is at most once.
  - Configure it with `o.UseNamedPipes(...)`, then `ConfigureClient += c => c.TrustHosts(...)` and `ConfigureHost += h => h.AllowApps(...)`.
  - The mutex grants only the current user, and a mutex created first by another account is refused.
  - New: `IpcBus`, `IpcBusOptions`, `IIpcBusElection`, `InMemoryBusElection`, `WindowsBusElection`, `IpcBusScope`, log IDs 12000–12002.
  - See docs/DESIGN.md §9.9 and docs/SECURITY.md §4.
- **Secure handle passing.** Pass a Windows handle to the peer of a named-pipe session.
  - Supported kinds: a file on disk, shared memory (new `IpcSharedMemory`: unnamed sections with mapped views), an event, a mutex or a semaphore.
  - The sender calls `session.ShareFileAsync(...)` (or `ShareMemoryAsync`, `ShareEventAsync`, `ShareMutexAsync`, `ShareSemaphoreAsync`; also on `IpcClient`), then sends the returned token in any message. The receiver calls `ctx.Session.TakeFile(token)` and the like.
  - The receiver pulls the handle when Windows lets it open the sender. Otherwise a more privileged sender pushes it, after proving it can by signalling an unnamed event in the receiver. Messages never carry handle values.
  - Every handle is checked on arrival: object type, exact access, file on disk, section size.
  - Off by default: new `IpcSecurityOptions.AcceptedHandles` and `HandlePermission`, `IpcOptions.MaxPendingHandles` (16) and `PendingHandleTimeout` (30 s).
  - New: `IpcHandleKinds`, `IpcSerializers.Int64`, error codes 20–23, log IDs 11000–11003, frame kinds 64–67.
  - See docs/DESIGN.md §9.8, docs/PROTOCOL.md §11 and docs/SECURITY.md §4.
- **Activation.** The router can start an app that handles an action when none is running.
  - A registration's `Activation` is `IpcActivation.Executable(path, args)` (absolute local paths only), `Uri(uri)` (shell protocol activation) or `Custom(text)`.
  - With `IpcActionRouterOptions.Activator`, the router starts the best candidate, waits up to `ActivationTimeout` (30 s) for it, then sends; concurrent calls start it once.
  - `WindowsActivator` runs executables without the shell and opens URIs through it. In elevated processes and services it refuses per-user entries, which any program of the user could have written.
  - `IpcAdvertiseOptions.Activation`; `WindowsActionRegistry` stores activations.
  - New: `IIpcActivator`, `IpcActivation`, `IpcActivationKind`, log IDs 10004–10005.
  - See docs/DESIGN.md §9.7.
- **Action registry and implicit routing.** Send to an action without knowing the host, like Android's implicit intents.
  - Hosts call `IpcHostBuilder.Advertise(registry, actions…)`: the actions are registered while the host runs, or kept with `KeepAfterStop`.
  - `IpcActionRouter` finds the registered apps, tries them in order (priority, machine-wide first, oldest first), skips any that aren't running, aren't trusted by the client's rules or have no handler, and reuses connections.
  - It offers `SendAsync`, `SendCommandAsync`, `SendCommandToAllAsync` and `ConnectAsync`.
  - Registries: `WindowsActionRegistry.CurrentUser`, `.Machine` and `.All` (Windows registry; HKLM needs administrator rights to write), and `InMemoryActionRegistry` for tests.
  - New types: `IIpcActionRegistry`, `IpcActionRegistration`, `IpcActionScope`, `IpcRoutingException`, and log IDs 10000–10003.
  - The sample routes by action under Native AOT.
  - See docs/DESIGN.md §9.6 and docs/SECURITY.md §4.
- **Pinned host keys.** New handshake mode `IpcHandshakeMode.PinnedHostKey`. The host uses `IpcHandshake.HostKey(IpcHostKey)` and signs each handshake with an ECDSA P-256 key. Clients use `IpcHandshake.PinnedHostKey(publicKeys)` or `PinnedHostKeyFingerprints(...)`, and refuse a host that can't sign with a pinned key before they send anything about themselves. The handshake also agrees an ECDH secret, so relays can't read or change the session. `IpcHostKey` wraps any P-256 `ECDsa` (such as a certificate's non-exportable key), or generates one and saves it with `ExportPrivateKey()`. Works on net8.0 and, through Windows CNG, on .NET Framework with the named-pipe transport. See docs/PROTOCOL.md §4 and docs/SECURITY.md §4.
- **Payload encryption.** New `IpcSecurityOptions.Encryption` (`IpcEncryption.Off`, `Preferred`, `Required`; default `Off`). Encrypted sessions agree an ECDH P-256 key in the handshake, mix it into the session key (so the key is no longer derivable from pipe bytes in OS-identity mode) and encrypt every frame's action and payload with AES-256-GCM in place, with the header as associated data. Works on net8.0 and, through Windows CNG, on .NET Framework with the named-pipe transport. Needs `MessageIntegrity` `Auto` or `AesGcm`. Peers that predate it connect unencrypted under `Preferred` and are refused under `Required`. Connect logs say `AesGcm, encrypted`. The benchmarks take `--encrypt`. See docs/PROTOCOL.md §4 and §5.1 and docs/SECURITY.md §4.
- **Typed contracts (new package `WinIPC.Generators`).** Mark an interface `[IpcContract]` and a source generator writes a typed client (`<Name>Client`), the action names (`<Name>Ipc.Actions`) and `<Name>Ipc.Register`, which routes the actions to an implementation. Methods return `Task<T>`, `Task`, `Task<IpcResult<T>>` or `Task<IpcResult>`; `[IpcCommand]` makes a command and `[IpcAction]` sets an action name. Unsupported shapes are compile errors (`WINIPC001`–`WINIPC008`). No reflection, so it works with Native AOT; the AOT sample uses it. New in WinIPC.Abstractions: `IpcContractAttribute`, `IpcActionAttribute`, `IpcCommandAttribute`, `IIpcSerializerResolver` and `IpcSerializerResolver`. New `IpcJson.Resolver(JsonSerializerContext)`. See docs/DESIGN.md §9.5.
- **AES-GCM on .NET Framework.** The netstandard2.0 build now uses AES-GCM frame tags through Windows CNG (`bcrypt.dll`) once the named-pipe transport is created, so `Auto` picks AES-GCM there too, about 4–5× faster than HMAC on large messages. The tags are identical to the .NET 8 build's, so mixed peers agree on AES-GCM. A known-answer test runs before CNG is used; if it fails, `Auto` stays on HMAC. No API changes.
- **Faster event fan-out and receive path.** Sessions read through a pooled 64 KB buffer and parse whole frames from it without per-frame tasks, header or tag arrays. Repeated action names and event senders are decoded once. The host builds one outgoing frame per event for all subscribers. Event handlers run directly on the event loop unless a `HandlerSynchronizationContext` is set. What each delivery allocates fell from about 1.56 KB to 450 B. See docs/DESIGN.md §9.4. No API changes.
- **Security options guide.** Every security setting's API docs now say what it does, the risks of each choice and what we recommend. docs/SECURITY.md §4 "Choosing security settings" compares them in tables, with a starting point for each common situation. Defaults are unchanged.
- **Received events are bounded by bytes.** New `IpcOptions.MaxQueuedReceivedEventBytes` (default 16 MB) caps the events waiting for local handlers, next to the existing count limit. Before, slow handlers and large events could hold up to 1024 × `MaxMessageSize` (4 GB). Closes known limit 7 in docs/SECURITY.md.
- **Pooled messages.** New `IIpcBufferSerializer<T>` serializes requests, responses and commands into pooled buffers that are returned once written; the JSON and Protobuf adapters implement it. New `IpcPayload` with `IpcSerializers.Payload` sends raw bytes from their own buffer and receives them in the buffer the frame was read into: a 1 MB echo allocates about 7 KB instead of 2 MB and takes about half as long. See docs/DESIGN.md §9.3. `IpcJson.Serializer` and `IpcProtobuf.Serializer` now return `IIpcBufferSerializer<T>`; that is source compatible, but code compiled against rc.2 must be recompiled.
- **Verifiable builds.** Each package DLL now embeds its debug symbols and a Source Link map to the exact commit. CI builds are deterministic and checked with `dotnet-validate`, and a CI job rebuilds them from a second checkout folder and requires identical DLLs. A new Release packages workflow records signed build provenance for every `.nupkg` (`gh attestation verify`). See docs/VERIFYING.md.

## 1.0.0-rc.2

**Open source under the MIT License.** The packages carry the license expression, the README and the repository link.

**Faster large messages.** Echoing 1 MB over named pipes takes about 2 ms instead of 5 ms with the default settings (see docs/BENCHMARKS.md and docs/COMPARISON.md).

- New `IpcMessageIntegrity.AesGcm`: AES-256-GCM frame tags, about 15× faster to compute than HMAC-SHA256 on CPUs with AES instructions (.NET 8 build only).
- New default `IpcMessageIntegrity.Auto`: AES-GCM when both sides support it, HMAC-SHA256 otherwise (for example with the .NET Framework build). An `Auto` client still connects to rc.1 hosts, over HMAC. The handshake's `features` field now announces AES-GCM support; see docs/PROTOCOL.md §4–5.
- Large frames are written straight from the payload instead of being copied into a frame buffer, and small frames are coalesced into a pooled buffer. Success responses no longer copy the body to add the status byte.
- Request, response and command payloads of 16 KB or more are received into pooled buffers. A 1 MB request now allocates only the two arrays the byte serializer hands out (one per side), down from seven.
- With HMAC, the tag is computed slice by slice while the frame is being written and read, so the two sides hash in parallel.
- `WinIPC.Benchmarks` takes `--gcm` and `--hmac`; the default is `Auto`.

## 1.0.0-rc.1

First release candidate. Everything in the v1 scope of [docs/DESIGN.md](docs/DESIGN.md) is in place.

**Packages:** `WinIPC.Abstractions`, `WinIPC.Core`, `WinIPC.Windows`, `WinIPC.Serialization.SystemTextJson`, `WinIPC.Serialization.Protobuf`, `WinIPC.Extensions.Logging`. Targets: netstandard2.0 and net8.0, AOT- and trim-compatible, no reflection.

**Messaging**
- Request (async, with per-call, per-action and global timeouts, and cancellation)
- Command (one-way, optional acknowledgement)
- Event (topics with access rules, sticky values, slow-consumer policies, rate limits)
- Stream (file transfer on a separate connection, with flow control, SHA-256 verification, resume, safe file names and overwrite policies)

**Security**
- Pipe permissions (`PipeAccess`)
- Baseline protections (remote clients rejected, first-instance check, identification-only impersonation)
- OS-verified peer identity, allowed-app rules, trusted hosts, per-action permissions, runtime revocation
- Handshake modes (OS identity, pre-shared key, parent-child, custom)
- Per-frame HMAC with sequence numbers, process liveness checks, and protection against PID reuse

**Hardening (Phase 7)**
- Fuzz tests for every decoder and for live sessions with corrupted traffic
- Benchmark harness (`benchmarks/WinIPC.Benchmarks`)
- Wire protocol specification (docs/PROTOCOL.md), threat model and security review (docs/SECURITY.md)
- New option `MaxBufferedInboundBytes` (64 MB per session) caps how much received request and command data a peer can make a session hold
- Named pipes no longer flush after every frame (a pipe flush waits for the reader). Reads use a 64 KB read-ahead buffer, and queued frames are written together, which removes the per-frame round trip that limited throughput
- More reserved device names are renamed in received file names; long names are never cut inside a character
