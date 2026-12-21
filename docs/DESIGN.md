# WinIPC: Design (rev 6)

WinIPC is a Windows inter-process communication library for **.NET Standard 2.0** (with a **net8.0** target for AOT analyzers).
One library supports both the **Host** and the **Client** role, with four separate message types: **Event** (broadcast), **Request** (await a response with a timeout), **Command** (one-way) and **Stream** (file transfer).
It is designed to feel like Android Intents and Binder, and the library user controls the security.

### Changes since rev 5 (1.0.0-rc.3)
- **Most of v2 is implemented** (§0, §13): typed contracts from a source generator (§9.5), payload encryption (§4.2), the `PinnedHostKey` handshake (§5.4), the action registry with implicit routing (§9.6) and activation (§9.7), secure handle passing (§9.8), broker mode (§9.9) and the client process hardening helper (§9.10). Still planned: the MessagePack adapter, metrics and tracing hooks, and batch file transfer.
- **v1 improvements after rc.2**: pooled messages (§9.3), faster event fan-out that meets the Phase 4 target (§9.4), a client event byte budget, AES-GCM on .NET Framework through CNG, verifiable builds, and a security options guide (SECURITY.md §3).
- **Handshake feature bit 3** marks peers that understand handle-passing frames, so a newer peer never sends them to an older one (PROTOCOL.md §4).

### Changes since rev 4
- **All v1 phases are implemented** (§13 has the status). The exact bytes are specified in [PROTOCOL.md](PROTOCOL.md), the threat model and review in [SECURITY.md](SECURITY.md), and measurements in [BENCHMARKS.md](BENCHMARKS.md).
- **New limit `MaxBufferedInboundBytes`** (64 MB per session) found by the security review, next to the existing count limits.
- **Fuzzing runs inside the unit tests** (`FuzzTests`) instead of a separate SharpFuzz project, and benchmarks live in `benchmarks/WinIPC.Benchmarks`.

### Changes since rev 3
- **v1 scope trimmed** (§0). The action registry, activation, secure handle passing, broker mode, the source generator and AES-GCM encryption move to v2.
- **Frame format aligned with the implementation** (§10). The action name is sent inline instead of being interned.
- **Roadmap rewritten** as v1 milestones plus a v2 list (§13).

### Changes since rev 2
- **Removed shared memory** for large payloads. Large data goes over the pipe as chunked streams, and apps that really need shared memory can use secure handle passing (§9).
- **Four message types are kept separate**, each with its own API, rules and limits (§6).
- **2 MB chunks by default**, sent on a **separate stream connection** so that large files never delay other traffic (§7).
- **The caller sets security.** The default is `NamedPipeDefault` plus a small baseline that is always on (§4).
- **The library handles file transfer completely.** The sender gives the file name. The receiver picks the name and location, and never sees chunks (§8).
- Added a **comparison with existing NuGet libraries** (§12).

---

## 0. v1 scope

v1 ships only what is needed for secure, AOT-safe IPC between Windows apps. Everything else waits for v2, so that v1 can be finished, reviewed and benchmarked.

| In v1 | Moved to v2 |
|---|---|
| Named pipe transport plus in-memory transport (for tests) | Action registry and implicit routing (done) |
| Four message types: Event, Request, Command, Stream (with file transfer) | Activation (URI, registered exe, `IIpcActivator`) (done) |
| Security settings, presets and baseline protections (§4) | Secure handle passing (done) |
| `PeerIdentity`, allowed-app rules, client checks of the host (§5.1–5.2) | Broker mode (broadcast without a dedicated host) (done) |
| Handshake modes `OsIdentity`, `ParentChild`, `PreSharedKey`, `Custom` | Handshake mode `PinnedHostKey` (done) |
| Per-frame tags (AES-GCM or HMAC), sequence numbers, process liveness check, sender stamping (§5.3) | Payload encryption (AES-GCM, done: `Security.Encryption`) |
| Permissions per action, topic and stream | Client process hardening helper (done) |
| Logging (`IIpcLogger`), audit sink, lifecycle events, rate limits, configuration validation | Source generator for typed handlers and clients (done) |
| Serializer adapters: System.Text.Json source-gen and Protobuf | MessagePack adapter, metrics and tracing hooks, batch file transfer (planned) |

**Release gates for 1.0:** fuzzing of the frame parser, handshake and stream protocol; an independent security review; published benchmarks against H.Pipes and GrpcDotNetNamedPipes; a published wire protocol spec.

---

## 1. Goals and non-goals

| Goals | Non-goals |
|---|---|
| Same API for any app model: WPF, WinForms, WinUI, console, Windows Service, MSIX | Cross-machine IPC |
| Native AOT safe: no reflection, no dynamic code | Linux or macOS in v1 (the transport abstraction keeps it possible) |
| Pluggable logging with no logging dependency | Being a general RPC framework like gRPC |
| Security configured by the caller, with clear presets | Defending against a same-user attacker who already has code execution (§5.8) |
| Separate, purpose-built message types | Shared memory transport |

## 2. Transport choice

**Named pipes** are the only transport in v1. The pipe and client handles are created through P/Invoke so the library has full control over permissions, flags and the client's impersonation limit.

Rejected options:
- **gRPC:** heavy dependencies. GrpcDotNetNamedPipes shows it can host over pipes without ASP.NET Core, and its 3.1.0 package still targets netstandard2.0. See [COMPARISON.md](COMPARISON.md).
- **WCF / CoreWCF:** not AOT-safe.
- **Window messages:** no security and no data broadcast.
- **Loopback TCP and mailslots:** no access control.
- **Shared memory:** more attack surface, because the sender can change data while the receiver is checking it, and more complexity. Not needed when chunked pipe streams are used.

**URI activation** is kept as an optional way to launch a target app that isn't running.

## 3. Solution layout

```
src/
  WinIPC.Abstractions        interfaces, identity model, security policy, IIpcLogger (no dependencies)
  WinIPC.Core                framing, protocol, sessions, dispatcher, broadcast hub, stream engine
  WinIPC.Windows             P/Invoke: pipes, tokens, package identity, WinVerifyTrust, process info
  WinIPC.Serialization.Protobuf / .SystemTextJson   (source-gen adapters; MessagePack in v2)
  WinIPC.Extensions.Logging  Microsoft.Extensions.Logging adapter
  WinIPC.Generators          typed client and handler registration source generator (§9.5)
tests/
  WinIPC.Tests               unit tests (in-memory transport)
  WinIPC.IntegrationTests    real pipes, Windows only
  WinIPC.Fuzz                SharpFuzz harness for the frame parser, handshake and stream protocol
samples/
  Host.Console, Client.WinForms, Client.Packaged (MSIX), Host.Service, Aot.Client, FileTransfer
```

TFMs are `netstandard2.0;net8.0`. On net8.0 the build sets `IsAotCompatible=true` and `IsTrimmable=true`, and CI publishes `samples/Aot.Client` with `PublishAot=true` and warnings treated as errors.

---

## 4. Security configuration (set by the caller)

### 4.1 Principle
Hosts and clients each pass their own security settings. The library provides the building blocks and presets. **The default is `NamedPipeDefault`**, which behaves like a plain .NET named pipe, plus a small **baseline that is always on** (§4.3).

### 4.2 Four independent settings

```csharp
.Security(s => s
    .PipeAccess(PipeAccess.NamedPipeDefault)    // default
    .PeerValidation(PeerValidation.None)         // default: anyone the pipe ACL admits
    .MessageIntegrity(MessageIntegrity.Auto)     // default: AES-GCM tags, or HMAC where AES-GCM isn't available
    .Handshake(HandshakeMode.OsIdentity))        // default
```

| Setting | Options | Default |
|---|---|---|
| **PipeAccess**: who may open the pipe (enforced by Windows) | `NamedPipeDefault` (OS default permissions), `CurrentUser()`, `CurrentSession()` (logon SID), `Users(sids…)` (service hosts), `Sddl("…")`; modifiers `.AllowPackages(pfns…)` and `.MinimumIntegrity(level)` | `NamedPipeDefault` |
| **PeerValidation**: which apps are accepted after connecting | `None`, `AllowedApps(rules…)` (§5.2), `Custom(IPeerValidator)` | `None` |
| **MessageIntegrity**: checks on every frame | `None`, `Hmac` (HMAC-SHA256 plus sequence numbers), `AesGcm` (AES-GCM tags: net8.0, or Windows CNG on .NET Framework), `Auto` (AES-GCM if both sides support it, else HMAC) | `Auto` |
| **Encryption**: hide actions and payloads | `Off`, `Preferred` (encrypt with AES-256-GCM when both sides can), `Required` (refuse otherwise); keys mix in an ECDH P-256 secret (PROTOCOL.md §4, §5.1) | `Off` |
| **Handshake**: how the peer proves itself | `OsIdentity`, `ParentChild`, `PinnedHostKey`, `PreSharedKey`, `Custom(IHandshakeAuthenticator)` | `OsIdentity` |

Presets combine these for common situations:

| Preset | PipeAccess | PeerValidation | Handshake |
|---|---|---|---|
| `SecurityPreset.Default` | NamedPipeDefault | None | OsIdentity |
| `SecurityPreset.SameUserSession()` | CurrentSession | optional | OsIdentity |
| `SecurityPreset.ServiceHost(allowedSids)` | ServiceHost | optional | OsIdentity |
| `SecurityPreset.ParentChild()` | CurrentUser | the spawned process only | ParentChild |
| `SecurityPreset.PackagedApps(pfns…)` | PackagedApps (package SID ACEs) | AllowedApps(pfns) | OsIdentity |

### 4.3 Baseline protections (on in every mode)
These cost nothing and never break a legitimate setup. Each can only be turned off by an explicit, clearly named option.

| Protection | Why | Opt-out |
|---|---|---|
| `PIPE_REJECT_REMOTE_CLIENTS` | Plain named pipes accept network clients | `AllowRemoteClients = true` |
| The client opens with `SECURITY_SQOS_PRESENT \| SECURITY_IDENTIFICATION` | The .NET client sends no impersonation limit by default, so the host could fully impersonate the client | `AllowHostImpersonation = true` |
| Clients get no `FILE_CREATE_PIPE_INSTANCE` right when the library builds the permissions | Prevents a client from creating its own instances of the pipe and taking over connections | (only applies to the library-built modes) |
| `FILE_FLAG_FIRST_PIPE_INSTANCE` on the host's first instance | Detects a process that took the pipe name first | `AllowSharedPipeName = true` |
| Frame size limits, handshake deadline, strict protocol state machine | Protection against DoS and malformed input | Limits can be changed, not removed |

**About `NamedPipeDefault`:** the OS default permissions give full control to SYSTEM, administrators and the creator, and **read access to Everyone and Anonymous**. That suits same-user apps. Service hosts with normal-user clients need `Users(...)` or `Sddl(...)`, because the default doesn't give other users write access. `Build()` warns about combinations that are likely to be wrong.

**PipeAccess as implemented (Phase 2).** Set on the host with `UseNamedPipes(o => o.Access = PipeAccess.CurrentUser())`; the `.Security(...)` facade and presets above arrive with Phase 3. The SDDL each mode builds:

| Mode | DACL (every built mode starts with `D:P(D;;GA;;;NU)`, a protected DACL that denies network logons) |
|---|---|
| `CurrentUser()` | `(A;;GA;;;<host user SID>)` |
| `CurrentSession()` | `(A;;GA;;;<host logon SID>)`: the same account's other sign-ins are denied |
| `Users(sids…)` | `(A;;GA;;;<host user SID>)` plus `(A;;0x12019b;;;<sid>)` per client: read/write without `FILE_CREATE_PIPE_INSTANCE` |
| `.AllowPackages(pfns…)` | adds `(A;;0x12019b;;;<AppContainer SID>)` per package and the label `S:(ML;;NWNR;;;LW)` |
| `.MinimumIntegrity(level)` | label `S:(ML;;NWNR;;;<level>)` |
| `Sddl("…")` | exactly as given; invalid SDDL stops the host from starting |

Without a label, Windows treats the pipe as Medium with no-write-up, so Low-integrity and sandboxed clients can't write to it.

### 4.4 Agreeing on settings
During the handshake, the host and client exchange their security requirements (integrity mode, handshake mode, chunk size, protocol version). **If the requirements conflict, the connection fails with a clear `IpcSecurityMismatch` error.** The library never quietly falls back to weaker security.

---

## 5. Identity and message security (used when the caller turns it on)

### 5.1 `PeerIdentity` (collected from the OS, never claimed by the client)

| Field | Source |
|---|---|
| `ProcessId`, `ProcessStartTime` | `GetNamedPipeClientProcessId` plus `GetProcessTimes`. PID plus start time is unique even when PIDs are reused. |
| `PackageFamilyName`, `PackageFullName`, `AppUserModelId` | Process token (`GetPackageFamilyNameFromToken`, ...) |
| `IsAppContainer`, `AppContainerSid` | Token |
| `UserSid`, `LogonSid`, `SessionId`, `IntegrityLevel`, `IsElevated` | Token and `GetNamedPipeClientSessionId` |
| `ImagePath`, `ImageSha256` | `QueryFullProcessImageName` on a **process handle that stays open** |
| `Signer` (thumbprint, subject, chain validity) | `WinVerifyTrust` first, then the signer certificate |

Phase 2 collects every field above except `AppUserModelId`, `ImageSha256` and `Signer` (Phase 3, with the allowlist). The host reads the client's token by impersonating it briefly, which Windows allows only after data was read from the pipe, so identity is resolved right after the Hello frame. The client reads the host's process and, if allowed, its token, plus `PipeOwnerSid` (the account that created the pipe). Both sides keep the peer's process handle open for the life of the connection, so the PID can't be reused while the session lives. Identity is exposed as `IpcPeerInfo.Identity` (`ctx.Sender.Identity`, `session.Peer.Identity`).

Collecting the basic fields is always done because it's cheap. Signature and hash checks run only when a rule needs them, and results are cached by file ID and SHA-256.

### 5.2 Allowed-app rules
A peer is allowed if **any rule matches**. Inside a rule, **all conditions must hold**.

```csharp
v.AllowedApps(a => a
    .Package("Contoso.Agent_8wekyb3d8bbwe")                    // MSIX / sparse package
    .Package("Contoso.Tools_*", publisherThumbprint: "AB12…")
    .Publisher(thumbprint: "AB12…")                            // any binary signed by this cert
    .Executable(@"%ProgramFiles%\Contoso\tool.exe", sha256: "9F…", requireSigned: true)
    .Custom("legacy", id => id.UserSid == adminSid && id.IsElevated));
```

Optional conditions per rule: same user, same session, minimum integrity level, elevated, AppContainer only, and an install location that only admins can write to.

Where the rules are enforced:
1. **By Windows (pipe permissions):** when `PackagedApps` is used, the library derives each package's AppContainer SID and adds an ACE for it.
2. **At connect time:** `PeerIdentity` is matched against the rules.
3. **On every message:** §5.3.
4. **Runtime revocation:** `UpdateAllowedApps(...)` re-checks live connections and drops peers that no longer match.

**As implemented (Phase 3a).** `IpcAppRule` builds one rule: `Package(pattern)`, `Executable(pattern)`, `Publisher(thumbprint)`, `AnyProcess()` or `Custom(name, predicate)`, plus conditions `WithSha256`, `RequireSigned`, `SignedBy`, `SameUser`, `SameSession`, `User(sid)`, `MinimumIntegrity`, `RequireElevated`, `AppContainerOnly`, `Where(...)`, and `Grant(permissions…)`. `IpcAppRules` is the list (any rule matches; permissions are the union of matching rules; empty allows nobody). Set it with `IpcHostBuilder.AllowApps(...)`, `IpcClientBuilder.TrustHosts(...)` or `options.Security.PeerValidator` (any `IIpcPeerValidator`).

- The host checks after Hello and before HelloAck. A rejected client only learns "not allowed"; the failed conditions go to the local log (`PeerRejected`, 7000) and the `IpcHost.PeerRejected` event.
- The client checks the host **before sending Hello** (`HostNotTrusted`, 7001).
- Hash and signer are computed only when a rule asks, from the image path read through the peer's own open process handle, and cached per file version. The signer certificate comes from the same `WinVerifyTrust` call that verified the signature (embedded signatures, no revocation check, no network).
- A validator or condition that throws rejects the peer.
- `IpcHost.UpdateAllowedApps(...)` / `UpdatePeerValidator(...)` re-check live sessions: peers no longer allowed are closed with `AccessRevoked`, the rest get their new permissions. A session that was mid-handshake during the update is re-checked as it joins.
- Permissions: `options.Security.RequirePermission("files.*", "files")`. Checked before the handler lookup, so peers can't probe which actions exist (`Denied`, `PermissionDenied` 7002). No peer rules means every permission.

Wildcards: `*` matches within one folder level. Limits: rules on a path are only as strong as the folder's permissions (a user who can write there can rename a running exe and drop another file in its place), so pair `Executable` with `SignedBy` or `WithSha256`. Catalog-signed system files have no embedded signature and read as unsigned.

**Clients check the host the same way** through `TrustedHosts(...)` with `GetNamedPipeServerProcessId`, and also the pipe owner SID when the host is a service.

### 5.3 Checking every message
Trust is tied to the **connection and a session key**, never to a PID.

| Defence | Mechanism |
|---|---|
| **No PID reuse** | The host keeps the peer's process handle open for the whole session and stores the fingerprint `{PID, StartTime, ImageSha256, PFN}` |
| **Stolen handle detection** | Per message, the host checks `WaitForSingleObject(hProcess, 0)`. If the authenticated process has exited but frames keep arriving, someone else holds the handle: disconnect and raise `SecurityEvent.HandleHijackSuspected`. |
| **Signed frames** | `HMAC-SHA256(sessionKey, seq ‖ header ‖ payload)`, truncated to 16 bytes, plus a sequence number per direction. A bad MAC, a replay or reordering ends the connection. |
| **The host stamps the sender** | Clients can't set a "from" field. Handlers, event subscribers and file receivers get the verified `Sender`. |
| **Permissions** | Named permissions granted to app rules and checked per action, topic and stream |
| **Client hardening (opt-in)** | Pipe handles are non-inheritable. `IpcProcessHardening.Apply()` (§9.10) denies `DUP_HANDLE`, `VM_WRITE`, `VM_OPERATION` and `CREATE_THREAD` to other processes, using an `OWNER RIGHTS` ACE, and adds DLL-loading mitigations. |

### 5.4 Handshake modes

| Mode | How the peer proves itself | Suits |
|---|---|---|
| `OsIdentity` | OS identity only. After the checks pass, the host sends a random session key over the pipe. | Default; service hosts |
| `ParentChild` | A one-time secret passed through an **inherited handle** to a process the host starts | Host-owned helper processes (strongest) |
| `PinnedHostKey` | The client verifies the host's ECDSA P-256 signature over its Hello, the host nonce and a fresh ECDH key; the ECDH secret goes into the session key | Clients that must avoid fake hosts |
| `PreSharedKey` | Mutual HMAC challenge with a key provisioned at install time | Several apps from one vendor |
| `Custom` | `IHandshakeAuthenticator` | Anything else |

Every mode uses nonces from both sides, a deadline, the agreement step from §4.4, and binds the transcript to the session key.

**As implemented (Phase 3b).**
- `options.Security.Handshake`: `IpcHandshake.OsIdentity` (default), `PreSharedKey(key)`, `ParentChild()`, `Custom(IIpcHandshakeAuthenticator)`, and (v2) `HostKey(IpcHostKey)` on the host with `PinnedHostKey(publicKeys)` or `PinnedHostKeyFingerprints(...)` on the client. `IpcHostKey` wraps a P-256 `ECDsa` (for example a non-exportable certificate key) or a generated key saved with `ExportPrivateKey()`. `options.Security.MessageIntegrity`: `Auto` (default), `AesGcm`, `Hmac` or `None`. Hello carries both. If the mode differs from the host's, or the integrity settings can't agree (PROTOCOL.md §4 has the table), the host answers with a settings-mismatch status and the client gets `IpcSecurityMismatchException`. `Auto` only chooses between AES-GCM and HMAC, never `None`.
- The host proves itself first (keyed modes), so a fake host learns nothing about the client's key. Proofs are compared in constant time.
- Parent-child: `host.PrepareChild()` creates a 32-byte secret and writes it into an inheritable anonymous pipe. `launch.ApplyTo(psi)` puts the handle number into the child's environment, and `launch.ChildStarted(pid)` binds the secret to that process ID. The child calls `UseParentSecret()`, which reads the secret and clears the variable. A secret works once, only for the bound PID, and expires after `ChildConnectTimeout` (60 s). A failed attempt doesn't burn it.
- Liveness: on every inbound frame, a non-blocking wait on the peer's process handle (kept since the handshake). Frames arriving more than `PeerExitGracePeriod` (2 s) after the peer exited close the session with `PeerProcessExited`. Frames still in the pipe buffer from a normal exit are accepted. This can be turned off with `CheckPeerLiveness`.
- Sender stamping needs no frame field: handlers get `ctx.Sender`, the session's OS-verified peer. Clients have no way to name another sender.
- Presets (`WinIPC.Windows`): `UseNamedPipes(IpcSecurityPreset.SameUserSession() / ServiceHost(sids) / PackagedApps(pfns) / ParentChild() / Default)` set the pipe permissions, peer rules and handshake together. HMAC stays on in all of them.

### 5.5 Limits that apply to every design
The Windows security boundary is **user plus integrity level**. Same-user code with injection rights can read a session key from memory.
WinIPC makes this harder, detects it where possible, and limits the damage through permissions. For hard isolation, run the host as a service or elevated, or use AppContainer or MSIX clients.

---

## 6. Message types

| # | Type | Direction | Response | Connection | Used for |
|---|---|---|---|---|---|
| 1 | **Event** | Publisher → all subscribers (relayed by the host) | None | Primary | **Broadcast only** |
| 2 | **Request** | Point to point | **Yes**, awaited with a timeout | Primary | Calls that need an answer |
| 3 | **Command** | Point to point | None (optional delivery ack) | Primary | One-way instructions ("refresh", "show window") |
| 4 | **Stream** | Point to point | Final result | **Stream connection** | Files and large data |
| – | *Control* (internal) | Library only | – | Both | Handshake, ping, ack, cancel, flow control |

The primary connection sends frames in priority order: **Control > Request/Response > Command > Event**.

### 6.1 Event (broadcast)
- Topic-based publish and subscribe. Subscribers receive the sender identity stamped by the host.
- Permissions per topic for publishing and subscribing.
- Per topic: optional **sticky** last value, and a slow-consumer policy (DropOldest, DropNewest or Disconnect).
- Size limit, default **64 KB**. Larger data belongs in a Stream.

```csharp
host.Events.Topic("status", t => t.Sticky = true);                       // host publishes, any client subscribes
host.Events.Topic("chat", t => t.Publish = IpcTopicAccess.AnyPeer);      // clients may publish too
host.Events.Publish("status", status, Ser.Status);
using IpcSubscription sub = await client.Events.SubscribeAsync("status", Ser.Status, (msg, ctx) => { /* ctx.Sender */ });
IpcResult r = await client.Events.PublishAsync("chat", "hi", Ser.Text, requireAck: true);
```

**As implemented (Phase 4).**
- **Topics are declared by the host** with `host.Events.Topic(name, configure)`. Clients can't create topics. An unknown topic and a forbidden one get the same `Denied` answer, so clients can't probe which topics exist; the host log says which it was.
- **`IpcTopicOptions`**: `Publish` and `Subscribe` access (`HostOnly`, `AnyPeer`, or `Permission` with `PublishPermission` / `SubscribePermission`, checked with the grants from the allowed-app rules), `Sticky`, `MaxMessageSize` (64 KB), `SlowConsumer` (`DropOldest` default, `DropNewest`, `Disconnect`), `MaxQueuedEvents` per subscriber (256), and a per-client publish rate limit (token bucket, 100/s with a burst of 100; 0 turns it off). Settings are copied when the topic is declared.
- **Sender stamp**: the host writes `IpcEventSender` (host or client, session ID, OS process ID, package family name, app name) in front of every event. A client can't forge it: clients may only send Publish frames; the host rejects Event frames from clients as a protocol violation.
- **Fan-out never blocks**: each session has an event outbox (third priority in the write loop, after control and normal frames) with a limit per topic. Overflow applies the topic's policy; `Disconnect` closes the session with `IpcDisconnectReason.SlowConsumer`.
- **Revocation**: subscribe access is checked again on every delivery, so `UpdatePeerValidator` / `UpdateAllowedApps` take effect on the next event. The host then drops the subscription and tells the client (an Unsubscribe frame from host to client).
- **Client side**: several handlers for one topic share one host subscription (ref-counted; disposing the last `IpcSubscription` sends Unsubscribe). Subscribing while disconnected keeps the handler and subscribes on the next `ConnectAsync`; every reconnect re-subscribes all topics. Handlers run one at a time in arrival order (on `HandlerSynchronizationContext` if set); received events beyond `MaxQueuedReceivedEvents` (1024) or `MaxQueuedReceivedEventBytes` (16 MB) are dropped and logged.
- **Host-local handlers**: `host.Events.Subscribe(...)` sees events from the host and from clients; `ctx.Session` is the publishing client's session.
- Limits: `IpcHostOptions.MaxSubscriptionsPerSession` (256). Log event IDs 8000–8003.
- Frames: Subscribe (32, C→H, ack), SubscribeAck (33), Unsubscribe (34, either direction), Publish (35, C→H, optional ack), PublishAck (36), Event (37, H→C). Event payload: `[flags][sessionId:8][pid:4][pfnLen][pfn][appLen][app][body]`.

### 6.2 Request (async with a configurable timeout)
- **Timeout priority:** per call > per action > global default (**30 s**). The library user sets all three.
- The **deadline travels in the frame**, so the handler's `CancellationToken` fires at the deadline. When the caller cancels, a `Cancel` frame goes to the other side.
- Outcomes are typed: `Success`, `Error(code, message)`, `Timeout`, `Denied`, `Disconnected`.
- Limit on concurrent requests per peer.
- Size limit per message: `MaxMessageSize`, default **4 MB**.

```csharp
host.Requests.Handle<GetUser, User>("user.get", Ser.GetUser, Ser.User,
    async (req, ctx, ct) => await repo.FindAsync(req.Id, ct),
    timeout: TimeSpan.FromSeconds(10));

var result = await client.Requests.SendAsync("user.get", new GetUser(42), Ser.GetUser, Ser.User,
                                             timeout: TimeSpan.FromSeconds(5), ct);
```

### 6.3 Command (one-way)
- Point to point, no response. Optional `requireAck` confirms that the message arrived, not that it was handled.
- It exists so that one-way messages aren't sent as Events, which would reach every subscriber, or as Requests with a dummy reply.

```csharp
await client.Commands.SendAsync("ui.show", new ShowWindow("Settings"), Ser.ShowWindow, requireAck: false);
```

### 6.4 Stream
See §7 for the transport and §8 for the file transfer API.

---

## 7. Stream transport

### 7.1 Chunk size
- **Default `ChunkSize` = 2 MB (2048 KB)**, configurable from 64 KB to 4 MB. During the handshake **the smaller value of the two sides wins**.
- Chunks are taken from a **dedicated buffer pool** inside the library. `ArrayPool<byte>.Shared` on .NET Framework only pools arrays up to 1 MB, so 2 MB buffers would otherwise be allocated every time.
- The stream connection's pipe buffers are sized to match the chunk size.

### 7.2 Separate stream connection
```
Primary connection  : Control > Request/Response > Command > Event   (priority queue, small frames)
Stream connection(s): 2 MB chunks only, opened when a stream starts
```
- A stream connection **joins the existing authenticated session** with the ticket `HMAC(sessionKey, "join" ‖ nonce)`. It must come from **the same process** as the primary connection (same PID and start time), otherwise it's rejected.
- Large transfers never delay requests, heartbeats or broadcasts.
- Limits: stream connections per peer (default 2), chunks in flight per stream (default 4, so 8 MB of memory), concurrent streams per peer.

### 7.3 Protocol (internal; library users never see it)
```
Sender                                   Receiver
StreamOpen {streamId, action, message,
  fileName, totalSize, chunkSize,
  chunkCount, sha256(total)}     ─────►  receiver's handler decides → Accept(path) / Reject(reason)
                                 ◄─────  StreamAccept {resumeFromChunk}
Chunk {streamId, index, offset, len}  ─►  (window of N chunks in flight)
                                 ◄─────  StreamAck {upToIndex}
…
StreamEnd                        ─────►  verify SHA-256 → rename into place
                                 ◄─────  StreamResult {Success | Error, optional response message}
Either side: StreamCancel {reason}
```
- Every chunk carries the per-frame HMAC, which detects corruption and tampering. The SHA-256 of the whole file confirms the final result.
- **Resume:** after a reconnect, the sender reopens with the same `streamId` and the receiver replies with `resumeFromChunk`.
- `MaxMessageSize` doesn't apply to streams. They are limited by `MaxStreamSize` and the receiver's own limits.

---

## 8. File transfer API (the library handles everything)

### 8.1 Principle
The sender gives a file path and an optional message. **The library sends the file name.** The receiver's handler runs **once, before any data arrives**, and chooses the name and location, or rejects the file.
**The receiver never sees chunks, buffers or offsets.** The library handles splitting, ordering, flow control, hashing, temp files, resume and cleanup.

### 8.2 Sender

```csharp
StreamResult r = await client.Streams.SendFileAsync(
    action:   "doc.upload",
    filePath: @"C:\data\report.pdf",
    message:  new UploadInfo { Folder = "Q4" }, Ser.UploadInfo,   // optional message
    progress: new Progress<StreamProgress>(p => bar.Value = p.Percent),
    ct);

// Also from any Stream source (generated or in-memory data); the library still owns the chunking:
await client.Streams.SendAsync("export.csv", sourceStream, fileName: "export.csv", ct: ct);
```

### 8.3 Receiver

```csharp
host.Streams.OnFile("doc.upload", Ser.UploadInfo, options =>
{
    options.MaxFileSize = 2L * 1024 * 1024 * 1024;
    options.Overwrite   = OverwritePolicy.AutoRename;   // Fail | Overwrite | AutoRename
},
decide: ctx =>
{
    // ctx.FileName (cleaned up), ctx.TotalSize, ctx.Message, ctx.Sender
    if (!IsAllowed(ctx.Sender)) return ctx.Reject("not permitted");
    return ctx.Accept();                                                    // default folder, sender's name
    // or ctx.Accept(Path.Combine(Inbox, ctx.Message.Folder, "renamed.pdf")); // own name and location
    // or ctx.AcceptToStream(myStream);                                     // any Stream destination
},
completed: file =>   // ReceivedFile { Path, Size, Sha256, Sender, Duration }
{
    log.Info($"Received {file.Path} from {file.Sender.PackageFamilyName}");
});
```

### 8.4 What the library guarantees
- **The sender's file name is only a hint.** Folder parts (`..\..\`), drive letters, reserved names (`CON`, `NUL`, ...), invalid characters and alternate data streams are removed. A path chosen by the receiver is used as given.
- The file is written as `<name>.partial`, the hash is checked, then it's **renamed into place**. Failed or cancelled transfers delete the partial file, unless it's kept for resume.
- A disk-space check and the size limits run **before accepting**.
- An overwrite policy: Fail, Overwrite or AutoRename (`report (1).pdf`).
- Progress events and a completion callback on both sides.
- Still planned: sending several files or a folder as one batch.

### 8.5 As implemented (Phase 5)
- **Stream connection.** One per session, opened lazily by the client when either side first sends a stream; the host asks for one with an unsolicited `StreamTicket` frame. Steps:
  1. The host issues a one-time, 32-byte ticket over the authenticated primary connection. It expires after twice the handshake timeout and is replaced if the session asks again.
  2. The client connects to the same endpoint and sends `StreamJoin {ticket, HMAC(sessionKey, "stream join" ‖ ticket), chunkSize}`.
  3. The host checks the ticket and the proof. It also checks that the connection comes from the session's own process (same PID and start time).
  4. The host answers `StreamJoined {chunkSize, HMAC(sessionKey, "stream joined" ‖ ticket)}`, so the client knows the real host answered. The client also checks the host's PID.
  5. With integrity on, the connection gets its own direction keys from `HMAC(sessionKey, "stream key" ‖ ticket)` and its own sequence numbers.
  The session key is now derived in every handshake, including `MessageIntegrity.None`.
- **Chunks.** `StreamChunkSize` defaults to 2 MB and ranges from 64 KB to 4 MB; the smaller side wins at join time.
  - Chunks come from a library pool sized for a whole chunk frame. The sender reads from disk straight into the frame buffer and signs it in place, so a chunk is never copied. The receiver reads chunk payloads into pooled buffers too.
  - Flow control: the receiver announces a window (`MaxChunksInFlight`, default 4) in `StreamAccept`, and acks each chunk after writing it. Exceeding the window, sending chunks out of order, or sending a short chunk that isn't the last one is a protocol violation.
- **Integrity.** The total size and SHA-256 travel in `StreamEnd` and are computed while sending, so the file is read only once. The receiver checks them before renaming `<name>.<transferId>.partial` into place.
- **Receiver API.** `OnFile(action, [serializer], decide, completed, configure)`.
  - The decide callback returns `Accept()`, `Accept(path)`, `AcceptToStream(stream)` or `Reject(reason)`.
  - `IpcFileReceiveOptions` covers `DefaultFolder`, `MaxFileSize` (1 GB), `Overwrite` (AutoRename by default), `AllowUnknownSize` and `ResumeWindow` (10 min).
  - Size and free-disk checks run before accepting.
  - Per-action permissions (`RequirePermission`) apply to stream actions too.
  - `MaxConcurrentIncomingStreams` (default 4) limits streams per peer.
- **Sender API.** `client.Streams.SendFileAsync/SendAsync` and `host.Streams.SendFileAsync/SendAsync(session, …)`, with progress, an accept timeout and `ResumeTransferId`. Results are returned as `IpcStreamResult`, not thrown; `Disconnected` means the transfer can be resumed.
- **Resume.** When the stream connection drops, the receiver keeps the partial file for `ResumeWindow`.
  - A later attempt with the same transfer ID resumes only if all of these match: action, original file name, size, chunk size, and sending app (user SID, package family name and image path).
  - The receiver keeps whole chunks only and re-hashes them. The decide callback does not run again.
  - Anything else starts over. An explicit cancel deletes the partial file.
- **Not in v1.** Several stream connections per peer, receiver-side progress, and batches of files.
- Log event IDs 9000–9005. Error codes 10–15.

---

## 9. Other features

| # | Feature | Why |
|---|---|---|
| 1 | **Action registry and implicit routing** *(v2, done: §9.6)* | Like Android's implicit intents: apps register which actions they handle, and a client sends to an action without knowing the host |
| 2 | **Activation** *(v2, done: §9.7)* | Start the target through URI protocol activation, a registered exe or a custom `IActivator`, and queue messages until it connects |
| 3 | **Secure handle passing** *(v2, done: §9.8)* | Send file, event or shared-memory handles with `DuplicateHandle` into a verified peer. This covers rare zero-copy needs without a shared-memory transport. |
| 4 | **Peer validation hooks** | `OnPeerConnecting(PeerIdentity) → Accept/Reject` |
| 5 | **Security audit sink** *(done: §9.11)* | `IIpcSecurityAuditSink`, kept apart from debug logging |
| 6 | **Logging** | `IIpcLogger` with event IDs and payload redaction by default, plus an MEL adapter |
| 7 | **Metrics and tracing hooks** *(v2)* | `IIpcMetrics` callbacks and a W3C `traceparent` in the frame header |
| 8 | **Quotas and rate limits** | Per identity, per message type |
| 9 | **Lifecycle events** | PeerConnected, PeerDisconnected, PeerRevoked, HostRestarted (each host start gets an epoch) |
| 10 | **Threading control** | Handlers can run on the UI `SynchronizationContext` or the thread pool, with configurable concurrency |
| 11 | **Contract versioning** | Protocol version, capability flags and a version per action |
| 12 | **In-memory transport** | Unit testing and samples |
| 13 | **Broker mode** *(v2, done: §9.9)* | A system-wide bus with no dedicated host: a named mutex elects a broker, and another process takes over if it fails |
| 14 | **Configuration validation** | `Build()` reports contradictory or likely-wrong settings |
| 15 | **Typed contracts** *(v2, done: §9.5)* | `[IpcContract]` interfaces get a generated client proxy and handler registration; no reflection |
| 16 | **Client process hardening** *(v2, done: §9.10)* | `IpcProcessHardening.Apply` restricts the process DACL and DLL loading, step by step and reported |

### 9.1 Logging interface
```csharp
public interface IIpcLogger
{
    bool IsEnabled(IpcLogLevel level);
    void Log(IpcLogLevel level, int eventId, string message, Exception? exception = null);
}
```
The default is `NullIpcLogger`, so there's no dependency. Payload contents are never logged unless the caller turns that on.

### 9.2 Adapters (as implemented, Phase 6)
Each adapter is its own package, so the core keeps no third-party dependencies.

| Package | API | Notes |
|---|---|---|
| `WinIPC.Serialization.SystemTextJson` | `IpcJson.Serializer(MyJsonContext.Default.Order)` | Takes a source-generated `JsonTypeInfo<T>`. There is no overload that takes plain `JsonSerializerOptions`, so reflection-based JSON can't slip in. Writes into pooled buffers (§9.3). |
| `WinIPC.Serialization.Protobuf` | `IpcProtobuf.Serializer(Order.Parser)` | Uses the generated `MessageParser<T>`. A null message throws. Writes into pooled buffers (§9.3). |
| `WinIPC.Extensions.Logging` | `builder.UseMicrosoftLogging(loggerFactory)` or `new IpcMicrosoftLogger(ilogger)` | Category `WinIPC`. Levels map one to one, and the library's event ID becomes the `EventId`. Exceptions thrown by a logging provider are swallowed. |

A serializer that throws on receive becomes `IpcErrorCodes.InvalidPayload`, as with the built-in serializers. The echo sample uses the JSON adapter, and CI publishes it with Native AOT and warnings treated as errors, which covers the "zero trim and AOT warnings" exit criterion.

### 9.3 Pooled messages (1.0.0-rc.3)
Two opt-in ways keep large requests, responses and commands from allocating a new array per message:

- **`IIpcBufferSerializer<T>`** extends `IIpcSerializer<T>` with `Serialize(T, IBufferWriter<byte>)`. Wherever a serializer is accepted, WinIPC checks for it (an interface check, so it stays AOT safe) and serializes into a buffer rented from `ArrayPool<byte>.Shared`. The write loop returns the buffer once the frame is written, or once the session drops it. The JSON and Protobuf adapters implement it. Deserializing was already copy-free: serializers read the receive buffer in place.
- **`IpcPayload` with `IpcSerializers.Payload`** is for raw bytes. A payload owns one pooled buffer.
  - Sending a payload hands that buffer to WinIPC, which writes it as it is and returns it afterwards. This happens even when the send fails, and even when the client isn't connected.
  - A received payload is the buffer the frame was read into: pooled for 16 KB and up, a fresh array below that. The handler or caller owns it and disposes it, or sends it on. Returning it from a handler echoes it without a copy.

A 1 MB echo with `IpcPayload` allocates about 7 KB per call instead of about 2 MB, and runs in roughly half the time (BENCHMARKS.md). Events and stream messages still use `Serialize(T)`, because one event body is shared by every subscriber's queue.

### 9.4 Receive path and event fan-out (1.0.0-rc.3)
Profiling 100 subscribers showed most of the cost was per delivery, not per event: tasks, closures and small arrays allocated on both ends for every subscriber. Four changes cut what each delivery allocates from about 1.56 KB to about 450 B:

- **Buffered frame reader.** A session reads its stream through a 64 KB buffer rented from the pool (`FrameReader`). A frame already in the buffer, whole, is checked and parsed with no stream call, no task and no copy of its header, action or tag. One read usually brings many small frames. A frame larger than the buffer is read straight into its payload array, in slices hashed as they arrive. Only the payload array, or the pooled buffer, and the `Frame` object are allocated per frame. The reader owns everything read from the stream, so once the handshake starts nothing else reads it. The buffer goes back to the pool when the read loop ends.
- **Action names decoded once.** The reader keeps the last 16 action names it decoded, compared byte by byte, so a stream of frames for one action or topic doesn't build a new string each time. Only valid UTF-8 goes into this small, fixed-size cache. A peer that cycles through many names makes the cache useless, but it can't grow it.
- **One event frame for every subscriber.** The host builds one immutable outgoing frame per event and queues it on every subscriber's session. Each write loop still gives it that session's sequence number and its own tag, because keys are per session. The sticky event of a topic is the same frame.
- **Handlers called directly.** With no `HandlerSynchronizationContext`, the event loop (already on the thread pool) calls each handler itself instead of through `Task.Run`. A handler that finishes synchronously costs no task, closure or state machine. A handler that is still running is awaited before the next one starts, as before. On the client, the sender stamped by the host is decoded once per publisher and reused while it repeats.

On a 4-core Linux VM over Unix domain sockets (in-process, so publisher, host and 100 clients share the CPUs), 100-subscriber fan-out went from about 2,500–3,100 to 4,000–6,400 events per second. BENCHMARKS.md has the Windows named-pipe numbers from CI.

### 9.5 Typed contracts (source generator, 1.0.0-rc.3)
`WinIPC.Generators` is a Roslyn incremental source generator, shipped as its own package (an analyzer, no runtime DLL). It turns an interface marked `[IpcContract]` into code that uses only the existing public API, so it adds no reflection and no new wire format:

```csharp
[IpcContract]                                    // action names: "Orders.Get", "Orders.Cancel", "Orders.Changed"
public interface IOrders
{
    Task<Order> GetAsync(int id, CancellationToken cancellationToken = default);   // request; failures throw
    Task<IpcResult<Order>> TryGetAsync(int id);                                    // request; failures returned
    Task CancelAsync(int id);                                                       // request, IpcVoid response
    [IpcCommand(RequireAck = true)] Task ChangedAsync(Order order);                // one-way command
}

IIpcSerializerResolver serializers = IpcJson.Resolver(AppJson.Default);  // string and byte[] built in
OrdersIpc.Register(host, new OrdersService(), serializers);              // host side
IOrders orders = new OrdersClient(client, serializers);                  // client side
Order order = await orders.GetAsync(42);
```

- **What is generated.** For `I<Name>`: `<Name>Client`, a sealed partial class implementing the interface, and `<Name>Ipc`, a static class with the action names as constants (`<Name>Ipc.Actions`) and `Register`/`Unregister`. `Register` exists only when the project references WinIPC.Core, so a contracts assembly that references just WinIPC.Abstractions can be shared by both sides. Either side may implement a contract: `Register(IpcClient, ...)` and `new <Name>Client(IIpcSession, ...)` let a host call its clients.
- **Method shapes.** At most one message parameter and an optional trailing `CancellationToken`. `Task<T>` and `Task` throw `IpcRequestFailedException` on failure; `Task<IpcResult<T>>` and `Task<IpcResult>` return it. `[IpcCommand]` makes a method a command (`Task` or `Task<IpcResult>`). No message parameter sends `IpcVoid`. Anything else (other return types, more parameters, `ref`/`out`, generic methods, properties, events, base interfaces with members, generic or private contracts, duplicate or over-long action names) is a compile error, `WINIPC001`–`WINIPC008`, so a contract never fails at run time for its shape.
- **Action names.** `<Prefix>.<Method>`, with a trailing `Async` dropped; `Prefix` defaults to the interface name without its leading `I`. `[IpcAction("...")]` sets one name. Action names are the wire contract: renaming a method changes the action unless `[IpcAction]` pins it.
- **Serializers.** `IIpcSerializerResolver` gives one serializer per type. Generated code asks for every type once, when the client is created or `Register` runs, so a missing serializer throws `InvalidOperationException` then, not on the first call. `IpcSerializerResolver` holds the built-in serializers plus any you `Add`, and can fall back to another resolver, such as `IpcJson.Resolver(context)`, which serves the types of a source-generated `JsonSerializerContext`.
- **Errors on the implementing side.** Exceptions behave as in hand-registered handlers. A failed `IpcResult` returned by the implementation goes back as `IpcStatus.Error` with its code and message; other statuses become `HandlerFailed`, named in the message.
- **Security.** Nothing changes: contract actions are ordinary actions, checked by the peer rules and per-action permissions (`RequirePermission(<Name>Ipc.Actions.Get, ...)`). The implementation doesn't receive `IpcRequestContext`, so it can't see who called. An action whose handler must know the caller (to scope data to that caller, for example) should be registered by hand. `Register` replaces handlers already registered for the contract's actions; call it before `StartAsync`, then register any hand-written overrides after it.
- **Requirements.** The generator is built against Roslyn 4.3.1, so it runs in the .NET SDK 6.0.400 or later and Visual Studio 2022 17.3 or later, whatever the project targets (netstandard2.0 and .NET Framework projects included). The generated code compiles from C# 7.3 on (the default for netstandard2.0 and .NET Framework projects); with C# 8 and later it carries nullable annotations.
- **Cost.** A generated call is the hand-written call: the same `SendAsync` with cached serializers, plus one `async` state machine for methods that unwrap the result.

---

### 9.6 Action registry and implicit routing (v2)

Apps claim actions in a registry; a client names the action and the router finds a running app that takes it. Nothing changes on the wire: the router connects to the chosen endpoint with an ordinary client and sends the action as usual.

- **Registry** (`IIpcActionRegistry`: `Register`, `Unregister`, `Find`). An `IpcActionRegistration` holds the action, the endpoint, an app name, a priority, properties, and (set by the store) the scope and registration time.
  - `WindowsActionRegistry.CurrentUser` and `.Machine` store entries under `Software\WinIPC\Actions` in HKCU or HKLM. `.All` reads both.
  - Key names are SHA-256 of the action and endpoint: registry names are case-insensitive and can't hold every character, while actions are case-sensitive. The names are stored as values and checked on read, and entries that don't match are skipped.
  - Reads are bounded: 256 entries per action, 32 properties, 4 KB values. The 64-bit view is used, so 32-bit and 64-bit processes agree.
  - `InMemoryActionRegistry` is for tests and single-process apps.
- **Advertising.** `IpcHostBuilder.Advertise(registry, [options], actions…)` registers in `StartAsync`, once the endpoint is listening, and removes the entries on `StopAsync` or `Dispose` unless `KeepAfterStop` is set.
  - A registry error stops the start and removes what was already registered.
  - An action without a handler is logged.
  - Installers can call `Register` directly for permanent, machine-wide entries.
- **Routing.** `IpcActionRouter(registry, clientFactory, options)`:
  - `Resolve` filters with `Filter`, then orders with `Order`. The default order is priority, then machine before user, then older before newer (so a newcomer can't displace an app by registering later), then endpoint.
  - `SendAsync` and `SendCommandAsync` try candidates in order and use the first that connects within `CandidateTimeout` (2 s) and passes the factory client's checks (`TrustHosts`, handshake).
  - A request answered `NotFound` (a stale registration) moves on to the next candidate.
  - `SendCommandToAllAsync` sends to every reachable app.
  - `ConnectAsync` returns the chosen client, for events and files.
  - Connections are cached per endpoint and remade when they drop. A request in flight when a connection drops isn't resent.
  - The message is serialized once, so retries and fan-out reuse the bytes, and an `IpcPayload` is taken once.
  - Failures throw `IpcRoutingException`, listing each candidate and why it was skipped. Log IDs are 10000–10003.
- **Security.** A registry entry is a claim, not a credential. Every process of the user can write HKCU, so trust comes from the client factory's `TrustHosts` rules or a `PinnedHostKey` handshake, which run on every connect; candidates that fail them are skipped before any message is sent. Only administrators can write HKLM, and `Filter = r => r.Scope == IpcActionScope.Machine` limits privileged actions to those entries. AppContainer apps usually can't read the registry and should use an explicit endpoint.

### 9.7 Activation (v2)

A registration can say how to start its app (`IpcActionRegistration.Activation`):

- `IpcActivation.Executable(path, args)`: an absolute local path. PATH search, relative paths, network shares and quotes in the path are refused. Arguments are passed as written.
- `IpcActivation.Uri(uri)`: shell protocol activation, which also starts packaged apps. `file:` URIs, paths and one-letter schemes (drives) are refused.
- `IpcActivation.Custom(text)`: for your own `IIpcActivator`.

Hosts set it with `IpcAdvertiseOptions.Activation`, usually together with `KeepAfterStop`. `WindowsActionRegistry` stores it as `ActivationKind`, `ActivationTarget` and `ActivationArguments`; an entry whose activation doesn't parse keeps working but loses the activation.

**Router.** Activation happens when `IpcActionRouterOptions.Activator` is set and no candidate could be reached:
- The router starts the first candidate with an activation, then keeps connecting until `ActivationTimeout` (30 s); the caller's message is sent once the app answers.
- If that app fails to start or doesn't answer, the next candidate is tried.
- Concurrent calls wait on the same per-endpoint gate, so an app is started once.
- No app is started when a running app answered `NotFound`, or for `SendCommandToAllAsync`.

**`WindowsActivator`** (WinIPC.Windows):
- Runs executables with `UseShellExecute = false` and the executable's folder as the working directory; opens URIs through the shell.
- Hands `Custom` entries to an optional inner activator.
- Refuses per-user entries in a privileged process (elevated, above medium integrity, or SYSTEM, LocalService or NetworkService), unless `allowPerUserEntries: true` is passed. Otherwise any program of the user could get code run with those rights.

Started apps are checked like any other host before anything is sent. Log IDs 10004–10005.

### 9.8 Secure handle passing (v2)

`IpcHandles` (WinIPC.Windows) passes a file, shared memory (`IpcSharedMemory`), event, mutex or semaphore to the peer of a named-pipe session:

```csharp
// Receiver (host here): accept files, from peers granted "files".
options.Security.AcceptedHandles = IpcHandleKinds.File;
options.Security.HandlePermission = "files";
host.Requests.Handle("file.size", IpcSerializers.Int64, IpcSerializers.Int64, (token, ctx) =>
{
    using SafeFileHandle file = ctx.Session.TakeFile(token);
    using var stream = new FileStream(file, FileAccess.Read);
    return stream.Length;
});

// Sender: share read-only, then send the token in an ordinary message.
long token = (await client.ShareFileAsync(stream.SafeFileHandle, FileAccess.Read)).GetValueOrThrow();
long size = (await client.Requests.SendAsync("file.size", token, IpcSerializers.Int64, IpcSerializers.Int64)).GetValueOrThrow();
```

- **The library moves the handle, not the app.** `Share…Async` sends an offer; the handle is in the receiver's table before the call returns. Messages carry only tokens, never handle values, so a peer can't make the receiver use one of its own handles, and a token works only on the session it arrived on.
- **Who duplicates.** The receiver pulls the handle out of the sender when Windows lets it open the sender with `PROCESS_DUP_HANDLE` (same user and integrity, or a more privileged receiver such as a service). Otherwise a more privileged sender pushes it, after proving the right by signalling an unnamed event in the receiver (PROTOCOL.md §11). Between processes that can't open each other, sharing fails with `HandleTransferFailed`.
- **Least access.** The receiver gets exactly the access chosen: `FileAccess` for files, read-only or writable for shared memory, wait-only or also signal/release for events and semaphores. The receiver checks the object type, the exact access, `FILE_TYPE_DISK` for files and the section size.
- **Off by default.** `Security.AcceptedHandles` is `None`; `HandlePermission` adds a permission check. `MaxPendingHandles` (16) and `PendingHandleTimeout` (30 s) bound what a peer can park in the receiver; untaken handles are closed then, and when the session ends.
- **Shared memory** is an unnamed page-file section (`IpcSharedMemory.Create(size)`), reachable only through handles you pass. `Map(writable)` gives a view with a pointer, spans and a stream.
- New: `IpcHandleKinds`, `IpcSerializers.Int64`, error codes 20–23, log IDs 11000–11003. The in-memory transport refuses offers.

### 9.9 Broker mode (v2)

`IpcBus` is a broadcast bus with no dedicated host process. Every member runs the same code:

```csharp
using var bus = new IpcBus("contoso.updates", o =>
{
    o.UseNamedPipes(configurePipes: p => p.Access = PipeAccess.CurrentUser());
    o.ConfigureClient += c => c.TrustHosts(rules => rules.Publisher(ContosoCertThumbprint));
    o.ConfigureHost += h => h.AllowApps(rules => rules.Publisher(ContosoCertThumbprint));
});
bus.Topic("price");
await bus.SubscribeAsync<string>("price", IpcSerializers.Utf8String, (p, ctx) => Show(p));
await bus.StartAsync();
await bus.PublishAsync("price", "42", IpcSerializers.Utf8String);
```

- **Election.** `IIpcBusElection` picks the broker. `WindowsBusElection` uses a named mutex, `Local\WinIPC.Bus.<name>` (or `Global\` with `IpcBusScope.Machine`). The member that owns it hosts the endpoint `winipc.bus.<name>`, with the declared topics open to every member for publishing. When the broker's process exits, Windows abandons the mutex and a waiting member gets it. Each wait runs on its own thread, because a mutex belongs to the thread that acquired it. `InMemoryBusElection` does the same inside one process, for tests.
- **Members.** Every member, the broker included, is a client of the endpoint. The client reconnects on its own after a failover and renews its subscriptions. `PublishAsync` waits up to `PublishWaitTimeout` (5 s) for a broker, and if the broker goes away mid-send it waits for the next one and tries once more.
- **Delivery** is at most once. Events in flight when a broker exits are lost, members receive their own events, and sticky values start empty on a new broker.
- **Security.** The broker is whoever wins the election, so members should check it with `TrustHosts`, and the broker should admit only member apps with `AllowApps`. The mutex gets a descriptor that gives only the current user access, and a mutex created first by another account is refused. A process that can hold the mutex can still stop the bus (denial of service), but with trusted-host rules it can't read or inject events.
- New: `IpcBus`, `IpcBusOptions`, `IIpcBusElection`, `InMemoryBusElection`, `WindowsBusElection`, `IpcBusScope`, `IpcBusNamedPipes.UseNamedPipes`, log IDs 12000–12002.

### 9.10 Client process hardening (v2)

`IpcProcessHardening.Apply(options)` (WinIPC.Windows) hardens the current process. Call it once, early in `Main`. Each step runs on its own and is reported in `IpcHardeningResult.Steps`; nothing can be undone.

| Step (option) | Default | What it does | Can break |
|---|---|---|---|
| `RestrictProcessAccess` | on | Protected DACL: query, synchronize and terminate for the user and Administrators, all for SYSTEM, read-control for `OWNER RIGHTS` (so the owner can't restore its implicit `WRITE_DAC`). No handle duplication, memory writes or remote threads from other processes of the user. `ProcessAccessSddl` replaces it. | Injecting tools, outside memory readers, peers pulling handles (they push instead) |
| `SafeDllSearchOrder` | on | `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)` and `SetDllDirectory("")`: no current directory, no `PATH` | Native DLLs loaded by name from other folders |
| `BlockRemoteAndLowLabelImages` | on | Image-load policy: no images from network shares or with a low mandatory label | DLLs run from shares |
| `PreferSystem32Images` | on | Image-load policy: System32 before the app folder for system DLL names | Apps shipping their own copy of a system DLL |
| `DisableExtensionPoints` | off | No AppInit DLLs, legacy hooks, Winsock LSPs or legacy IMEs | Legacy input methods, some accessibility tools |
| `StrictHandleChecks` | off | Invalid handle use raises an exception | Any handle bug in the process ends it |
| `MicrosoftSignedImagesOnly` | off | Only Microsoft-signed images load | Your own and third-party native DLLs |

Arbitrary code guard (no dynamic code) isn't offered: it stops .NET's JIT. Thread objects keep their default DACL, and same-user code can still tamper with the app's files, so this raises the bar without removing SECURITY.md known limit 1. The Native AOT sample's `harden` mode applies the defaults, checks that opening itself by PID for `PROCESS_DUP_HANDLE` is denied, then runs the full demo; CI runs it on Windows.

### 9.11 Security audit sink

`IpcOptions.AuditSink` (hosts and clients) and `IpcActionRouterOptions.AuditSink` take an `IIpcSecurityAuditSink`. It receives an `IpcSecurityAuditEvent` for every security decision, apart from debug logging. Each event has a timestamp, event ID, category, level, source (host, client or router), endpoint and message.

| Category | Event IDs |
|---|---|
| Connection | PeerConnected, PeerDisconnected, ClientConnected, PeerIdentityResolved |
| Authentication | HandshakeFailed, HandshakeTimeout, PeerRejected, HostNotTrusted, SecurityMismatch, HandshakeProofFailed |
| Authorization | PermissionDenied, AccessRevoked, EventDenied, StreamChannelRejected |
| Integrity | FrameAuthenticationFailed, ProtocolViolation, FrameTooLarge, PeerProcessExited |
| Limit | ConnectionLimitReached, RequestRejectedBusy, SlowConsumerDisconnected |
| Activation | ActionsAdvertised, ActionCandidateSkipped, ActionAppActivated, ActionActivationFailed |
| Handle | HandleReceived, HandleRefused, HandleExpired, HandleSendFailed |
| Broker | BusBrokerElected, BusBrokerStepDown |

`IpcSecurityAudit.CategoryOf(eventId)` gives the table in code.

- **How it works.** The library writes each entry through a wrapper around the user's logger. The wrapper passes every entry to the logger exactly as before, with the logger's own level filter, and copies security events to the sink whatever the logger's level. No security decision is changed or moved, and no sink means no wrapper, so the logger is used directly as before.
- **Failure isolation.** An exception from the sink is caught, as with loggers, and the logger still gets the entry.
- **Cost.** With a sink set, debug-level text is built even if the logger doesn't want it, because some security events (peer identity, received handles) are logged at that level.
- **Privacy.** Events carry the log text: PIDs, app names, image paths, SIDs, action names, never payloads.

## 10. Frame format (v1)

> The complete, normative description of every frame and payload, including events, streams and the key schedule, is in [PROTOCOL.md](PROTOCOL.md). This section is the original overview.

The pipe runs in byte mode. Every frame is a fixed 32-byte header, then the action name, then the payload, then the MAC. All integers are little-endian.

| Offset | Field | Bytes | Notes |
|---|---|---|---|
| 0 | Magic `WI` | 2 | |
| 2 | Version | 1 | Currently 1 |
| 3 | Kind | 1 | Control: Hello, HelloAck, HelloProof, HelloDone, Ping, Pong, Cancel, Goodbye, ProtocolError. Request: Request, Response. Command: Command, CommandAck. Events, streams and handle passing add their own kinds (PROTOCOL.md §3). |
| 4 | Flags | 2 | AckRequired, Final, Compressed (reserved), Encrypted (reserved: encryption is negotiated in the handshake instead, PROTOCOL.md §5.1) |
| 6 | ActionLength | 2 | UTF-8 byte length of the action or topic name, at most 256 |
| 8 | Sequence | 8 | Per direction, starts at 1, must increase by exactly 1 |
| 16 | CorrelationId / StreamId | 8 | |
| 24 | Timeout | 4 | Remaining time in milliseconds for requests (0 = none). Relative, so clock differences don't matter. |
| 28 | PayloadLength | 4 | Checked against the limit **before** allocation |
| 32 | Action name | ActionLength | |
| … | Payload | PayloadLength | |
| … | MAC | 16 | After the handshake when `MessageIntegrity` is `Hmac`: HMAC-SHA256 over the header, action and payload exactly as sent, truncated to 16 bytes. Verified before anything in the frame is interpreted. |

**Handshake payloads** (frames without MAC; the handshake ends with HelloDone):

| Frame | Direction | Payload |
|---|---|---|
| Hello | C→H | version, max message size, features, handshake mode, integrity, 32-byte client nonce, app name |
| HelloAck | H→C | status (accepted / rejected / settings mismatch), max message size, features, mode, integrity, 32-byte host nonce, host proof, app name or reason |
| HelloProof | C→H | client proof |
| HelloDone | H→C | status, 32-byte host secret, reason |

Keys: `TH = SHA256(Hello ‖ HelloAck)`; `sessionKey = HMAC(hostSecret, "WinIPC/1 session key" ‖ TH ‖ modeSecret)`, where `modeSecret` is the pre-shared key, the child's secret or the custom authenticator's session secret (empty for OsIdentity). Each direction gets its own key, `HMAC(sessionKey, "WinIPC/1 client to host")` and `"… host to client"`, so a frame can't be reflected back. With a key: host proof `= HMAC(key, "WinIPC/1 host proof" ‖ SHA256(Hello) ‖ hostNonce)` and client proof `= HMAC(key, "WinIPC/1 client proof" ‖ TH)`.

A Response payload starts with a 1-byte status (Success, Error, NotFound, Denied, Timeout, Cancelled, Busy). For an error, the status is followed by a 4-byte error code and a UTF-8 message.

---

## 11. Public API overview

Implemented in Phase 1 (Request, Command, logging, named pipes, in-memory transport):

```csharp
IpcHost host = new IpcHostBuilder("com.contoso.agent")
    .UseNamedPipes()                                   // baseline protections on by default
    .UseLogger(myLogger)
    .Configure(o => { o.AppName = "agent"; o.DefaultRequestTimeout = TimeSpan.FromSeconds(30); })
    .Build();

host.Requests.Handle("sys.ping", IpcSerializers.Utf8String, IpcSerializers.Utf8String,
    (string text, IpcRequestContext ctx) => "pong: " + text);
host.Commands.Handle("ui.show", IpcSerializers.Utf8String,
    (string window, IpcCommandContext ctx) => Show(window));
await host.StartAsync();

IpcClient client = new IpcClientBuilder("com.contoso.agent").UseNamedPipes().Build();
await client.ConnectAsync();
IpcResult<string> reply = await client.Requests.SendAsync("sys.ping", "hi",
    IpcSerializers.Utf8String, IpcSerializers.Utf8String, timeout: TimeSpan.FromSeconds(5));
await client.Commands.SendAsync("ui.show", "Settings", IpcSerializers.Utf8String, requireAck: true);
```

Implemented in Phase 2 (pipe permissions and peer identity):

```csharp
IpcHost host = new IpcHostBuilder("com.contoso.agent")
    .UseNamedPipes(o => o.Access = PipeAccess.CurrentSession().AllowPackages("Contoso.Client_8wekyb3d8bbwe"))
    .Build();
host.Requests.Handle("whoami", IpcSerializers.Utf8String, IpcSerializers.Utf8String,
    (string _, IpcRequestContext ctx) => ctx.Sender.Identity.PackageFamilyName ?? ctx.Sender.Identity.ImagePath ?? "?");
```

A security preset and an audit sink:

```csharp
IpcHost host = new IpcHostBuilder("com.contoso.agent")
    .UseNamedPipes(IpcSecurityPreset.PackagedApps("Contoso.Client_8wekyb3d8bbwe"))
    .Configure(o => o.AuditSink = myAuditSink)                              // §9.11
    .Build();
```

---

## 12. Existing NuGet libraries

For measured performance and a full compatibility and security comparison, see [COMPARISON.md](COMPARISON.md).

| Library | Strengths | Gaps for our requirements | What we take from it |
|---|---|---|---|
| **H.Pipes** | Popular, simple typed async wrapper; servers handle many clients | Older versions defaulted to BinaryFormatter; permissions in a separate package; no allowlist, message authentication, request timeouts or file transfer; AOT support not stated | Simple API and connection events |
| **UiPath CoreIpc / UiPath.Ipc** | RPC with interface contracts and calls both ways; pipe client authentication; timeouts and cancellation | Built around interface RPC; AOT support not confirmed; no package allowlist, broadcast or file transfer | Timeout and cancellation design |
| **StreamJsonRpc** (Microsoft) | Mature JSON-RPC over any stream; source-generated proxies; MessagePack formatter | Only partially NativeAOT-safe by its own docs; covers requests only | Source-generated typed clients |
| **GrpcDotNetNamedPipes** | gRPC over pipes without ASP.NET Core; .NET Framework 4.6.2+ and .NET 5+ | Heavy gRPC and Protobuf stack; security limited to pipe permissions | Confirms pipes work well as an RPC transport |
| **TinyIpc** | Broadcast bus with no server, on memory-mapped files | Small messages only; no identity, security, requests or files | Idea for broker-less broadcast |
| **MessagePipe.Interprocess** (Cysharp) | Fast publish/subscribe and RPC | Built around DI; security not a focus | Publish/subscribe API design |

**Conclusion:** none of them combines a netstandard2.0 host and client, Native AOT, package and publisher allowlists, per-message verification, separate message types, and file transfer handled by the library. Building WinIPC is justified.

---

## 13. Roadmap

### v1

| Phase | Scope | Exit criteria |
|---|---|---|
| 0 | Repo scaffold, CI (build, test, AOT publish), analyzers, coding rules | Green CI on windows-latest |
| 1 | Abstractions, framing, in-memory and named-pipe transports, **Request** and **Command**, logging, baseline protections | Round-trip and timeout tests; net48 and net8 AOT samples work |
| 2 | Security configuration: PipeAccess modes, `PeerIdentity` collection | Low-IL, access-denied and squatting tests behave as configured (remote and cross-user need extra machines or accounts; covered by the baseline flags and SDDL tests) |
| 3a | Allowed-app rules, client checks of the host, permissions per action, runtime revocation | Rules, permission and revocation tests on both transports |
| 3b | `.Security(...)` facade and presets, agreement step, handshake modes, session key, per-frame HMAC, process liveness check, sender stamping | Handle-theft and replay tests are detected |
| 4 | **Event** type: broadcast hub, sticky values, slow-consumer policy, rate limits, revocation | 100 clients × 10k events/s with no leaks |
| 5 | **Stream** type: stream connection, 2 MB chunks, buffer pool, flow control, resume, file transfer API | 10 GB transfer; resume after a killed connection; path traversal tests |
| 6 | System.Text.Json and Protobuf serializer adapters, MEL adapter | Zero trim and AOT warnings |
| 7 | Hardening: fuzzing, benchmarks, wire protocol spec, security review, docs | 1.0 |

### v1 status (Phase 7)

Every phase above is implemented and merged. How the exit criteria came out:

| Phase | Result |
|---|---|
| 0–3b | Met. CI is green on Windows (net8.0 and net48, real named pipes) and Linux, and the samples are published with Native AOT and warnings treated as errors |
| 4 | Met in 1.0.0-rc.3. 100 clients × 10k events delivered with no leaks (`EventLoadTests`). Fan-out to 100 subscribers on a 4-CPU CI runner reaches about 13k events/s (1.3 M deliveries/s) over named pipes with the default AES-GCM tags (§9.4). At rc.1 it was about 5k events/s with HMAC. See BENCHMARKS.md |
| 5 | A 10 GB transfer verified end to end at about 350 MB/s with a flat ~70 MB working set (`WinIPC.Benchmarks transfer --size 10GB`); resume and path traversal tests pass |
| 6 | Zero trim and AOT warnings with the JSON adapter in the AOT sample |
| 7 | Fuzzing in CI, benchmarks, protocol spec, threat model and review (5 findings fixed, see SECURITY.md §5) |

### v2

Done in 1.0.0-rc.3:

| Item | Where |
|---|---|
| Source generator for typed handlers and clients | §9.5, package WinIPC.Generators |
| Payload encryption (AES-GCM, net8.0 and CNG) | §4.2, PROTOCOL.md §5.1 |
| `PinnedHostKey` handshake | §5.4, PROTOCOL.md §4 |
| Action registry and implicit routing | §9.6 |
| Activation | §9.7 |
| Secure handle passing | §9.8, PROTOCOL.md §11 |
| Broker mode | §9.9 |
| Client process hardening helper | §9.10 |

Still planned: a MessagePack adapter, metrics and tracing hooks (§9 row 7), and batch file transfer (§8).
