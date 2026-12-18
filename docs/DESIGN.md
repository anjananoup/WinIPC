# WinIPC: Design (rev 2)

WinIPC is a Windows inter-process communication library for **.NET Standard 2.0** (with a **net8.0** target for AOT analyzers).
One library supports both the **Host** and the **Client** role, with request/response, fire-and-forget and **broadcast**.
It is designed to feel like Android Intents and Binder, and its main focus is **security that the library user controls**.

---

## 1. Goals and non-goals

| Goals | Non-goals |
|---|---|
| Same API for any app model: WPF, WinForms, WinUI, console, Windows Service, MSIX | Cross-machine IPC (remote access is blocked on purpose) |
| Native AOT safe: no reflection, no dynamic code | Linux or macOS support in v1 (the transport abstraction keeps it possible) |
| Pluggable logging with no logging dependency | Being a general RPC framework like gRPC |
| Fine-grained, user-configurable trust: who may connect, call or publish | Defending against a same-user attacker who already has code execution (see §5.8) |
| Secure, fail-closed defaults | |

## 2. Transport choice (summary)

**Named pipes** are the core transport. The pipe and client handles are created through P/Invoke so the library has full control over the DACL, the flags and the SQOS.
gRPC can't host from ns2.0. WCF and CoreWCF aren't AOT-safe. Window messages have no security and no data broadcast. Loopback TCP and mailslots have no access control.
**Shared memory** is added later as a side channel for large payloads, and **URI activation** is used to launch a target app that isn't running.

## 3. Solution layout

```
src/
  WinIPC.Abstractions        interfaces, identity model, policies, IIpcLogger (no dependencies)
  WinIPC.Core                framing, protocol, session, dispatcher, broadcast hub
  WinIPC.Windows             P/Invoke: pipes, tokens, package identity, WinVerifyTrust, process info
  WinIPC.Serialization.Protobuf / .MessagePack / .SystemTextJson   (source-gen adapters)
  WinIPC.Logging.Extensions  Microsoft.Extensions.Logging adapter
  WinIPC.Generators          (optional) typed handler and client source generator
tests/
  WinIPC.Tests               unit tests (in-memory transport)
  WinIPC.IntegrationTests    real pipes, Windows only
  WinIPC.Fuzz                SharpFuzz harness for the frame parser and handshake
samples/
  Host.Console, Client.WinForms, Client.Packaged (MSIX), Host.Service, Aot.Client
```

TFMs are `netstandard2.0;net8.0`. On net8.0 the build sets `IsAotCompatible=true` and `IsTrimmable=true`, and a CI job publishes `samples/Aot.Client` with `PublishAot=true` and warnings treated as errors.

---

## 4. Application identity: allowlists the library user controls

### 4.1 Why "package ID" needs a broader model
On Windows, the equivalent of an Android package name is the **MSIX Package Family Name (PFN)**, for example `Contoso.Agent_8wekyb3d8bbwe`.
The PFN is trustworthy because the publisher hash inside it comes from the signing certificate, Windows checks the signature at install, and the install folder (`WindowsApps`) can't be written to.
**Unpackaged Win32 apps have no PFN**, so the allowlist must also accept other kinds of identity. A sparse package or "package with external location" can give a Win32 app a PFN.

### 4.2 The identity the library collects for every peer (`PeerIdentity`)

| Field | Source (bound to the connection, never claimed by the client) |
|---|---|
| `ProcessId`, `ProcessStartTime` | `GetNamedPipeClientProcessId` plus `GetProcessTimes`. **PID + start time** is unique across PID reuse. |
| `PackageFamilyName`, `PackageFullName`, `AppUserModelId` | From the **process token**: `GetPackageFamilyNameFromToken` / `GetApplicationUserModelIdFromToken` |
| `IsAppContainer`, `AppContainerSid` | Token information |
| `UserSid`, `LogonSid`, `SessionId` | Token and `GetNamedPipeClientSessionId` |
| `IntegrityLevel`, `IsElevated` | Token |
| `ImagePath`, `ImageSha256` | `QueryFullProcessImageName` on the **process handle that is kept open** |
| `Signer` (thumbprint, subject, chain validity) | `WinVerifyTrust` first, then the signer certificate |

### 4.3 Allowlist rules (`AppRule`)
A peer is allowed if **any rule matches**. Inside a rule, **all conditions must hold**.

```csharp
options.AllowedApps
    .Package("Contoso.Agent_8wekyb3d8bbwe")                       // MSIX / sparse package
    .Package("Contoso.Tools_*", publisherThumbprint: "AB12…")     // prefix + publisher pin
    .Publisher(thumbprint: "AB12…")                               // any binary signed by this cert
    .Executable(@"%ProgramFiles%\Contoso\tool.exe",               // unpackaged, pinned
                sha256: "9F…", requireSigned: true)
    .Custom("legacy", id => id.UserSid == myAdminSid && id.IsElevated); // escape hatch
```

Each rule can also require: same user, same session, minimum integrity level, elevated or not, AppContainer only, and an install location that only admins can write to.

### 4.4 Enforcement points

1. **Kernel (pipe DACL)**: when a rule names a package that runs in an AppContainer, the library derives the package SID (`DeriveAppContainerSidFromAppContainerName`) and adds an ACE for it. Windows then refuses any other AppContainer before the library code runs.
2. **Connect-time validation**: the full `PeerIdentity` is collected and matched against the rules. Failure closes the connection and writes an audit event.
3. **Per-message validation**: see §5.
4. **Runtime revocation**: `host.UpdateAllowedApps(...)` re-checks every live connection and drops peers that no longer match.

### 4.5 The client checks the host too
Clients get the same allowlist model (`options.TrustedHosts`), checked through `GetNamedPipeServerProcessId`. When the host is a service, the client also checks the pipe owner SID. This defeats pipe squatting.

---

## 5. Message security: checking that every message comes from the allowed app

The concern is that an attacker could reuse or recreate a PID, or take over an existing connection, and send messages that look like they come from an allowed app.
The defence is to **tie identity to the connection and to a session key**, never to a PID, and to check it on **every frame**.

### 5.1 What can go wrong

| Attack | How it works |
|---|---|
| **PID reuse or recreate** | The allowed app exits, the attacker gets the same PID, and identity checks keyed only on PID pass |
| **Handle theft** | A same-user process calls `DuplicateHandle` on the client's pipe handle, or inherits it, and writes frames on the already-authenticated connection |
| **Client PID spoofing** | The client process-ID pipe attribute should be treated as a hint, not as proof |
| **Replay or injection** | Recorded or forged frames are fed into the stream |
| **Launching an allowed app as a stooge** | The attacker starts a real signed client and then drives it |

### 5.2 Defence 1: hold the process, check its fingerprint
- At connect, the host calls `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE)` and **keeps the handle for the whole session**. While the handle is open, Windows can't reuse that PID.
- The host stores the fingerprint `{PID, StartTime, ImageSha256, PFN}`.
- **Per message**: `WaitForSingleObject(hProcess, 0)`. If the authenticated process has **exited but frames keep arriving**, someone else holds the handle. The host drops the connection and raises `SecurityEvent.HandleHijackSuspected`.
- On a configurable interval (and before high-privilege actions), the host re-checks the fingerprint.

### 5.3 Defence 2: a session key and a MAC on every frame
- The handshake (§5.4) creates a **per-connection session key** that only the verified peer knows.
- **Every frame** carries `HMAC-SHA256(sessionKey, seq ‖ header ‖ payload)`, truncated to 16 bytes, plus a **monotonic sequence number** for each direction.
- The receiver rejects a bad MAC, a sequence that repeats or goes backwards, or a frame older than its TTL. The connection is then **terminated, not resynced**.
- A process that steals the pipe handle can't forge frames without the key. It would have to read the client's memory, which is the limit described in §5.8.
- On net8.0 the library can optionally encrypt frames with AES-GCM using a key derived from the same secret.

### 5.4 Handshake modes (configurable)

| Mode | How the peer proves itself | Suits |
|---|---|---|
| `OsIdentity` | §4 checks only. The session key is random, generated by the host and sent over the pipe after the checks pass. This protects against later handle theft but not against a peer that was compromised before connecting. | Service host, simple setups |
| `ParentChild` | The host starts the guest and passes a one-time secret through an **inherited handle**, not the command line or environment. | Host-owned helpers. This is the **strongest binding**. |
| `PinnedHostKey` | The client verifies the host's ECDsa signature over the client's nonce and the handshake transcript. | Clients that must avoid fake hosts |
| `PreSharedKey` | Mutual HMAC challenge with a key provisioned at install time | Several apps from one vendor |
| `Custom` | `IHandshakeAuthenticator` supplied by the user | Anything else |

All modes use nonces from both sides, have a handshake deadline, use a strict state machine, negotiate the protocol version, and bind the transcript to the session key so that a downgrade can be detected.

### 5.5 Defence 3: the host stamps the sender
Clients **can't set a "from" field**. Every message delivered to a handler, and every relayed broadcast, carries a `Sender` (`PeerIdentity`) filled in by the host from the verified connection. This is the equivalent of Android's `getCallingPackage()`.
Broadcast subscribers receive the originating app's identity as stamped by the host.

### 5.6 Defence 4: permissions per action and per topic
This mirrors Android permissions. The host declares named permissions and grants them to app rules:

```csharp
host.DefinePermission("contoso.permission.ADMIN", grantTo: r => r.Publisher("AB12…").RequireElevated());
host.Handle<DeleteUser, Ack>("user.delete", ..., requires: "contoso.permission.ADMIN");
host.Topic("events.status", publish: Permission.HostOnly, subscribe: Permission.AnyAllowedApp);
```

### 5.7 Defence 5: client-side hardening helpers (opt-in)
- Pipe handles are created **non-inheritable**.
- `ProcessHardening.Apply()` tightens the client's own process DACL. It denies `PROCESS_DUP_HANDLE`, `PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION` and `PROCESS_CREATE_THREAD` to other processes, and adds an `OWNER RIGHTS` ACE so that same-user code can't simply give itself the rights back through WRITE_DAC.
- Optional process mitigation policies: signature policy, so that only Microsoft- or store-signed DLLs can load, and blocking of dynamic code.

### 5.8 What can't be defended (documented, not hidden)
The Windows security boundary is **user + integrity level**. Code running as the same user at the same integrity level, with debug or injection rights, can read the session key from the client's memory.
The design makes such attacks **harder and detectable** and limits the damage through per-action permissions.
For strong isolation, **run the host as a service or elevated**, or use **AppContainer or MSIX clients**. Then the DACL, the owner SID and the integrity labels become hard OS boundaries.

---

## 6. Pipe hardening (unchanged from rev 1, summarised)
- The pipe is created through `CreateNamedPipeW` with `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE` on the first instance, and message mode.
- DACL: `D:P(D;;GA;;;NU)(A;;GA;;;<host>)(A;;0x0012019B;;;<client>)` plus package SIDs. Clients **never** get `FILE_CREATE_PIPE_INSTANCE`.
- Mandatory label: Medium, no-write-up, by default. It can be configured.
- The client opens the pipe through `CreateFileW` with access `0x0012019B` and `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, so the host can't impersonate the client.
- Pipe names are scoped as `{appId}.{userSidHash}.{sessionId}`, or system-wide for service hosts.

---

## 7. Protocol

### 7.1 Frame (v1)
| Field | Bytes | Notes |
|---|---|---|
| Magic `WI` + Version | 2 + 1 | |
| Kind | 1 | Hello, HelloAck, Auth, Request, Response, Error, Event, Subscribe, Unsubscribe, Ping, Pong, Chunk, Cancel, Goodbye |
| Flags | 2 | Compressed, Chunked, Final, Encrypted, AckRequired |
| Sequence | 8 | Per direction, monotonic |
| CorrelationId | 8 | |
| ActionId / TopicId | 4 | Interned during the handshake |
| Timestamp / TTL | 4 + 2 | Messages expire |
| PayloadLength | 4 | Checked against `MaxMessageSize` **before** allocation |
| MAC | 16 | HMAC-SHA256 truncated, over all of the above plus the payload |

### 7.2 Patterns
Request/response (with deadlines and cancellation that reaches the other process), fire-and-forget, publish/subscribe, sticky broadcast, and streaming (`IAsyncEnumerable`).

### 7.3 Delivery guarantees (configurable per action or topic)
At-most-once is the default. At-least-once adds acks, retries and an **idempotency key**. Ordering is per connection and per topic.

---

## 8. Other features to include

| # | Feature | Why |
|---|---|---|
| 1 | **Action registry and implicit routing** (Android's implicit intents) | Apps register "I handle `contoso.action.OPEN_FILE`" in a per-user registration store. A client can send to an *action* without knowing the host, and the resolver picks a handler or lets the user choose. |
| 2 | **Activation** | If the target isn't running, it can be started through URI protocol activation, a registered exe path, or an `IActivator` supplied by the user, and the message is queued until the target connects. |
| 3 | **Secure handle passing** (Android's `ParcelFileDescriptor`) | Files, events and shared-memory sections are sent with `DuplicateHandle` into the verified peer process instead of sending paths. This avoids TOCTOU and confused-deputy problems. |
| 4 | **Large payloads over shared memory** | MB to GB transfers without pushing them through the pipe |
| 5 | **Peer validation hooks** | `OnPeerConnecting(PeerIdentity) → Accept/Reject` and the `IPeerValidator` chain let the user add custom checks such as license, tenant or version |
| 6 | **Separate security audit sink** | `ISecurityAuditSink` is kept apart from debug logging: auth failures, hijack suspicions, revocations, rate limits |
| 7 | **Logging** | `IIpcLogger` with event IDs, levels and payload redaction by default, plus an MEL adapter package |
| 8 | **Metrics and tracing hooks** | `IIpcMetrics` callbacks (connections, latency, bytes, drops) and a W3C `traceparent` in the frame headers, all without a dependency |
| 9 | **Quotas and rate limits per identity** | Messages per second, bytes per second, concurrent requests, subscriptions, per rule |
| 10 | **Slow-consumer policy** | DropOldest, DropNewest or Disconnect, per topic |
| 11 | **Lifecycle events** | PeerConnected, PeerDisconnected, PeerRevoked, HostRestarted (each host start gets an epoch or instance ID) |
| 12 | **Threading control** | Handlers can run on the UI `SynchronizationContext` (WPF or WinForms) or on the thread pool, with a configurable degree of concurrency |
| 13 | **Contract versioning** | Protocol version, capability flags, and a version per action, so old and new apps can work together |
| 14 | **In-memory transport** | Unit testing without real pipes, and sample code |
| 15 | **Broker mode** | A system-wide bus with no dedicated host: a named mutex elects a broker, and another process takes over if it fails |
| 16 | **Signature verification cache** | Keyed by file ID plus SHA-256 so that reconnects stay cheap. It is invalidated when the file changes. |
| 17 | **Configuration validation** | `Build()` fails on insecure or contradictory options, for example an empty allowlist on a system-wide pipe. Defaults fail closed. |
| 18 | **Security presets** | `SameUserSession()`, `ServiceHost()`, `ParentChild()`, `PackagedApps(pfns…)`, `Custom()` |

---

## 9. Public API sketch

```csharp
var host = new IpcHostBuilder("com.contoso.agent")
    .UseNamedPipes(p => p.Scope = PipeScope.CurrentSession)
    .Security(s => s
        .Handshake(HandshakeMode.OsIdentity)
        .AllowedApps(a => a
            .Package("Contoso.Client_8wekyb3d8bbwe")
            .Executable(@"%ProgramFiles%\Contoso\cli.exe", requireSigned: true))
        .PerMessageMac(true)
        .ProcessLivenessCheck(true)
        .RateLimit(perApp: 200, perSecond: true))
    .Logging(myLogger)
    .Audit(myAuditSink)
    .DefinePermission("contoso.ADMIN", r => r.Publisher("AB12…"))
    .Handle<PingReq, PingRes>("sys.ping", Serializers.Ping, async (req, ctx, ct) =>
    {
        ctx.Sender.PackageFamilyName; // host-stamped, trusted
        return new PingRes();
    })
    .Topic("events.status", publish: Permission.HostOnly, subscribe: Permission.AnyAllowedApp)
    .Build();

await host.StartAsync(ct);

var client = new IpcClientBuilder("com.contoso.agent")
    .UseNamedPipes()
    .Security(s => s.TrustedHosts(h => h.Publisher("AB12…")).HardenProcess())
    .Build();
await client.ConnectAsync(ct);
var res = await client.RequestAsync("sys.ping", new PingReq(), Serializers.Ping, ct);
using var sub = await client.SubscribeAsync("events.status", Serializers.Status, (msg, sender) => { });
```

---

## 10. Roadmap

| Phase | Scope | Exit criteria |
|---|---|---|
| 0 | Repo scaffold, CI (build, test, AOT publish), analyzers, coding rules | Green CI on windows-latest |
| 1 | Abstractions, framing, in-memory and named-pipe transports, request/response, logging | Round-trip tests. net48 and net8 AOT samples work. |
| 2 | Win32 layer: pipe DACL, SQOS, collecting `PeerIdentity` (token, package, signer) | Integration tests: remote, cross-user, Low-IL and squatting cases are all rejected |
| 3 | Allowlist rules, handshake modes, session key, per-frame MAC, liveness check, sender stamping | Handle-theft and replay tests are detected |
| 4 | Permissions, broadcast hub, sticky broadcast, slow-consumer policy, rate limits, revocation | 100 clients × 10k events/s with no leaks |
| 5 | Serializer adapters, source generator, MEL adapter | Zero trim and AOT warnings |
| 6 | Handle passing, shared memory, action registry and activation, broker mode | Samples for each |
| 7 | Hardening: fuzzing, benchmarks, security review, docs | 1.0 |
