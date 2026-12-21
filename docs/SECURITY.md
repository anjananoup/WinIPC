# WinIPC security: threat model and review

This document says what WinIPC protects against and what it doesn't, and how to choose each security setting (§4). It also records the Phase 7 security review, with what it found and fixed. For the mechanisms themselves, see DESIGN.md §4–5. For the bytes on the wire, see PROTOCOL.md. To check that a package was built from this repository, see VERIFYING.md.

## 1. Assets and boundaries

The library protects:

- **Who can talk to a host.** Only processes the host's configuration allows can open a session.
- **What a peer can do.** Each request, command, topic and file transfer is checked against the peer's permissions, on every message.
- **Message integrity within a session.** No other process can inject, change, replay, reorder or drop frames without detection.
- **The receiving process itself.** No peer can crash it, exhaust its memory, block its threads or make it write files outside the chosen folder.

The security boundary is Windows' own: **user account plus integrity level** (plus AppContainer where used). WinIPC does not try to protect against code running as the same user at the same or higher integrity, which can read either process's memory. It does make that attacker's job harder and detects several of their tricks (§3).

## 2. Attackers considered

| Attacker | Example | What stops them |
|---|---|---|
| **Remote machine** | Connects to `\\host\pipe\name` | `PIPE_REJECT_REMOTE_CLIENTS` and a DACL that denies network logons in every library-built mode |
| **Another user on the machine** | Another signed-in user, a terminal-server session | Pipe DACL (`CurrentUser`, `CurrentSession`, `Users(...)`). Note that the OS default DACL gives Everyone read access (DESIGN.md §4.3) |
| **Sandboxed or low-integrity process** | Browser renderer, AppContainer app | Mandatory label (no-write-up), `AllowPackages` only for listed packages, integrity checks in app rules |
| **Unlisted app of the same user** | Any other program the user runs | Allowed-app rules: package family name, signer, image path or hash, checked against OS-verified identity, never claimed names. Also handshake modes with secrets (pre-shared key, parent-child) |
| **Pipe-name squatter** | Creates the pipe before the real host | `FILE_FLAG_FIRST_PIPE_INSTANCE` (the host fails to start rather than share the name). The client checks the server's process identity (`TrustHosts`) before it sends anything. The host proves the key first in key-based modes. With `PinnedHostKey`, the host must sign the handshake with a key the client pinned, which a squatter of any identity can't do |
| **Action squatter** | An app of the same user registers itself for another app's action (`IpcActionRouter`) | Registrations only suggest endpoints. The router's clients still apply `TrustHosts` and the handshake, and skip a host that fails them before sending. Under the default order, an older registration outranks a newer one at equal priority. `Filter` can limit privileged actions to machine-wide (admin-written) entries |
| **Activation hijack** | An app of the same user points a per-user registration's activation at its own program | A privileged router process (elevated, a service) refuses per-user activation entries (`WindowsActivator` default), so the program runs at most with the rights its writer already had. Executable entries must be absolute local paths, with no PATH search or shares. The started host must still pass the client's checks |
| **PID reuse / process clone** | The peer exits and another process gets its PID | The peer's process handle is held for the session, so the PID can't be reused while the session lives. The process start time is compared with the connection time. Stream connections must come from the same PID and start time. A process that has exited is detected (`CheckPeerLiveness`) |
| **Connection-handle theft** | A process duplicates the pipe handle of an authenticated peer | Per-frame tags (AES-GCM or HMAC-SHA256) with per-direction keys and sequence numbers. A thief without the session key can't produce valid frames. Frames arriving after the peer process exited are refused |
| **Malicious authenticated peer** | An allowed app that is compromised | Per-action permissions; size limits; a byte budget (`MaxBufferedInboundBytes`); count limits on requests, commands, streams, subscriptions and handshakes; publish rate limits; slow-consumer policies; strict parsing; sanitized file names. A peer can only waste its own session |
| **Malformed input** | Fuzzers, bugs, version skew | The header is checked before allocation; decoders accept only exact payloads; any violation closes the session. Fuzzed in CI (§6) |

## 3. Known limits (by design)

1. **Same-user, same-integrity code** can inject into either process and read the session key from memory. Use a service host, an elevated host, or AppContainer/MSIX clients for hard isolation (DESIGN.md §5.5). `IpcProcessHardening.Apply()` raises the bar (no handle duplication, memory writes or remote threads through the process object, safer DLL loading) but doesn't close this: thread objects, the app's files and code that runs before it stay reachable.
2. **In OS-identity mode (the default), the session key's secret travels in clear** in HelloDone. Only the two pipe endpoints can read the pipe, so this is fine against everyone in §2 except a process that already holds a duplicate of the connection handle before the handshake finishes, and that is same-user code with handle-duplication rights (limit 1). Use `PreSharedKey`, `ParentChild` or `Security.Encryption` when the key must not be derivable from pipe bytes: an encrypted session also mixes an ECDH P-256 secret into the key (PROTOCOL.md §4).
3. **Encryption is off by default.** Frames are authenticated, not encrypted, unless `Security.Encryption` is `Preferred` or `Required` on both sides. A local pipe is readable only by its endpoints and processes that can duplicate their handles. When encrypted, actions and payloads are hidden but frame headers are not: kind, sizes, timing, sequence and correlation numbers stay visible. Encryption doesn't help against limit 1 (code that reads either process's memory). Don't use WinIPC across machines (`AllowRemoteClients`) for confidential data without `Required` encryption plus a mode that authenticates the host (`PinnedHostKey`, `PreSharedKey` or `Custom`); ECDH alone doesn't stop an active man in the middle in OS-identity mode.
4. **The default pipe DACL (`NamedPipeDefault`)** gives Everyone read access. That can't be used to send frames, but it is broader than needed. Prefer `CurrentUser()` or a preset.
5. **Event payloads and metadata are visible to every subscriber the topic allows.** Topics have their own access rules (`IpcTopicAccess`); a sensitive topic should use `Permission`.
6. **File transfers trust the receiving app's decision.** A path the app chooses (`offer.Accept(path)`) is used as given. Only the sender's suggested name is sanitized.
7. **Received events wait in a bounded queue and are dropped when it is full.** The queue for local event handlers is bounded by count (`MaxQueuedReceivedEvents`, 1024) and by bytes (`MaxQueuedReceivedEventBytes`, 16 MB). The limits are shared by all topics. When handlers fall behind, new events are dropped and logged rather than buffered, so a topic where every event matters needs handlers that keep up, or a request/response design instead.

## 4. Choosing security settings

WinIPC's defaults behave like a plain Windows named pipe with a small always-on baseline (DESIGN.md §4.3), so an app works before it sets anything. The defaults are not a policy for production. This section lists every security setting with what it does, its risks and when to use it. The same text is in each setting's API docs.

### 4.1 Start from your situation

| Situation | Host | Client |
|---|---|---|
| Desktop app and its helpers, one user | `IpcSecurityPreset.SameUserSession()` or `PipeAccess.CurrentUser()`, plus `AllowApps` pinning your signer or package | `TrustHosts` with the same signer |
| Host starts its own worker processes | `IpcSecurityPreset.ParentChild()` | `UseParentSecret()` |
| Windows service serving signed-in users | `IpcSecurityPreset.ServiceHost("IU")`, plus `AllowApps` and `RequirePermission` on every privileged action | `TrustHosts(r => r.AnyProcess().User("S-1-5-18"))` or the service's signer |
| Sandboxed MSIX / UWP / WinUI clients | `IpcSecurityPreset.PackagedApps(familyNames)` | `TrustHosts` with the host's signer |
| Clients that must not talk to a fake host (a service with sensitive requests) | `IpcHandshake.HostKey(IpcHostKey.FromECDsa(cert.GetECDsaPrivateKey()))` | `IpcHandshake.PinnedHostKeyFingerprints(fingerprint)` |
| Apps that OS identity can't tell apart (same user, unsigned) | `PipeAccess.CurrentUser()` plus `IpcHandshake.PreSharedKey(key)` provisioned at install | the same key |
| Prototype, tests | defaults | defaults |

Whatever you choose, require a permission for every action that reads private data or changes state, and grant permissions per rule with `Grant(...)`.

### 4.2 Every setting

**Who can open the pipe** (`NamedPipeTransportOptions.Access`, host only; enforced by Windows before any byte is read):

| Option | Behaviour | Risks | Use when |
|---|---|---|---|
| `NamedPipeDefault` (default) | Windows' default descriptor: full control for SYSTEM, Administrators and the creator; read for Everyone and Anonymous | Other users can open a read-only handle (they can't send frames). Elevated processes can always connect. Low-integrity clients can't write | You want plain-pipe behaviour unchanged |
| `CurrentUser()` | Only the host's account, any sign-in; network logons denied | Every program of that user, including other sign-ins, can connect | **Recommended** for same-user apps |
| `CurrentSession()` | Only the host's logon session | Scheduled tasks, `runas` and other sign-ins of the same user are locked out | Host and clients always share one sign-in |
| `Users(sids…)` | Host's account plus listed accounts or groups, read/write without the right to create pipe instances | Broad groups (`AU`, `BU`) admit every local user | Service or elevated host serving users; prefer `IU` or explicit SIDs |
| `Sddl("…")` | Exactly your descriptor, nothing added | Easy to make too open; no network deny, no label, clients with `GA` can create rival instances | No other mode fits |
| `.AllowPackages(pfns…)` | Adds each package's AppContainer SID and lowers the label to Low | Any Low-integrity process the DACL admits can open the pipe | Sandboxed clients; always with package peer rules |
| `.MinimumIntegrity(level)` | Mandatory label: clients below the level can't read or write | Clients below the level fail with "access denied" | An elevated host refusing non-elevated clients |

**Baseline protections** (`NamedPipeTransportOptions`; each `Allow…` turns one off):

| Option | Default | Risk when turned on | Recommendation |
|---|---|---|---|
| `AllowRemoteClients` | off (`PIPE_REJECT_REMOTE_CLIENTS`) | Reachable over SMB; frames are not encrypted unless `Encryption` is on, and the default handshake's key is derivable from wire bytes unless encrypted | Leave off; use TLS between machines |
| `AllowHostImpersonation` (client) | off (`SECURITY_IDENTIFICATION`) | The host, or a squatter on the name, can act as the client's user | Leave off unless the host impersonates on purpose and the client uses `TrustHosts` |
| `AllowSharedPipeName` | off (`FILE_FLAG_FIRST_PIPE_INSTANCE`) | Clients may reach a process that took the name first, unnoticed | Leave off; if needed, clients must use `TrustHosts` |

**Which peers are accepted** (`Security.PeerValidator`; host: `AllowApps`, client: `TrustHosts`):

| Option | Behaviour | Risks | Use when |
|---|---|---|---|
| none (default) | Host: every process the pipe admits, with every permission. Client: any process serving the name | Host: pipe access is the only barrier. Client: a name squatter gets the client's requests | Prototypes; or pipe access already limits clients to fully trusted ones |
| `Package(pattern)` | Package family from the process token; the publisher ID is a hash of the signer's certificate subject, checked by Windows at install | A wildcard that drops the publisher ID matches anyone's package | **Recommended** for MSIX apps |
| `Publisher(thumbprint)` / `SignedBy` | Trusted Authenticode signature from your certificate | Every program signed with it matches, old versions included | **Recommended** for signed apps |
| `WithSha256(hash)` | One exact build | Each update needs a new rule | Unsigned apps that rarely change |
| `Executable(path)` alone | OS-reported image path | As weak as the folder's permissions; user-writable folders prove nothing | Only under admin-only folders, or combined with a signature or hash |
| `AnyProcess()` + `SameUser()` / `SameSession()` / `User(sid)` | Account or sign-in only | Every program of that account | Narrowing other rules, service-host checks |
| `MinimumIntegrity`, `RequireElevated`, `AppContainerOnly` | Extra conditions on any rule | None on their own | Tightening a rule |
| `Custom` / `Where` / your `IIpcPeerValidator` | Your code, on OS-reported fields | Only as good as your code; exceptions count as a mismatch | Rules the built-ins can't express |

Rules add up: a peer gets the union of the grants of every rule it matches, and a rule with no `Grant(...)` grants `"*"`.

**Per-action permissions** (`Security.RequirePermission(pattern, permission)`, topic `PublishPermission` / `SubscribePermission`):

| Behaviour | Risks | Recommendation |
|---|---|---|
| Checked on every message against the permissions the validator granted; missing → `Denied` | Actions with no requirement are open to every admitted peer. A peer admitted without rules holds `"*"`. Patterns are case-sensitive, so a typo leaves an action open | Require a permission for every sensitive action; consider `RequirePermission("*", "app.use")` as a baseline; grant per rule |

**How peers prove themselves** (`Security.Handshake`; both sides must match):

| Mode | Protects against | Risks | Use when |
|---|---|---|---|
| `OsIdentity` (default) | Everyone the pipe access and peer rules keep out | The session key's secret crosses the pipe in clear (readable only by a process that already holds a duplicate of the connection handle) | **Most apps**, with pipe access and peer rules |
| `ParentChild()` | Every process the host didn't start, even of the same user | Same-user code that reads the child's memory before it connects | Workers and plug-ins the host launches |
| `PreSharedKey(key)` | Processes without the key; the session key isn't derivable from pipe bytes | The key is only as safe as its storage; anyone with it can act as either side | OS identity can't tell your apps apart, or a key is already provisioned |
| `HostKey(key)` / `PinnedHostKey(publicKeys)` | Fake hosts: name squatters and relays can't sign with the pinned key. The session key isn't derivable from pipe bytes (ECDH) | The host's private key is the host's identity: protect it (a non-exportable certificate key is best). Rotating needs the new key pinned first. Clients are admitted by OS identity only | Clients must be sure they reach the real host, such as a service, before sending anything sensitive |
| `Custom(authenticator)` | Whatever your proofs check | Only as strong as your code; bind proofs to `TranscriptHash`, return a session secret | Tokens, certificates, existing auth |

**Checks on every frame** (`Security.MessageIntegrity`):

| Option | Behaviour | Risks | Use when |
|---|---|---|---|
| `Auto` (default) | AES-GCM tag where both sides support it, else HMAC-SHA256; never `None` | None known; no encryption | **Always**, unless a policy names an algorithm |
| `Hmac` | HMAC-SHA256, 16-byte tag, all platforms | Slower on large messages (about 2 GB/s per core) | A policy requires HMAC |
| `AesGcm` | GMAC tag (about 10 GB/s per core): net8.0 with AES instructions, or .NET Framework through Windows CNG with the named-pipe transport | `Build()` throws where unsupported; refuses `Hmac`-only peers | You'd rather fail than use HMAC |
| `None` | No tag | A holder of a duplicate connection handle can inject, change, replay or drop frames | Debugging, or a transport authenticated end to end |

**Encryption** (`Security.Encryption`; needs `MessageIntegrity` `Auto` or `AesGcm`):

| Option | Behaviour | Risks | Use when |
|---|---|---|---|
| `Off` (default) | Frames are tagged, not encrypted | A process holding a duplicate connection handle, or a sniffer on a remote pipe, reads actions and payloads | Same-machine IPC, which is the common case |
| `Preferred` | Encrypts with AES-256-GCM, keyed through ECDH P-256, when both sides support it; otherwise connects unencrypted | Silent fallback to plaintext with a peer that predates encryption or a platform without AES-GCM; check `"encrypted"` in the connect log | Rolling out encryption to mixed versions |
| `Required` | Like `Preferred`, but refuses (settings mismatch) any session that isn't encrypted; `Build()` throws where AES-GCM isn't available | Peers that can't encrypt can't connect | Confidential payloads, or any pipe that might be read by others |

Encryption costs little on top of the AES-GCM tag (see BENCHMARKS.md). It hides the action names and payloads; frame headers remain readable.

`CheckPeerLiveness` (default on) closes a session whose peer process exited while frames keep arriving. `PeerExitGracePeriod` (default 2 s) is how long already-sent frames are accepted after the exit. Leave both as they are.

**Implicit routing** (`IpcActionRouter`, `IpcHostBuilder.Advertise`):

| Option | Behaviour | Risks | Recommendation |
|---|---|---|---|
| `WindowsActionRegistry.CurrentUser` | Any medium-integrity process of the user can add or change entries | Another app claims your action; without client rules, it receives your messages | Always give the router's client factory `TrustHosts` rules or `PinnedHostKey` |
| `WindowsActionRegistry.Machine` | Only administrators can write; everyone can read | Writing needs elevation (an installer or a service) | Register services and privileged actions here, and route with `Filter = r => r.Scope == IpcActionScope.Machine` |
| `Filter` / `Order` | Which claims to consider and in what order (default: priority, machine first, oldest first) | They act on claims, not identities | Use them for policy; leave identity to the client checks |
| `Activator` (none by default) | Starts a registered app when none is running | Runs the program an entry names, with this process's rights | Use `WindowsActivator`; in elevated processes and services keep its default, which refuses per-user entries; point machine-wide entries only at admin-only folders (Program Files) |
| `WindowsActivator(allowPerUserEntries: true)` | Starts per-user entries even in a privileged process | Any program of the user gets code run with the elevated or service rights | Don't, unless the process isn't privileged anyway |
| `CandidateTimeout` (2 s) | How long one candidate may take to connect | Each stale registration of an app that isn't running costs up to this much | Keep it short; `KeepAfterStop = false` (the default) removes entries when hosts stop |

**Limits** (`IpcOptions`, `IpcHostOptions`; they can be changed but not removed):

| Setting | Default | Raising it | Lowering it |
|---|---|---|---|
| `MaxMessageSize` | 4 MB | One message uses more memory; use a stream for large data | Larger messages are refused |
| `MaxBufferedInboundBytes` | 64 MB per session | Worst case is this times `MaxConnections` | Busy peers get `Busy` sooner |
| `MaxConcurrentRequests` | 64 | Blocking handlers can hold more pool threads | More `Busy` under load |
| `MaxQueuedCommands` | 1024 | More memory per session (bounded by the byte budget) | Commands dropped as `Busy` |
| `MaxConnections` / `MaxPendingHandshakes` | 256 / 32 | More sessions or half-open connections per host | Legitimate clients refused |
| `HandshakeTimeout` | 5 s | Silent connections hold handshake slots longer | Slow machines may fail to connect |
| `MaxSubscriptionsPerSession`, `MaxConcurrentIncomingStreams` | 256, 4 | More host work per client | Clients refused |
| `MaxQueuedReceivedEvents` / `MaxQueuedReceivedEventBytes` | 1024 / 16 MB | More memory held for slow event handlers | Events dropped (and logged) sooner |
| `IncludeExceptionDetails` | off | Exception messages (paths, internals) reach the peer | n/a |
| `IpcFileReceiveOptions.MaxFileSize` / `Overwrite` | 1 GB / `AutoRename` | Bigger files; `Overwrite` lets a peer replace earlier files | n/a |

**Topics** (`IpcTopicOptions`): publishing is `HostOnly` and subscribing `AnyPeer` by default, so every admitted client can read every event. Use `Permission` for private topics, don't make a topic with secrets `Sticky` unless only trusted peers can subscribe, and keep a publish rate limit for client-published topics.

**Presets** (`IpcSecurityPreset`): starting points that set pipe access, peer rules and handshake together. They don't add per-action permissions.

| Preset | Pipe access | Peer rules | Handshake | Still add |
|---|---|---|---|---|
| `Default` | `NamedPipeDefault` | none | `OsIdentity` | everything, for production |
| `SameUserSession()` | `CurrentSession` | any process in the same sign-in | `OsIdentity` | `AllowApps` with your signer |
| `ServiceHost(sids)` | `Users(sids)` | none | `OsIdentity` | `AllowApps`, `RequirePermission` |
| `PackagedApps(pfns)` | `CurrentUser` + packages | the listed packages | `OsIdentity` | `RequirePermission` |
| `ParentChild()` | `CurrentUser` | none (the secret decides) | `ParentChild` | `RequirePermission` if children differ |

**Handle passing** (`IpcSecurityOptions.AcceptedHandles`, `HandlePermission`, `IpcOptions.MaxPendingHandles`, `PendingHandleTimeout`; DESIGN.md §9.8, PROTOCOL.md §11):

| Option | Behaviour | Risks | Use when |
|---|---|---|---|
| `AcceptedHandles = None` (default) | Every offer is refused with `Denied` | none | You don't pass handles |
| `AcceptedHandles = File`, `SharedMemory`, … | Offers of these kinds are taken into a per-session table; the app takes them by token | The peer picks the object: a huge or changing file, memory it keeps writing, an event or mutex it can use to stall your code | Only the kinds you use |
| `HandlePermission = "…"` | Only peers granted that permission may send handles | Peers admitted without rules, or by rules without `Grant`, hold every permission | **Recommended** with allowed-app rules |
| `MaxPendingHandles` / `PendingHandleTimeout` | 16 / 30 s; untaken handles are closed | Higher values let a peer hold more kernel objects open in your process | Lower them for hosts with many clients |
| Sharing (`Share…Async`) | The peer gets a copy with only the access you choose; read-only by default | A writable share lets the peer change the file or memory; a signal right lets it set your event | Share the least access; prefer read-only |

Handle passing doesn't widen what Windows allows: the receiver pulls only from a sender it can already open with `PROCESS_DUP_HANDLE`, and a push is accepted only from a sender that proves it can reach into the receiver, a right that already lets it do far more (limit 1). A forged push naming one of the receiver's own handles is refused without the value being used. A process that denies `PROCESS_DUP_HANDLE` to others (a hardened or protected process) can't be pulled from or pushed into; between two such processes sharing fails with `HandleTransferFailed`. Treat data read through a received handle as untrusted: copy shared memory out before validating it, because a writable peer can change it between your check and your use.

**Security audit sink** (`IpcOptions.AuditSink`, `IpcActionRouterOptions.AuditSink`; DESIGN.md §9.11):

| Option | Behaviour | Risks | Use when |
|---|---|---|---|
| No sink (default) | Security events go only to the logger, at their usual levels | Refusals logged at debug level (peer identity, received handles) are lost unless the logger records debug | Development, or a logger you already alert on |
| `AuditSink = sink` | Every security event also reaches the sink, whatever the logger's level; the logger is unchanged | Events identify processes and users, so protect the store. A slow sink slows the thread that decided, sometimes the handshake. Debug text is built | **Recommended** for services and hosts that admit more than one app |

**Process hardening** (`IpcProcessHardening.Apply(IpcHardeningOptions)`, WinIPC.Windows; DESIGN.md §9.10). Every step is independent and reported; none can be undone.

| Option | Default | Behaviour | Risks | Use when |
|---|---|---|---|---|
| Not calling `Apply` (default) | – | The process keeps Windows' default DACL and DLL search order | Any process of the user can duplicate its handles, write its memory and start threads in it | Low-value processes |
| `RestrictProcessAccess` | on | Others of the same user may only query, wait on and end the process | Breaks injecting tools and outside memory readers; WinIPC peers push handles instead of pulling | **Recommended** for clients holding keys, tokens or user data |
| `SafeDllSearchOrder` | on | No DLL loading from the current directory or `PATH` | Code loading DLLs by name from elsewhere must use full paths | **Recommended** |
| `BlockRemoteAndLowLabelImages`, `PreferSystem32Images` | on | Refuse network-share and low-label images; System32 first | An app shipping a private copy of a system DLL | **Recommended** |
| `DisableExtensionPoints` | off | No AppInit DLLs, legacy hooks, LSPs or legacy IMEs | Breaks legacy input methods and some accessibility tools | Services and non-UI processes |
| `StrictHandleChecks` | off | Invalid handle use crashes the process | Any handle bug ends the process | After testing |
| `MicrosoftSignedImagesOnly` | off | Only Microsoft-signed images load | Your own native DLLs fail | Rarely; test first |

Hardening protects against processes of the same user. It doesn't stop SYSTEM or an elevated administrator whose token has `SeDebugPrivilege` enabled, because that privilege bypasses every process DACL. Elevated CI runners and some admin tools run this way.

**Broker mode** (`IpcBus`, `WindowsBusElection`; DESIGN.md §9.9):

| Option | Behaviour | Risks | Use when |
|---|---|---|---|
| No `TrustHosts` on the bus client (default) | Members trust whichever process hosts the bus endpoint | A process that wins the election, or squats on the pipe name, reads every event and can inject events | Never for events that matter |
| `ConfigureClient += c => c.TrustHosts(...)` | Members connect only to a broker that passes the rules | A rule that is too broad (any process of the user) admits any app of that user as broker | **Recommended**: pin your apps by signer or package |
| `ConfigureHost += h => h.AllowApps(...)` | The broker admits only member apps | Without it, any process that can open the pipe can subscribe and publish | **Recommended** together with `TrustHosts` |
| `WindowsBusElection` default descriptor | The mutex grants only the current user; a mutex owned by another account is refused | Any process of the same user can hold the mutex and stop the bus (no broker) | Same-user apps |
| `IpcBusScope.Machine` with `mutexSddl` | Members in every session, such as a service and users' apps | Every account the descriptor grants can stop the bus | A machine-wide bus; grant only the accounts that take part |

The election decides only who hosts; it carries no trust. A member that can't reach a trusted broker keeps retrying and logs `BusBrokerUnavailable` (12002).

## 5. Security review, Phase 7

The review covered the protocol layer, handshake and key schedule, session state machine, stream protocol and file handling, the named-pipe transport, resource limits, and logging. Every fix has a regression test that fails without it.

### Findings fixed

| # | Finding | Severity | Fix |
|---|---|---|---|
| 1 | **Unbounded buffered bytes per session.** Count limits alone let one peer make a session hold 1024 queued 4 MB commands (4 GB) plus 64 running 4 MB requests | High (memory exhaustion by an allowed peer) | `MaxBufferedInboundBytes`, default 64 MB per session; over budget → `Busy`. `BufferBudgetTests` |
| 2 | **A pipe flush after every frame.** `PipeStream.Flush` calls `FlushFileBuffers`, which blocks until the reader drains the pipe. `Stream.FlushAsync` ran it on a thread-pool thread, so each frame cost a round trip and a blocked pool thread. A peer that reads slowly could hold host threads, and throughput was capped at about 16k frames/s per session | Medium (availability) | The pipe connection's stream no longer flushes (a `PipeStream` has no buffer to flush). Reads use a 64 KB read-ahead buffer, and queued frames are written together. Real-pipe tests check that refusals and Goodbye still arrive before a close. Throughput over pipes rose about 10–20×; see BENCHMARKS.md |
| 3 | **Incomplete reserved device names.** `CONIN$`, `CONOUT$`, `COM0`, `LPT0` and the superscript `COM¹²³`/`LPT¹²³` passed the sanitizer | Low (a file name that opens a device or fails) | Added to the list. `StreamTests.File_names_are_sanitized` |
| 4 | **Truncating long file names could split a surrogate pair** | Low (unpaired surrogate in a file name) | Truncation keeps whole characters. `StreamTests.Truncation_never_splits_a_character` |
| 5 | **`IpcMicrosoftLogger.IsEnabled` passed provider exceptions into library code** (Phase 6 review) | Low | Guarded like `Log`. `AdapterTests` |

### Checked, no change needed

- **Frame parsing.** Magic, version, kind, flags, action length, payload length and sequence are checked before any allocation larger than the header. The frame tag is checked before the frame is interpreted. Tags and proofs are compared in constant time.
- **Handshake.** Fixed message order; size-limited payloads with no trailing bytes; nonces from `RandomNumberGenerator`; the host proves the key before the client does; proofs are bound to both nonces and the transcript; the session key mixes the mode secret, so recorded handshake bytes don't reveal it. Pending handshakes are capped (`MaxPendingHandshakes`) and time out.
- **Rejection messages** say *that* a client was refused, not which rule it failed (no probing of the allowlist). Unknown and forbidden topics and actions get the same answer.
- **Stream tickets.** Single-use, 32 random bytes, expire after twice the handshake timeout, at most one per session. A join needs the session key, the same PID and the same start time.
- **Stream data.** Strict chunk order, window enforcement, size limits against both the announced total and `MaxFileSize`, SHA-256 over the stored bytes, partial files removed or kept only for the same sender app, expired partials purged.
- **Logging and auditing.** Payload contents are never logged or audited. Exception details are sent to peers only when `IncludeExceptionDetails` is on.
- **AES-GCM frame tags (1.0.0-rc.2).** GCM is only safe if a nonce is never reused under a key. The nonce is the sender's sequence number, which starts at 1 and only grows, under keys that are new for every session and every stream connection (each derived through HMAC from the session key with its own label), so it can't repeat. A replayed frame carries a valid tag for its old sequence number and is rejected by the sequence check. Changing the integrity offer or answer in the handshake changes the transcript and therefore the session key, so the session fails rather than weakens, and `None` is only chosen when both sides set it. `LargePayloadTests` flips bytes across every part of a frame and checks that each change is caught; the live fuzz test runs AES-GCM sessions.
- **Pooled receive buffers (1.0.0-rc.2).** Request, response and command payloads of 16 KB or more are rented from `ArrayPool<byte>.Shared`. Each frame has one owner that gives the buffer back once, after the handler or the waiting caller has deserialized it; giving it back twice is impossible (`Frame.Release` is idempotent), and a frame that is dropped without release is simply collected. Serializers only see a span of exactly the payload length, so bytes left in a reused buffer are never exposed. `LargePayloadTests` runs 48 concurrent mixed-size requests and checks every echo byte for byte.
- **Pooled send buffers and `IpcPayload` (1.0.0-rc.3).**
  - A body serialized by an `IIpcBufferSerializer<T>`, or taken from an `IpcPayload`, belongs to exactly one outgoing frame. The write loop returns it to the pool only after every write of its batch has finished or failed, or when it drops the frame at close. A body that never reaches the queue is returned by the code that serialized it.
  - Only the body's own range is written, so whatever else sits in a rented buffer never goes on the wire.
  - A received `IpcPayload` takes the frame's buffer: the frame's own release then does nothing, so the buffer has one owner.
  - Pooled buffers aren't cleared when they go back to `ArrayPool<byte>.Shared`, so other code in the same process that rents from that pool can see old message bytes. That's the same trust boundary as the process's memory.
  - `PooledPayloadTests` runs 48 concurrent echoes of mixed sizes through this path, with every integrity mode, and checks every byte.
- **Reflection and AOT.** No reflection anywhere; every project is AOT- and trim-analyzed with warnings as errors, and the samples are published with Native AOT in CI.

## 5a. Release-candidate review (1.0.0-rc.3)

A review across everything added after rc.2: the pooled payload path, AES-GCM through CNG, payload encryption, `PinnedHostKey`, the action registry and activation, handle passing, broker mode and process hardening. It concentrated on how the features interact and on mixed-version peers.

| # | Finding | Severity | Fix |
|---|---|---|---|
| 6 | **Handle-passing frames sent to an older peer closed the session.** A peer from before handle passing treats frame kinds 64–67 as a protocol violation. A `Share…Async` call toward it ended the whole session, with every request in flight | Medium (availability; no data exposed) | New handshake feature bit 3 (PROTOCOL.md §4). A peer without it gets `Denied`/`HandleNotAccepted` locally, and nothing is sent. `SessionTests.Handle_frames_go_only_to_peers_that_announce_them` |
| 7 | **The process-hardening DACL check was wrong on elevated machines** (found by CI) | Low (test and sample only) | An administrator token with `SeDebugPrivilege` enabled bypasses every process DACL. The test and sample now check with it disabled, and §4.2 states the limit |

Checked, no change needed:
- **Interactions.** Handle frames, bus traffic and routed calls use the session's normal frame path, so they carry the same tags, sequence numbers and encryption as requests. Handle values never travel in user messages, only opaque tokens.
- **Downgrades.** Encryption, `PinnedHostKey` and handle frames are announced in Hello and HelloAck, which both sides hash into the session key when integrity is on. A changed feature bit then makes the session fail instead of weakening it.
- **Defaults.** Every new option keeps the earlier behaviour until the caller turns it on: encryption `Off`, no accepted handle kinds, no activator, no bus trust rules (documented as "never for events that matter"), and hardening only when `Apply` is called.
- **Elevation.** `WindowsActivator` refuses per-user registry entries in elevated processes and services. The bus mutex refuses one created by another account. Pushing a handle into a peer needs a right that already allows far more (limit 1).

## 6. Fuzzing

`tests/WinIPC.Tests/FuzzTests.cs` runs with every CI build:

- **Decoders.** Each decoder gets 20,000 inputs, a mix of random bytes and mutations of valid encodings (bit flips, interesting values, extreme length fields, truncation, insertion). The decoders are: frames with and without HMAC, pooled frames, all four handshake messages, results, event senders, and all six stream payloads. The only exceptions allowed are the protocol's own. A round-trip property test checks that valid encodings decode back to the same values.
- **Live sessions.** Requests, commands, events and file transfers run through a transport that corrupts bytes in either direction, with no integrity, HMAC and AES-GCM. Every error the host and client report must be an expected type. All three hosts must keep serving clean clients afterwards.

Seeds are fixed, so a failure reproduces. `WINIPC_FUZZ_ITERATIONS` and `WINIPC_FUZZ_SESSIONS` scale a run. The review ran 20,000 inputs per decoder and 400 corrupted sessions with no findings. A coverage-guided fuzzer (SharpFuzz with libFuzzer or AFL) can reuse the same targets; that is left for later.

## 7. Reporting a vulnerability

Please report security problems privately through GitHub's "Report a vulnerability" (Security tab of the repository) rather than in a public issue.
