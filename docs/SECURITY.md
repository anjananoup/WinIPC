# WinIPC security: threat model and review

This document says what WinIPC protects against and what it doesn't. It also records the Phase 7 security review, with what it found and fixed. For the mechanisms themselves, see DESIGN.md §4–5. For the bytes on the wire, see PROTOCOL.md.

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
| **Pipe-name squatter** | Creates the pipe before the real host | `FILE_FLAG_FIRST_PIPE_INSTANCE` (the host fails to start rather than share the name). The client checks the server's process identity (`TrustHosts`) before it sends anything. The host proves the key first in key-based modes |
| **PID reuse / process clone** | The peer exits and another process gets its PID | The peer's process handle is held for the session, so the PID can't be reused while the session lives. The process start time is compared with the connection time. Stream connections must come from the same PID and start time. A process that has exited is detected (`CheckPeerLiveness`) |
| **Connection-handle theft** | A process duplicates the pipe handle of an authenticated peer | Per-frame tags (AES-GCM or HMAC-SHA256) with per-direction keys and sequence numbers. A thief without the session key can't produce valid frames. Frames arriving after the peer process exited are refused |
| **Malicious authenticated peer** | An allowed app that is compromised | Per-action permissions; size limits; a byte budget (`MaxBufferedInboundBytes`); count limits on requests, commands, streams, subscriptions and handshakes; publish rate limits; slow-consumer policies; strict parsing; sanitized file names. A peer can only waste its own session |
| **Malformed input** | Fuzzers, bugs, version skew | The header is checked before allocation; decoders accept only exact payloads; any violation closes the session. Fuzzed in CI (§5) |

## 3. Known limits (by design)

1. **Same-user, same-integrity code** can inject into either process and read the session key from memory. Use a service host, an elevated host, or AppContainer/MSIX clients for hard isolation (DESIGN.md §5.5).
2. **In OS-identity mode (the default), the session key's secret travels in clear** in HelloDone. Only the two pipe endpoints can read the pipe, so this is fine against everyone in §2 except a process that already holds a duplicate of the connection handle before the handshake finishes, and that is same-user code with handle-duplication rights (limit 1). Use `PreSharedKey` or `ParentChild` when the key must not be derivable from pipe bytes.
3. **No encryption.** Frames are authenticated, not encrypted. A local pipe is readable only by its endpoints and processes that can duplicate their handles. Don't use WinIPC across machines (`AllowRemoteClients`) for confidential data. The default AES-GCM mode uses GCM only for the tag; payload encryption is on the v2 roadmap.
4. **The default pipe DACL (`NamedPipeDefault`)** gives Everyone read access. That can't be used to send frames, but it is broader than needed. Prefer `CurrentUser()` or a preset.
5. **Event payloads and metadata are visible to every subscriber the topic allows.** Topics have their own access rules (`IpcTopicAccess`); a sensitive topic should use `Permission`.
6. **File transfers trust the receiving app's decision.** A path the app chooses (`offer.Accept(path)`) is used as given. Only the sender's suggested name is sanitized.
7. **Client-side buffering of received events** is bounded by count (`MaxQueuedReceivedEvents`) and the host's per-topic size, not by a byte budget. The host is authenticated by the client's `TrustHosts` checks.

## 4. Security review, Phase 7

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
- **Logging.** Payload contents are never logged. Exception details are sent to peers only when `IncludeExceptionDetails` is on.
- **AES-GCM frame tags (1.0.0-rc.2).** GCM is only safe if a nonce is never reused under a key. The nonce is the sender's sequence number, which starts at 1 and only grows, under keys that are new for every session and every stream connection (each derived through HMAC from the session key with its own label), so it can't repeat. A replayed frame carries a valid tag for its old sequence number and is rejected by the sequence check. Changing the integrity offer or answer in the handshake changes the transcript and therefore the session key, so the session fails rather than weakens, and `None` is only chosen when both sides set it. `LargePayloadTests` flips bytes across every part of a frame and checks that each change is caught; the live fuzz test runs AES-GCM sessions.
- **Pooled receive buffers (1.0.0-rc.2).** Request, response and command payloads of 16 KB or more are rented from `ArrayPool<byte>.Shared`. Each frame has one owner that gives the buffer back once, after the handler or the waiting caller has deserialized it; giving it back twice is impossible (`Frame.Release` is idempotent), and a frame that is dropped without release is simply collected. Serializers only see a span of exactly the payload length, so bytes left in a reused buffer are never exposed. `LargePayloadTests` runs 48 concurrent mixed-size requests and checks every echo byte for byte.
- **Reflection and AOT.** No reflection anywhere; every project is AOT- and trim-analyzed with warnings as errors, and the samples are published with Native AOT in CI.

## 5. Fuzzing

`tests/WinIPC.Tests/FuzzTests.cs` runs with every CI build:

- **Decoders.** Each decoder gets 20,000 inputs, a mix of random bytes and mutations of valid encodings (bit flips, interesting values, extreme length fields, truncation, insertion). The decoders are: frames with and without HMAC, pooled frames, all four handshake messages, results, event senders, and all six stream payloads. The only exceptions allowed are the protocol's own. A round-trip property test checks that valid encodings decode back to the same values.
- **Live sessions.** Requests, commands, events and file transfers run through a transport that corrupts bytes in either direction, with no integrity, HMAC and AES-GCM. Every error the host and client report must be an expected type. All three hosts must keep serving clean clients afterwards.

Seeds are fixed, so a failure reproduces. `WINIPC_FUZZ_ITERATIONS` and `WINIPC_FUZZ_SESSIONS` scale a run. The review ran 20,000 inputs per decoder and 400 corrupted sessions with no findings. A coverage-guided fuzzer (SharpFuzz with libFuzzer or AFL) can reuse the same targets; that is left for later.

## 6. Reporting a vulnerability

Please report security problems privately through GitHub's "Report a vulnerability" (Security tab of the repository) rather than in a public issue.
