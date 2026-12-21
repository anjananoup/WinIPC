# Improvement plan

The work queue after 1.0.0-rc.2. A scheduled task checks this file every 5 hours (from 22:50 Bangladesh time) and continues with the first task that isn't done.

**Workflow for every task:** a branch `step/<task>` → make the change with tests and docs → open a PR → review it (a self-review comment that lists weak points) → fix them → wait for CI → merge → tick the box here, with the PR number, in the same PR or a follow-up commit → next task.

**Status values:** `[ ]` pending, `[~]` in progress (branch named), `[x]` done (PR linked), `[?]` blocked on a decision (the question is written under the task, and the owner is asked).

**Standing decisions (from the owner):**
- The default pipe access stays the Windows default. Every security option documents, in its API docs and in docs/SECURITY.md, what it does, the risks of each choice, and a recommendation. The library offers flexible options and doesn't force them.
- Scope: v1 improvements, then all of the v2 roadmap (DESIGN.md).
- NuGet publishing is done later by the owner, from a separate account. Don't publish.
- When a task needs a decision that the owner hasn't made, mark it `[?]`, write the question with a recommendation under it, and move on to the next task.

## v1 improvements

1. [x] **Security options guide.** (#15) For every security setting (pipe access, peer validation and app rules, trusted hosts, handshake modes, message integrity, permissions, baseline protections, limits, presets): XML docs with behaviour, risks and recommendation; a "Choosing security settings" section in docs/SECURITY.md with a table of each option, its risks and when to use it.
2. [x] **Verifiable builds.** (#16) Build provenance attestations for the packages in CI (`actions/attest-build-provenance`), confirm Source Link and deterministic builds in the packed DLLs, and document how to verify a package (`gh attestation verify`) and how to sign commits.
3. [x] **Client event byte budget.** (#17) Bound received-but-unhandled events on the client by bytes as well as count (SECURITY.md known limit 7).
4. [x] **Pooled serializer API.** (#18) `IIpcBufferSerializer<T>` (serialize into an `IBufferWriter<byte>`) and a pooled byte lease (`IpcPayload`), opt-in, so large messages skip the last two copies. Adapters for System.Text.Json and Protobuf.
5. [x] **Faster event fan-out.** (#19: 12.7k events/s to 100 subscribers in CI) Reach at least 10k events/s to 100 subscribers on 4 cores (DESIGN.md Phase 4 target). Profile first; the candidates are encoding the event once and tagging per session, and cheaper per-subscriber writes.
6. [x] **AES-GCM on .NET Framework.** (#20) In WinIPC.Windows, an AES-GCM frame tag through CNG (`BCryptEncrypt`) for the netstandard2.0 build, so `Auto` picks AES-GCM there too.
7. [x] **Benchmark the remaining libraries.** (#21; UiPath.Ipc isn't on nuget.org, so it stays unbenchmarked) Add UiPath.Ipc, MessagePipe.Interprocess and TinyIpc (broadcast) to the comparison harness, and update COMPARISON.md.

## v2 roadmap (DESIGN.md)

8. [x] **Source generator for typed handlers and clients.** An interface in, a typed client proxy and a handler registration out; AOT-safe, no reflection. (#22: new package WinIPC.Generators, `[IpcContract]`, used by the Native AOT sample.)
9. [x] **Payload encryption.** (#23) An integrity mode that also encrypts payloads with AES-GCM (net8.0 and the CNG path), negotiated like `Auto`.
10. [x] **`PinnedHostKey` handshake.** (#24) The client pins the host's public key; the host proves possession in the handshake.
11. [x] **Action registry and implicit routing.** (#25) Resolve an action to a host without the caller naming the endpoint.
12. [x] **Activation.** (#26) Start the target when it isn't running (URI scheme, registered executable, or a custom `IActivator`).
13. [x] **Secure handle passing.** (#27) Send a Windows handle (file, section, event) to the peer by duplicating it into the peer's process, with permission checks.
14. [x] **Broker mode.** (#28) Broadcast between apps without a dedicated host process.
15. [x] **Client process hardening helper.** (#29) Opt-in mitigations for client processes (DLL search order, process mitigation policies).

## Wrap-up

16. [x] **Release candidate.** (#30) Update DESIGN.md (status table), COMPARISON.md, BENCHMARKS.md, CHANGELOG.md and the version; a final review across all changes.

## Follow-ups

17. [x] **Security audit sink.** (#31) The v1 item from DESIGN.md §9 that was missing: `IIpcSecurityAuditSink` via `IpcOptions.AuditSink` and `IpcActionRouterOptions.AuditSink`, plus fixes to DESIGN §10–11.
