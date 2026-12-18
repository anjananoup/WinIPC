# Changelog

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
