# WinIPC benchmarks

Measured with `benchmarks/WinIPC.Benchmarks`, a dependency-free console app that also runs as a Native AOT binary:

```
dotnet run -c Release --project benchmarks/WinIPC.Benchmarks -- all              # in-memory transport
dotnet run -c Release --project benchmarks/WinIPC.Benchmarks -- all --pipes      # named pipes (Windows)
dotnet run -c Release --project benchmarks/WinIPC.Benchmarks -- transfer --size 10GB --chunk 2MB
```

Options: `latency`, `throughput`, `events`, `transfer` or `all`; `--no-hmac` turns off per-frame integrity (on by default, as in the library).

Host and client run in one process. Every number includes the full stack: framing, HMAC, sequence checks, dispatch and serialization of byte arrays. **Treat the numbers as indicative.** They come from shared 4-CPU machines; compare runs on the same machine only. CI runs the named-pipe benchmark on every Windows build, and its log has the latest figures.

## Named pipes on Windows

GitHub Actions `windows-latest`, 4 CPUs, Windows 10.0.26100, .NET 8, HMAC on. "Before" is the same benchmark before the Phase 7 pipe fixes (no flush per frame, read-ahead buffer, write coalescing; see SECURITY.md finding 2).

| Benchmark | Before | After |
|---|---|---|
| Request latency, 16 B, p50 / p99 | 114 / 302 µs | 85 / 223 µs |
| Request latency, 1 KB, p50 / p99 | 103 / 211 µs | 51 / 110 µs |
| Request latency, 64 KB, p50 | 446 µs | 433 µs |
| Request latency, 1 MB, p50 | 4.6 ms | 4.3 ms |
| Requests, 8 in flight | 17,400/s | 64,900/s |
| Requests, 64 in flight | 17,100/s | 165,600/s |
| Commands without ack, 256 in flight | 16,000/s | 362,600/s |
| Commands without ack, one awaited at a time | n/a | 32,000/s (31 µs each) |
| Events to 1 subscriber | 16,700/s | 299,400/s |
| Events to 10 subscribers | 8,700/s (87k deliveries/s) | 78,500/s (785k deliveries/s) |
| Events to 100 subscribers | 718/s (72k deliveries/s) | 4,940/s (494k deliveries/s) |
| File transfer, 1 GB, 2 MB chunks | 327 MB/s | 372 MB/s |

## In-memory transport (the library without a kernel)

Linux VM, 4 CPUs, .NET 8 Native AOT build, HMAC on.

| Benchmark | Result |
|---|---|
| Request latency, 16 B / 1 KB, p50 | 16–22 µs / 32–35 µs |
| Requests, 64 in flight | about 140,000/s |
| Commands without ack, 256 in flight | about 310,000/s |
| Events to 100 subscribers, HMAC on / off | about 5,000/s (0.5 M deliveries/s) / 9,200/s (0.9 M deliveries/s) |
| File transfer, 10 GB, 2 MB chunks | 347 MB/s, SHA-256 verified, working set flat at about 70 MB |
| File transfer, 2 GB, 4 MB / 64 KB chunks | 343 / 308 MB/s |

## What the numbers mean for your design

- **Use streams for bulk data.** A 1 MB request takes 4–8 ms, because a round trip allocates and copies the payload several times on the large object heap. A stream reuses pooled chunk buffers and runs at about 350 MB/s, mostly limited by SHA-256 and the disk. Keep requests and commands under about 64 KB.
- **Keep several sends in flight for throughput.** A send completes once its frame is written, so a loop that awaits one send at a time gets about 30k/s on .NET 8 (slower on .NET Framework, whose pipe async I/O costs more). Starting several sends and awaiting them together lets the session write them in one go.
- **Fan-out costs one HMAC per subscriber,** because each session has its own key. With 100 subscribers, expect about 5k events/s on 4 cores (0.5 M deliveries/s). Raise `IpcTopicOptions.MaxQueuedEvents` for bursty topics.
- **Chunk size barely matters above 64 KB.** 2 MB, the default, keeps the frame count and working set low.
