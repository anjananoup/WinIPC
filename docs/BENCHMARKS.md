# WinIPC benchmarks

Measured with `benchmarks/WinIPC.Benchmarks`, a dependency-free console app that also runs as a Native AOT binary:

```
dotnet run -c Release --project benchmarks/WinIPC.Benchmarks -- all              # in-memory transport
dotnet run -c Release --project benchmarks/WinIPC.Benchmarks -- all --pipes      # named pipes (Windows)
dotnet run -c Release --project benchmarks/WinIPC.Benchmarks -- transfer --size 10GB --chunk 2MB
```

Options: `latency`, `throughput`, `events`, `transfer`, `crypto` or `all`. Integrity: `Auto` by default, as in the library (AES-GCM where both sides support it); `--hmac` forces HMAC-SHA256, `--gcm` forces AES-GCM, `--no-hmac` turns it off. `crypto` measures one frame tag per algorithm and size.

Host and client run in one process. Every number includes the full stack: framing, frame tags, sequence checks, dispatch and serialization of byte arrays. **Treat the numbers as indicative.** They come from shared 4-CPU machines whose speed varies a lot from run to run (the raw-pipe reference below ranged from 0.6 to 1.7 ms per 1 MB echo); compare numbers from the same run only. CI runs the named-pipe benchmark on every Windows build, and its log has the latest figures.

## Named pipes on Windows (1.0.0-rc.3)

`all --pipes --size 1GB` in CI on the release-candidate build (GitHub Actions `windows-latest`, 4 CPUs, .NET 8, default `Auto` integrity, so AES-GCM tags). One run; the sections below explain where each gain came from.

| Benchmark | Default (AES-GCM tags) | HMAC-SHA256 | Encrypted (AES-GCM) | `IpcPayload` (pooled, no copies) |
|---|---|---|---|---|
| Request latency 16 B, p50 / p99 | 50 µs / 112 µs | 48 µs / 106 µs | 51 µs / 114 µs | 53 µs / 130 µs |
| Request latency 1 KB, p50 | 49 µs | 41 µs | 40 µs | 41 µs |
| Request latency 64 KB, p50 | 225 µs | 302 µs | 212 µs | 221 µs |
| Request latency 1 MB, p50 / allocated per request | 1.37 ms / 2.07 MB | 2.08 ms / 2.08 MB | 1.44 ms / 2.09 MB | 1.21 ms / 24 KB |
| Requests, 64 in flight (256 B) | 284,800/s | | | |
| Commands without ack, 256 in flight | 616,600/s | | | |
| Events to 1 / 10 / 100 subscribers | 529,400 / 125,400 / 13,200 events/s | | | |
| Deliveries to 100 subscribers | 1.32 M/s | | | |
| File transfer, 1 GB, 2 MB chunks, SHA-256 verified | 614 MB/s, peak working set 130 MB | | | |

The Phase 4 target, 10k events/s to 100 subscribers on 4 cores, is met (13.2k). On the .NET Framework build, `Auto` also picks AES-GCM, through CNG.

## Named pipes on Windows (1.0.0-rc.2)

GitHub Actions `windows-latest`, 4 CPUs, Windows 10.0.26100, .NET 8. Both columns come from the same CI run.

| Benchmark | Default (AES-GCM tags) | HMAC-SHA256 |
|---|---|---|
| Request latency, 16 B, p50 / p99 | 28 / 58 µs | 25 / 46 µs |
| Request latency, 1 KB, p50 / p99 | 28 / 52 µs | 30 / 54 µs |
| Request latency, 64 KB, p50 | 151 µs | 228 µs |
| Request latency, 1 MB, p50 | 1.08 ms | 1.76 ms |
| Requests, 8 / 64 in flight | 137,500 / 399,400 per s | |
| Commands without ack, 256 in flight | 719,700/s | |
| Commands without ack, one awaited at a time | 74,000/s (13.5 µs each) | |
| Events to 1 / 10 / 100 subscribers | 635,000 / 135,600 / 8,500 per s (up to 1.36 M deliveries/s) | |
| File transfer, 1 GB, 2 MB chunks | 538 MB/s, SHA-256 verified | |

**Cost of one frame tag** on the same machine (`crypto` mode):

| Frame | HMAC-SHA256 | AES-GCM |
|---|---|---|
| 64 B | 0.16 µs | 0.17 µs |
| 4 KB | 1.99 µs (2.1 GB/s) | 0.56 µs (7.3 GB/s) |
| 1 MB | 480 µs (2.2 GB/s) | 105 µs (10 GB/s) |

With four threads tagging at once (separate keys), the per-frame costs stay about the same for both algorithms.

**AES-GCM on .NET Framework (1.0.0-rc.3).** The netstandard2.0 build tags frames with AES-GCM through Windows CNG. The `crypto` mode measures it on Windows through the library's own frame MACs. CI run of the change (`windows-latest`):

| Frame | HMAC-SHA256 | AES-GCM (.NET 8) | AES-GCM (CNG, the .NET Framework path) |
|---|---|---|---|
| 64 B | 0.23 µs | 0.30 µs | 0.50 µs |
| 4 KB | 2.83 µs (1.4 GB/s) | 0.89 µs (4.6 GB/s) | 1.00 µs (4.1 GB/s) |
| 1 MB | 671 µs (1.6 GB/s) | 150 µs (7.0 GB/s) | 151 µs (7.0 GB/s) |

From a few KB up, CNG is as fast as .NET 8's AES-GCM, about 4.4 times HMAC. On tiny frames its per-call cost adds about a quarter of a microsecond, which a round trip of 25 µs or more doesn't notice. The HMAC column is .NET 8's; .NET Framework's HMAC is no faster.

**What changed in rc.2.** A 1 MB echo used to allocate seven 1 MB arrays, hash 4 MB with HMAC and copy the payload several times. Now:

- Large frames are written straight from the payload. Small frames are coalesced into one pooled buffer, and a success response no longer copies its body to add the status byte.
- Payloads of 16 KB or more are received into pooled buffers. Only the two arrays that the byte serializer hands to user code are allocated.
- AES-GCM tags (`IpcMessageIntegrity.Auto`, the new default) cost about a fifth of HMAC on large frames. With HMAC, the tag is computed slice by slice while the frame is still being written and read.

In the comparison harness, measured against a raw `NamedPipeStream` echo in the same run, a 1 MB request took 3.5–4× the raw pipe's time in rc.1. In rc.2 it takes about 2.1× with the default AES-GCM tags, about 3× with HMAC, and about 1.25× with integrity off.

## Payload encryption (1.0.0-rc.3)

`Security.Encryption` encrypts each frame's action and payload with AES-256-GCM. CI run of the change (`windows-latest`, 4 CPUs, .NET 8, named pipes, default `Auto` integrity), with and without `--encrypt`:

| | Tagged (AES-GCM) | Encrypted |
|---|---|---|
| 16 B request, p50 | 28.0 µs | 26.0 µs |
| 64 KB request, p50 | 159.3 µs | 147.3 µs |
| 1 MB request, p50 | 1089.9 µs | 1064.5 µs |
| 256 B requests, 64 in flight | 399,771 req/s | 300,092 req/s |
| Commands, 256 in flight | 963,413 msg/s | 881,128 msg/s |
| 1 GB file transfer | 731 MB/s | 746 MB/s |

Per frame through the library (`crypto` mode):

| Frame | AES-GCM tag (.NET 8) | AES-GCM tag (CNG) | Encrypted (.NET 8) | Encrypted (CNG) |
|---|---|---|---|---|
| 64 B | 0.18 µs | 0.18 µs | 0.15 µs | 0.15 µs |
| 4 KB | 0.60 µs | 0.60 µs | 0.50 µs | 0.50 µs |
| 64 KB | 7.16 µs | 7.02 µs | 5.84 µs | 5.43 µs |
| 1 MB | 111.24 µs | 109.19 µs | 84.74 µs | 85.45 µs |

Encrypting costs no more than the tag alone: GCM hashes the same bytes either way, and AES-CTR runs alongside GHASH on AES-NI CPUs. Latency and file transfer don't change beyond run-to-run noise. Throughput with many small requests in flight drops by up to a quarter in this run; part of that is noise between runs on shared CI machines. Encrypted large frames are copied once more on send, which shows up as a little more CPU, not as latency.

## Pooled messages with `IpcPayload` (1.0.0-rc.3)

`latency --pipes` and `latency --pipes --payload` in one CI run (GitHub Actions `windows-latest`, default AES-GCM tags). This runner was slower than the one in the table above, so compare the two columns with each other, not with that table.

| Echo | `byte[]` (`IpcSerializers.Bytes`) | `IpcPayload` (`IpcSerializers.Payload`) |
|---|---|---|
| 1 KB, p50 / allocated per request | 64 µs / 9.7 KB | 64 µs / 7.9 KB |
| 64 KB, p50 / allocated per request | 284 µs / 135 KB | 244 µs / 7.7 KB |
| 1 MB, p50 / p99 | 2.84 / 4.46 ms | 2.26 / 2.63 ms |
| 1 MB, allocated per request | 2,083 KB | 40 KB |

With byte arrays, each 1 MB echo allocates two 1 MB arrays, one per side, for the serializer to hand to user code. Those land on the large object heap and cause gen2 collections. With `IpcPayload`:
- the request is written from the caller's buffer;
- the host receives it in the pooled buffer it was read into and returns that same buffer as the response;
- the client gets the response in another pooled buffer.

On a local Unix-socket transport, the same change took a 1 MB echo from about 2 ms to 1.35 ms and an 8 MB echo from 21 ms to 11–12 ms. Serializers that implement `IIpcBufferSerializer<T>`, such as the JSON and Protobuf adapters, skip the send-side array in the same way. The in-memory transport copies every write, so it doesn't show the difference.

## Event fan-out and the buffered reader (1.0.0-rc.3)

`all --pipes` in CI (GitHub Actions `windows-latest`, 4 CPUs, default AES-GCM tags): the last run on main before the change, and the run of the change's pull request. The runners differ, so treat the request rows as a sanity check rather than a gain. The event rows moved far more than runners vary.

| Benchmark | Before | After (DESIGN.md §9.4) |
|---|---|---|
| Events to 1 subscriber | 257,000/s | 528,000/s |
| Events to 10 subscribers | 76,900/s (769k deliveries/s) | 134,600/s (1.35 M deliveries/s) |
| Events to 100 subscribers | 5,700/s (571k deliveries/s) | 12,700/s (1.27 M deliveries/s) |
| Request latency, 16 B, p50 / allocated per request | 93 µs / 5.8 KB | 50 µs / 4.7 KB |
| Requests, 64 in flight | 181,500/s | 273,800/s |
| Commands without ack, 256 in flight | 380,600/s | 597,100/s |

On one 4-core Linux VM over Unix domain sockets, with both builds measured back to back, 100-subscriber fan-out went from 2,500–3,100 to 4,000–6,400 events/s. What each delivery allocates fell from about 1,560 to 450 bytes.

## Named pipes on Windows (1.0.0-rc.1, before the large-message work)

Same runner type, HMAC on. "Before" is the same benchmark before the Phase 7 pipe fixes (no flush per frame, read-ahead buffer, write coalescing; see SECURITY.md finding 2).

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

Linux VM, 4 CPUs, .NET 8 Native AOT build, HMAC on (measured with rc.1).

| Benchmark | Result |
|---|---|
| Request latency, 16 B / 1 KB, p50 | 16–22 µs / 32–35 µs |
| Requests, 64 in flight | about 140,000/s |
| Commands without ack, 256 in flight | about 310,000/s |
| Events to 100 subscribers, HMAC on / off | about 5,000/s (0.5 M deliveries/s) / 9,200/s (0.9 M deliveries/s) |
| File transfer, 10 GB, 2 MB chunks | 347 MB/s, SHA-256 verified, working set flat at about 70 MB |
| File transfer, 2 GB, 4 MB / 64 KB chunks | 343 / 308 MB/s |

## What the numbers mean for your design

- **Requests of a few MB are fine; use streams for bulk data.** A 1 MB request takes about 1–2 ms on these machines. A stream adds flow control, resume and an end-to-end SHA-256, runs at 400–550 MB/s, and never holds a whole file in memory.
- **Keep several sends in flight for throughput.** A send completes once its frame is written, so a loop that awaits one send at a time gets about 50–75k/s on .NET 8 (slower on .NET Framework, whose pipe async I/O costs more). Starting several sends and awaiting them together lets the session write them in one go.
- **Fan-out costs one frame tag per subscriber,** because each session has its own key. With 100 subscribers, expect about 10–13k events/s on 4 cores (1–1.3 M deliveries/s) over named pipes. Raise `IpcTopicOptions.MaxQueuedEvents` for bursty topics.
- **Keep `MessageIntegrity` on `Auto`.** It picks AES-GCM where both sides can use it (on .NET Framework through Windows CNG) and HMAC otherwise, and costs almost nothing on small messages either way.
- **Turning on `Security.Encryption` costs little** on top of AES-GCM tags: latency and file transfer are unchanged, and pipelined small requests may lose some throughput.
- **Chunk size barely matters above 64 KB.** 2 MB, the default, keeps the frame count and working set low.
