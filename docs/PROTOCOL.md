# WinIPC wire protocol, version 1

This document describes the bytes WinIPC sends. You don't need it to use the library. It is for reviewers, for anyone writing a compatible peer in another language, and for keeping the protocol stable. The source of truth is `src/WinIPC.Core/Protocol`. If this document and the code disagree, that is a bug; please report it.

All integers are little-endian. Text is UTF-8. A receiver rejects invalid UTF-8 (strict decoding). "u16", "i32" and so on are unsigned or signed integers of that many bits.

## 1. Connections

A session uses one **primary connection**: a byte stream, normally a named pipe in byte mode. File transfers use a second **stream connection** to the same endpoint, opened on demand (§7). Both carry the same frame format.

A connection's lifetime:

1. The client opens the pipe. The host enforces its baseline protections (§9) and checks the peer's OS identity.
2. A four-message handshake (§4) agrees on settings, authenticates the peers as configured, and creates the session key.
3. Frames flow in both directions until one side sends `Goodbye`, sends `ProtocolError`, or closes the pipe.

## 2. Frame

```
offset size field
0      2    magic          'W' 'I' (0x57 0x49)
2      1    version        1
3      1    kind           FrameKind (§3)
4      2    flags          u16, FrameFlags
6      2    actionLength   u16, 0..256
8      8    sequence       i64
16     8    correlationId  i64
24     4    timeoutMs      u32, 0 = none
28     4    payloadLength  i32, 0..limit
32     n    action         actionLength bytes of UTF-8
32+n   m    payload        payloadLength bytes
32+n+m 16   tag            only when the session uses integrity (§5)
```

The receiver checks the header before it allocates anything and closes the connection with a protocol violation on any of the following:

- wrong magic
- version other than 1
- unknown kind
- unknown flag bits
- `actionLength` > 256
- negative `payloadLength`, or one over the limit. The limit is the negotiated maximum message size plus a small result overhead; during the handshake it is 4,448 bytes.
- invalid UTF-8 in the action
- `sequence` other than the previous one + 1

**Flags.** `AckRequired = 0x0001` asks for an acknowledgement (Command, Publish). `Final = 0x0002` is defined. `0x0004` (compression) and `0x0008` (encryption) are reserved; they count as unknown bits and are rejected today.

**Sequence.** Each direction of each connection counts from 1, without gaps, handshake frames included. An out-of-order, repeated or skipped number closes the connection. With integrity on (§5), this stops replay, reordering and deletion.

**Correlation id.** Pairs a reply with its request. The side that starts an exchange picks a positive id that is unique among its open exchanges. Replies carry the same id. Kinds that need an id reject 0 or negative values.

**Action.** The handler or topic name: 1–256 UTF-8 bytes on Request, Command, Subscribe, Unsubscribe, Publish, Event and StreamOpen. Empty on other kinds.

## 3. Frame kinds

| Value | Kind | Direction | Action | Correlation | Payload |
|---|---|---|---|---|---|
| 1 | Hello | C→H | – | 0 | §4 |
| 2 | HelloAck | H→C | – | 0 | §4 |
| 3 | Ping | both | – | 0 | empty |
| 4 | Pong | both | – | 0 | empty |
| 5 | Cancel | both | – | id of the request | empty |
| 6 | Goodbye | both | – | 0 | empty |
| 7 | ProtocolError | both | – | 0 | UTF-8 reason |
| 8 | HelloProof | C→H | – | 0 | §4 |
| 9 | HelloDone | H→C | – | 0 | §4 |
| 16 | Request | both | handler | new id | body (serializer output) |
| 17 | Response | both | – | request id | Result (§6) |
| 24 | Command | both | handler | new id | body |
| 25 | CommandAck | both | – | command id | Result |
| 32 | Subscribe | C→H | topic | new id | empty |
| 33 | SubscribeAck | H→C | – | subscribe id | Result |
| 34 | Unsubscribe | both | topic | 0 | empty. From the host it means "your subscription was revoked". |
| 35 | Publish | C→H | topic | new id | body |
| 36 | PublishAck | H→C | – | publish id | Result, only if the Publish had `AckRequired` |
| 37 | Event | H→C | topic | 0 | EventSender (§6) + body |
| 48 | StreamTicketRequest | C→H | – | new id | empty |
| 49 | StreamTicket | H→C | – | request id, or 0 when the host asks the client to connect | Result whose body is a 32-byte ticket |
| 50–59 | Stream* | stream connection | | transfer id | §7 |
| 64 | HandleOffer | both | – | new id | §11 |
| 65 | HandleOfferResult | both | – | offer id | Result (§11) |
| 66 | HandlePush | both | – | new id | §11 |
| 67 | HandlePushResult | both | – | push id | Result (§11) |

A kind that arrives in the wrong direction is a protocol violation; for example, Event on the host or Subscribe on a client.

**Requests.** `timeoutMs` is the caller's deadline. The handler side applies the smaller of that deadline and its own per-action timeout. When the deadline passes, it cancels the handler and answers `Timeout`. `Cancel` asks the handler side to stop the request. A late reply to a finished exchange is ignored.

**Commands.** Without `AckRequired`, no reply is sent. With it, `CommandAck` carries the result of queueing the command; the handler's own result isn't sent.

**Keep-alive.** Each side sends `Ping` after `KeepAliveInterval` of silence (default 10 s) and closes the session when `KeepAliveMissedLimit` intervals (default 3) pass without any frame.

## 4. Handshake

The four handshake frames use the primary connection, have no action and no tag, and are limited to 4,448 bytes of payload. Whoever receives a frame of another kind, in the wrong order, or after the handshake timeout (default 5 s), closes the connection.

```
Hello      C→H  [version:1][maxMessageSize:i32][features:i32][mode:1][integrity:1][clientNonce:32][textLen:u16][client app name]
HelloAck   H→C  [status:1][maxMessageSize:i32][features:i32][mode:1][integrity:1][hostNonce:32][authLen:u16][hostProof][textLen:u16][host app name, or reason]
HelloProof C→H  [authLen:u16][clientProof]                                  + [keyLen:u16][clientKey]  (encrypted sessions)
HelloDone  H→C  [status:1][secretLen:u16][hostSecret][textLen:u16][reason]   + [keyLen:u16][hostKey]    (accepted, encrypted sessions)
```

- `status`: 0 rejected, 1 accepted, 2 rejected because the security settings don't match. A rejected HelloAck ends the handshake, and its text is the reason.
- `maxMessageSize` is the largest payload the announcing side accepts; it must be at least 1024. A sender never sends a message larger than its peer announced, and refuses it locally instead.
- `features` is a bit set. Receivers ignore unknown bits, which are reserved for additions that don't break compatibility.
  - Bit 0 (`0x1`, AES-GCM): the sender can use AES-GCM frame tags and, in Hello, the client accepts them.
  - Bit 1 (`0x2`, encryption): in Hello, the client allows encryption (setting `Preferred` or `Required`) and can do it; it is only set together with bit 0. In HelloAck, the host chose to encrypt the session (§5.1); `integrity` is then 2.
  - Bit 2 (`0x4`, encryption required): in Hello, the client refuses a session that isn't encrypted. It lets the host answer status 2 with a reason instead of the client failing later.
  - Bit 3 (`0x8`, handle frames): the sender understands frame kinds 64–67 (§11) and answers them, even if only to refuse. Both sides always set it from 1.0.0-rc.3 on. Nothing sends those frames to a peer that didn't announce it, because older peers close the session on an unknown kind; the sender refuses locally with `Denied`/`HandleNotAccepted` instead.
- `mode` is `IpcHandshakeMode`: 1 OS identity, 2 parent-child, 3 pre-shared key, 4 custom, 5 pinned host key. It must match the host's, or the host answers status 2. Hosts that predate mode 5 answer status 2 to it.
- `integrity` is 0 none, 1 HMAC-SHA256 or 2 AES-GCM. In Hello it is what the client offers; in an accepted HelloAck it is what both sides use from now on. A client set to `Auto` offers 1 with feature bit 0. The host picks:

  | Host setting | Client offers 0 | Client offers 1 | Client offers 1 + AES-GCM bit | Client offers 2 |
  |---|---|---|---|---|
  | None | 0 | status 2 | status 2 | status 2 |
  | Hmac | status 2 | 1 | 1 | status 2 |
  | AesGcm | status 2 | status 2 | 2 | 2 |
  | Auto | status 2 | 1 | 2 if the host supports it, else 1 | 2 if the host supports it, else status 2 |

  The client checks the answer against its own setting (`Auto` accepts 1 or 2, the others only themselves) and fails with a settings mismatch otherwise. Integrity 0 is never chosen unless both sides set it. Hosts from before this table required an exact match and ignore `features`, so an `Auto` client still connects to them over HMAC.
- **Encryption.** The host encrypts when the client set bit 1, the host's setting isn't `Off`, the chosen integrity is 2, and the host can encrypt. It answers status 2 when it requires encryption and won't get it, or when the client set bit 2 and the host won't encrypt. A client that receives bit 1 without having offered it, or with an integrity other than 2, closes the connection; a client that requires encryption and doesn't receive bit 1 (for example from a host that predates encryption) fails with a settings mismatch. Only when HelloAck carries bit 1, and the mode isn't 5, do HelloProof and HelloDone carry the key fields above, so peers that predate encryption never see them. Mode 5 always agrees on a key, in its proofs, and encryption uses that.
- Text fields are at most 256 bytes, and auth blobs (including the key fields) at most 4096 bytes. A payload with trailing bytes is rejected.
- The nonces are 32 random bytes each. On acceptance, `hostSecret` is 32 random bytes.

**Proofs.** All MACs are HMAC-SHA256, written as `HMAC(key, label ‖ parts…)`. The labels are ASCII strings.

```
hostProof   = HMAC(K, "WinIPC/1 host proof"   ‖ SHA256(HelloPayload) ‖ hostNonce)
transcript  = SHA256(HelloPayload ‖ HelloAckPayload)
clientProof = HMAC(K, "WinIPC/1 client proof" ‖ transcript)
```

`K` is the pre-shared key (mode 3) or the child's one-time secret (mode 2). In mode 1 both proofs are empty. Mode 5 has proofs of its own (below). In mode 4 they are whatever the custom authenticator produces; it receives both nonces and the transcript hash so it can bind its proofs to this connection. The host proves itself first, so a client never reveals anything about the key to an impostor host. Proofs are compared in constant time.

**Session key.**

```
sessionKey   = HMAC(hostSecret, "WinIPC/1 session key" ‖ transcript ‖ modeSecret)
clientToHost = HMAC(sessionKey, "WinIPC/1 client to host")
hostToClient = HMAC(sessionKey, "WinIPC/1 host to client")
```

`modeSecret` is `K` in modes 2 and 3, the authenticator's session secret in mode 4, and empty in mode 1. Because `K` goes into the key, a party without it can't derive the session key even if it read every handshake byte. In mode 1 the key is only as secret as the pipe (see SECURITY.md §3, known limit 2), unless the session is encrypted.

**Key agreement (encrypted sessions).** `clientKey` and `hostKey` are fresh P-256 public keys, uncompressed: `04 ‖ X ‖ Y`, 65 bytes, big-endian coordinates. Each side checks that the other's key is a point on the curve (a malformed key ends the handshake) and computes `agreed = SHA256(X coordinate of the shared ECDH point, 32 bytes big-endian)`. The session key then also covers it:

```
sessionKey   = HMAC(hostSecret, "WinIPC/1 session key" ‖ transcript ‖ modeSecret ‖ agreed)
```

The host sends its key only after checking the client's. `agreed` never crosses the connection, so the session key can't be derived from the handshake bytes in any mode. A tampered key gives the two sides different session keys, and the first frame fails its tag.

**Pinned host key (mode 5).** The host holds a long-term ECDSA P-256 key; the client knows its public key, or SHA-256 of it, in advance. Both proofs carry fresh key-agreement keys, so every mode 5 session uses `agreed` as above, encrypted or not:

```
hostProof   = [alg:1 = 1][hostPublicKey:65][hostAgreementKey:65][signature:64]
signature   = ECDSA-P256-SHA256(hostPrivateKey, SHA256("WinIPC/1 pinned host key" ‖ SHA256(HelloPayload) ‖ hostNonce ‖ hostPublicKey ‖ hostAgreementKey)), r ‖ s
clientProof = clientAgreementKey (65 bytes)
modeSecret  = empty
```

The client checks, in this order, before it sends HelloProof: the proof is 195 bytes with algorithm 1; `hostPublicKey` (by its SHA-256) is pinned; it is a point on P-256; the signature verifies. Any failure ends the handshake with nothing sent about the client. The signature binds the host's agreement key to the client's Hello and nonce, so it can't be replayed to another client. The rest of HelloAck is covered by the transcript in the session key. A relay that replaces `clientAgreementKey` (which isn't signed) leaves the two sides with different session keys. Clients are admitted by OS identity, as in mode 1.

## 5. Integrity

With `integrity` 1 or 2, every frame after HelloDone carries a 16-byte tag under the sender's direction key. The receiver checks the tag, in constant time, before it interprets anything. A wrong tag closes the session.

**HMAC-SHA256 (`integrity = 1`).** The tag is HMAC-SHA256 over the frame as sent (header, action, payload), truncated to 16 bytes.

**AES-GCM (`integrity = 2`).** The tag is the 16-byte tag of AES-256-GCM, used as a MAC:

```
gcmKey     = HMAC(directionKey, "WinIPC/1 aes-gcm frame key")
nonce      = 00 00 00 00 ‖ sequence (the header's 8 bytes, little-endian)
head       = header ‖ action ‖ first payload byte (if the payload isn't empty)
rest       = the remaining payload bytes
tag        = AES-256-GCM-Encrypt(gcmKey, nonce, plaintext = head, associatedData = rest).tag
```

The ciphertext is thrown away; only the tag is sent. GCM's tag covers both the plaintext and the associated data, so it authenticates the whole frame. A sender never reuses a nonce under a key: keys are new for every session and stream connection, and the sequence number only grows. Splitting off the first payload byte lets a sender tag a payload that is a one-byte status followed by a body without copying the body.

There are separate keys per direction, so a frame can't be reflected back to its sender. The sequence number lies inside the MACed header, so frames can't be replayed, reordered or dropped. Payloads are not encrypted unless the session is (§5.1).

### 5.1 Encryption

When HelloAck carries feature bit 1, every frame after HelloDone, on the session and on its stream connections, is encrypted with AES-256-GCM instead of tagged:

```
cipherKey  = HMAC(directionKey, "WinIPC/1 aes-gcm cipher key")
nonce      = 00 00 00 00 ‖ sequence (as above)
action ‖ payload (as sent) = AES-256-GCM-Encrypt(cipherKey, nonce, plaintext = action ‖ payload, associatedData = header).ciphertext
tag        = the same operation's 16-byte tag
```

The frame keeps its layout and size: header in clear, then the ciphertext in place of the action and payload, then the tag. The header (kind, flags, sequence, correlation ID, timeout, action and payload lengths) is authenticated but readable. The receiver checks the tag and decrypts before it interprets the action or payload. The cipher key differs from the AES-GCM MAC key, and the session only uses one of them, so a nonce is never reused under a key.

## 6. Shared payloads

**Result** (Response, CommandAck, SubscribeAck, PublishAck, StreamTicket, StreamResult, StreamCancel, StreamAbort and inside StreamAccept):

```
success: [0][body…]
failure: [status:1][errorCode:i32][message UTF-8, at most 1024 characters]
```

`status` is `IpcStatus`: 0 Success, 1 Error, 2 NotFound, 3 Denied, 4 Timeout, 5 Cancelled, 6 Busy. A receiver rejects values above 6 (7, Disconnected, is local only). Error codes are listed in `IpcErrorCodes`.

**EventSender** (prefix of an Event payload, written by the host, never by the publishing client):

```
[isHost:1 (0 or 1)][sessionId:i64][processId:i32, -1 unknown][pfnLen:1][package family name][appLen:1][app name][body…]
```

The fields come from the host's OS-verified view of the publisher, so a client can't impersonate another sender.

## 7. Streams (file transfer)

**Tickets.** The client sends `StreamTicketRequest` on the primary connection and receives a 32-byte random ticket. A ticket is single-use, belongs to the session, and expires after twice the handshake timeout; each session holds at most one. When the host wants to send a file, it pushes a `StreamTicket` with correlation id 0, and the client opens the stream connection itself.

**Join.** The client opens a new pipe connection, and its first frame is `StreamJoin` (sequence 1, no tag):

```
StreamJoin   C→H  [ticket:32][proof:32][chunkSize:i32]      proof = HMAC(sessionKey, "WinIPC/1 stream join" ‖ ticket)
StreamJoined H→C  [1][chunkSize:i32][proof:32]              proof = HMAC(sessionKey, "WinIPC/1 stream joined" ‖ ticket)
                  [0][reason UTF-8]                         refused
```

The host accepts the join only when all of these hold:

- the ticket is known and unexpired (it is then consumed);
- the proof is correct;
- the connecting process has the same process ID and start time as the session's peer.

The connection then gets its own key, `streamKey = HMAC(sessionKey, "WinIPC/1 stream key" ‖ ticket)`, with direction keys derived as in §4. Its sequence numbers continue from 2. The host's chunk size is used.

**Transfer.** The frames below carry the transfer id as their correlation id. The sender is client or host, whichever sends the file.

```
StreamOpen   S→R  action = handler; [flags:1 (bit 0 = resume)][totalSize:i64, -1 unknown][nameLen:u16 ≤ 1024][file name][message…]
StreamAccept R→S  [resumeFromChunk:i64][window:i32, 1..64][Result]
StreamChunk  S→R  [chunkIndex:i64][data, ≤ chunkSize]
StreamAck    R→S  [highestChunkIndexWritten:i64]
StreamEnd    S→R  [totalBytes:i64][sha256:32]
StreamResult R→S  Result (success once the file is complete and its hash matches)
StreamCancel S→R  Result (the sender gives up)
StreamAbort  R→S  Result (the receiver gives up)
```

- **Flow control.** The sender may have at most `window` chunks unacknowledged.
- **Order.** Chunk indexes start at `resumeFromChunk` and increase by 1.
- **Chunk sizes.** A chunk holds 1 to `chunkSize` bytes of data. Only the last chunk may be shorter. A file whose size is a multiple of the chunk size simply ends with `StreamEnd`. An empty file has no chunks.
- **Rejection.** The receiver rejects any chunk that is out of order, over-long or outside the window, any total over its size limit, and a hash mismatch. It deletes the partial file unless the transfer can be resumed.
- **Resume.** Only transfers of known size can resume. A resume `StreamOpen` carries the old transfer id. If the receiver still holds the partial file for the same sender app, action, name, size and chunk size, it keeps the whole chunks written so far and answers with the next chunk index. Otherwise it treats the open as a new transfer, asks the app again and answers 0.
- **File names.** The sender's name is a suggestion. The receiver sanitizes it (§8.4 of DESIGN.md) and may choose another name or folder.

## 8. Ending a session

`Goodbye` closes cleanly. `ProtocolError` with a short reason is sent, best effort, before closing over a violation. After either, the sender closes the pipe. Outstanding exchanges on both sides fail with `Disconnected`.

## 9. What the transport layer adds (named pipes)

These aren't wire bytes, but a compatible host must do the same to be as safe:

- The pipe is created with `FILE_FLAG_FIRST_PIPE_INSTANCE` for the first instance, so an existing pipe of the same name means another process owns the endpoint.
- The pipe uses an explicit DACL from `PipeAccess` and `PIPE_REJECT_REMOTE_CLIENTS`.
- The client checks the server's process identity (`GetNamedPipeServerProcessId`) before it sends Hello.

See DESIGN.md §4.3.

## 10. Versioning

The `version` byte in every frame header, and the `version` field in Hello, are 1. A change that old peers can't parse gets a new version. A version-1 peer rejects other versions with a clear error instead of guessing. Additions that old peers can safely ignore use `features` bits, which both sides announce in the handshake.

## 11. Handle passing (named pipes)

Either side can pass a Windows handle (file, section, event, mutex or semaphore) to the other, if the other announced feature bit 3 in the handshake. Handle values are 32-bit on the wire (64-bit Windows sign-extends handle values, so they are valid in 32- and 64-bit processes alike). Before offering, the sender duplicates its handle into its own process with exactly the access it shares; that copy is what moves.

**HandleOffer** payload, 19 bytes:

| Offset | Field | Bytes | Notes |
|---|---|---|---|
| 0 | version | 1 | 1 |
| 1 | kind | 1 | exactly one of File 1, SharedMemory 2, Event 4, Mutex 8, Semaphore 16 |
| 2 | access | 4 | the copy's granted access mask |
| 6 | value | 4 | the copy's handle value in the sender's process |
| 10 | size | 8 | section size for SharedMemory (positive); 0 otherwise |
| 18 | flags | 1 | bit 0: the sender can open the receiver with `PROCESS_DUP_HANDLE`; other bits 0 |

The receiver checks its policy (accepted kinds, permission, pending limit) and answers with a **HandleOfferResult**, a Result (§6) whose success body is either:

- `[1][token:8]`: the receiver opened the sender with `PROCESS_DUP_HANDLE` and duplicated `value` out of it (pull). Done.
- `[2][pushId:8][challenge:4]`: the receiver can't pull, and the sender said it can push. `challenge` is an unnamed manual-reset event the receiver just created.

For a push, the sender duplicates `challenge` out of the receiver with `EVENT_MODIFY_STATE` and signals it, then duplicates its copy into the receiver and sends **HandlePush**, 13 bytes: `[version=1][pushId:8][value:4]`, where `value` is the handle in the receiver's process. The receiver answers **HandlePushResult**, a Result whose success body is `[token:8]`.

Rules for the receiver:

- A push is accepted only if its challenge event is signalled. Only a process that can duplicate handles out of the receiver can reach an unnamed event, which is the same right a push needs. Until then the pushed value is not used in any way, so a peer can't make the receiver adopt one of its own handles. Each `pushId` works once and expires with `PendingHandleTimeout`.
- Whatever arrives is checked against the offer: object type (`File`, `Section`, `Event`, `Mutant`, `Semaphore`), granted access equal to `access`, `FILE_TYPE_DISK` for files, and section size at least `size`. A mismatch is refused (`HandleRejected`, 22).
- Accepted handles wait in a per-connection table under the token until the app takes them, `PendingHandleTimeout` passes, or the connection closes. Tokens are meaningful only on the connection that issued them.
- Failures use status `Denied` with `HandleNotAccepted` (20) for policy, `Error` with `HandleTransferFailed` (21) when neither process can open the other, `Error`/`Denied` with `HandleRejected` (22), and `Busy` with `TooManyPendingHandles` (23). A malformed payload is a protocol violation. A transport without handle support answers `Denied`/`HandleNotAccepted`.

Rules for the sender: it keeps its copy until the offer is answered, and if no answer comes (timeout, cancel) it keeps the copy until the connection closes, so the value can't be reused for another handle and pulled by mistake. When the receiver refuses a push, the sender closes the pushed handle in the receiver with `DUPLICATE_CLOSE_SOURCE`.

