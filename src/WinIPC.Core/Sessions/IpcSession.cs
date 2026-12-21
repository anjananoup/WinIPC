using System;
using System.Buffers;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using WinIPC.Events;
using WinIPC.Internal;
using WinIPC.Protocol;
using WinIPC.Streams;

namespace WinIPC.Sessions;

/// <summary>
/// One connection after the handshake. Runs four loops: read, write, command dispatch and keep-alive.
/// Outgoing frames go through two queues: an unbounded control queue (pings, cancels, responses, acks; bounded in
/// practice by the protocol) and a bounded queue for requests and commands sent by the app, which gives backpressure.
/// </summary>
#pragma warning disable CA1001 // _lifetime, _requestSlots and _writeSignal are deliberately never disposed: late callbacks may still touch them after close.
internal sealed class IpcSession : IIpcSession, IIpcRequestSender, IIpcCommandSender
#pragma warning restore CA1001
{
    /// <summary>Allowance on top of MaxMessageSize for protocol data in result payloads (status, error code, message).</summary>
    private const int ResultOverhead = 4096;

    private static long s_nextId;

    private readonly IIpcConnection _connection;
    private readonly Stream _stream;
    private readonly IpcOptions _options;
    private readonly IIpcLogger _logger;
    private readonly IpcRequestHandlers _requestHandlers;
    private readonly IpcCommandHandlers _commandHandlers;
    private readonly IIpcEventEndpoint? _events;
    private readonly EventOutbox _eventOutbox = new();
    private readonly SemaphoreSlim _channelLock = new(1, 1);
    private StreamChannel? _channel;
    private TaskCompletionSource<StreamChannel>? _channelWaiter;
    private byte[]? _sessionKey;
    private readonly Channel<OutgoingFrame> _controlQueue;
    private readonly Channel<OutgoingFrame> _normalQueue;
    private readonly Channel<QueuedCommand> _commandQueue;
    private readonly ConcurrentDictionary<long, TaskCompletionSource<Frame>> _pending = new();
    private readonly ConcurrentDictionary<long, InboundRequest> _inbound = new();
    private readonly SemaphoreSlim _requestSlots;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly SemaphoreSlim _writeSignal = new(0, int.MaxValue);
    // Created on the first read, used by one reader at a time (the handshake, then the read loop), and given back to the
    // pool when the read loop ends.
    private FrameReader? _reader;
    private readonly int _maxQueuedControlFrames;

    private IpcPeerCheck? _check;
    private FrameMac? _mac;
    private IIpcPeerLiveness? _liveness;
    private IpcPeerDecision? _decision;
    private IIpcPeerValidator? _validatedWith;
    private long _nextCorrelationId;
    private long _sendSequence;
    private long _receiveSequence;
    private int _peerFeatures; // the peer's Hello or HelloAck features, set once during the handshake
    private const int CoalesceBytes = 64 * 1024;

    // Request, response and command payloads at least this large are read into buffers rented from ArrayPool<byte>.Shared
    // and given back once handled, so large messages don't allocate on the large object heap for every call.
    private const int PooledPayloadThreshold = 16 * 1024;

    private static readonly Func<FrameKind, int, bool> PoolInbound =
        static (kind, length) => length >= PooledPayloadThreshold && kind is FrameKind.Request or FrameKind.Response or FrameKind.Command;

    // Payload slice for writing a large frame with a MAC; hashing the next slice overlaps writing this one.
    private const int WriteSliceSize = 128 * 1024;
    private readonly List<OutgoingFrame> _batch = new(); // used only by the write loop
    private long _bufferedInbound; // bytes of received request and command payloads still held; see MaxBufferedInboundBytes
    private long _lastReceivedMs;
    private long _lastSentMs;
    private int _peerMaxMessageSize;
    private int _controlPending;
    private int _closed;
    private int _started;

    public IpcSession(IIpcConnection connection, IpcOptions options, IpcRequestHandlers requestHandlers, IpcCommandHandlers commandHandlers, IIpcEventEndpoint? events = null, IpcStreamHandlers? streams = null)
    {
        _events = events;
        StreamHandlers = streams;
        _connection = connection;
        _stream = connection.Stream;
        _options = options;
        _logger = options.ActiveLogger;
        _requestHandlers = requestHandlers;
        _commandHandlers = commandHandlers;
        _requestSlots = new SemaphoreSlim(options.MaxConcurrentRequests, options.MaxConcurrentRequests);
        _controlQueue = Channel.CreateUnbounded<OutgoingFrame>(new UnboundedChannelOptions { SingleReader = true });
        _normalQueue = Channel.CreateBounded<OutgoingFrame>(new BoundedChannelOptions(options.MaxQueuedOutgoingFrames)
        {
            SingleReader = true,
            FullMode = BoundedChannelFullMode.Wait,
        });
        _commandQueue = Channel.CreateBounded<QueuedCommand>(new BoundedChannelOptions(options.MaxQueuedCommands)
        {
            SingleReader = true,
            SingleWriter = true,
            FullMode = BoundedChannelFullMode.Wait,
        });
        // Control frames (pongs, results, acks) are mostly triggered by the peer. A peer that keeps sending but never
        // reads would make this queue grow forever, so exceeding the limit closes the session.
        _maxQueuedControlFrames = Math.Max(1024, options.MaxQueuedOutgoingFrames + options.MaxConcurrentRequests);
        Id = Interlocked.Increment(ref s_nextId);
        Peer = connection.Peer;
        _liveness = connection as IIpcPeerLiveness;
    }

    public long Id { get; }

    public IpcPeerInfo Peer { get; private set; }

    public string PeerAppName { get; private set; } = string.Empty;

    public bool IsConnected => Volatile.Read(ref _closed) == 0 && Volatile.Read(ref _started) == 1;

    /// <summary>Set when the host rejected the client because no peer rule allowed it.</summary>
    public IpcPeerDecision? Rejection { get; private set; }

    /// <summary>The validator this session's peer was last checked with (null: none configured).</summary>
    public IIpcPeerValidator? ValidatedWith => Volatile.Read(ref _validatedWith);

    public bool HasPermission(string permission)
    {
        IpcPeerDecision? decision = Volatile.Read(ref _decision);
        return decision is null || decision.Grants(permission);
    }

    internal IpcOptions Options => _options;

    /// <summary>The primary connection (handle passing needs the transport's view of the peer process).</summary>
    internal IIpcConnection Connection => _connection;

    internal IIpcLogger Logger => _logger;

    /// <summary>Receivers for incoming streams on this side.</summary>
    internal IpcStreamHandlers? StreamHandlers { get; }

    /// <summary>Client side: opens another connection to the host, for the stream connection.</summary>
    internal Func<CancellationToken, Task<IIpcConnection>>? StreamConnector { get; set; }

    /// <summary>Host side: registers a one-time ticket for this session's stream connection.</summary>
    internal Func<IpcSession, byte[]>? TicketIssuer { get; set; }

    /// <summary>The key derived in the handshake (also without per-frame integrity). Proves stream connections.</summary>
    internal byte[]? SessionKey => Volatile.Read(ref _sessionKey);

    internal bool UsesIntegrity => _mac is not null;

    /// <summary>The per-frame MAC agreed in the handshake; stream connections use the same algorithm.</summary>
    internal IpcMessageIntegrity Integrity => _mac?.Integrity ?? IpcMessageIntegrity.None;

    /// <summary>True when frames are encrypted (<see cref="IpcEncryption"/>).</summary>
    internal bool Encrypted => _mac?.Encrypts == true;

    /// <summary>How frames are protected, for logs: "AesGcm", "AesGcm, encrypted", "Hmac" or "None".</summary>
    internal string Protection => Encrypted ? Integrity + ", encrypted" : Integrity.ToString();

    /// <summary>The largest message body the peer accepts.</summary>
    internal int PeerMaxMessageSize => _peerMaxMessageSize;

    public IIpcRequestSender Requests => this;

    public IIpcCommandSender Commands => this;

    public event EventHandler<IpcDisconnectedEventArgs>? Disconnected;

    // ---------------------------------------------------------------- handshake

    /// <summary>
    /// Client side: checks the host, then Hello → HelloAck (host proof) → HelloProof → HelloDone (session secret).
    /// </summary>
    public async Task ClientHandshakeAsync(CancellationToken cancellationToken)
    {
        ResolvePeerIdentity();
        await RunHandshakeAsync(
            async token =>
            {
                // Check the host before sending anything, so an untrusted host learns nothing.
                IpcPeerDecision? decision = CheckPeer(IpcPeerRole.Host, _options.Security.PeerValidator, claimedAppName: string.Empty);
                if (decision is { IsAllowed: false })
                {
                    _logger.Write(IpcLogLevel.Warning, IpcEventIds.HostNotTrusted, $"Refused host {Peer}: {decision.Reason}. Identity: {Peer.Identity}.");
                    throw new IpcHandshakeException("The host is not trusted: " + decision.Reason);
                }

                IpcHandshake handshake = _options.Security.Handshake;
                IpcMessageIntegrity integrity = _options.Security.MessageIntegrity;
                IpcEncryption encryption = _options.Security.Encryption;
                int features = IntegrityNegotiation.ClientFeatures(integrity, encryption);
                byte[] clientNonce = HandshakeCrypto.RandomBytes(Handshake.NonceSize);
                byte[] hello = Handshake.EncodeHello(new HelloMessage(FrameCodec.ProtocolVersion, _options.MaxMessageSize, features | IntegrityNegotiation.FeatureHandleFrames, handshake.Mode, IntegrityNegotiation.ClientOffer(integrity), clientNonce, _options.AppName));
                await WriteDirectAsync(FrameKind.Hello, hello, token).ConfigureAwait(false);

                Frame ackFrame = await ReadHandshakeFrameAsync(FrameKind.HelloAck, token).ConfigureAwait(false);
                HelloAckMessage ack = Handshake.DecodeHelloAck(ackFrame.Payload);
                if (ack.Status == Handshake.RejectedMismatch)
                {
                    _logger.Write(IpcLogLevel.Warning, IpcEventIds.SecurityMismatch, $"Security settings don't match the host's: {ack.Text}");
                    throw new IpcSecurityMismatchException("The host's security settings don't match: " + ack.Text);
                }

                if (ack.Status != Handshake.Accepted)
                {
                    throw new IpcHandshakeException("The host rejected the connection: " + ack.Text);
                }

                if (ack.Mode != handshake.Mode || !IntegrityNegotiation.ClientAccepts(integrity, ack.Integrity))
                {
                    throw new IpcSecurityMismatchException($"The host uses {ack.Mode}/{ack.Integrity}; this client uses {handshake.Mode}/{integrity}.");
                }

                bool? encryptionOk = IntegrityNegotiation.ClientChecksEncryption(encryption, features, ack.Integrity, ack.Features, out bool encrypted);
                if (encryptionOk is null)
                {
                    throw new IpcHandshakeException("The host chose encryption although this client didn't offer it with AES-GCM.");
                }

                if (encryptionOk == false)
                {
                    const string Reason = "This client requires encryption, and the host didn't encrypt the session (it has encryption off, can't do it, or is a WinIPC version without encryption).";
                    _logger.Write(IpcLogLevel.Warning, IpcEventIds.SecurityMismatch, Reason);
                    throw new IpcSecurityMismatchException(Reason);
                }

                _peerFeatures = ack.Features;

                // The host proves itself first, so a fake host learns nothing about our key.
                bool pinned = handshake.Mode == IpcHandshakeMode.PinnedHostKey;
                byte[]? hostAgreementKey = pinned ? CheckPinnedHost(handshake, hello, ack) : null;
                byte[] helloHash = HandshakeCrypto.Hash(hello);
                var hostContext = new IpcHandshakeContext(IpcPeerRole.Host, Peer, clientNonce, ack.Nonce, helloHash);
                bool hostOk = handshake.Mode switch
                {
                    IpcHandshakeMode.PreSharedKey or IpcHandshakeMode.ParentChild
                        => HandshakeCrypto.FixedTimeEquals(ack.Auth, HandshakeCrypto.HostProof(handshake.Key!, hello, ack.Nonce)),
                    IpcHandshakeMode.Custom => Authenticate(() => handshake.Authenticator!.VerifyHostProof(hostContext, ack.Auth)),
                    IpcHandshakeMode.PinnedHostKey => true, // checked above
                    _ => ack.Auth.Length == 0,
                };
                if (!hostOk)
                {
                    _logger.Write(IpcLogLevel.Warning, IpcEventIds.HandshakeProofFailed, $"Host {Peer} failed the {handshake.Mode} proof.");
                    throw new IpcHandshakeException($"The host failed the {handshake.Mode} proof.");
                }

                byte[] transcript = HandshakeCrypto.Hash(hello, ackFrame.Payload);
                var clientContext = new IpcHandshakeContext(IpcPeerRole.Host, Peer, clientNonce, ack.Nonce, transcript);

                // Encrypted and pinned-host-key sessions also agree on a secret no handshake byte reveals (ephemeral
                // ECDH). The pinned-host-key handshake carries the keys in its proofs; otherwise they follow them.
                using KeyAgreement? agreement = encrypted || pinned ? KeyAgreement.Create() : null;
                bool keysAfterProofs = encrypted && !pinned;
                byte[]? agreed = pinned ? agreement!.DeriveSecret(hostAgreementKey!) : null;
                byte[] proof = handshake.Mode switch
                {
                    IpcHandshakeMode.PreSharedKey or IpcHandshakeMode.ParentChild => HandshakeCrypto.ClientProof(handshake.Key!, transcript),
                    IpcHandshakeMode.Custom => Authenticate(() => handshake.Authenticator!.CreateClientProof(clientContext)) ?? Array.Empty<byte>(),
                    IpcHandshakeMode.PinnedHostKey => agreement!.PublicKey,
                    _ => Array.Empty<byte>(),
                };
                await WriteDirectAsync(FrameKind.HelloProof, Handshake.EncodeProof(proof, keysAfterProofs ? agreement!.PublicKey : null), token).ConfigureAwait(false);

                Frame doneFrame = await ReadHandshakeFrameAsync(FrameKind.HelloDone, token).ConfigureAwait(false);
                (byte status, byte[] hostSecret, string text, byte[]? hostKey) = Handshake.DecodeDone(doneFrame.Payload, keysAfterProofs);
                if (status != Handshake.Accepted)
                {
                    throw new IpcHandshakeException("The host rejected the connection: " + text);
                }

                if (keysAfterProofs)
                {
                    agreed = agreement!.DeriveSecret(hostKey!);
                }

                byte[]? modeSecret = handshake.Mode == IpcHandshakeMode.Custom ? Authenticate(() => handshake.Authenticator!.GetSessionSecret(clientContext)) : handshake.Key;
                EnableIntegrity(ack.Integrity, hostSecret, transcript, modeSecret, isHost: false, encrypted, agreed);
                _peerMaxMessageSize = ack.MaxMessageSize;
                PeerAppName = ack.Text;
            },
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Host side: Hello → checks (limit, version, settings, peer rules) → HelloAck → HelloProof → HelloDone.
    /// Rejects when <paramref name="rejectReason"/> is set.
    /// </summary>
    public async Task HostHandshakeAsync(string? rejectReason, Frame? firstFrame, CancellationToken cancellationToken)
    {
        await RunHandshakeAsync(
            async token =>
            {
                Frame helloFrame = firstFrame is null ? await ReadHandshakeFrameAsync(FrameKind.Hello, token).ConfigureAwait(false) : CheckHandshakeFrame(firstFrame, FrameKind.Hello);

                // Windows lets a pipe server read the client's token only after the client has sent data.
                ResolvePeerIdentity();
                HelloMessage hello = Handshake.DecodeHello(helloFrame.Payload);
                PeerAppName = hello.Text;

                IpcHandshake handshake = _options.Security.Handshake;
                IpcMessageIntegrity integrity = _options.Security.MessageIntegrity;
                byte status = Handshake.Rejected;
                string? reason = rejectReason;
                if (reason is null && hello.Version != FrameCodec.ProtocolVersion)
                {
                    reason = $"Unsupported protocol version {hello.Version}; the host supports version {FrameCodec.ProtocolVersion}.";
                }

                IpcMessageIntegrity? chosen = IntegrityNegotiation.HostChoose(integrity, hello.Integrity, hello.Features);
                if (reason is null && (hello.Mode != handshake.Mode || chosen is null))
                {
                    // Never fall back to the weaker side's settings. Saying what the host expects helps fix the setup.
                    status = Handshake.RejectedMismatch;
                    reason = $"the host uses handshake {handshake.Mode} with integrity {integrity}; the client asked for {hello.Mode} with {hello.Integrity}.";
                    _logger.Write(IpcLogLevel.Warning, IpcEventIds.SecurityMismatch, $"Rejected {Peer}: {reason}");
                }

                bool encrypted = false;
                if (reason is null)
                {
                    bool? encrypts = IntegrityNegotiation.HostEncrypts(_options.Security.Encryption, chosen!.Value, hello.Features, out string? encryptionReason);
                    if (encrypts is null)
                    {
                        status = Handshake.RejectedMismatch;
                        reason = encryptionReason;
                        _logger.Write(IpcLogLevel.Warning, IpcEventIds.SecurityMismatch, $"Rejected {Peer}: {reason}");
                    }
                    else
                    {
                        encrypted = encrypts.Value;
                    }
                }

                if (reason is null)
                {
                    IpcPeerDecision? decision = CheckPeer(IpcPeerRole.Client, _options.Security.PeerValidator, hello.Text);
                    if (decision is { IsAllowed: false })
                    {
                        Rejection = decision;
                        _logger.Write(IpcLogLevel.Warning, IpcEventIds.PeerRejected, $"Rejected {Peer} ('{hello.Text}'): {decision.Reason}. Identity: {Peer.Identity}.");

                        // The client only learns that it was refused, not which rule failed.
                        reason = "This application is not allowed to connect.";
                    }
                }

                byte[]? key = null;
                IpcChildLaunch? launch = null;
                if (reason is null && handshake.Mode == IpcHandshakeMode.ParentChild)
                {
                    launch = (_options as IpcHostOptions)?.FindChildLaunch?.Invoke(Peer.ProcessId);
                    key = launch?.Secret;
                    if (key is null)
                    {
                        _logger.Write(IpcLogLevel.Warning, IpcEventIds.HandshakeProofFailed, $"Rejected {Peer}: no pending child launch for this process.");
                        reason = "This process was not started by the host.";
                    }
                }
                else if (handshake.Mode == IpcHandshakeMode.PreSharedKey)
                {
                    key = handshake.Key;
                }

                byte[] hostNonce = HandshakeCrypto.RandomBytes(Handshake.NonceSize);
                if (reason is not null)
                {
                    await WriteDirectAsync(FrameKind.HelloAck, Handshake.EncodeHelloAck(new HelloAckMessage(status, _options.MaxMessageSize, IntegrityNegotiation.LocalFeatures, handshake.Mode, integrity, hostNonce, Array.Empty<byte>(), reason)), token).ConfigureAwait(false);
                    if (status == Handshake.RejectedMismatch)
                    {
                        throw new IpcSecurityMismatchException("Rejected the client: " + reason);
                    }

                    throw new IpcHandshakeException("Rejected the client: " + reason);
                }

                var hostContext = new IpcHandshakeContext(IpcPeerRole.Client, Peer, hello.Nonce, hostNonce, HandshakeCrypto.Hash(helloFrame.Payload));
                bool pinned = handshake.Mode == IpcHandshakeMode.PinnedHostKey;
                bool keysAfterProofs = encrypted && !pinned;
                using KeyAgreement? agreement = encrypted || pinned ? KeyAgreement.Create() : null;
                byte[] hostProof = handshake.Mode switch
                {
                    IpcHandshakeMode.PreSharedKey or IpcHandshakeMode.ParentChild => HandshakeCrypto.HostProof(key!, helloFrame.Payload, hostNonce),
                    IpcHandshakeMode.Custom => Authenticate(() => handshake.Authenticator!.CreateHostProof(hostContext)) ?? Array.Empty<byte>(),
                    IpcHandshakeMode.PinnedHostKey => SignPinnedProof(handshake.SigningKey!, helloFrame.Payload, hostNonce, agreement!.PublicKey),
                    _ => Array.Empty<byte>(),
                };
                int ackFeatures = IntegrityNegotiation.LocalFeatures | IntegrityNegotiation.FeatureHandleFrames | (encrypted ? IntegrityNegotiation.FeatureEncryption : 0);
                _peerFeatures = hello.Features;
                byte[] ack = Handshake.EncodeHelloAck(new HelloAckMessage(Handshake.Accepted, _options.MaxMessageSize, ackFeatures, handshake.Mode, chosen!.Value, hostNonce, hostProof, _options.AppName));
                await WriteDirectAsync(FrameKind.HelloAck, ack, token).ConfigureAwait(false);

                Frame proofFrame = await ReadHandshakeFrameAsync(FrameKind.HelloProof, token).ConfigureAwait(false);
                (byte[] proof, byte[]? clientKey) = Handshake.DecodeProof(proofFrame.Payload, keysAfterProofs);
                byte[] transcript = HandshakeCrypto.Hash(helloFrame.Payload, ack);
                var clientContext = new IpcHandshakeContext(IpcPeerRole.Client, Peer, hello.Nonce, hostNonce, transcript);
                bool clientOk = handshake.Mode switch
                {
                    IpcHandshakeMode.PreSharedKey or IpcHandshakeMode.ParentChild => HandshakeCrypto.FixedTimeEquals(proof, HandshakeCrypto.ClientProof(key!, transcript)),
                    IpcHandshakeMode.Custom => Authenticate(() => handshake.Authenticator!.VerifyClientProof(clientContext, proof)),
                    IpcHandshakeMode.PinnedHostKey => proof.Length == KeyAgreement.PublicKeySize, // its agreement key, checked below
                    _ => proof.Length == 0,
                };

                // A child secret works once: a second connection with the same secret is refused.
                if (clientOk && launch is not null && !launch.TryConsume())
                {
                    clientOk = false;
                }

                if (!clientOk)
                {
                    _logger.Write(IpcLogLevel.Warning, IpcEventIds.HandshakeProofFailed, $"Rejected {Peer}: it failed the {handshake.Mode} proof.");
                    await WriteDirectAsync(FrameKind.HelloDone, Handshake.EncodeDone(Handshake.Rejected, Array.Empty<byte>(), "The handshake proof is wrong."), token).ConfigureAwait(false);
                    throw new IpcHandshakeException($"The client failed the {handshake.Mode} proof.");
                }

                // The client's key is checked (a point on the curve) before anything is sent back.
                byte[]? agreed = agreement?.DeriveSecret(pinned ? proof : clientKey!);
                byte[] hostSecret = HandshakeCrypto.RandomBytes(Handshake.SecretSize);
                await WriteDirectAsync(FrameKind.HelloDone, Handshake.EncodeDone(Handshake.Accepted, hostSecret, string.Empty, keysAfterProofs ? agreement!.PublicKey : null), token).ConfigureAwait(false);

                byte[]? modeSecret = handshake.Mode == IpcHandshakeMode.Custom ? Authenticate(() => handshake.Authenticator!.GetSessionSecret(clientContext)) : key;
                EnableIntegrity(chosen!.Value, hostSecret, transcript, modeSecret, isHost: true, encrypted, agreed);
                _peerMaxMessageSize = hello.MaxMessageSize;
            },
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The host's proof in the pinned-host-key handshake: its public key, its agreement key and its signature.</summary>
    private static byte[] SignPinnedProof(IpcHostKey key, byte[] helloPayload, byte[] hostNonce, byte[] agreementKey)
    {
        byte[] signature = key.SignHash(HandshakeCrypto.PinnedHostHash(helloPayload, hostNonce, key.PublicKeyBytes, agreementKey));
        return Handshake.EncodePinnedProof(key.PublicKeyBytes, agreementKey, signature);
    }

    /// <summary>
    /// Client side of the pinned-host-key handshake: checks that the host's key is pinned and that it signed this
    /// handshake. Returns the host's agreement key.
    /// </summary>
    private byte[] CheckPinnedHost(IpcHandshake handshake, byte[] hello, HelloAckMessage ack)
    {
        string? failure = null;
        (byte[] HostPublicKey, byte[] AgreementKey, byte[] Signature)? parts = Handshake.DecodePinnedProof(ack.Auth);
        if (parts is not { } p)
        {
            failure = "its proof is malformed or uses an unknown algorithm";
        }
        else if (!handshake.IsPinned(p.HostPublicKey))
        {
            failure = $"its key {IpcHostKey.ToFingerprint(p.HostPublicKey)} is not pinned";
        }
        else if (!IsValidPoint(p.HostPublicKey) || !IpcHostKey.Verify(p.HostPublicKey, HandshakeCrypto.PinnedHostHash(hello, ack.Nonce, p.HostPublicKey, p.AgreementKey), p.Signature))
        {
            failure = "its signature is wrong";
        }

        if (failure is not null)
        {
            _logger.Write(IpcLogLevel.Warning, IpcEventIds.HandshakeProofFailed, $"Host {Peer} failed the PinnedHostKey proof: {failure}.");
            throw new IpcHandshakeException($"The host failed the PinnedHostKey proof: {failure}.");
        }

        return parts!.Value.AgreementKey;

        static bool IsValidPoint(byte[] key)
        {
            try
            {
                KeyAgreement.CheckPoint(key);
                return true;
            }
            catch (IpcProtocolViolationException)
            {
                return false;
            }
        }
    }

    /// <summary>Runs custom authenticator code. Its exceptions become handshake failures.</summary>
    private T Authenticate<T>(Func<T> call)
    {
        try
        {
            return call();
        }
        catch (Exception ex) when (ex is not IpcHandshakeException and not OperationCanceledException)
        {
            _logger.Write(IpcLogLevel.Error, IpcEventIds.HandshakeProofFailed, $"The handshake authenticator failed for {Peer}.", ex);
            throw new IpcHandshakeException("The handshake authenticator failed: " + ex.GetType().Name, ex);
        }
    }

    /// <summary>
    /// Derives the per-direction keys. Frames after the handshake carry a tag from here on, unless integrity is None, and
    /// are encrypted when <paramref name="encrypted"/>.
    /// </summary>
    private void EnableIntegrity(IpcMessageIntegrity integrity, byte[] hostSecret, byte[] transcript, byte[]? modeSecret, bool isHost, bool encrypted, byte[]? agreedSecret)
    {
        byte[] sessionKey = HandshakeCrypto.SessionKey(hostSecret, transcript, modeSecret, agreedSecret);
        Volatile.Write(ref _sessionKey, sessionKey);
        if (integrity == IpcMessageIntegrity.None)
        {
            return;
        }

        (byte[] clientToHost, byte[] hostToClient) = HandshakeCrypto.DirectionKeys(sessionKey);
        _mac = isHost ? FrameMac.Create(integrity, encrypted, hostToClient, clientToHost) : FrameMac.Create(integrity, encrypted, clientToHost, hostToClient);
    }

    private async Task RunHandshakeAsync(Func<CancellationToken, Task> body, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_options.HandshakeTimeout);

        // Some transports ignore cancellation of pending reads (pipes on .NET Framework); disposing ends them.
        using CancellationTokenRegistration abort = timeout.Token.Register(static state => ((IIpcConnection)state!).Dispose(), _connection);
        try
        {
            await body(timeout.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (timeout.IsCancellationRequested && !cancellationToken.IsCancellationRequested && ex is not IpcHandshakeException)
        {
            _logger.Write(IpcLogLevel.Warning, IpcEventIds.HandshakeTimeout, $"Handshake with {Peer} did not finish within {_options.HandshakeTimeout}.");
            throw new IpcHandshakeException($"The handshake did not finish within {_options.HandshakeTimeout}.", ex);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (IpcHandshakeException ex)
        {
            _logger.Write(IpcLogLevel.Warning, IpcEventIds.HandshakeFailed, $"Handshake with {Peer} failed: {ex.Message}");
            throw;
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or IpcProtocolViolationException or InvalidOperationException)
        {
            _logger.Write(IpcLogLevel.Warning, IpcEventIds.HandshakeFailed, $"Handshake with {Peer} failed: {ex.Message}", ex);
            throw new IpcHandshakeException("The handshake failed: " + ex.Message, ex);
        }
    }

    /// <summary>Runs the validator (if any) and stores the decision. Returns null when no validator is configured.</summary>
    private IpcPeerDecision? CheckPeer(IpcPeerRole role, IIpcPeerValidator? validator, string claimedAppName)
    {
        _check ??= new IpcPeerCheck(role, Peer.Identity, claimedAppName, _connection as IIpcPeerInspector);
        IpcPeerDecision? decision = validator is null ? null : RunValidator(validator, _check);
        Volatile.Write(ref _decision, decision);
        Volatile.Write(ref _validatedWith, validator);
        return decision;
    }

    private IpcPeerDecision RunValidator(IIpcPeerValidator validator, IpcPeerCheck check)
    {
        try
        {
            return validator.Validate(check) ?? IpcPeerDecision.Reject("the validator returned no decision");
        }
#pragma warning disable CA1031 // A failing validator rejects; it must not crash the host.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            _logger.Write(IpcLogLevel.Error, IpcEventIds.PeerRejected, $"The peer validator failed for {Peer}.", ex);
            return IpcPeerDecision.Reject("the validator failed: " + ex.GetType().Name);
        }
    }

    /// <summary>
    /// Checks a live session again with new rules. Closes it when the peer is no longer allowed, otherwise updates its permissions.
    /// </summary>
    public void Revalidate(IIpcPeerValidator? validator)
    {
        if (_check is null || Volatile.Read(ref _closed) == 1)
        {
            Volatile.Write(ref _validatedWith, validator);
            return;
        }

        IpcPeerDecision? decision = validator is null ? null : RunValidator(validator, _check);
        Volatile.Write(ref _validatedWith, validator);
        if (decision is { IsAllowed: false })
        {
            _logger.Write(IpcLogLevel.Warning, IpcEventIds.AccessRevoked, $"Closing session {Id} with {Peer}: the new rules no longer allow it ({decision.Reason}).");
            Close(IpcDisconnectReason.AccessRevoked, null);
            return;
        }

        Volatile.Write(ref _decision, decision);
    }

    /// <summary>Returns a Denied result when the peer lacks a permission the action needs.</summary>
    private byte[]? CheckPermission(Frame frame)
    {
        string? missing = _options.Security.FindMissingPermission(frame.Action, HasPermission);
        if (missing is null)
        {
            return null;
        }

        _logger.Write(IpcLogLevel.Warning, IpcEventIds.PermissionDenied, $"Denied '{frame.Action}' from {Peer}: it lacks permission '{missing}'.");
        return ResultCodec.EncodeFailure(IpcStatus.Denied, IpcErrorCodes.None, "Permission denied.");
    }

    private void ResolvePeerIdentity()
    {
        PeerIdentity identity;
        try
        {
            identity = _connection.ResolvePeerIdentity();
        }
#pragma warning disable CA1031 // Transports must not throw here; if one does, continue with what is known.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            _logger.Write(IpcLogLevel.Warning, IpcEventIds.TransportError, $"Reading the identity of {Peer} failed.", ex);
            return;
        }

        IpcPeerInfo basic = _connection.Peer;
        Peer = new IpcPeerInfo(identity.ProcessId ?? basic.ProcessId, basic.Description, identity);
        _logger.Write(IpcLogLevel.Debug, IpcEventIds.PeerIdentityResolved, $"Peer identity for {basic.Description}: {identity}.");
    }

    private FrameReader Reader => _reader ??= new FrameReader(_stream);

    private async Task<Frame> ReadHandshakeFrameAsync(FrameKind expected, CancellationToken cancellationToken)
    {
        Frame? frame = await Reader.ReadAsync(Handshake.MaxPayload, null, null, cancellationToken).ConfigureAwait(false)
            ?? throw new IpcHandshakeException("The peer closed the connection during the handshake.");
        return CheckHandshakeFrame(frame, expected);
    }

    private Frame CheckHandshakeFrame(Frame frame, FrameKind expected)
    {
        ValidateSequence(frame);
        if (frame.Kind != expected)
        {
            throw new IpcProtocolViolationException($"Expected {expected} during the handshake but received {frame.Kind}.");
        }

        return frame;
    }

    private async Task WriteDirectAsync(FrameKind kind, byte[] payload, CancellationToken cancellationToken)
    {
        byte[] bytes = FrameCodec.Encode(kind, FrameFlags.None, ++_sendSequence, 0, 0, null, payload);
        await _stream.WriteAsync(bytes, 0, bytes.Length, cancellationToken).ConfigureAwait(false);
        await _stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    // ---------------------------------------------------------------- lifetime

    /// <summary>Starts the loops. Call once, after a successful handshake.</summary>
    public void Start()
    {
        if (Interlocked.Exchange(ref _started, 1) == 1)
        {
            throw new InvalidOperationException("The session has already started.");
        }

        long now = MonotonicClock.NowMs;
        Volatile.Write(ref _lastReceivedMs, now);
        Volatile.Write(ref _lastSentMs, now);
        _ = Task.Run(ReadLoopAsync);
        _ = Task.Run(WriteLoopAsync);
        _ = Task.Run(CommandLoopAsync);
        _ = Task.Run(KeepAliveLoopAsync);
    }

    public async Task CloseAsync()
    {
        if (Volatile.Read(ref _closed) == 1)
        {
            return;
        }

        if (Volatile.Read(ref _started) == 1)
        {
            var goodbye = new OutgoingFrame(FrameKind.Goodbye, trackWrite: true);
            if (EnqueueControl(goodbye))
            {
                await Task.WhenAny(goodbye.Written!.Task, Task.Delay(1000)).ConfigureAwait(false);
            }
        }

        Close(IpcDisconnectReason.LocalClose, null);
    }

    /// <summary>Closes without saying goodbye. Safe to call more than once.</summary>
    public void Abort() => Close(IpcDisconnectReason.LocalClose, null);

    private void Close(IpcDisconnectReason reason, Exception? error)
    {
        if (Interlocked.Exchange(ref _closed, 1) == 1)
        {
            return;
        }

        try
        {
            _lifetime.Cancel();
        }
#pragma warning disable CA1031 // Callbacks registered on the token must not stop the close.
        catch
        {
        }
#pragma warning restore CA1031

        _controlQueue.Writer.TryComplete();
        _normalQueue.Writer.TryComplete();
        _commandQueue.Writer.TryComplete();
        _eventOutbox.Close();
        Volatile.Read(ref _channel)?.Close(null);
        _channelWaiter?.TrySetCanceled();

        try
        {
            _connection.Dispose();
        }
#pragma warning disable CA1031 // A failing transport must not stop the close.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            _logger.Write(IpcLogLevel.Debug, IpcEventIds.TransportError, $"Disposing the connection to {Peer} failed.", ex);
        }

        foreach (KeyValuePair<long, TaskCompletionSource<Frame>> pending in _pending)
        {
            pending.Value.TrySetCanceled();
        }

        IpcLogLevel level = reason is IpcDisconnectReason.LocalClose or IpcDisconnectReason.RemoteClose ? IpcLogLevel.Information : IpcLogLevel.Warning;
        _logger.Write(level, IpcEventIds.PeerDisconnected, $"Session {Id} with {Peer} closed: {reason}.", error);

        EventHandler<IpcDisconnectedEventArgs>? handler = Disconnected;
        if (handler is not null)
        {
            try
            {
                handler(this, new IpcDisconnectedEventArgs(this, reason, error));
            }
#pragma warning disable CA1031 // A failing event handler must not break the library.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                _logger.Write(IpcLogLevel.Error, IpcEventIds.PeerDisconnected, "A Disconnected event handler threw an exception.", ex);
            }
        }
    }

    // ---------------------------------------------------------------- loops

    private async Task ReadLoopAsync()
    {
        try
        {
            await ReadFramesAsync().ConfigureAwait(false);
        }
        finally
        {
            // Nothing reads after the loop, so the read buffer can go back to the pool.
            _reader?.Dispose();
        }
    }

    private async Task ReadFramesAsync()
    {
        IpcDisconnectReason reason = IpcDisconnectReason.RemoteClose;
        Exception? error = null;
        try
        {
            int maxPayload = _options.MaxMessageSize + ResultOverhead;
            FrameReader reader = Reader;
            while (true)
            {
                Frame? frame = await reader.ReadAsync(maxPayload, PoolInbound, _mac, _lifetime.Token).ConfigureAwait(false);
                if (frame is null)
                {
                    break;
                }

                ValidateSequence(frame);
                if (PeerExitedLongAgo())
                {
                    reason = IpcDisconnectReason.PeerProcessExited;
                    break;
                }

                Volatile.Write(ref _lastReceivedMs, MonotonicClock.NowMs);
                IpcDisconnectReason? stop = HandleFrame(frame);
                if (stop is IpcDisconnectReason r)
                {
                    reason = r;
                    break;
                }
            }
        }
        catch (IpcProtocolViolationException ex)
        {
            _logger.Write(IpcLogLevel.Warning, ex.EventId, $"Protocol violation by {Peer}: {ex.Message}");
            reason = IpcDisconnectReason.ProtocolViolation;
            error = ex;
            await TrySendProtocolErrorAsync(ex.Message).ConfigureAwait(false);
        }
        catch (Exception ex) when (Volatile.Read(ref _closed) == 1)
        {
            // The session is already closing; read errors are expected.
            _ = ex;
            return;
        }
#pragma warning disable CA1031 // Any transport failure ends the session.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            reason = IpcDisconnectReason.TransportError;
            error = ex;
        }

        Close(reason, error);
    }

    /// <summary>
    /// True when the authenticated peer process exited more than the grace period ago, yet frames still arrive: another
    /// process holds its connection handle. Frames sent just before a normal exit (still in the pipe buffer) are accepted.
    /// </summary>
    private bool PeerExitedLongAgo()
    {
        if (_liveness is null || !_options.Security.CheckPeerLiveness)
        {
            return false;
        }

        DateTimeOffset? exited = _liveness.GetPeerExitTime();
        if (exited is null || DateTimeOffset.UtcNow - exited.Value <= _options.Security.PeerExitGracePeriod)
        {
            return false;
        }

        _logger.Write(IpcLogLevel.Warning, IpcEventIds.PeerProcessExited, $"Closing session {Id}: {Peer} exited at {exited.Value:O} but frames keep arriving. Another process may hold its connection handle.");
        return true;
    }

    private IpcDisconnectReason? HandleFrame(Frame frame)
    {
        switch (frame.Kind)
        {
            case FrameKind.Ping:
                EnqueueControl(new OutgoingFrame(FrameKind.Pong));
                return null;

            case FrameKind.Pong:
                return null;

            case FrameKind.Goodbye:
                return IpcDisconnectReason.RemoteClose;

            case FrameKind.ProtocolError:
                _logger.Write(IpcLogLevel.Warning, IpcEventIds.ProtocolViolation, $"{Peer} reported a protocol error and closed the session.");
                return IpcDisconnectReason.ProtocolViolation;

            case FrameKind.Request:
                RequireAction(frame);
                RequireCorrelationId(frame);
                DispatchRequest(frame);
                return null;

            case FrameKind.Subscribe:
                RequireAction(frame);
                RequireCorrelationId(frame);
                RequireEvents(frame, host: true).OnSubscribe(this, frame);
                return null;

            case FrameKind.Unsubscribe:
                RequireAction(frame);
                RequireEvents(frame, host: null).OnUnsubscribe(this, frame);
                return null;

            case FrameKind.Publish:
                RequireAction(frame);
                RequireCorrelationId(frame);
                RequireEvents(frame, host: true).OnPublish(this, frame);
                return null;

            case FrameKind.Event:
                RequireAction(frame);
                RequireEvents(frame, host: false).OnEvent(this, frame);
                return null;

            case FrameKind.StreamTicketRequest:
                RequireCorrelationId(frame);
                if (TicketIssuer is null)
                {
                    throw new IpcProtocolViolationException("Unexpected StreamTicketRequest frame on a client.");
                }

                SendResult(FrameKind.StreamTicket, frame.CorrelationId, ResultCodec.EncodeSuccess(TicketIssuer(this)));
                return null;

            case FrameKind.StreamTicket when frame.CorrelationId == 0:
                // The host wants to send a stream and asks this client to open the stream connection.
                if (StreamConnector is null)
                {
                    throw new IpcProtocolViolationException("Unexpected StreamTicket frame on the host.");
                }

                DecodedResult offered = ResultCodec.Decode(frame.Payload);
                if (offered.Status == IpcStatus.Success && offered.Body.Count == StreamCodec.TicketSize)
                {
                    _ = OpenChannelInBackgroundAsync(Copy(offered.Body));
                }

                return null;

            case FrameKind.HandleOffer:
            case FrameKind.HandlePush:
                RequireCorrelationId(frame);
                OnHandleFrame(frame);
                return null;

            case FrameKind.Response:
            case FrameKind.CommandAck:
            case FrameKind.StreamTicket:
            case FrameKind.SubscribeAck:
            case FrameKind.PublishAck:
            case FrameKind.HandleOfferResult:
            case FrameKind.HandlePushResult:
                RequireCorrelationId(frame);
                if (_pending.TryRemove(frame.CorrelationId, out TaskCompletionSource<Frame>? waiter))
                {
                    // The waiter now owns the frame and releases its payload; if it already gave up, release it here.
                    if (!waiter.TrySetResult(frame))
                    {
                        frame.Release();
                    }
                }
                else
                {
                    frame.Release();
                    _logger.Write(IpcLogLevel.Debug, IpcEventIds.RequestTimedOut, $"Ignored a late {frame.Kind} for id {frame.CorrelationId} from {Peer}.");
                }

                return null;

            case FrameKind.Cancel:
                RequireCorrelationId(frame);
                if (_inbound.TryGetValue(frame.CorrelationId, out InboundRequest? inbound))
                {
                    inbound.CancelByPeer();
                }

                return null;

            case FrameKind.Command:
                RequireAction(frame);
                RequireCorrelationId(frame);
                DispatchCommand(frame);
                return null;

            default:
                throw new IpcProtocolViolationException($"Unexpected {frame.Kind} frame after the handshake.");
        }
    }

    /// <summary>
    /// Writes queued frames, control frames first. Every queued frame releases <see cref="_writeSignal"/> once,
    /// so each wake-up has exactly one frame to write and no waiter tasks are allocated.
    /// </summary>
    private async Task WriteLoopAsync()
    {
        try
        {
            while (true)
            {
                await _writeSignal.WaitAsync(_lifetime.Token).ConfigureAwait(false);
                if (TryTakeOutgoing(out OutgoingFrame? frame))
                {
                    await WriteBatchAsync(frame!).ConfigureAwait(false);
                }
            }
        }
        catch (Exception ex) when (Volatile.Read(ref _closed) == 1)
        {
            _ = ex;
        }
#pragma warning disable CA1031 // Any write failure ends the session.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            Close(IpcDisconnectReason.TransportError, ex);
        }
        finally
        {
            while (_controlQueue.Reader.TryRead(out OutgoingFrame? left) || _normalQueue.Reader.TryRead(out left))
            {
                left.Written?.TrySetResult(false);
                left.ReleaseBody();
            }
        }
    }

    /// <summary>Next frame to send: control frames first, then normal frames, then events.</summary>
    private bool TryTakeOutgoing(out OutgoingFrame? frame)
    {
        if (_controlQueue.Reader.TryRead(out frame))
        {
            Interlocked.Decrement(ref _controlPending);
            return true;
        }

        return _normalQueue.Reader.TryRead(out frame) || _eventOutbox.TryDequeue(out frame);
    }

    /// <summary>
    /// Writes <paramref name="first"/> together with the frames already queued behind it, up to about
    /// <see cref="CoalesceBytes"/>, in one write. Each write can cost a kernel transition and a completion-port round trip,
    /// so a burst of small frames goes out at once. Small frames are encoded into one pooled buffer; a large frame is
    /// written straight from its payload (see <see cref="WriteLargeFrameAsync"/>). Flushes only when nothing else is waiting.
    /// </summary>
    private async Task WriteBatchAsync(OutgoingFrame first)
    {
        _batch.Clear();
        byte[]? buffer = null;
        int used = 0;
        int total = 0;
        CancellationToken token = _lifetime.Token;
        try
        {
            OutgoingFrame? frame = first;
            while (true)
            {
                int size = FrameCodec.EncodedLength(frame!.Action?.Length ?? 0, frame.PayloadLength, _mac is not null);
                _batch.Add(frame);
                if (size > CoalesceBytes)
                {
                    if (used > 0)
                    {
                        await _stream.WriteAsync(buffer!, 0, used, token).ConfigureAwait(false);
                        used = 0;
                    }

                    await WriteLargeFrameAsync(frame, token).ConfigureAwait(false);
                }
                else
                {
                    buffer ??= ArrayPool<byte>.Shared.Rent(CoalesceBytes);
                    if (used + size > buffer.Length)
                    {
                        await _stream.WriteAsync(buffer, 0, used, token).ConfigureAwait(false);
                        used = 0;
                    }

                    used += FrameCodec.EncodeInto(buffer, used, frame.Kind, frame.Flags, ++_sendSequence, frame.CorrelationId, frame.TimeoutMs, frame.Action, frame.Prefix, frame.Payload, frame.PayloadOffset, frame.BodyLength, _mac);
                }

                total += size;

                // Each queued frame released the signal once, so taking a count claims the next frame.
                if (total >= CoalesceBytes || !_writeSignal.Wait(0) || !TryTakeOutgoing(out frame))
                {
                    break;
                }
            }

            if (used > 0)
            {
                await _stream.WriteAsync(buffer!, 0, used, token).ConfigureAwait(false);
            }

            if (_writeSignal.CurrentCount == 0)
            {
                await _stream.FlushAsync(token).ConfigureAwait(false);
            }

            Volatile.Write(ref _lastSentMs, MonotonicClock.NowMs);
            foreach (OutgoingFrame written in _batch)
            {
                written.Written?.TrySetResult(true);
            }
        }
        catch
        {
            foreach (OutgoingFrame failed in _batch)
            {
                failed.Written?.TrySetResult(false);
            }

            throw;
        }
        finally
        {
            // Every write of this batch has finished (or failed), so nothing reads the bodies any more.
            foreach (OutgoingFrame done in _batch)
            {
                done.ReleaseBody();
            }

            _batch.Clear();
            if (buffer is not null)
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }
    }

    /// <summary>
    /// Writes a large frame of an encrypted session. Encryption rewrites the action and payload, and the payload may be the
    /// caller's buffer or an event body shared by every subscriber, so the frame is copied into a pooled buffer and
    /// encrypted there.
    /// </summary>
    private async Task WriteEncryptedFrameAsync(OutgoingFrame frame, CancellationToken token)
    {
        int size = FrameCodec.EncodedLength(frame.Action?.Length ?? 0, frame.PayloadLength, signed: true);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(size);
        try
        {
            int length = FrameCodec.EncodeInto(buffer, 0, frame.Kind, frame.Flags, ++_sendSequence, frame.CorrelationId, frame.TimeoutMs, frame.Action, frame.Prefix, frame.Payload, frame.PayloadOffset, frame.BodyLength, _mac);
            await _stream.WriteAsync(buffer, 0, length, token).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <summary>
    /// Writes a frame larger than <see cref="CoalesceBytes"/> without copying its payload into a frame buffer: the header
    /// goes from a small pooled buffer, the payload straight from the caller's array, then the tag. With a MAC, the payload
    /// goes out in <see cref="WriteSliceSize"/> slices and the next slice is hashed while the previous one is being written,
    /// so the receiver (which hashes as data arrives) works in parallel with this side.
    /// </summary>
    private async Task WriteLargeFrameAsync(OutgoingFrame frame, CancellationToken token)
    {
        if (_mac is { Encrypts: true })
        {
            await WriteEncryptedFrameAsync(frame, token).ConfigureAwait(false);
            return;
        }

        int actionLength = frame.Action?.Length ?? 0;
        int prefixLength = frame.Prefix?.Length ?? 0;
        int headLength = FrameCodec.HeaderSize + actionLength + prefixLength;
        byte[] head = ArrayPool<byte>.Shared.Rent(headLength + 1 + FrameMac.TagSize);
        Task? pending = null;
        try
        {
            FrameCodec.WriteHeader(head, 0, frame.Kind, frame.Flags, ++_sendSequence, frame.CorrelationId, frame.TimeoutMs, actionLength, frame.PayloadLength);
            if (actionLength > 0)
            {
                Buffer.BlockCopy(frame.Action!, 0, head, FrameCodec.HeaderSize, actionLength);
            }

            if (prefixLength > 0)
            {
                Buffer.BlockCopy(frame.Prefix!, 0, head, FrameCodec.HeaderSize + actionLength, prefixLength);
            }

            byte[] payload = frame.Payload;
            int start = frame.PayloadOffset;
            int length = frame.BodyLength;
            if (_mac is { Incremental: false } oneShot)
            {
                // AES-GCM is fast enough to tag the whole frame before writing it, and needs it in one go: the head
                // (header, action, the payload's first byte) and the rest of the payload.
                int signedHead = headLength;
                int restStart = 0;
                if (prefixLength == 0 && length > 0)
                {
                    head[headLength] = payload[start];
                    signedHead++;
                    restStart = 1;
                }
                else if (prefixLength > 1)
                {
                    throw new InvalidOperationException("A payload prefix is at most one byte.");
                }

                oneShot.SignParts(head.AsSpan(0, signedHead), payload.AsSpan(start + restStart, length - restStart), head.AsSpan(headLength + 1, FrameMac.TagSize));
                pending = _stream.WriteAsync(head, 0, headLength, token);
                await pending.ConfigureAwait(false);
                pending = _stream.WriteAsync(payload, start, length, token);
                await pending.ConfigureAwait(false);
                pending = _stream.WriteAsync(head, headLength + 1, FrameMac.TagSize, token);
                await pending.ConfigureAwait(false);
                pending = null;
                return;
            }

            _mac?.AppendSend(head, 0, headLength);
            pending = _stream.WriteAsync(head, 0, headLength, token);

            int slice = _mac is null ? Math.Max(1, length) : WriteSliceSize;
            for (int offset = 0; offset < length; offset += slice)
            {
                int count = Math.Min(slice, length - offset);
                _mac?.AppendSend(payload, start + offset, count);
                await pending.ConfigureAwait(false);
                pending = _stream.WriteAsync(payload, start + offset, count, token);
            }

            if (_mac is not null)
            {
                _mac.FinishSend(head, headLength);
                await pending.ConfigureAwait(false);
                pending = _stream.WriteAsync(head, headLength, FrameMac.TagSize, token);
            }

            await pending.ConfigureAwait(false);
            pending = null;
        }
        finally
        {
            if (pending is not null)
            {
                // Don't give the header buffer back while a write may still read it.
                try
                {
                    await pending.ConfigureAwait(false);
                }
#pragma warning disable CA1031 // The original exception is the one that matters.
                catch
#pragma warning restore CA1031
                {
                }
            }

            ArrayPool<byte>.Shared.Return(head);
        }
    }

    private async Task CommandLoopAsync()
    {
        try
        {
            while (await _commandQueue.Reader.WaitToReadAsync(_lifetime.Token).ConfigureAwait(false))
            {
                while (_commandQueue.Reader.TryRead(out QueuedCommand? command))
                {
                    await RunCommandAsync(command).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private async Task RunCommandAsync(QueuedCommand command)
    {
        var context = new IpcCommandContext(this, command.Frame.Action);
        CancellationToken token = _lifetime.Token;
        try
        {
            await HandlerInvoker.Run(
                _options.HandlerSynchronizationContext,
                async () =>
                {
                    await command.Entry.InvokeAsync(command.Frame, context, token).ConfigureAwait(false);
                    return true;
                }).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
        }
#pragma warning disable CA1031 // Command handler failures are logged; there is nobody to report them to.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            _logger.Write(IpcLogLevel.Error, IpcEventIds.CommandHandlerFailed, $"Command handler for '{command.Frame.Action}' failed.", ex);
        }
        finally
        {
            command.Frame.Release();
            ReleaseInbound(command.Frame.PayloadLength);
        }
    }

    private long BufferedInboundLimit => Math.Max(_options.MaxBufferedInboundBytes, _options.MaxMessageSize);

    /// <summary>Counts a received payload against <see cref="IpcOptions.MaxBufferedInboundBytes"/>. False when it doesn't fit.</summary>
    private bool TryReserveInbound(int bytes)
    {
        if (bytes == 0)
        {
            return true;
        }

        if (Interlocked.Add(ref _bufferedInbound, bytes) > BufferedInboundLimit)
        {
            Interlocked.Add(ref _bufferedInbound, -bytes);
            return false;
        }

        return true;
    }

    private void ReleaseInbound(int bytes)
    {
        if (bytes != 0)
        {
            Interlocked.Add(ref _bufferedInbound, -bytes);
        }
    }

    private async Task KeepAliveLoopAsync()
    {
        TimeSpan interval = _options.KeepAliveInterval;
        if (interval == TimeSpan.Zero)
        {
            return;
        }

        long intervalMs = Math.Max(1, (long)interval.TotalMilliseconds);
        long deadAfterMs = intervalMs * _options.KeepAliveMissedLimit;
        int tickMs = (int)Math.Max(10, Math.Min(intervalMs / 2, 1000));
        try
        {
            while (true)
            {
                await Task.Delay(tickMs, _lifetime.Token).ConfigureAwait(false);
                long now = MonotonicClock.NowMs;
                if (now - Volatile.Read(ref _lastReceivedMs) > deadAfterMs)
                {
                    _logger.Write(IpcLogLevel.Warning, IpcEventIds.KeepAliveTimeout, $"{Peer} sent nothing for {deadAfterMs} ms.");
                    Close(IpcDisconnectReason.KeepAliveTimeout, null);
                    return;
                }

                if (now - Volatile.Read(ref _lastSentMs) >= intervalMs)
                {
                    EnqueueControl(new OutgoingFrame(FrameKind.Ping));
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    // ---------------------------------------------------------------- inbound requests and commands

    private void DispatchRequest(Frame frame)
    {
        // Permissions first, so a peer can't probe which actions exist.
        if (CheckPermission(frame) is byte[] denied)
        {
            frame.Release();
            SendResult(FrameKind.Response, frame.CorrelationId, denied);
            return;
        }

        if (!_requestHandlers.TryGet(frame.Action, out RequestHandlerEntry? entry))
        {
            frame.Release();
            _logger.Write(IpcLogLevel.Debug, IpcEventIds.RequestHandlerNotFound, $"No request handler for '{frame.Action}' (from {Peer}).");
            SendResult(FrameKind.Response, frame.CorrelationId, ResultCodec.EncodeFailure(IpcStatus.NotFound, IpcErrorCodes.None, $"No handler for action '{frame.Action}'."));
            return;
        }

        if (!_requestSlots.Wait(0))
        {
            frame.Release();
            _logger.Write(IpcLogLevel.Warning, IpcEventIds.RequestRejectedBusy, $"Rejected '{frame.Action}' from {Peer}: {_options.MaxConcurrentRequests} requests already running.");
            SendResult(FrameKind.Response, frame.CorrelationId, ResultCodec.EncodeFailure(IpcStatus.Busy, IpcErrorCodes.None, "Too many requests are running."));
            return;
        }

        if (!TryReserveInbound(frame.PayloadLength))
        {
            frame.Release();
            _requestSlots.Release();
            _logger.Write(IpcLogLevel.Warning, IpcEventIds.RequestRejectedBusy, $"Rejected '{frame.Action}' from {Peer}: more than {BufferedInboundLimit} bytes of request and command data are already held.");
            SendResult(FrameKind.Response, frame.CorrelationId, ResultCodec.EncodeFailure(IpcStatus.Busy, IpcErrorCodes.None, "Too much request data is waiting to be handled."));
            return;
        }

        var inbound = new InboundRequest(CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token));
        if (!_inbound.TryAdd(frame.CorrelationId, inbound))
        {
            inbound.Dispose();
            frame.Release();
            ReleaseInbound(frame.PayloadLength);
            _requestSlots.Release();
            throw new IpcProtocolViolationException($"Duplicate request id {frame.CorrelationId}.");
        }

        TimeSpan? limit = entry.Timeout;
        if (frame.TimeoutMs > 0)
        {
            TimeSpan callerDeadline = TimeSpan.FromMilliseconds(frame.TimeoutMs);
            limit = limit is TimeSpan own && own < callerDeadline ? own : callerDeadline;
        }

        if (limit is TimeSpan l)
        {
            inbound.TimeoutAfter(l);
        }

        _ = RunRequestAsync(frame, entry, inbound);
    }

    private async Task RunRequestAsync(Frame frame, RequestHandlerEntry entry, InboundRequest inbound)
    {
        byte[] result = ResultCodec.SuccessPrefix;
        OutgoingBody body = default;
        bool success = false;
        try
        {
            var context = new IpcRequestContext(this, frame.Action, frame.CorrelationId);
            CancellationToken token = inbound.Token;
            body = await HandlerInvoker.Run(_options.HandlerSynchronizationContext, () => entry.InvokeAsync(frame, context, token)).ConfigureAwait(false);
            if (body.Length > _peerMaxMessageSize)
            {
                body.Release();
                _logger.Write(IpcLogLevel.Error, IpcEventIds.RequestHandlerFailed, $"Response to '{frame.Action}' is {body.Length} bytes; {Peer} accepts at most {_peerMaxMessageSize}.");
                result = ResultCodec.EncodeFailure(IpcStatus.Error, IpcErrorCodes.SerializationFailed, "The response is larger than the caller accepts.");
            }
            else
            {
                success = true;
            }
        }
        catch (OperationCanceledException) when (inbound.IsCancellationRequested)
        {
            if (_lifetime.IsCancellationRequested || inbound.CancelledByPeer)
            {
                return; // nobody is waiting for a response
            }

            _logger.Write(IpcLogLevel.Warning, IpcEventIds.RequestTimedOut, $"Handler for '{frame.Action}' did not finish in time.");
            result = ResultCodec.EncodeFailure(IpcStatus.Timeout, IpcErrorCodes.None, "The handler did not finish in time.");
        }
        catch (IpcHandlerException ex)
        {
            result = ResultCodec.EncodeFailure(IpcStatus.Error, ex.ErrorCode, ex.Message);
        }
#pragma warning disable CA1031 // Handler failures are reported to the caller.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            _logger.Write(IpcLogLevel.Error, IpcEventIds.RequestHandlerFailed, $"Request handler for '{frame.Action}' failed.", ex);
            string message = _options.IncludeExceptionDetails ? ex.GetType().Name + ": " + ex.Message : "The request handler failed.";
            result = ResultCodec.EncodeFailure(IpcStatus.Error, IpcErrorCodes.HandlerFailed, message);
        }
        finally
        {
            _inbound.TryRemove(frame.CorrelationId, out _);
            inbound.Dispose();
            frame.Release();
            ReleaseInbound(frame.PayloadLength);
            _requestSlots.Release();
        }

        if (success)
        {
            // The status byte goes in front of the body without copying the body. Once queued, the write loop
            // releases a pooled body; if the frame isn't queued (session closing), release it here.
            var response = new OutgoingFrame(FrameKind.Response, frame.CorrelationId, body, prefix: ResultCodec.SuccessPrefix);
            if (!EnqueueControl(response))
            {
                response.ReleaseBody();
            }
        }
        else
        {
            SendResult(FrameKind.Response, frame.CorrelationId, result);
        }
    }

    private void DispatchCommand(Frame frame)
    {
        bool ack = frame.HasFlag(FrameFlags.AckRequired);
        if (CheckPermission(frame) is byte[] denied)
        {
            frame.Release();
            if (ack)
            {
                SendResult(FrameKind.CommandAck, frame.CorrelationId, denied);
            }

            return;
        }

        if (!_commandHandlers.TryGet(frame.Action, out CommandHandlerEntry? entry))
        {
            frame.Release();
            _logger.Write(IpcLogLevel.Debug, IpcEventIds.CommandHandlerNotFound, $"No command handler for '{frame.Action}' (from {Peer}).");
            if (ack)
            {
                SendResult(FrameKind.CommandAck, frame.CorrelationId, ResultCodec.EncodeFailure(IpcStatus.NotFound, IpcErrorCodes.None, $"No handler for action '{frame.Action}'."));
            }

            return;
        }

        if (!TryReserveInbound(frame.PayloadLength))
        {
            frame.Release();
            _logger.Write(IpcLogLevel.Warning, IpcEventIds.CommandHandlerFailed, $"Dropped command '{frame.Action}' from {Peer}: more than {BufferedInboundLimit} bytes of request and command data are already held.");
            if (ack)
            {
                SendResult(FrameKind.CommandAck, frame.CorrelationId, ResultCodec.EncodeFailure(IpcStatus.Busy, IpcErrorCodes.None, "Too much command data is waiting to be handled."));
            }

            return;
        }

        if (!_commandQueue.Writer.TryWrite(new QueuedCommand(frame, entry)))
        {
            frame.Release();
            ReleaseInbound(frame.PayloadLength);
            _logger.Write(IpcLogLevel.Warning, IpcEventIds.CommandHandlerFailed, $"Dropped command '{frame.Action}' from {Peer}: {_options.MaxQueuedCommands} commands already queued.");
            if (ack)
            {
                SendResult(FrameKind.CommandAck, frame.CorrelationId, ResultCodec.EncodeFailure(IpcStatus.Busy, IpcErrorCodes.None, "Too many commands are queued."));
            }

            return;
        }

        if (ack)
        {
            SendResult(FrameKind.CommandAck, frame.CorrelationId, ResultCodec.EncodeSuccess(Array.Empty<byte>()));
        }
    }

    internal void SendResult(FrameKind kind, long correlationId, byte[] payload)
        => EnqueueControl(new OutgoingFrame(kind, correlationId, payload));

    // ---------------------------------------------------------------- handle passing

    private void OnHandleFrame(Frame frame)
    {
        if (_connection is IIpcHandleChannel channel)
        {
            channel.OnHandleFrame(this, frame);
            return;
        }

        FrameKind answer = frame.Kind == FrameKind.HandleOffer ? FrameKind.HandleOfferResult : FrameKind.HandlePushResult;
        SendResult(answer, frame.CorrelationId, ResultCodec.EncodeFailure(IpcStatus.Denied, IpcErrorCodes.HandleNotAccepted, "This side can't receive handles over this transport."));
    }

    /// <summary>
    /// Sending side of handle passing: sends a <see cref="FrameKind.HandleOffer"/> or <see cref="FrameKind.HandlePush"/>
    /// frame and waits for the peer's result, within <see cref="IpcOptions.DefaultRequestTimeout"/>. Returns the result's body.
    /// </summary>
    internal async Task<IpcResult<byte[]>> ExchangeHandleFrameAsync(FrameKind kind, byte[] payload, CancellationToken cancellationToken)
    {
        if (!IsConnected)
        {
            return IpcResult<byte[]>.Failure(IpcStatus.Disconnected, IpcErrorCodes.None, "The session is closed.");
        }

        if ((_peerFeatures & IntegrityNegotiation.FeatureHandleFrames) == 0)
        {
            // An older peer would close the session on an unknown frame kind.
            return IpcResult<byte[]>.Failure(IpcStatus.Denied, IpcErrorCodes.HandleNotAccepted, "The peer's WinIPC version can't receive handles.");
        }

        Exchange exchange = await SendAndWaitAsync(kind, FrameFlags.None, null, payload, _options.DefaultRequestTimeout, cancellationToken).ConfigureAwait(false);
        if (exchange.Response is null)
        {
            return IpcResult<byte[]>.Failure(exchange.Status, IpcErrorCodes.None, exchange.Message);
        }

        try
        {
            if (!TryDecodeResult(exchange.Response, out DecodedResult result))
            {
                return IpcResult<byte[]>.Failure(IpcStatus.Disconnected, IpcErrorCodes.None, "The peer sent an invalid result and the session was closed.");
            }

            return result.Status == IpcStatus.Success
                ? IpcResult<byte[]>.Success(Copy(result.Body))
                : IpcResult<byte[]>.Failure(result.Status, result.ErrorCode, result.Message);
        }
        finally
        {
            exchange.Response.Release();
        }
    }

    /// <summary>Queues a control frame. Closes the session if the peer has stopped reading and the queue is full.</summary>
    private bool EnqueueControl(OutgoingFrame frame)
    {
        if (Interlocked.Increment(ref _controlPending) > _maxQueuedControlFrames)
        {
            Interlocked.Decrement(ref _controlPending);
            var ex = new IpcProtocolViolationException($"{Peer} is not reading: more than {_maxQueuedControlFrames} outgoing control frames are queued.");
            _logger.Write(IpcLogLevel.Warning, ex.EventId, ex.Message);
            Close(IpcDisconnectReason.ProtocolViolation, ex);
            return false;
        }

        if (!_controlQueue.Writer.TryWrite(frame))
        {
            Interlocked.Decrement(ref _controlPending);
            return false;
        }

        _writeSignal.Release();
        return true;
    }

    private async Task TrySendProtocolErrorAsync(string message)
    {
        var frame = new OutgoingFrame(FrameKind.ProtocolError, trackWrite: true);
        _ = message; // The reason stays in our log; the peer only learns that it broke the protocol.
        if (EnqueueControl(frame))
        {
            await Task.WhenAny(frame.Written!.Task, Task.Delay(200)).ConfigureAwait(false);
        }
    }

    // ---------------------------------------------------------------- outbound requests and commands

    async Task<IpcResult<TResponse>> IIpcRequestSender.SendAsync<TRequest, TResponse>(
        string action,
        TRequest request,
        IIpcSerializer<TRequest> requestSerializer,
        IIpcSerializer<TResponse> responseSerializer,
        TimeSpan? timeout,
        CancellationToken cancellationToken)
    {
        byte[] actionBytes = FrameCodec.EncodeAction(action);
        if (requestSerializer is null)
        {
            throw new ArgumentNullException(nameof(requestSerializer));
        }

        if (responseSerializer is null)
        {
            throw new ArgumentNullException(nameof(responseSerializer));
        }

        TimeSpan effective = timeout ?? (_options.ActionTimeouts.TryGetValue(action, out TimeSpan perAction) ? perAction : _options.DefaultRequestTimeout);
        IpcOptions.RequirePositive(effective, nameof(timeout));

        // From here on this call owns the serialized request (for an IpcPayload, its buffer): it is either handed to
        // SendAndWaitAsync, which releases it once written, or released here.
        OutgoingBody payload = OutgoingBody.Create(request, requestSerializer);
        Exchange exchange;
        bool handedOver = false;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!IsConnected)
            {
                return IpcResult<TResponse>.Failure(IpcStatus.Disconnected, IpcErrorCodes.None, "The session is closed.");
            }

            EnsureSendable(payload.Length);
            handedOver = true;
            exchange = await SendAndWaitAsync(FrameKind.Request, FrameFlags.None, actionBytes, payload, effective, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            if (!handedOver)
            {
                payload.Release();
            }
        }

        if (exchange.Response is null)
        {
            if (exchange.Status == IpcStatus.Timeout)
            {
                _logger.Write(IpcLogLevel.Warning, IpcEventIds.RequestTimedOut, $"Request '{action}' to {Peer} timed out after {effective}.");
            }

            return IpcResult<TResponse>.Failure(exchange.Status, IpcErrorCodes.None, exchange.Message);
        }

        try
        {
            if (!TryDecodeResult(exchange.Response, out DecodedResult result))
            {
                return IpcResult<TResponse>.Failure(IpcStatus.Disconnected, IpcErrorCodes.None, "The peer sent an invalid response and the session was closed.");
            }

            if (result.Status != IpcStatus.Success)
            {
                return IpcResult<TResponse>.Failure(result.Status, result.ErrorCode, result.Message);
            }

            try
            {
                return IpcResult<TResponse>.Success(ReadBody(exchange.Response, result.Body, responseSerializer));
            }
#pragma warning disable CA1031 // Any serializer failure becomes an error result.
            catch (Exception)
#pragma warning restore CA1031
            {
                return IpcResult<TResponse>.Failure(IpcStatus.Error, IpcErrorCodes.InvalidPayload, "The response could not be deserialized.");
            }
        }
        finally
        {
            // The response payload may be a pooled buffer; nothing refers to it once it is deserialized.
            exchange.Response.Release();
        }
    }

    async Task<IpcResult> IIpcCommandSender.SendAsync<T>(string action, T message, IIpcSerializer<T> serializer, bool requireAck, CancellationToken cancellationToken)
    {
        byte[] actionBytes = FrameCodec.EncodeAction(action);
        if (serializer is null)
        {
            throw new ArgumentNullException(nameof(serializer));
        }

        OutgoingBody payload = OutgoingBody.Create(message, serializer);
        bool handedOver = false;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!IsConnected)
            {
                return new IpcResult(IpcStatus.Disconnected, IpcErrorCodes.None, "The session is closed.");
            }

            EnsureSendable(payload.Length);
            handedOver = true;
            if (requireAck)
            {
                TimeSpan timeout = _options.ActionTimeouts.TryGetValue(action, out TimeSpan perAction) ? perAction : _options.DefaultRequestTimeout;
                return await SendAckedAsync(FrameKind.Command, actionBytes, payload, timeout, cancellationToken).ConfigureAwait(false);
            }

            return await SendUnackedAsync(FrameKind.Command, actionBytes, payload, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            if (!handedOver)
            {
                payload.Release();
            }
        }
    }

    /// <summary>Sends a frame with the AckRequired flag and waits for its result.</summary>
    private async Task<IpcResult> SendAckedAsync(FrameKind kind, byte[] actionBytes, OutgoingBody payload, TimeSpan timeout, CancellationToken cancellationToken)
    {
        Exchange exchange = await SendAndWaitAsync(kind, FrameFlags.AckRequired, actionBytes, payload, timeout, cancellationToken).ConfigureAwait(false);
        if (exchange.Response is null)
        {
            return new IpcResult(exchange.Status, IpcErrorCodes.None, exchange.Message);
        }

        try
        {
            if (!TryDecodeResult(exchange.Response, out DecodedResult result))
            {
                return new IpcResult(IpcStatus.Disconnected, IpcErrorCodes.None, "The peer sent an invalid acknowledgement and the session was closed.");
            }

            return new IpcResult(result.Status, result.ErrorCode, result.Message);
        }
        finally
        {
            exchange.Response.Release();
        }
    }

    /// <summary>Sends a frame and completes once it is written.</summary>
    /// <summary>Sends a frame without waiting for an answer. Takes ownership of <paramref name="payload"/>.</summary>
    private async Task<IpcResult> SendUnackedAsync(FrameKind kind, byte[] actionBytes, OutgoingBody payload, CancellationToken cancellationToken)
    {
        long id = Interlocked.Increment(ref _nextCorrelationId);
        var frame = new OutgoingFrame(kind, id, payload, actionBytes, trackWrite: true);
        if (!await EnqueueOwnedAsync(frame, cancellationToken).ConfigureAwait(false))
        {
            return new IpcResult(IpcStatus.Disconnected, IpcErrorCodes.None, "The session is closed.");
        }

        bool written = await frame.Written!.Task.WaitWithCancellationAsync(cancellationToken).ConfigureAwait(false);
        return written ? IpcResult.Success : new IpcResult(IpcStatus.Disconnected, IpcErrorCodes.None, "The session closed before the message was sent.");
    }

    // ---------------------------------------------------------------- events

    /// <summary>Client side: asks the host to send events on a topic. Waits for the host's answer.</summary>
    internal Task<IpcResult> SubscribeRemoteAsync(string topic, CancellationToken cancellationToken)
    {
        if (!IsConnected)
        {
            return Task.FromResult(new IpcResult(IpcStatus.Disconnected, IpcErrorCodes.None, "The session is closed."));
        }

        return SendAckedAsync(FrameKind.Subscribe, FrameCodec.EncodeAction(topic), Array.Empty<byte>(), _options.DefaultRequestTimeout, cancellationToken);
    }

    /// <summary>
    /// Client side: tells the host to stop sending events on a topic. Goes through the control queue, so it is written
    /// before any Subscribe queued after it.
    /// </summary>
    internal void UnsubscribeRemote(string topic)
    {
        if (IsConnected)
        {
            EnqueueControl(new OutgoingFrame(FrameKind.Unsubscribe, 0, null, FrameCodec.EncodeAction(topic)));
        }
    }

    /// <summary>Client side: publishes an event through the host.</summary>
    internal async Task<IpcResult> PublishRemoteAsync(string topic, byte[] body, bool requireAck, CancellationToken cancellationToken)
    {
        byte[] actionBytes = FrameCodec.EncodeAction(topic);
        cancellationToken.ThrowIfCancellationRequested();
        if (!IsConnected)
        {
            return new IpcResult(IpcStatus.Disconnected, IpcErrorCodes.None, "The session is closed.");
        }

        EnsureSendable(body.Length);
        return requireAck
            ? await SendAckedAsync(FrameKind.Publish, actionBytes, body, _options.DefaultRequestTimeout, cancellationToken).ConfigureAwait(false)
            : await SendUnackedAsync(FrameKind.Publish, actionBytes, body, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Host side: queues an event for this peer, applying the topic's limit and slow-consumer policy. Never blocks.
    /// Returns false when the event was dropped or the session is closed.
    /// </summary>
    /// <remarks>
    /// <paramref name="frame"/> may be queued on many sessions at once: an event frame has no lease to release and no
    /// write to report, and the write loop only reads it.
    /// </remarks>
    internal bool EnqueueEvent(string topic, OutgoingFrame frame, int limit, IpcSlowConsumerPolicy policy)
    {
        if (Volatile.Read(ref _closed) == 1)
        {
            return false;
        }

        EventEnqueueResult result = _eventOutbox.Enqueue(topic, frame, limit, policy);
        switch (result)
        {
            case EventEnqueueResult.Queued:
                _writeSignal.Release();
                return true;
            case EventEnqueueResult.QueuedDroppedOldest:
                _writeSignal.Release();
                _logger.Write(IpcLogLevel.Debug, IpcEventIds.EventDropped, $"Dropped the oldest queued event on '{topic}' for {Peer}: it isn't keeping up.");
                return true;
            case EventEnqueueResult.DroppedNewest:
                _logger.Write(IpcLogLevel.Debug, IpcEventIds.EventDropped, $"Dropped an event on '{topic}' for {Peer}: {limit} events already queued.");
                return false;
            case EventEnqueueResult.Overflow:
                // Stop queuing now, but close on the thread pool: the caller holds the topic's lock, and closing runs
                // the app's Disconnected handlers.
                _eventOutbox.Close();
                _logger.Write(IpcLogLevel.Warning, IpcEventIds.SlowConsumerDisconnected, $"Closing session {Id} with {Peer}: more than {limit} events queued on '{topic}'.");
                ThreadPool.QueueUserWorkItem(static state => ((IpcSession)state!).Close(IpcDisconnectReason.SlowConsumer, null), this);
                return false;
            default:
                return false;
        }
    }

    // ---------------------------------------------------------------- streams

    /// <summary>Sends a stream to the peer over the stream connection, opening it first if needed.</summary>
    internal async Task<IpcStreamResult> SendStreamAsync(string action, Stream source, string fileName, long totalSize, byte[] message, IpcStreamSendOptions? options, CancellationToken cancellationToken)
    {
        FrameCodec.EncodeAction(action);
        if (!IsConnected)
        {
            return new IpcStreamResult(options?.ResumeTransferId ?? 0, IpcStatus.Disconnected, IpcErrorCodes.None, "The session is closed.", 0);
        }

        if (message.Length > _peerMaxMessageSize)
        {
            throw new IpcException($"The stream message is {message.Length} bytes, but {Peer} accepts at most {_peerMaxMessageSize} bytes.");
        }

        StreamChannel channel;
        try
        {
            channel = await GetStreamChannelAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IpcHandshakeException or IOException or TimeoutException or ObjectDisposedException or IpcTransportException)
        {
            _logger.Write(IpcLogLevel.Warning, IpcEventIds.StreamChannelRejected, $"Opening the stream connection to {Peer} failed: {ex.Message}");
            return new IpcStreamResult(options?.ResumeTransferId ?? 0, IpcStatus.Disconnected, IpcErrorCodes.None, "Opening the stream connection failed: " + ex.Message, 0);
        }

        return await channel.SendAsync(action, source, fileName, totalSize, message, options, cancellationToken).ConfigureAwait(false);
    }

    private async Task<StreamChannel> GetStreamChannelAsync(CancellationToken cancellationToken)
    {
        StreamChannel? current = Volatile.Read(ref _channel);
        if (current is { IsOpen: true })
        {
            return current;
        }

        await _channelLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            current = Volatile.Read(ref _channel);
            if (current is { IsOpen: true })
            {
                return current;
            }

            if (StreamConnector is not null)
            {
                Exchange exchange = await SendAndWaitAsync(FrameKind.StreamTicketRequest, FrameFlags.None, null, Array.Empty<byte>(), _options.HandshakeTimeout, cancellationToken).ConfigureAwait(false);
                if (exchange.Response is null || !TryDecodeResult(exchange.Response, out DecodedResult ticket) || ticket.Status != IpcStatus.Success || ticket.Body.Count != StreamCodec.TicketSize)
                {
                    throw new IpcHandshakeException("The host didn't issue a stream ticket: " + exchange.Message);
                }

                return await ConnectChannelAsync(Copy(ticket.Body), cancellationToken).ConfigureAwait(false);
            }

            // Host: ask the client to connect, then wait for the connection to join.
            var waiter = new TaskCompletionSource<StreamChannel>(TaskCreationOptions.RunContinuationsAsynchronously);
            _channelWaiter = waiter;
            byte[] issued = TicketIssuer!(this);
            if (!EnqueueControl(new OutgoingFrame(FrameKind.StreamTicket, 0, ResultCodec.EncodeSuccess(issued))))
            {
                throw new IOException("The session is closed.");
            }

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetime.Token);
            timeout.CancelAfter(TimeSpan.FromTicks(_options.HandshakeTimeout.Ticks * 2));
            try
            {
                return await waiter.Task.WaitWithCancellationAsync(timeout.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new TimeoutException("The client didn't open the stream connection in time.");
            }
        }
        finally
        {
            _channelLock.Release();
        }
    }

    private async Task OpenChannelInBackgroundAsync(byte[] ticket)
    {
        try
        {
            await _channelLock.WaitAsync(_lifetime.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        try
        {
            if (Volatile.Read(ref _channel) is not { IsOpen: true })
            {
                await ConnectChannelAsync(ticket, _lifetime.Token).ConfigureAwait(false);
            }
        }
#pragma warning disable CA1031 // The host's send fails with its own timeout; log here.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            _logger.Write(IpcLogLevel.Warning, IpcEventIds.StreamChannelRejected, $"Opening the stream connection the host asked for failed: {ex.Message}");
        }
        finally
        {
            _channelLock.Release();
        }
    }

    /// <summary>Client side: opens the second connection and joins it to this session with the ticket.</summary>
    private async Task<StreamChannel> ConnectChannelAsync(byte[] ticket, CancellationToken cancellationToken)
    {
        IIpcConnection connection = await StreamConnector!(cancellationToken).ConfigureAwait(false);
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetime.Token);
            timeout.CancelAfter(_options.HandshakeTimeout);
            using CancellationTokenRegistration abort = timeout.Token.Register(static state => ((IIpcConnection)state!).Dispose(), connection);
            byte[] sessionKey = SessionKey ?? throw new IpcHandshakeException("The session has no key.");
            byte[] join = FrameCodec.Encode(FrameKind.StreamJoin, FrameFlags.None, 1, 0, 0, null, StreamCodec.EncodeJoin(ticket, HandshakeCrypto.StreamJoinProof(sessionKey, ticket), _options.StreamChunkSize));
            await connection.Stream.WriteAsync(join, 0, join.Length, timeout.Token).ConfigureAwait(false);
            await connection.Stream.FlushAsync(timeout.Token).ConfigureAwait(false);

            Frame? reply = await FrameCodec.ReadAsync(connection.Stream, new byte[FrameCodec.HeaderSize], 4096, timeout.Token).ConfigureAwait(false);
            if (reply is null || reply.Kind != FrameKind.StreamJoined || reply.Sequence != 1)
            {
                throw new IpcHandshakeException("The host didn't accept the stream connection.");
            }

            (bool accepted, int chunkSize, byte[] proof, string reason) = StreamCodec.DecodeJoined(reply.Payload);
            if (!accepted)
            {
                throw new IpcHandshakeException("The host refused the stream connection: " + reason);
            }

            if (!HandshakeCrypto.FixedTimeEquals(proof, HandshakeCrypto.StreamJoinedProof(sessionKey, ticket)))
            {
                throw new IpcHandshakeException("The stream connection was answered by a process that doesn't know the session key.");
            }

            if (chunkSize < IpcOptions.MinChunkSize || chunkSize > _options.StreamChunkSize)
            {
                throw new IpcHandshakeException($"The host chose an invalid chunk size {chunkSize}.");
            }

            int? hostPid = SafeIdentity(connection)?.ProcessId;
            if (hostPid is int pid && Peer.ProcessId is int expected && pid != expected)
            {
                throw new IpcHandshakeException($"The stream connection reached process {pid}, not the host (process {expected}).");
            }

            return Attach(connection, ticket, chunkSize, isHost: false);
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    /// <summary>Host side: a stream connection presented a valid ticket and proof for this session.</summary>
    internal bool TryAttachStreamChannel(IIpcConnection connection, byte[] ticket, int chunkSize)
    {
        if (!IsConnected || Volatile.Read(ref _channel) is { IsOpen: true })
        {
            return false;
        }

        StreamChannel channel = Attach(connection, ticket, chunkSize, isHost: true);
        _channelWaiter?.TrySetResult(channel);
        return true;
    }

    private StreamChannel Attach(IIpcConnection connection, byte[] ticket, int chunkSize, bool isHost)
    {
        var channel = new StreamChannel(this, connection, ticket, chunkSize, isHost);
        channel.Closed += c => Interlocked.CompareExchange(ref _channel, null, c);
        Volatile.Write(ref _channel, channel);
        channel.Start();
        if (Volatile.Read(ref _closed) == 1)
        {
            channel.Close(null);
        }

        _logger.Write(IpcLogLevel.Information, IpcEventIds.StreamChannelOpened, $"Stream connection for session {Id} with {Peer} opened ({chunkSize / 1024} KB chunks).");
        return channel;
    }

    private static byte[] Copy(ArraySegment<byte> segment)
    {
        byte[] copy = new byte[segment.Count];
        Buffer.BlockCopy(segment.Array!, segment.Offset, copy, 0, segment.Count);
        return copy;
    }

    private PeerIdentity? SafeIdentity(IIpcConnection connection)
    {
        try
        {
            return connection.ResolvePeerIdentity();
        }
#pragma warning disable CA1031 // Missing identity skips the check, like the primary connection.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            _logger.Write(IpcLogLevel.Debug, IpcEventIds.TransportError, "Reading the stream connection's peer identity failed.", ex);
            return null;
        }
    }

    /// <summary>Host side: tells the client the host ended its subscription (its access was revoked).</summary>
    internal void NotifyUnsubscribed(byte[] actionBytes) => EnqueueControl(new OutgoingFrame(FrameKind.Unsubscribe, 0, null, actionBytes));

    /// <summary>The event endpoint, if this side accepts the frame. <paramref name="host"/> null: either side.</summary>
    private IIpcEventEndpoint RequireEvents(Frame frame, bool? host)
    {
        if (_events is null || (host is bool h && _events.IsHost != h))
        {
            throw new IpcProtocolViolationException($"Unexpected {frame.Kind} frame after the handshake.");
        }

        return _events;
    }

    /// <summary>Sends a frame and waits for its answer. Takes ownership of <paramref name="payload"/>.</summary>
    private async Task<Exchange> SendAndWaitAsync(FrameKind kind, FrameFlags flags, byte[]? action, OutgoingBody payload, TimeSpan timeout, CancellationToken cancellationToken)
    {
        long id = Interlocked.Increment(ref _nextCorrelationId);
        uint timeoutMs = (uint)Math.Min(uint.MaxValue, Math.Ceiling(timeout.TotalMilliseconds));
        var frame = new OutgoingFrame(kind, id, payload, action, flags, kind == FrameKind.Request ? timeoutMs : 0);
        var waiter = new TaskCompletionSource<Frame>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[id] = waiter;

        using var timeoutSource = new CancellationTokenSource(timeout);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutSource.Token, _lifetime.Token);
        try
        {
            if (!await EnqueueOwnedAsync(frame, linked.Token).ConfigureAwait(false))
            {
                return new Exchange(null, IpcStatus.Disconnected, "The session is closed.");
            }

            using (linked.Token.Register(static state => ((TaskCompletionSource<Frame>)state!).TrySetCanceled(), waiter))
            {
                Frame response = await waiter.Task.ConfigureAwait(false);
                return new Exchange(response, IpcStatus.Success, string.Empty);
            }
        }
        catch (OperationCanceledException)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                SendCancel(kind, id);
                throw new OperationCanceledException("The operation was cancelled.", cancellationToken);
            }

            if (timeoutSource.IsCancellationRequested && !_lifetime.IsCancellationRequested)
            {
                SendCancel(kind, id);
                return new Exchange(null, IpcStatus.Timeout, $"No answer within {timeout}.");
            }

            return new Exchange(null, IpcStatus.Disconnected, "The session closed before the answer arrived.");
        }
        finally
        {
            _pending.TryRemove(id, out _);
        }
    }

    private void SendCancel(FrameKind kind, long id)
    {
        if (kind == FrameKind.Request)
        {
            EnqueueControl(new OutgoingFrame(FrameKind.Cancel, id));
        }
    }

    private async Task<bool> EnqueueAsync(OutgoingFrame frame, CancellationToken cancellationToken)
    {
        try
        {
            await _normalQueue.Writer.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
            _writeSignal.Release();
            return true;
        }
        catch (ChannelClosedException)
        {
            return false;
        }
    }

    /// <summary>
    /// Like <see cref="EnqueueAsync"/>, for a frame whose body this side owns: once queued, the write loop releases the
    /// body; if the frame never gets into the queue (closed or cancelled), it is released here.
    /// </summary>
    private async Task<bool> EnqueueOwnedAsync(OutgoingFrame frame, CancellationToken cancellationToken)
    {
        bool queued = false;
        try
        {
            queued = await EnqueueAsync(frame, cancellationToken).ConfigureAwait(false);
            return queued;
        }
        finally
        {
            if (!queued)
            {
                frame.ReleaseBody();
            }
        }
    }

    /// <summary>
    /// Deserializes a received body. For <see cref="IpcSerializers.Payload"/> the frame's buffer is handed over as it is,
    /// and the frame's own release becomes a no-op; otherwise the serializer reads the bytes in place.
    /// </summary>
    internal static T ReadBody<T>(Frame frame, ArraySegment<byte> body, IIpcSerializer<T> serializer)
    {
        if (serializer is IIpcPayloadTransfer<T> transfer && frame.TryDetach(out byte[] buffer, out bool pooled))
        {
            return transfer.Adopt(buffer, body.Offset, body.Count, pooled);
        }

        return serializer.Deserialize(body.AsSpan());
    }

    private bool TryDecodeResult(Frame frame, out DecodedResult result)
    {
        try
        {
            result = ResultCodec.Decode(frame.Payload, frame.PayloadLength);
            return true;
        }
        catch (IpcProtocolViolationException ex)
        {
            _logger.Write(IpcLogLevel.Warning, ex.EventId, $"Protocol violation by {Peer}: {ex.Message}");
            Close(IpcDisconnectReason.ProtocolViolation, ex);
            result = default;
            return false;
        }
    }

    private void EnsureSendable(int length)
    {
        if (length > _peerMaxMessageSize)
        {
            throw new IpcException($"The message is {length} bytes, but {Peer} accepts at most {_peerMaxMessageSize} bytes. Use a Stream for large data.");
        }
    }

    // ---------------------------------------------------------------- helpers

    private void ValidateSequence(Frame frame)
    {
        long expected = _receiveSequence + 1;
        if (frame.Sequence != expected)
        {
            throw new IpcProtocolViolationException($"Out-of-order frame: expected sequence {expected}, received {frame.Sequence}.");
        }

        _receiveSequence = expected;
    }

    private static void RequireAction(Frame frame)
    {
        if (frame.Action.Length == 0)
        {
            throw new IpcProtocolViolationException($"{frame.Kind} frame without an action name.");
        }
    }

    private static void RequireCorrelationId(Frame frame)
    {
        if (frame.CorrelationId <= 0)
        {
            throw new IpcProtocolViolationException($"{frame.Kind} frame without a valid id.");
        }
    }

    private readonly struct Exchange
    {
        public Exchange(Frame? response, IpcStatus status, string message)
        {
            Response = response;
            Status = status;
            Message = message;
        }

        public Frame? Response { get; }

        public IpcStatus Status { get; }

        public string Message { get; }
    }

    private sealed class QueuedCommand
    {
        public QueuedCommand(Frame frame, CommandHandlerEntry entry)
        {
            Frame = frame;
            Entry = entry;
        }

        public Frame Frame { get; }

        public CommandHandlerEntry Entry { get; }
    }

    private sealed class InboundRequest : IDisposable
    {
        private readonly CancellationTokenSource _source;
        private int _cancelledByPeer;
        private int _disposed;

        public InboundRequest(CancellationTokenSource source)
        {
            _source = source;
            Token = source.Token;
        }

        public CancellationToken Token { get; }

        public bool IsCancellationRequested => Token.IsCancellationRequested;

        public bool CancelledByPeer => Volatile.Read(ref _cancelledByPeer) == 1;

        public void TimeoutAfter(TimeSpan delay) => _source.CancelAfter(delay);

        /// <summary>
        /// Cancels on the thread pool, never on the read loop: cancellation callbacks and handler continuations
        /// may run inline, and must not stall reading or dispose the source while it is cancelling.
        /// </summary>
        public void CancelByPeer()
        {
            Volatile.Write(ref _cancelledByPeer, 1);
            ThreadPool.QueueUserWorkItem(static state => ((InboundRequest)state!).CancelCore(), this);
        }

        private void CancelCore()
        {
            if (Volatile.Read(ref _disposed) == 1)
            {
                return;
            }

            try
            {
                _source.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
#pragma warning disable CA1031 // A user's cancellation callback failing must not crash the thread pool.
            catch (AggregateException)
#pragma warning restore CA1031
            {
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _source.Dispose();
            }
        }
    }
}
