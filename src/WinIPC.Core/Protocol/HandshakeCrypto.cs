using System;
using System.Security.Cryptography;
using System.Text;

namespace WinIPC.Protocol;

/// <summary>Proofs and key derivation for the handshake. HMAC-SHA256 throughout.</summary>
internal static class HandshakeCrypto
{
    private static readonly byte[] HostProofLabel = Encoding.ASCII.GetBytes("WinIPC/1 host proof");
    private static readonly byte[] ClientProofLabel = Encoding.ASCII.GetBytes("WinIPC/1 client proof");
    private static readonly byte[] SessionLabel = Encoding.ASCII.GetBytes("WinIPC/1 session key");
    private static readonly byte[] ClientToHostLabel = Encoding.ASCII.GetBytes("WinIPC/1 client to host");
    private static readonly byte[] HostToClientLabel = Encoding.ASCII.GetBytes("WinIPC/1 host to client");
    private static readonly byte[] StreamJoinLabel = Encoding.ASCII.GetBytes("WinIPC/1 stream join");
    private static readonly byte[] StreamJoinedLabel = Encoding.ASCII.GetBytes("WinIPC/1 stream joined");
    private static readonly byte[] StreamKeyLabel = Encoding.ASCII.GetBytes("WinIPC/1 stream key");
    private static readonly byte[] GcmKeyLabel = Encoding.ASCII.GetBytes("WinIPC/1 aes-gcm frame key");
    private static readonly byte[] PinnedHostKeyLabel = Encoding.ASCII.GetBytes("WinIPC/1 pinned host key");
    private static readonly byte[] GcmCipherKeyLabel = Encoding.ASCII.GetBytes("WinIPC/1 aes-gcm cipher key");

    public static byte[] RandomBytes(int count)
    {
        byte[] bytes = new byte[count];
        using (var rng = RandomNumberGenerator.Create())
        {
            rng.GetBytes(bytes);
        }

        return bytes;
    }

    /// <summary>SHA-256 over the concatenated parts.</summary>
    public static byte[] Hash(params byte[][] parts)
    {
        using SHA256 sha = SHA256.Create();
        foreach (byte[] part in parts)
        {
            sha.TransformBlock(part, 0, part.Length, null, 0);
        }

        sha.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
        return sha.Hash!;
    }

    /// <summary>
    /// The host proves it knows the key before the client reveals anything about it. Covers the client's Hello (and so
    /// its nonce) and the host's nonce, so it can't be replayed to another client.
    /// </summary>
    public static byte[] HostProof(byte[] key, byte[] helloPayload, byte[] hostNonce)
        => Mac(key, HostProofLabel, Hash(helloPayload), hostNonce);

    /// <summary>
    /// What the host signs in the pinned-host-key handshake: the client's Hello (and so its nonce), the host's nonce, its
    /// long-term public key and its fresh key-agreement key. The rest of HelloAck is covered by the transcript, which
    /// goes into the session key.
    /// </summary>
    public static byte[] PinnedHostHash(byte[] helloPayload, byte[] hostNonce, byte[] hostPublicKey, byte[] agreementKey)
        => Hash(PinnedHostKeyLabel, Hash(helloPayload), hostNonce, hostPublicKey, agreementKey);

    /// <summary>The client's proof covers the whole transcript (Hello and HelloAck).</summary>
    public static byte[] ClientProof(byte[] key, byte[] transcriptHash) => Mac(key, ClientProofLabel, transcriptHash);

    /// <summary>
    /// The session key mixes the host's fresh secret, the transcript, and the mode's shared secret (if any), so a party
    /// that lacks the shared secret can't derive it even if it saw every handshake byte. Encrypted sessions also mix in
    /// the ECDH secret (<paramref name="agreedSecret"/>), which no handshake byte reveals.
    /// </summary>
    public static byte[] SessionKey(byte[] hostSecret, byte[] transcriptHash, byte[]? modeSecret, byte[]? agreedSecret = null)
        => agreedSecret is null
            ? Mac(hostSecret, SessionLabel, transcriptHash, modeSecret ?? Array.Empty<byte>())
            : Mac(hostSecret, SessionLabel, transcriptHash, modeSecret ?? Array.Empty<byte>(), agreedSecret);

    public static (byte[] ClientToHost, byte[] HostToClient) DirectionKeys(byte[] sessionKey)
        => (Mac(sessionKey, ClientToHostLabel), Mac(sessionKey, HostToClientLabel));

    /// <summary>The client proves a stream connection belongs to the session: it knows the session key and the ticket.</summary>
    public static byte[] StreamJoinProof(byte[] sessionKey, byte[] ticket) => Mac(sessionKey, StreamJoinLabel, ticket);

    /// <summary>The host proves the same, so a stream connection can't be answered by another process.</summary>
    public static byte[] StreamJoinedProof(byte[] sessionKey, byte[] ticket) => Mac(sessionKey, StreamJoinedLabel, ticket);

    /// <summary>The stream connection's own key; its direction keys come from <see cref="DirectionKeys"/>.</summary>
    public static byte[] StreamKey(byte[] sessionKey, byte[] ticket) => Mac(sessionKey, StreamKeyLabel, ticket);

    /// <summary>The AES-256-GCM key for one direction, derived from that direction's key.</summary>
    public static byte[] GcmKey(byte[] directionKey) => Mac(directionKey, GcmKeyLabel);

    /// <summary>The AES-256-GCM encryption key for one direction (<see cref="IpcEncryption"/>), derived from that direction's key.</summary>
    public static byte[] GcmCipherKey(byte[] directionKey) => Mac(directionKey, GcmCipherKeyLabel);

    /// <summary>Compares in time that depends only on the length.</summary>
    public static bool FixedTimeEquals(byte[] a, byte[] b)
    {
        if (a.Length != b.Length)
        {
            return false;
        }

        int diff = 0;
        for (int i = 0; i < a.Length; i++)
        {
            diff |= a[i] ^ b[i];
        }

        return diff == 0;
    }

    private static byte[] Mac(byte[] key, params byte[][] parts)
    {
        using var hmac = new HMACSHA256(key);
        foreach (byte[] part in parts)
        {
            hmac.TransformBlock(part, 0, part.Length, null, 0);
        }

        hmac.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
        return hmac.Hash!;
    }
}

/// <summary>
/// Per-frame authentication: a 16-byte tag over the whole frame as sent (header, action and payload), appended to the
/// frame. Each direction has its own key, so a frame can't be reflected back to its sender; the sequence number inside
/// the header stops replay and reordering. Not thread-safe: one reader and one writer use it.
/// </summary>
internal abstract class FrameMac : IDisposable
{
    public const int TagSize = 16;

    /// <summary>
    /// True when a frame can be signed and checked piece by piece as it is written or read
    /// (<see cref="AppendSend"/>, <see cref="AppendReceive"/>). Otherwise the whole frame is needed at once.
    /// </summary>
    public abstract bool Incremental { get; }

    /// <summary>The algorithm.</summary>
    public abstract IpcMessageIntegrity Integrity { get; }

    /// <summary>
    /// True when signing encrypts the frame's action and payload in place and checking decrypts them
    /// (<see cref="GcmFrameCipherBase"/>). Such a MAC changes the buffers it is given.
    /// </summary>
    public virtual bool Encrypts => false;

    /// <summary>Creates the MAC for a negotiated algorithm (<see cref="IpcMessageIntegrity.Hmac"/> or <see cref="IpcMessageIntegrity.AesGcm"/>).</summary>
    public static FrameMac Create(IpcMessageIntegrity integrity, byte[] sendKey, byte[] receiveKey) => Create(integrity, encrypt: false, sendKey, receiveKey);

    /// <summary>Creates the MAC, or with <paramref name="encrypt"/> the AES-GCM cipher, for a negotiated session.</summary>
    public static FrameMac Create(IpcMessageIntegrity integrity, bool encrypt, byte[] sendKey, byte[] receiveKey)
    {
        if (encrypt)
        {
            if (integrity != IpcMessageIntegrity.AesGcm)
            {
                throw new ArgumentException("Encryption uses AES-GCM.", nameof(integrity));
            }

#if NET
            if (GcmFrameMac.IsSupported)
            {
                return new GcmFrameCipher(HandshakeCrypto.GcmCipherKey(sendKey), HandshakeCrypto.GcmCipherKey(receiveKey));
            }
#else
            if (PlatformAesGcmCipher is { } cipher)
            {
                return cipher(HandshakeCrypto.GcmCipherKey(sendKey), HandshakeCrypto.GcmCipherKey(receiveKey));
            }
#endif
            throw new ArgumentException("AES-GCM encryption is not available here.", nameof(encrypt));
        }

        switch (integrity)
        {
            case IpcMessageIntegrity.Hmac:
                return new HmacFrameMac(sendKey, receiveKey);
#if NET
            case IpcMessageIntegrity.AesGcm when GcmFrameMac.IsSupported:
                return new GcmFrameMac(HandshakeCrypto.GcmKey(sendKey), HandshakeCrypto.GcmKey(receiveKey));
#else
            case IpcMessageIntegrity.AesGcm when PlatformAesGcm is { } platform:
                return platform(HandshakeCrypto.GcmKey(sendKey), HandshakeCrypto.GcmKey(receiveKey));
#endif
            default:
                throw new ArgumentException($"Message integrity {integrity} is not available here.", nameof(integrity));
        }
    }

#if !NET
    private static Func<byte[], byte[], FrameMac>? _platformAesGcm;

    /// <summary>
    /// The netstandard2.0 build has no AES-GCM of its own. WinIPC.Windows sets this, when its named-pipe transport is
    /// created, to a factory for AES-GCM frame tags through Windows CNG; it takes the send and receive keys. Set once,
    /// before any handshake that should offer AES-GCM.
    /// </summary>
    internal static Func<byte[], byte[], FrameMac>? PlatformAesGcm
    {
        get => System.Threading.Volatile.Read(ref _platformAesGcm);
        set => System.Threading.Volatile.Write(ref _platformAesGcm, value);
    }

    private static Func<byte[], byte[], FrameMac>? _platformAesGcmCipher;

    /// <summary>
    /// Like <see cref="PlatformAesGcm"/>, for AES-GCM encryption (<see cref="GcmFrameCipherBase"/>). Set with it, together
    /// with <c>KeyAgreement.PlatformKeyAgreement</c>.
    /// </summary>
    internal static Func<byte[], byte[], FrameMac>? PlatformAesGcmCipher
    {
        get => System.Threading.Volatile.Read(ref _platformAesGcmCipher);
        set => System.Threading.Volatile.Write(ref _platformAesGcmCipher, value);
    }

#endif
    /// <summary>True when this build and machine can use <see cref="IpcMessageIntegrity.AesGcm"/>.</summary>
    public static bool AesGcmSupported
    {
        get
        {
#if NET
            return GcmFrameMac.IsSupported;
#else
            return PlatformAesGcm is not null;
#endif
        }
    }

    /// <summary>
    /// True when this build and machine can encrypt sessions (<see cref="IpcEncryption"/>): AES-GCM encryption and P-256
    /// key agreement are both available.
    /// </summary>
    public static bool EncryptionSupported
    {
        get
        {
#if NET
            return GcmFrameMac.IsSupported && KeyAgreement.IsSupported;
#else
            return PlatformAesGcmCipher is not null && KeyAgreement.IsSupported;
#endif
        }
    }

    /// <summary>Writes the tag of buffer[0..length) into buffer[length..length+16).</summary>
    public void Sign(byte[] buffer, int length) => Sign(buffer, 0, length);

    /// <summary>Writes the tag of the frame at buffer[offset..offset+length) into the 16 bytes that follow it.</summary>
    public abstract void Sign(byte[] buffer, int offset, int length);

    /// <summary>
    /// Writes the tag of a frame given as two parts: <paramref name="head"/> (header, action and the payload's first
    /// byte, if any) and <paramref name="rest"/> (the rest of the payload).
    /// </summary>
    public abstract void SignParts(ReadOnlySpan<byte> head, ReadOnlySpan<byte> rest, Span<byte> tag);

    /// <summary>Adds part of an outgoing frame. Call <see cref="FinishSend"/> after the last part. Needs <see cref="Incremental"/>.</summary>
    public virtual void AppendSend(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    /// <summary>Writes the tag of everything appended since the last frame into destination[offset..offset+16).</summary>
    public virtual void FinishSend(byte[] destination, int offset) => throw new NotSupportedException();

    public bool Verify(byte[] header, byte[] action, byte[] payload, byte[] tag) => Verify(header, action, payload, payload.Length, tag);

    /// <summary>Checks a frame whose payload is the first <paramref name="payloadLength"/> bytes of <paramref name="payload"/>.</summary>
    public abstract bool Verify(byte[] header, byte[] action, byte[] payload, int payloadLength, ReadOnlySpan<byte> tag);

    /// <summary>Checks the frame at buffer[offset..offset+length) against the 16-byte tag that follows it.</summary>
    public abstract bool VerifyContiguous(byte[] buffer, int offset, int length);

    /// <summary>Adds part of an incoming frame as it arrives. Call <see cref="FinishReceive"/> after the last part. Needs <see cref="Incremental"/>.</summary>
    public virtual void AppendReceive(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    /// <summary>Checks <paramref name="tag"/> against everything appended since the last frame.</summary>
    public virtual bool FinishReceive(ReadOnlySpan<byte> tag) => throw new NotSupportedException();

    public abstract void Dispose();

    /// <summary>Compares two 16-byte tags in constant time.</summary>
    protected static bool TagsEqual(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual)
    {
#if NET
        return CryptographicOperations.FixedTimeEquals(expected.Slice(0, TagSize), actual.Slice(0, TagSize));
#else
        int diff = 0;
        for (int i = 0; i < TagSize; i++)
        {
            diff |= expected[i] ^ actual[i];
        }

        return diff == 0;
#endif
    }
}

/// <summary>
/// HMAC-SHA256 truncated to 16 bytes. Works on every target framework and can be computed while a frame is still being
/// written or read.
/// </summary>
internal sealed class HmacFrameMac : FrameMac
{
    private const int HashSize = 32;

    // IncrementalHash keeps the keyed state between frames, so a frame costs no key setup and (on .NET 8) no allocation.
    private readonly IncrementalHash _send;
    private readonly IncrementalHash _receive;

    public HmacFrameMac(byte[] sendKey, byte[] receiveKey)
    {
        _send = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, sendKey);
        _receive = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, receiveKey);
    }

    public override bool Incremental => true;

    public override IpcMessageIntegrity Integrity => IpcMessageIntegrity.Hmac;

    public override void Sign(byte[] buffer, int offset, int length)
    {
        _send.AppendData(buffer, offset, length);
        FinishSend(buffer, offset + length);
    }

    public override void SignParts(ReadOnlySpan<byte> head, ReadOnlySpan<byte> rest, Span<byte> tag)
    {
#if NET
        _send.AppendData(head);
        _send.AppendData(rest);
        Span<byte> hash = stackalloc byte[HashSize];
        _send.TryGetHashAndReset(hash, out _);
        hash.Slice(0, TagSize).CopyTo(tag);
#else
        _send.AppendData(head.ToArray());
        _send.AppendData(rest.ToArray());
        _send.GetHashAndReset().AsSpan(0, TagSize).CopyTo(tag);
#endif
    }

    public override void AppendSend(byte[] buffer, int offset, int count) => _send.AppendData(buffer, offset, count);

    public override void FinishSend(byte[] destination, int offset)
    {
#if NET
        Span<byte> hash = stackalloc byte[HashSize];
        _send.TryGetHashAndReset(hash, out _);
        hash.Slice(0, TagSize).CopyTo(destination.AsSpan(offset));
#else
        byte[] hash = _send.GetHashAndReset();
        Buffer.BlockCopy(hash, 0, destination, offset, TagSize);
#endif
    }

    public override bool Verify(byte[] header, byte[] action, byte[] payload, int payloadLength, ReadOnlySpan<byte> tag)
    {
        _receive.AppendData(header, 0, header.Length);
        _receive.AppendData(action, 0, action.Length);
        _receive.AppendData(payload, 0, payloadLength);
        return FinishReceive(tag);
    }

    public override bool VerifyContiguous(byte[] buffer, int offset, int length)
    {
        _receive.AppendData(buffer, offset, length);
        return FinishReceive(buffer.AsSpan(offset + length, TagSize));
    }

    public override void AppendReceive(byte[] buffer, int offset, int count) => _receive.AppendData(buffer, offset, count);

    public override bool FinishReceive(ReadOnlySpan<byte> tag)
    {
#if NET
        Span<byte> expected = stackalloc byte[HashSize];
        _receive.TryGetHashAndReset(expected, out _);
        return TagsEqual(expected, tag);
#else
        return TagsEqual(_receive.GetHashAndReset(), tag);
#endif
    }

    public override void Dispose()
    {
        _send.Dispose();
        _receive.Dispose();
    }
}

/// <summary>
/// AES-256-GCM used as a MAC (the tag is GMAC over the frame), with the frame's sequence number as the nonce. Runs at
/// memory speed on CPUs with AES instructions, about 15 times faster than HMAC-SHA256. The frame is split in two:
/// the head (header, action and the payload's first byte) is the "plaintext" whose ciphertext is thrown away, the rest
/// of the payload is the associated data; the tag covers both. A nonce is never reused under a key: each session and
/// stream connection has its own keys, and the sender's sequence number only grows.
/// </summary>
/// <remarks>
/// This class splits frames and builds nonces; a subclass supplies the AES-GCM primitive: <c>GcmFrameMac</c>
/// (.NET 8's <c>AesGcm</c>) or, for the netstandard2.0 build on Windows, the CNG one in WinIPC.Windows. Both must give
/// the same tag for the same input, so peers on different builds interoperate.
/// </remarks>
internal abstract class GcmFrameMacBase : FrameMac
{
    /// <summary>Header, the longest action and one payload byte.</summary>
    protected const int MaxHeadLength = FrameCodec.HeaderSize + FrameCodec.MaxActionLength + 1;

    /// <summary>The nonce's size in bytes.</summary>
    internal const int NonceSize = 12;

    public sealed override bool Incremental => false;

    public sealed override IpcMessageIntegrity Integrity => IpcMessageIntegrity.AesGcm;

    public sealed override void Sign(byte[] buffer, int offset, int length)
    {
        int headLength = HeadLength(buffer.AsSpan(offset, FrameCodec.HeaderSize), length - FrameCodec.HeaderSize);
        Span<byte> frame = buffer.AsSpan(offset, length);
        SignParts(frame.Slice(0, headLength), frame.Slice(headLength), buffer.AsSpan(offset + length, TagSize));
    }

    public sealed override void SignParts(ReadOnlySpan<byte> head, ReadOnlySpan<byte> rest, Span<byte> tag)
    {
        Span<byte> nonce = stackalloc byte[NonceSize];
        Nonce(head, nonce);
        ComputeTag(send: true, nonce, head, rest, tag);
    }

    public sealed override bool VerifyContiguous(byte[] buffer, int offset, int length)
    {
        int headLength = HeadLength(buffer.AsSpan(offset, FrameCodec.HeaderSize), length - FrameCodec.HeaderSize);
        if (headLength > length)
        {
            return false; // the header's action length doesn't fit the frame: it can't be the frame that was signed
        }

        ReadOnlySpan<byte> frame = buffer.AsSpan(offset, length);
        ReadOnlySpan<byte> head = frame.Slice(0, headLength);
        Span<byte> nonce = stackalloc byte[NonceSize];
        Nonce(head, nonce);
        Span<byte> expected = stackalloc byte[TagSize];
        ComputeTag(send: false, nonce, head, frame.Slice(headLength), expected);
        return TagsEqual(expected, buffer.AsSpan(offset + length, TagSize));
    }

    public sealed override bool Verify(byte[] header, byte[] action, byte[] payload, int payloadLength, ReadOnlySpan<byte> tag)
    {
        Span<byte> head = stackalloc byte[MaxHeadLength];
        int first = payloadLength > 0 ? 1 : 0;
        int headLength = FrameCodec.HeaderSize + action.Length + first;
        header.AsSpan(0, FrameCodec.HeaderSize).CopyTo(head);
        action.AsSpan().CopyTo(head.Slice(FrameCodec.HeaderSize));
        if (first == 1)
        {
            head[FrameCodec.HeaderSize + action.Length] = payload[0];
        }

        Span<byte> nonce = stackalloc byte[NonceSize];
        Nonce(head, nonce);
        Span<byte> expected = stackalloc byte[TagSize];
        ComputeTag(send: false, nonce, head.Slice(0, headLength), payload.AsSpan(first, payloadLength - first), expected);
        return TagsEqual(expected, tag);
    }

    /// <summary>
    /// AES-GCM-encrypts <paramref name="head"/> (at most <see cref="MaxHeadLength"/> bytes; the ciphertext is thrown
    /// away) with <paramref name="associatedData"/>, under the send or the receive key, and writes the 16-byte tag.
    /// </summary>
    protected abstract void ComputeTag(bool send, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> head, ReadOnlySpan<byte> associatedData, Span<byte> tag);

    /// <summary>The head's length: header, action and the payload's first byte.</summary>
    private static int HeadLength(ReadOnlySpan<byte> header, int actionAndPayloadLength)
    {
        int actionLength = System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(6));
        return FrameCodec.HeaderSize + actionLength + (actionAndPayloadLength > actionLength ? 1 : 0);
    }

    /// <summary>Four zero bytes, then the frame's 8-byte sequence number from the header.</summary>
    internal static void Nonce(ReadOnlySpan<byte> head, Span<byte> nonce)
    {
        nonce.Slice(0, 4).Clear();
        head.Slice(8, 8).CopyTo(nonce.Slice(4));
    }
}

#if NET
/// <summary>AES-GCM frame tags with .NET 8's <see cref="AesGcm"/>.</summary>
internal sealed class GcmFrameMac : GcmFrameMacBase
{
    private readonly AesGcm _send;
    private readonly AesGcm _receive;

    public GcmFrameMac(byte[] sendKey, byte[] receiveKey)
    {
        _send = new AesGcm(sendKey, TagSize);
        _receive = new AesGcm(receiveKey, TagSize);
    }

    /// <summary>AES-GCM is available and hardware accelerated.</summary>
    public static bool IsSupported =>
        AesGcm.IsSupported
        && ((System.Runtime.Intrinsics.X86.Aes.IsSupported && System.Runtime.Intrinsics.X86.Pclmulqdq.IsSupported)
            || System.Runtime.Intrinsics.Arm.Aes.IsSupported);

    public override void Dispose()
    {
        _send.Dispose();
        _receive.Dispose();
    }

    protected override void ComputeTag(bool send, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> head, ReadOnlySpan<byte> associatedData, Span<byte> tag)
    {
        Span<byte> discarded = stackalloc byte[MaxHeadLength];
        (send ? _send : _receive).Encrypt(nonce, head, discarded.Slice(0, head.Length), tag, associatedData);
    }
}
#endif
