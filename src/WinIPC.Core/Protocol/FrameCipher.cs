using System;
using System.Buffers;
using System.Numerics;
using System.Security.Cryptography;

namespace WinIPC.Protocol;

/// <summary>
/// AES-256-GCM encryption of frames (<see cref="IpcEncryption"/>). The frame header is the associated data; the action
/// and payload are encrypted in place, so a frame keeps its size and layout; the 16-byte GCM tag takes the place of the
/// frame tag. The nonce is the frame's sequence number, as in <see cref="GcmFrameMacBase"/>, under keys of their own
/// (<see cref="HandshakeCrypto.GcmCipherKey"/>), so a nonce never repeats under a key.
/// </summary>
/// <remarks>
/// Encrypting changes the frame's bytes, so this only works on buffers WinIPC owns: <see cref="SignParts"/> (used to tag
/// a payload in the caller's buffer) isn't supported, and the session copies such frames into a pooled buffer instead.
/// A subclass supplies the primitive: <c>GcmFrameCipher</c> (.NET 8's <c>AesGcm</c>) or, on the netstandard2.0 build,
/// CNG through WinIPC.Windows. Both give the same bytes, so peers on different builds interoperate.
/// </remarks>
internal abstract class GcmFrameCipherBase : FrameMac
{
    public sealed override bool Incremental => false;

    public sealed override bool Encrypts => true;

    public sealed override IpcMessageIntegrity Integrity => IpcMessageIntegrity.AesGcm;

    /// <summary>Encrypts buffer[offset+header..offset+length) in place and writes the tag after it.</summary>
    public sealed override void Sign(byte[] buffer, int offset, int length)
    {
        ReadOnlySpan<byte> header = buffer.AsSpan(offset, FrameCodec.HeaderSize);
        Span<byte> nonce = stackalloc byte[GcmFrameMacBase.NonceSize];
        GcmFrameMacBase.Nonce(header, nonce);
        Seal(nonce, buffer.AsSpan(offset + FrameCodec.HeaderSize, length - FrameCodec.HeaderSize), header, buffer.AsSpan(offset + length, TagSize));
    }

    public sealed override void SignParts(ReadOnlySpan<byte> head, ReadOnlySpan<byte> rest, Span<byte> tag)
        => throw new NotSupportedException("An encrypted frame is encrypted in place; copy it into a buffer WinIPC owns first.");

    /// <summary>Checks and decrypts, in place, the frame at buffer[offset..offset+length). False when the tag is wrong.</summary>
    public sealed override bool VerifyContiguous(byte[] buffer, int offset, int length)
    {
        if (length < FrameCodec.HeaderSize)
        {
            return false;
        }

        return Open(buffer.AsSpan(offset, FrameCodec.HeaderSize), buffer.AsSpan(offset + FrameCodec.HeaderSize, length - FrameCodec.HeaderSize), buffer.AsSpan(offset + length, TagSize));
    }

    /// <summary>
    /// Checks and decrypts a frame read in parts: the action and payload arrays are decrypted in place. They are
    /// ciphertext as one block, so they go through a pooled buffer. A caller that can read the action and payload into
    /// one buffer should use <see cref="Open"/> instead.
    /// </summary>
    public sealed override bool Verify(byte[] header, byte[] action, byte[] payload, int payloadLength, ReadOnlySpan<byte> tag)
    {
        int total = action.Length + payloadLength;
        byte[] work = ArrayPool<byte>.Shared.Rent(Math.Max(total, 1));
        try
        {
            Buffer.BlockCopy(action, 0, work, 0, action.Length);
            Buffer.BlockCopy(payload, 0, work, action.Length, payloadLength);
            if (!Open(header.AsSpan(0, FrameCodec.HeaderSize), work.AsSpan(0, total), tag))
            {
                return false;
            }

            Buffer.BlockCopy(work, 0, action, 0, action.Length);
            Buffer.BlockCopy(work, action.Length, payload, 0, payloadLength);
            return true;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(work);
        }
    }

    /// <summary>Checks <paramref name="tag"/> and decrypts <paramref name="data"/> (action, then payload) in place.</summary>
    public bool Open(ReadOnlySpan<byte> header, Span<byte> data, ReadOnlySpan<byte> tag)
    {
        Span<byte> nonce = stackalloc byte[GcmFrameMacBase.NonceSize];
        GcmFrameMacBase.Nonce(header, nonce);
        return Decrypt(nonce, data, header, tag);
    }

    /// <summary>Encrypts <paramref name="data"/> in place under the send key and writes the tag.</summary>
    protected abstract void Seal(ReadOnlySpan<byte> nonce, Span<byte> data, ReadOnlySpan<byte> associatedData, Span<byte> tag);

    /// <summary>
    /// Decrypts <paramref name="data"/> in place under the receive key. False, with <paramref name="data"/> unspecified,
    /// when the tag doesn't match.
    /// </summary>
    protected abstract bool Decrypt(ReadOnlySpan<byte> nonce, Span<byte> data, ReadOnlySpan<byte> associatedData, ReadOnlySpan<byte> tag);
}

#if NET
/// <summary>AES-GCM frame encryption with .NET 8's <see cref="AesGcm"/>.</summary>
internal sealed class GcmFrameCipher : GcmFrameCipherBase
{
    private readonly AesGcm _send;
    private readonly AesGcm _receive;

    public GcmFrameCipher(byte[] sendKey, byte[] receiveKey)
    {
        _send = new AesGcm(sendKey, TagSize);
        _receive = new AesGcm(receiveKey, TagSize);
    }

    public override void Dispose()
    {
        _send.Dispose();
        _receive.Dispose();
    }

    protected override void Seal(ReadOnlySpan<byte> nonce, Span<byte> data, ReadOnlySpan<byte> associatedData, Span<byte> tag)
        => _send.Encrypt(nonce, data, data, tag, associatedData);

    protected override bool Decrypt(ReadOnlySpan<byte> nonce, Span<byte> data, ReadOnlySpan<byte> associatedData, ReadOnlySpan<byte> tag)
    {
        try
        {
            _receive.Decrypt(nonce, data, tag, data, associatedData);
            return true;
        }
        catch (CryptographicException)
        {
            return false; // AuthenticationTagMismatchException; the session closes on it
        }
    }
}
#endif

/// <summary>
/// Ephemeral ECDH on P-256 for encrypted sessions (docs/PROTOCOL.md §4): each side sends a fresh public key, and the
/// shared secret is mixed into the session key, so the keys can't be derived from the bytes of the handshake.
/// </summary>
/// <remarks>
/// The .NET 8 build uses <c>ECDiffieHellman</c>; the netstandard2.0 build, which has no ECDH of its own, uses CNG through
/// WinIPC.Windows (<c>PlatformKeyAgreement</c>). Both produce SHA-256 of the shared X coordinate, big-endian, so
/// they interoperate. The peer's point is checked against the curve here, whatever the provider does.
/// </remarks>
internal abstract class KeyAgreement : IDisposable
{
    /// <summary>An uncompressed point: 0x04, then X and Y, 32 bytes each, big-endian.</summary>
    public const int PublicKeySize = 65;

    protected const int CoordinateSize = 32;

    // P-256 (FIPS 186-4 D.1.2.3): y^2 = x^3 - 3x + b mod p.
    private static readonly BigInteger P = Parse("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
    private static readonly BigInteger B = Parse("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b");

#if NET
    private static readonly Lazy<bool> Supported = new(Probe);
#else
    private static Func<KeyAgreement>? _platform;

    /// <summary>
    /// Set by WinIPC.Windows, with <see cref="FrameMac.PlatformAesGcmCipher"/>, to a factory for ECDH through Windows CNG.
    /// </summary>
    internal static Func<KeyAgreement>? PlatformKeyAgreement
    {
        get => System.Threading.Volatile.Read(ref _platform);
        set => System.Threading.Volatile.Write(ref _platform, value);
    }
#endif

    /// <summary>True when this build and machine have P-256 ECDH.</summary>
    public static bool IsSupported
    {
        get
        {
#if NET
            return Supported.Value;
#else
            return PlatformKeyAgreement is not null;
#endif
        }
    }

    /// <summary>This side's public key, <see cref="PublicKeySize"/> bytes.</summary>
    public abstract byte[] PublicKey { get; }

    /// <summary>A key pair for one handshake.</summary>
    public static KeyAgreement Create()
    {
#if NET
        return new EcdhKeyAgreement();
#else
        return PlatformKeyAgreement?.Invoke() ?? throw new PlatformNotSupportedException("P-256 key agreement is not available here.");
#endif
    }

    /// <summary>SHA-256 of the shared secret with the peer's public key.</summary>
    /// <exception cref="IpcProtocolViolationException">The peer's key is malformed or not a point on the curve.</exception>
    public byte[] DeriveSecret(byte[] peerPublicKey)
    {
        CheckPoint(peerPublicKey);
        try
        {
            return Derive(peerPublicKey);
        }
        catch (CryptographicException ex)
        {
            throw new IpcProtocolViolationException("The peer's key-agreement public key was refused: " + ex.Message);
        }
    }

    public abstract void Dispose();

    /// <summary>The provider's derivation, for a key already checked by <see cref="CheckPoint"/>.</summary>
    protected abstract byte[] Derive(byte[] peerPublicKey);

    /// <summary>Throws unless <paramref name="key"/> is an uncompressed P-256 point on the curve (not the point at infinity).</summary>
    internal static void CheckPoint(byte[]? key)
    {
        if (key is null || key.Length != PublicKeySize || key[0] != 0x04)
        {
            throw new IpcProtocolViolationException("The peer's key-agreement public key is malformed.");
        }

        BigInteger x = Coordinate(key, 1);
        BigInteger y = Coordinate(key, 1 + CoordinateSize);
        if (x >= P || y >= P)
        {
            throw new IpcProtocolViolationException("The peer's key-agreement public key is out of range.");
        }

        BigInteger left = BigInteger.ModPow(y, 2, P);
        BigInteger right = ((BigInteger.ModPow(x, 3, P) - (3 * x) + B) % P + P) % P;
        if (left != right)
        {
            throw new IpcProtocolViolationException("The peer's key-agreement public key is not a point on P-256.");
        }
    }

    private static BigInteger Coordinate(byte[] key, int offset)
    {
        // BigInteger wants little-endian with a sign byte.
        byte[] little = new byte[CoordinateSize + 1];
        for (int i = 0; i < CoordinateSize; i++)
        {
            little[i] = key[offset + CoordinateSize - 1 - i];
        }

        return new BigInteger(little);
    }

    private static BigInteger Parse(string hex) => BigInteger.Parse("0" + hex, System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture);

#if NET
    private static bool Probe()
    {
        try
        {
            using KeyAgreement a = Create();
            using KeyAgreement b = Create();
            return a.DeriveSecret(b.PublicKey).AsSpan().SequenceEqual(b.DeriveSecret(a.PublicKey));
        }
#pragma warning disable CA1031 // Any failure (no provider) means "not supported".
        catch (Exception)
#pragma warning restore CA1031
        {
            return false;
        }
    }
#endif
}

#if NET
/// <summary>P-256 ECDH with .NET 8's <see cref="ECDiffieHellman"/>.</summary>
internal sealed class EcdhKeyAgreement : KeyAgreement
{
    private readonly ECDiffieHellman _ecdh;

    public EcdhKeyAgreement()
    {
        _ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        ECPoint q = _ecdh.ExportParameters(includePrivateParameters: false).Q;
        byte[] key = new byte[PublicKeySize];
        key[0] = 0x04;
        q.X.AsSpan().CopyTo(key.AsSpan(1 + CoordinateSize - q.X!.Length));
        q.Y.AsSpan().CopyTo(key.AsSpan(1 + (2 * CoordinateSize) - q.Y!.Length));
        PublicKey = key;
    }

    public override byte[] PublicKey { get; }

    public override void Dispose() => _ecdh.Dispose();

    protected override byte[] Derive(byte[] peerPublicKey)
    {
        var parameters = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = peerPublicKey.AsSpan(1, CoordinateSize).ToArray(), Y = peerPublicKey.AsSpan(1 + CoordinateSize, CoordinateSize).ToArray() },
        };
        using ECDiffieHellman peer = ECDiffieHellman.Create(parameters);
        return _ecdh.DeriveKeyFromHash(peer.PublicKey, HashAlgorithmName.SHA256);
    }
}
#endif
