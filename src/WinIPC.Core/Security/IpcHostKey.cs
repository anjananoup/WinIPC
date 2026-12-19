using System;
using System.Security.Cryptography;
using System.Text;
using WinIPC.Protocol;

namespace WinIPC;

/// <summary>
/// The host's long-term signing key for <see cref="IpcHandshake.HostKey"/>: an ECDSA key on P-256. Clients pin its
/// <see cref="PublicKey"/> or <see cref="Fingerprint"/> with <see cref="IpcHandshake.PinnedHostKey(byte[][])"/>.
/// </summary>
/// <remarks>
/// <para><b>Where the key comes from:</b></para>
/// <list type="bullet">
/// <item><see cref="FromECDsa"/> with a key from a certificate store or a key container
/// (<c>X509Certificate2.GetECDsaPrivateKey()</c>). <b>Recommended:</b> a non-exportable key in the machine or service
/// account's store can't be copied by other processes of the same user, only used through the OS.</item>
/// <item><see cref="Create"/> and <see cref="ExportPrivateKey"/>, then <see cref="FromPrivateKey"/> on later runs.
/// <b>Risk:</b> the exported bytes are the key; anyone who reads them can act as the host. Store them protected (DPAPI
/// scoped to the service account, or a file only the host's account can read), never next to the client.</item>
/// </list>
/// <para>Signing happens once per handshake and takes tens of microseconds. Calls are serialized, so one key can serve
/// every connection.</para>
/// </remarks>
public sealed class IpcHostKey : IDisposable
{
    private const int CoordinateSize = 32;
    private readonly ECDsa _key;
    private readonly bool _ownsKey;
    private readonly object _gate = new();

    private IpcHostKey(ECDsa key, bool ownsKey)
    {
        ECParameters parameters = key.ExportParameters(includePrivateParameters: false);
        if (key.KeySize != 256 || parameters.Q.X is null || parameters.Q.Y is null || parameters.Q.X.Length > CoordinateSize || parameters.Q.Y.Length > CoordinateSize)
        {
            throw new ArgumentException("The host key must be an ECDSA key on the NIST P-256 curve.", nameof(key));
        }

        byte[] publicKey = new byte[KeyAgreement.PublicKeySize];
        publicKey[0] = 0x04;
        Buffer.BlockCopy(parameters.Q.X, 0, publicKey, 1 + CoordinateSize - parameters.Q.X.Length, parameters.Q.X.Length);
        Buffer.BlockCopy(parameters.Q.Y, 0, publicKey, 1 + (2 * CoordinateSize) - parameters.Q.Y.Length, parameters.Q.Y.Length);
        KeyAgreement.CheckPoint(publicKey); // rejects other 256-bit curves
        _key = key;
        _ownsKey = ownsKey;
        PublicKeyBytes = publicKey;
        Fingerprint = ToFingerprint(publicKey);
    }

    /// <summary>The public key clients pin: 65 bytes, an uncompressed P-256 point (0x04, X, Y). Returns a copy.</summary>
    public byte[] PublicKey => (byte[])PublicKeyBytes.Clone();

    /// <summary>SHA-256 of <see cref="PublicKey"/> as 64 lowercase hex digits; clients can pin this instead.</summary>
    public string Fingerprint { get; }

    internal byte[] PublicKeyBytes { get; }

    /// <summary>A new random key. Keep it with <see cref="ExportPrivateKey"/>, or clients will need a new pin.</summary>
    public static IpcHostKey Create() => new(ECDsa.Create(ECCurve.NamedCurves.nistP256), ownsKey: true);

    /// <summary>
    /// Uses an existing P-256 ECDSA key, for example a certificate's (<c>GetECDsaPrivateKey()</c>). The key may be
    /// non-exportable.
    /// </summary>
    /// <param name="key">The key; it must have its private part.</param>
    /// <param name="ownsKey">True to dispose <paramref name="key"/> with this object.</param>
    public static IpcHostKey FromECDsa(ECDsa key, bool ownsKey = false)
        => new(key ?? throw new ArgumentNullException(nameof(key)), ownsKey);

    /// <summary>Loads a key saved with <see cref="ExportPrivateKey"/>.</summary>
    /// <exception cref="ArgumentException">The bytes aren't a key in that format.</exception>
    public static IpcHostKey FromPrivateKey(byte[] privateKey)
    {
        if (privateKey is null || privateKey.Length != 3 * CoordinateSize)
        {
            throw new ArgumentException($"A saved host key is {3 * CoordinateSize} bytes (from IpcHostKey.ExportPrivateKey).", nameof(privateKey));
        }

        var parameters = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            D = Slice(privateKey, 0),
            Q = new ECPoint { X = Slice(privateKey, CoordinateSize), Y = Slice(privateKey, 2 * CoordinateSize) },
        };

        ECDsa key;
        try
        {
            key = ECDsa.Create(parameters);
        }
        catch (CryptographicException ex)
        {
            throw new ArgumentException("The saved host key is not a valid P-256 key.", nameof(privateKey), ex);
        }

        return new IpcHostKey(key, ownsKey: true);
    }

    /// <summary>
    /// The private key as 96 bytes (D, X, Y, big-endian), for <see cref="FromPrivateKey"/>. <b>Risk:</b> these bytes let
    /// anyone act as the host; protect them as you would a password.
    /// </summary>
    /// <exception cref="CryptographicException">The key is not exportable.</exception>
    public byte[] ExportPrivateKey()
    {
        ECParameters parameters = _key.ExportParameters(includePrivateParameters: true);
        byte[] result = new byte[3 * CoordinateSize];
        try
        {
            Buffer.BlockCopy(parameters.D!, 0, result, CoordinateSize - parameters.D!.Length, parameters.D.Length);
            Buffer.BlockCopy(PublicKeyBytes, 1, result, CoordinateSize, 2 * CoordinateSize);
            return result;
        }
        finally
        {
            if (parameters.D is not null)
            {
                Array.Clear(parameters.D, 0, parameters.D.Length);
            }
        }
    }

    /// <summary>The fingerprint of a 65-byte public key, as <see cref="Fingerprint"/> gives it.</summary>
    public static string ToFingerprint(byte[] publicKey)
    {
        if (publicKey is null)
        {
            throw new ArgumentNullException(nameof(publicKey));
        }

        byte[] hash = HandshakeCrypto.Hash(publicKey);
        var text = new StringBuilder(hash.Length * 2);
        foreach (byte b in hash)
        {
            text.Append(b.ToString("x2", System.Globalization.CultureInfo.InvariantCulture));
        }

        return text.ToString();
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (_ownsKey)
        {
            _key.Dispose();
        }
    }

    /// <inheritdoc />
    public override string ToString() => "IpcHostKey " + Fingerprint;

    /// <summary>Signs a SHA-256 hash; 64 bytes, r then s.</summary>
    internal byte[] SignHash(byte[] hash)
    {
        lock (_gate)
        {
            return _key.SignHash(hash);
        }
    }

    /// <summary>True when <paramref name="signature"/> (r then s) is the key's signature of <paramref name="hash"/>.</summary>
    internal static bool Verify(byte[] publicKey, byte[] hash, byte[] signature)
    {
        var parameters = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = Slice(publicKey, 1), Y = Slice(publicKey, 1 + CoordinateSize) },
        };

        try
        {
            using ECDsa key = ECDsa.Create(parameters);
            return key.VerifyHash(hash, signature);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static byte[] Slice(byte[] source, int offset)
    {
        byte[] result = new byte[CoordinateSize];
        Buffer.BlockCopy(source, offset, result, 0, CoordinateSize);
        return result;
    }
}
