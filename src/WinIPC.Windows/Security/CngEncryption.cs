using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using WinIPC.Protocol;

namespace WinIPC.Windows.Security;

/// <summary>AES-GCM frame encryption with CNG: the frame layout and nonces come from <see cref="GcmFrameCipherBase"/>.</summary>
internal sealed class CngGcmFrameCipher : GcmFrameCipherBase
{
    private const int StatusAuthTagMismatch = unchecked((int)0xC000A002);

    private readonly SafeBCryptKeyHandle _send;
    private readonly SafeBCryptKeyHandle _receive;

    public CngGcmFrameCipher(SafeBCryptAlgorithmHandle algorithm, byte[] sendKey, byte[] receiveKey)
    {
        _send = CngGcmFrameMac.ImportKey(algorithm, sendKey);
        try
        {
            _receive = CngGcmFrameMac.ImportKey(algorithm, receiveKey);
        }
        catch
        {
            _send.Dispose();
            throw;
        }
    }

    public override void Dispose()
    {
        _send.Dispose();
        _receive.Dispose();
    }

    /// <summary>Encrypts <paramref name="data"/> in place and writes the tag.</summary>
    internal static unsafe void Seal(SafeBCryptKeyHandle key, ReadOnlySpan<byte> nonce, Span<byte> data, ReadOnlySpan<byte> associatedData, Span<byte> tag)
    {
        fixed (byte* pNonce = nonce)
        fixed (byte* pData = data)
        fixed (byte* pAad = associatedData)
        fixed (byte* pTag = tag)
        {
            BCrypt.AuthenticatedCipherModeInfo info = Info(pNonce, nonce.Length, pAad, associatedData.Length, pTag);
            int status = BCrypt.BCryptEncrypt(key, data.IsEmpty ? null : pData, data.Length, &info, null, 0, data.IsEmpty ? null : pData, data.Length, out _, 0);
            if (status != 0)
            {
                throw new System.Security.Cryptography.CryptographicException($"BCryptEncrypt failed: 0x{status:X8}.");
            }
        }
    }

    /// <summary>Decrypts <paramref name="data"/> in place; false when the tag doesn't match.</summary>
    internal static unsafe bool Open(SafeBCryptKeyHandle key, ReadOnlySpan<byte> nonce, Span<byte> data, ReadOnlySpan<byte> associatedData, ReadOnlySpan<byte> tag)
    {
        fixed (byte* pNonce = nonce)
        fixed (byte* pData = data)
        fixed (byte* pAad = associatedData)
        fixed (byte* pTag = tag)
        {
            BCrypt.AuthenticatedCipherModeInfo info = Info(pNonce, nonce.Length, pAad, associatedData.Length, pTag);
            int status = BCrypt.BCryptDecrypt(key, data.IsEmpty ? null : pData, data.Length, &info, null, 0, data.IsEmpty ? null : pData, data.Length, out _, 0);
            if (status == StatusAuthTagMismatch)
            {
                return false;
            }

            if (status != 0)
            {
                throw new System.Security.Cryptography.CryptographicException($"BCryptDecrypt failed: 0x{status:X8}.");
            }

            return true;
        }
    }

    protected override void Seal(ReadOnlySpan<byte> nonce, Span<byte> data, ReadOnlySpan<byte> associatedData, Span<byte> tag)
        => Seal(_send, nonce, data, associatedData, tag);

    protected override bool Decrypt(ReadOnlySpan<byte> nonce, Span<byte> data, ReadOnlySpan<byte> associatedData, ReadOnlySpan<byte> tag)
        => Open(_receive, nonce, data, associatedData, tag);

    private static unsafe BCrypt.AuthenticatedCipherModeInfo Info(byte* nonce, int nonceLength, byte* aad, int aadLength, byte* tag) => new()
    {
        cbSize = sizeof(BCrypt.AuthenticatedCipherModeInfo),
        dwInfoVersion = BCrypt.AuthenticatedCipherModeInfoVersion,
        pbNonce = nonce,
        cbNonce = nonceLength,
        pbAuthData = aadLength == 0 ? null : aad,
        cbAuthData = aadLength,
        pbTag = tag,
        cbTag = FrameMac.TagSize,
    };
}

/// <summary>P-256 ECDH with CNG, for the netstandard2.0 build (which has no <c>ECDiffieHellman</c>).</summary>
internal sealed class CngKeyAgreement : KeyAgreement
{
    private const int PublicMagic = 0x314B4345;  // BCRYPT_ECDH_PUBLIC_P256_MAGIC, "ECK1"
    private const int PrivateMagic = 0x324B4345; // BCRYPT_ECDH_PRIVATE_P256_MAGIC, "ECK2"

    private readonly SafeBCryptAlgorithmHandle _algorithm;
    private readonly SafeBCryptKeyHandle _key;

    /// <summary>A fresh key pair.</summary>
    public unsafe CngKeyAgreement(SafeBCryptAlgorithmHandle algorithm)
    {
        _algorithm = algorithm;
        Check(BCrypt.BCryptGenerateKeyPair(algorithm, out _key, 256, 0), "BCryptGenerateKeyPair");
        try
        {
            Check(BCrypt.BCryptFinalizeKeyPair(_key, 0), "BCryptFinalizeKeyPair");
            PublicKey = ExportPublic(_key);
        }
        catch
        {
            _key.Dispose();
            throw;
        }
    }

    /// <summary>A known key pair (private scalar <paramref name="d"/>, public point <paramref name="publicKey"/>), for the known-answer test.</summary>
    internal unsafe CngKeyAgreement(SafeBCryptAlgorithmHandle algorithm, byte[] publicKey, byte[] d)
    {
        _algorithm = algorithm;
        byte[] blob = new byte[8 + (3 * CoordinateSize)];
        WriteHeader(blob, PrivateMagic);
        Buffer.BlockCopy(publicKey, 1, blob, 8, 2 * CoordinateSize);
        Buffer.BlockCopy(d, 0, blob, 8 + (2 * CoordinateSize), CoordinateSize);
        _key = Import(algorithm, BCrypt.EccPrivateBlob, blob);
        PublicKey = publicKey;
    }

    public override byte[] PublicKey { get; }

    public override void Dispose() => _key.Dispose();

    protected override unsafe byte[] Derive(byte[] peerPublicKey)
    {
        byte[] blob = new byte[8 + (2 * CoordinateSize)];
        WriteHeader(blob, PublicMagic);
        Buffer.BlockCopy(peerPublicKey, 1, blob, 8, 2 * CoordinateSize);
        using SafeBCryptKeyHandle peer = Import(_algorithm, BCrypt.EccPublicBlob, blob);
        Check(BCrypt.BCryptSecretAgreement(_key, peer, out SafeBCryptSecretHandle secret, 0), "BCryptSecretAgreement");
        using (secret)
        {
            // KDF "HASH" with SHA-256 and nothing prepended or appended: SHA-256 of the shared X coordinate, big-endian,
            // the same as ECDiffieHellman.DeriveKeyFromHash on .NET 8.
            const string hashName = "SHA256";
            byte[] derived = new byte[32];
            fixed (char* pHash = hashName)
            fixed (byte* pDerived = derived)
            {
                var buffer = new BCrypt.BCryptBuffer { cbBuffer = (hashName.Length + 1) * 2, BufferType = BCrypt.KdfHashAlgorithm, pvBuffer = pHash };
                var list = new BCrypt.BCryptBufferDesc { ulVersion = 0, cBuffers = 1, pBuffers = &buffer };
                Check(BCrypt.BCryptDeriveKey(secret, BCrypt.KdfHash, &list, pDerived, derived.Length, out int written, 0), "BCryptDeriveKey");
                if (written != derived.Length)
                {
                    throw new System.Security.Cryptography.CryptographicException("BCryptDeriveKey returned an unexpected length.");
                }
            }

            return derived;
        }
    }

    private static unsafe byte[] ExportPublic(SafeBCryptKeyHandle key)
    {
        byte[] blob = new byte[8 + (2 * CoordinateSize)];
        fixed (byte* pBlob = blob)
        {
            Check(BCrypt.BCryptExportKey(key, IntPtr.Zero, BCrypt.EccPublicBlob, pBlob, blob.Length, out int written, 0), "BCryptExportKey");
            if (written != blob.Length || BitConverter.ToInt32(blob, 0) != PublicMagic || BitConverter.ToInt32(blob, 4) != CoordinateSize)
            {
                throw new System.Security.Cryptography.CryptographicException("BCryptExportKey returned an unexpected key blob.");
            }
        }

        byte[] key65 = new byte[PublicKeySize];
        key65[0] = 0x04;
        Buffer.BlockCopy(blob, 8, key65, 1, 2 * CoordinateSize);
        return key65;
    }

    private static unsafe SafeBCryptKeyHandle Import(SafeBCryptAlgorithmHandle algorithm, string blobType, byte[] blob)
    {
        fixed (byte* pBlob = blob)
        {
            int status = BCrypt.BCryptImportKeyPair(algorithm, IntPtr.Zero, blobType, out SafeBCryptKeyHandle key, pBlob, blob.Length, 0);
            if (status != 0)
            {
                key.Dispose();
                throw new System.Security.Cryptography.CryptographicException($"BCryptImportKeyPair failed: 0x{status:X8}.");
            }

            return key;
        }
    }

    private static void WriteHeader(byte[] blob, int magic)
    {
        // BCRYPT_ECCKEY_BLOB: magic and key size, little-endian (Windows is little-endian).
        BitConverter.GetBytes(magic).CopyTo(blob, 0);
        BitConverter.GetBytes(CoordinateSize).CopyTo(blob, 4);
    }

    private static void Check(int status, string function)
    {
        if (status != 0)
        {
            throw new System.Security.Cryptography.CryptographicException($"{function} failed: 0x{status:X8}.");
        }
    }
}

/// <summary>A CNG secret agreement handle.</summary>
internal sealed class SafeBCryptSecretHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    public SafeBCryptSecretHandle()
        : base(true)
    {
    }

    protected override bool ReleaseHandle() => BCrypt.BCryptDestroySecret(handle) == 0;
}
