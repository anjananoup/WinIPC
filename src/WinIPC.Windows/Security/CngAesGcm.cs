using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using WinIPC.Protocol;

namespace WinIPC.Windows.Security;

/// <summary>
/// AES-256-GCM frame tags and encryption, and P-256 key agreement, through Windows CNG (<c>bcrypt.dll</c>), for the
/// netstandard2.0 build of WinIPC, which has neither of its own (.NET Framework 4.6.2 to 4.8.1, and .NET Core apps that
/// pick the netstandard2.0 assets). Gives the same bytes as the .NET 8 build, so peers on either build interoperate.
/// </summary>
/// <remarks>
/// The named-pipe transport calls <see cref="Register"/> when it is created. CNG uses the CPU's AES instructions where
/// they exist (every x64 CPU since about 2010). Before registering, a known-answer test checks that CNG gives the
/// expected tag; if CNG is missing or wrong, nothing is registered and <see cref="IpcMessageIntegrity.Auto"/> stays on
/// HMAC-SHA256. Encryption is registered only if CNG also decrypts and agrees on keys as expected
/// (<see cref="EncryptionAvailable"/>); otherwise sessions stay unencrypted, and <see cref="IpcEncryption.Required"/> fails.
/// </remarks>
internal static class CngAesGcm
{
    private static readonly object Gate = new();
    private static bool _checked;
    private static SafeBCryptAlgorithmHandle? _algorithm;
    private static SafeBCryptAlgorithmHandle? _ecdh;

    /// <summary>True when CNG's AES-GCM works on this machine. Checked once.</summary>
    public static bool IsAvailable
    {
        get
        {
            lock (Gate)
            {
                if (!_checked)
                {
                    _algorithm = TryOpen();
                    _ecdh = _algorithm is null ? null : TryOpenEcdh(_algorithm);
                    _checked = true;
                }

                return _algorithm is not null;
            }
        }
    }

    /// <summary>True when CNG's AES-GCM encryption and P-256 key agreement work on this machine. Checked once.</summary>
    public static bool EncryptionAvailable
    {
        get
        {
            lock (Gate)
            {
                return IsAvailable && _ecdh is not null;
            }
        }
    }

    /// <summary>
    /// On the netstandard2.0 build, makes AES-GCM frame tags, and encryption where it works, available to WinIPC through
    /// CNG. Does nothing on the .NET 8 build, which has its own. Safe to call more than once.
    /// </summary>
    public static void Register()
    {
#if !NET
        if (FrameMac.PlatformAesGcm is null && IsAvailable)
        {
            // Encryption first, so a handshake that sees AES-GCM also sees encryption if this machine has it.
            if (EncryptionAvailable)
            {
                KeyAgreement.PlatformKeyAgreement = static () => CreateKeyAgreement();
                FrameMac.PlatformAesGcmCipher = static (sendKey, receiveKey) => CreateCipher(sendKey, receiveKey);
            }

            FrameMac.PlatformAesGcm = static (sendKey, receiveKey) => Create(sendKey, receiveKey);
        }
#endif
    }

    /// <summary>Creates an AES-GCM frame cipher with 32-byte send and receive keys. Needs <see cref="EncryptionAvailable"/>.</summary>
    public static FrameMac CreateCipher(byte[] sendKey, byte[] receiveKey)
    {
        if (!EncryptionAvailable)
        {
            throw new PlatformNotSupportedException("AES-GCM encryption through Windows CNG is not available here.");
        }

        return new CngGcmFrameCipher(_algorithm!, sendKey, receiveKey);
    }

    /// <summary>Creates a fresh P-256 key pair. Needs <see cref="EncryptionAvailable"/>.</summary>
    public static KeyAgreement CreateKeyAgreement()
    {
        if (!EncryptionAvailable)
        {
            throw new PlatformNotSupportedException("P-256 key agreement through Windows CNG is not available here.");
        }

        return new CngKeyAgreement(_ecdh!);
    }

    /// <summary>Creates a frame MAC with 32-byte send and receive keys. Needs <see cref="IsAvailable"/>.</summary>
    public static FrameMac Create(byte[] sendKey, byte[] receiveKey)
    {
        if (!IsAvailable)
        {
            throw new PlatformNotSupportedException("AES-GCM through Windows CNG is not available here.");
        }

        return new CngGcmFrameMac(_algorithm!, sendKey, receiveKey);
    }

    private static SafeBCryptAlgorithmHandle? TryOpen()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            return null;
        }

        SafeBCryptAlgorithmHandle? algorithm = null;
        try
        {
            int status = BCrypt.BCryptOpenAlgorithmProvider(out algorithm, BCrypt.AesAlgorithm, null, 0);
            if (status != 0 || algorithm.IsInvalid)
            {
                algorithm.Dispose();
                return null;
            }

            if (!SetGcmMode(algorithm) || !PassesKnownAnswerTest(algorithm))
            {
                algorithm.Dispose();
                return null;
            }

            return algorithm;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            algorithm?.Dispose();
            return null;
        }
    }

    /// <summary>
    /// Opens CNG's P-256 ECDH and checks, with known answers, both it and in-place AES-GCM encryption and decryption.
    /// Null when either is missing or wrong.
    /// </summary>
    private static SafeBCryptAlgorithmHandle? TryOpenEcdh(SafeBCryptAlgorithmHandle aes)
    {
        SafeBCryptAlgorithmHandle? ecdh = null;
        try
        {
            if (!PassesCipherKnownAnswerTest(aes))
            {
                return null;
            }

            int status = BCrypt.BCryptOpenAlgorithmProvider(out ecdh, BCrypt.EcdhP256Algorithm, null, 0);
            if (status != 0 || ecdh.IsInvalid || !PassesKeyAgreementKnownAnswerTest(ecdh))
            {
                ecdh.Dispose();
                return null;
            }

            return ecdh;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or System.Security.Cryptography.CryptographicException or IpcProtocolViolationException)
        {
            ecdh?.Dispose();
            return null;
        }
    }

    /// <summary>GCM test case 16 again, in place: the expected ciphertext, then the plaintext back, then a refused tag.</summary>
    private static bool PassesCipherKnownAnswerTest(SafeBCryptAlgorithmHandle algorithm)
    {
        byte[] key = Hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
        byte[] nonce = Hex("cafebabefacedbaddecaf888");
        byte[] plain = Hex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
        byte[] cipher = Hex("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662");
        byte[] aad = Hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        byte[] expectedTag = Hex("76fc6ece0f4e1768cddf8853bb2d551b");

        using SafeBCryptKeyHandle handle = CngGcmFrameMac.ImportKey(algorithm, key);
        byte[] data = (byte[])plain.Clone();
        byte[] tag = new byte[FrameMac.TagSize];
        CngGcmFrameCipher.Seal(handle, nonce, data, aad, tag);
        if (!data.AsSpan().SequenceEqual(cipher) || !tag.AsSpan().SequenceEqual(expectedTag))
        {
            return false;
        }

        if (!CngGcmFrameCipher.Open(handle, nonce, data, aad, tag) || !data.AsSpan().SequenceEqual(plain))
        {
            return false;
        }

        tag[0] ^= 1;
        return !CngGcmFrameCipher.Open(handle, nonce, (byte[])cipher.Clone(), aad, tag);
    }

    /// <summary>RFC 5903 §8.1 (ECDH on P-256): the initiator's key and the responder's public key give SHA-256 of the shared X.</summary>
    private static bool PassesKeyAgreementKnownAnswerTest(SafeBCryptAlgorithmHandle ecdh)
    {
        byte[] initiator = Hex("04" + "dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180" + "5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3");
        byte[] d = Hex("c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433");
        byte[] responder = Hex("04" + "d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63" + "56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab");
        byte[] expected = Hex("0519dc09b36efad1d00aef1d5b53b100202eb910b5de0dede75f190a357a367d"); // SHA-256(girx)

        using var known = new CngKeyAgreement(ecdh, initiator, d);
        if (!known.DeriveSecret(responder).AsSpan().SequenceEqual(expected))
        {
            return false;
        }

        using var a = new CngKeyAgreement(ecdh);
        using var b = new CngKeyAgreement(ecdh);
        return a.DeriveSecret(b.PublicKey).AsSpan().SequenceEqual(b.DeriveSecret(a.PublicKey));
    }

    private static byte[] Hex(string hex)
    {
        byte[] bytes = new byte[hex.Length / 2];
        for (int i = 0; i < bytes.Length; i++)
        {
            bytes[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
        }

        return bytes;
    }

    private static unsafe bool SetGcmMode(SafeBCryptAlgorithmHandle algorithm)
    {
        const string mode = BCrypt.ChainingModeGcm;
        fixed (char* value = mode)
        {
            // The value is a NUL-terminated UTF-16 string; its size includes the terminator.
            return BCrypt.BCryptSetProperty(algorithm, BCrypt.ChainingModeProperty, (byte*)value, (mode.Length + 1) * 2, 0) == 0;
        }
    }

    /// <summary>
    /// Test cases 14 and 16 of the GCM specification (McGrew and Viega), both AES-256: a zero key, IV and plaintext with
    /// no associated data, then a 60-byte plaintext with 20 bytes of associated data, which is how frames use it.
    /// </summary>
    private static bool PassesKnownAnswerTest(SafeBCryptAlgorithmHandle algorithm)
    {
        byte[] tag14 = { 0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9, 0x19 };
        byte[] tag16 = { 0x76, 0xfc, 0x6e, 0xce, 0x0f, 0x4e, 0x17, 0x68, 0xcd, 0xdf, 0x88, 0x53, 0xbb, 0x2d, 0x55, 0x1b };
        byte[] key16 =
        {
            0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
            0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
        };
        byte[] iv16 = { 0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88 };
        byte[] plain16 =
        {
            0xd9, 0x31, 0x32, 0x25, 0xf8, 0x84, 0x06, 0xe5, 0xa5, 0x59, 0x09, 0xc5, 0xaf, 0xf5, 0x26, 0x9a,
            0x86, 0xa7, 0xa9, 0x53, 0x15, 0x34, 0xf7, 0xda, 0x2e, 0x4c, 0x30, 0x3d, 0x8a, 0x31, 0x8a, 0x72,
            0x1c, 0x3c, 0x0c, 0x95, 0x95, 0x68, 0x09, 0x53, 0x2f, 0xcf, 0x0e, 0x24, 0x49, 0xa6, 0xb5, 0x25,
            0xb1, 0x6a, 0xed, 0xf5, 0xaa, 0x0d, 0xe6, 0x57, 0xba, 0x63, 0x7b, 0x39,
        };
        byte[] data16 = { 0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef, 0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef, 0xab, 0xad, 0xda, 0xd2 };

        byte[] tag = new byte[FrameMac.TagSize];
        using (SafeBCryptKeyHandle zero = CngGcmFrameMac.ImportKey(algorithm, new byte[32]))
        {
            CngGcmFrameMac.Encrypt(zero, new byte[12], new byte[16], ReadOnlySpan<byte>.Empty, tag);
        }

        if (!tag.AsSpan().SequenceEqual(tag14))
        {
            return false;
        }

        using (SafeBCryptKeyHandle key = CngGcmFrameMac.ImportKey(algorithm, key16))
        {
            CngGcmFrameMac.Encrypt(key, iv16, plain16, data16, tag);
        }

        return tag.AsSpan().SequenceEqual(tag16);
    }
}

/// <summary>AES-GCM frame tags with CNG: the frame splitting and nonces come from <see cref="GcmFrameMacBase"/>.</summary>
internal sealed class CngGcmFrameMac : GcmFrameMacBase
{
    private readonly SafeBCryptKeyHandle _send;
    private readonly SafeBCryptKeyHandle _receive;

    public CngGcmFrameMac(SafeBCryptAlgorithmHandle algorithm, byte[] sendKey, byte[] receiveKey)
    {
        _send = ImportKey(algorithm, sendKey);
        try
        {
            _receive = ImportKey(algorithm, receiveKey);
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

    internal static unsafe SafeBCryptKeyHandle ImportKey(SafeBCryptAlgorithmHandle algorithm, byte[] key)
    {
        if (key is null || key.Length != 32)
        {
            throw new ArgumentException("An AES-256 key is 32 bytes.", nameof(key));
        }

        fixed (byte* secret = key)
        {
            // A null key object lets CNG allocate and free the key's memory itself (Windows 7 and later).
            int status = BCrypt.BCryptGenerateSymmetricKey(algorithm, out SafeBCryptKeyHandle handle, IntPtr.Zero, 0, secret, key.Length, 0);
            if (status != 0)
            {
                handle.Dispose();
                throw new System.Security.Cryptography.CryptographicException($"BCryptGenerateSymmetricKey failed: 0x{status:X8}.");
            }

            return handle;
        }
    }

    /// <summary>Encrypts <paramref name="plaintext"/> (at most <see cref="GcmFrameMacBase.MaxHeadLength"/> bytes) and writes the tag; the ciphertext is thrown away.</summary>
    internal static unsafe void Encrypt(SafeBCryptKeyHandle key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData, Span<byte> tag)
    {
        if (plaintext.Length > MaxHeadLength)
        {
            throw new ArgumentOutOfRangeException(nameof(plaintext));
        }

        byte* discarded = stackalloc byte[MaxHeadLength];
        fixed (byte* pNonce = nonce)
        fixed (byte* pPlain = plaintext)
        fixed (byte* pData = associatedData)
        fixed (byte* pTag = tag)
        {
            var info = new BCrypt.AuthenticatedCipherModeInfo
            {
                cbSize = sizeof(BCrypt.AuthenticatedCipherModeInfo),
                dwInfoVersion = BCrypt.AuthenticatedCipherModeInfoVersion,
                pbNonce = pNonce,
                cbNonce = nonce.Length,
                pbAuthData = associatedData.IsEmpty ? null : pData,
                cbAuthData = associatedData.Length,
                pbTag = pTag,
                cbTag = FrameMac.TagSize,
            };

            int status = BCrypt.BCryptEncrypt(key, pPlain, plaintext.Length, &info, null, 0, discarded, MaxHeadLength, out _, 0);
            if (status != 0)
            {
                throw new System.Security.Cryptography.CryptographicException($"BCryptEncrypt failed: 0x{status:X8}.");
            }
        }
    }

    protected override void ComputeTag(bool send, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> head, ReadOnlySpan<byte> associatedData, Span<byte> tag)
        => Encrypt(send ? _send : _receive, nonce, head, associatedData, tag);
}

/// <summary>A CNG algorithm provider handle.</summary>
internal sealed class SafeBCryptAlgorithmHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    public SafeBCryptAlgorithmHandle()
        : base(true)
    {
    }

    protected override bool ReleaseHandle() => BCrypt.BCryptCloseAlgorithmProvider(handle, 0) == 0;
}

/// <summary>A CNG key handle. Passing it to CNG keeps it alive for the call, so a concurrent dispose can't free it mid-call.</summary>
internal sealed class SafeBCryptKeyHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    public SafeBCryptKeyHandle()
        : base(true)
    {
    }

    protected override bool ReleaseHandle() => BCrypt.BCryptDestroyKey(handle) == 0;
}

/// <summary>bcrypt.dll declarations: blittable types, strings and SafeHandles only.</summary>
internal static unsafe class BCrypt
{
    public const string AesAlgorithm = "AES";
    public const string EcdhP256Algorithm = "ECDH_P256";
    public const string EccPublicBlob = "ECCPUBLICBLOB";
    public const string EccPrivateBlob = "ECCPRIVATEBLOB";
    public const string KdfHash = "HASH";
    public const int KdfHashAlgorithm = 0;
    public const string ChainingModeProperty = "ChainingMode";
    public const string ChainingModeGcm = "ChainingModeGCM";
    public const int AuthenticatedCipherModeInfoVersion = 1;

    private const string Library = "bcrypt.dll";

    [DllImport(Library, CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int BCryptOpenAlgorithmProvider(out SafeBCryptAlgorithmHandle algorithm, string algorithmId, string? implementation, int flags);

    [DllImport(Library, ExactSpelling = true)]
    public static extern int BCryptCloseAlgorithmProvider(IntPtr algorithm, int flags);

    [DllImport(Library, CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int BCryptSetProperty(SafeBCryptAlgorithmHandle handle, string property, byte* input, int inputSize, int flags);

    [DllImport(Library, ExactSpelling = true)]
    public static extern int BCryptGenerateSymmetricKey(SafeBCryptAlgorithmHandle algorithm, out SafeBCryptKeyHandle key, IntPtr keyObject, int keyObjectSize, byte* secret, int secretSize, int flags);

    [DllImport(Library, ExactSpelling = true)]
    public static extern int BCryptDestroyKey(IntPtr key);

    [DllImport(Library, ExactSpelling = true)]
    public static extern int BCryptDecrypt(SafeBCryptKeyHandle key, byte* input, int inputSize, void* paddingInfo, byte* iv, int ivSize, byte* output, int outputSize, out int resultSize, int flags);

    [DllImport(Library, ExactSpelling = true)]
    public static extern int BCryptGenerateKeyPair(SafeBCryptAlgorithmHandle algorithm, out SafeBCryptKeyHandle key, int length, int flags);

    [DllImport(Library, ExactSpelling = true)]
    public static extern int BCryptFinalizeKeyPair(SafeBCryptKeyHandle key, int flags);

    [DllImport(Library, CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int BCryptExportKey(SafeBCryptKeyHandle key, IntPtr exportKey, string blobType, byte* output, int outputSize, out int resultSize, int flags);

    [DllImport(Library, CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int BCryptImportKeyPair(SafeBCryptAlgorithmHandle algorithm, IntPtr importKey, string blobType, out SafeBCryptKeyHandle key, byte* input, int inputSize, int flags);

    [DllImport(Library, ExactSpelling = true)]
    public static extern int BCryptSecretAgreement(SafeBCryptKeyHandle privateKey, SafeBCryptKeyHandle publicKey, out SafeBCryptSecretHandle secret, int flags);

    [DllImport(Library, CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int BCryptDeriveKey(SafeBCryptSecretHandle secret, string kdf, BCryptBufferDesc* parameters, byte* derivedKey, int derivedKeySize, out int resultSize, int flags);

    [DllImport(Library, ExactSpelling = true)]
    public static extern int BCryptDestroySecret(IntPtr secret);

    [DllImport(Library, ExactSpelling = true)]
    public static extern int BCryptEncrypt(SafeBCryptKeyHandle key, byte* input, int inputSize, void* paddingInfo, byte* iv, int ivSize, byte* output, int outputSize, out int resultSize, int flags);

    /// <summary>BCryptBuffer.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct BCryptBuffer
    {
        public int cbBuffer;
        public int BufferType;
        public void* pvBuffer;
    }

    /// <summary>BCryptBufferDesc.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct BCryptBufferDesc
    {
        public int ulVersion;
        public int cBuffers;
        public BCryptBuffer* pBuffers;
    }

    /// <summary>BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct AuthenticatedCipherModeInfo
    {
        public int cbSize;
        public int dwInfoVersion;
        public byte* pbNonce;
        public int cbNonce;
        public byte* pbAuthData;
        public int cbAuthData;
        public byte* pbTag;
        public int cbTag;
        public byte* pbMacContext;
        public int cbMacContext;
        public int cbAAD;
        public long cbData;
        public int dwFlags;
    }
}
