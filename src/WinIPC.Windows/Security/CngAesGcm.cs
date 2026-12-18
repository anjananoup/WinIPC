using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using WinIPC.Protocol;

namespace WinIPC.Windows.Security;

/// <summary>
/// AES-256-GCM frame tags through Windows CNG (<c>bcrypt.dll</c>), for the netstandard2.0 build of WinIPC, which has no
/// AES-GCM of its own (.NET Framework 4.6.2 to 4.8.1, and .NET Core apps that pick the netstandard2.0 assets). Gives the
/// same tags as the .NET 8 build, so peers on either build can agree on AES-GCM.
/// </summary>
/// <remarks>
/// The named-pipe transport calls <see cref="Register"/> when it is created. CNG uses the CPU's AES instructions where
/// they exist (every x64 CPU since about 2010). Before registering, a known-answer test checks that CNG gives the
/// expected tag; if CNG is missing or wrong, nothing is registered and <see cref="IpcMessageIntegrity.Auto"/> stays on
/// HMAC-SHA256.
/// </remarks>
internal static class CngAesGcm
{
    private static readonly object Gate = new();
    private static bool _checked;
    private static SafeBCryptAlgorithmHandle? _algorithm;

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
                    _checked = true;
                }

                return _algorithm is not null;
            }
        }
    }

    /// <summary>
    /// On the netstandard2.0 build, makes AES-GCM frame tags available to WinIPC through CNG, when CNG works here.
    /// Does nothing on the .NET 8 build, which has its own. Safe to call more than once.
    /// </summary>
    public static void Register()
    {
#if !NET
        if (FrameMac.PlatformAesGcm is null && IsAvailable)
        {
            FrameMac.PlatformAesGcm = static (sendKey, receiveKey) => Create(sendKey, receiveKey);
        }
#endif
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
    public static extern int BCryptEncrypt(SafeBCryptKeyHandle key, byte* input, int inputSize, void* paddingInfo, byte* iv, int ivSize, byte* output, int outputSize, out int resultSize, int flags);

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
