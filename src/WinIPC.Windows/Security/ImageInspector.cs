using System;
using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace WinIPC.Windows.Security;

/// <summary>Hashes executables and reads their Authenticode signer. Results are cached per file version.</summary>
/// <remarks>
/// The file is read by path. A file that is running can't be modified, but a user who can write to its folder could
/// rename it and put another file in its place; rules that rely on a path should require a trusted signature or a
/// folder only administrators can write to.
/// </remarks>
#if NET8_0_OR_GREATER
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
#endif
internal static unsafe class ImageInspector
{
    private const int MaxCacheEntries = 512;

    private static readonly ConcurrentDictionary<string, string> HashCache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly ConcurrentDictionary<string, IpcSignerInfo?> SignerCache = new(StringComparer.OrdinalIgnoreCase);

    // WINTRUST_ACTION_GENERIC_VERIFY_V2
    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    public static string? Sha256(string path)
    {
        try
        {
            string? key = CacheKey(path);
            if (key is null)
            {
                return null;
            }

            if (HashCache.TryGetValue(key, out string? cached))
            {
                return cached;
            }

            string hash;
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete, 81920))
            using (SHA256 sha = SHA256.Create())
            {
                hash = ToHex(sha.ComputeHash(stream));
            }

            Remember(HashCache, key, hash);
            return hash;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    public static IpcSignerInfo? Signer(string path)
    {
        try
        {
            string? key = CacheKey(path);
            if (key is null)
            {
                return null;
            }

            if (SignerCache.TryGetValue(key, out IpcSignerInfo? cached))
            {
                return cached;
            }

            IpcSignerInfo? signer = Verify(path);
            Remember(SignerCache, key, signer);
            return signer;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or CryptographicException)
        {
            return null;
        }
    }

    /// <summary>Path plus size plus last write time: a changed file gets a new entry.</summary>
    private static string? CacheKey(string path)
    {
        var info = new FileInfo(path);
        return info.Exists ? $"{info.FullName}|{info.Length}|{info.LastWriteTimeUtc.Ticks}" : null;
    }

    private static void Remember<T>(ConcurrentDictionary<string, T> cache, string key, T value)
    {
        if (cache.Count >= MaxCacheEntries)
        {
            cache.Clear();
        }

        cache[key] = value;
    }

    /// <summary>
    /// Runs WinVerifyTrust on the file (embedded signature, no revocation check, no UI) and takes the signer certificate
    /// from the same verification, so the certificate belongs to the signature that was checked.
    /// </summary>
    private static IpcSignerInfo? Verify(string path)
    {
        fixed (char* filePath = path)
        {
            var file = new WintrustNative.WINTRUST_FILE_INFO
            {
                cbStruct = (uint)sizeof(WintrustNative.WINTRUST_FILE_INFO),
                pcwszFilePath = (IntPtr)filePath,
            };

            var data = new WintrustNative.WINTRUST_DATA
            {
                cbStruct = (uint)sizeof(WintrustNative.WINTRUST_DATA),
                dwUIChoice = WintrustNative.WTD_UI_NONE,
                fdwRevocationChecks = WintrustNative.WTD_REVOKE_NONE,
                dwUnionChoice = WintrustNative.WTD_CHOICE_FILE,
                pFile = (IntPtr)(&file),
                dwStateAction = WintrustNative.WTD_STATEACTION_VERIFY,
                dwProvFlags = WintrustNative.WTD_CACHE_ONLY_URL_RETRIEVAL | WintrustNative.WTD_REVOCATION_CHECK_NONE,
            };

            Guid action = GenericVerifyV2;
            int result = WintrustNative.WinVerifyTrust((IntPtr)(-1), ref action, &data);
            try
            {
                IntPtr certificate = SignerCertificate(data.hWVTStateData);
                if (certificate == IntPtr.Zero)
                {
                    return null;
                }

                using var cert = new X509Certificate2(certificate); // duplicates the context
                return new IpcSignerInfo(cert.Thumbprint.ToUpperInvariant(), ToHex(HashBytes(cert.RawData)), cert.Subject, isTrusted: result == 0);
            }
            finally
            {
                data.dwStateAction = WintrustNative.WTD_STATEACTION_CLOSE;
                _ = WintrustNative.WinVerifyTrust((IntPtr)(-1), ref action, &data);
            }
        }
    }

    private static IntPtr SignerCertificate(IntPtr stateData)
    {
        if (stateData == IntPtr.Zero)
        {
            return IntPtr.Zero;
        }

        IntPtr provider = WintrustNative.WTHelperProvDataFromStateData(stateData);
        if (provider == IntPtr.Zero)
        {
            return IntPtr.Zero;
        }

        IntPtr signer = WintrustNative.WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
        if (signer == IntPtr.Zero)
        {
            return IntPtr.Zero;
        }

        // CRYPT_PROVIDER_SGNR: DWORD cbStruct; FILETIME sftVerifyAsOf; DWORD csCertChain; CRYPT_PROVIDER_CERT* pasCertChain; ...
        byte* sgnr = (byte*)signer;
        uint chainLength = *(uint*)(sgnr + 12);
        IntPtr chain = *(IntPtr*)(sgnr + 16);
        if (chainLength == 0 || chain == IntPtr.Zero)
        {
            return IntPtr.Zero;
        }

        // CRYPT_PROVIDER_CERT: DWORD cbStruct; PCCERT_CONTEXT pCert; ... The first entry is the signing certificate.
        return *(IntPtr*)((byte*)chain + IntPtr.Size);
    }

    private static byte[] HashBytes(byte[] data)
    {
#if NET8_0_OR_GREATER
        return SHA256.HashData(data);
#else
        using SHA256 sha = SHA256.Create();
        return sha.ComputeHash(data);
#endif
    }

    private static string ToHex(byte[] bytes)
    {
        char[] chars = new char[bytes.Length * 2];
        const string Digits = "0123456789ABCDEF";
        for (int i = 0; i < bytes.Length; i++)
        {
            chars[i * 2] = Digits[bytes[i] >> 4];
            chars[(i * 2) + 1] = Digits[bytes[i] & 0xF];
        }

        return new string(chars);
    }
}

internal static unsafe class WintrustNative
{
    public const uint WTD_UI_NONE = 2;
    public const uint WTD_REVOKE_NONE = 0;
    public const uint WTD_CHOICE_FILE = 1;
    public const uint WTD_STATEACTION_VERIFY = 1;
    public const uint WTD_STATEACTION_CLOSE = 2;
    public const uint WTD_REVOCATION_CHECK_NONE = 0x10;
    public const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000;

    [StructLayout(LayoutKind.Sequential)]
    public struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true)]
    public static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, WINTRUST_DATA* data);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    public static extern IntPtr WTHelperProvDataFromStateData(IntPtr stateData);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    public static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr providerData, uint signerIndex, int counterSigner, uint counterSignerIndex);
}
