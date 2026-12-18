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

    /// <summary>The client's proof covers the whole transcript (Hello and HelloAck).</summary>
    public static byte[] ClientProof(byte[] key, byte[] transcriptHash) => Mac(key, ClientProofLabel, transcriptHash);

    /// <summary>
    /// The session key mixes the host's fresh secret, the transcript, and the mode's shared secret (if any), so a party
    /// that lacks the shared secret can't derive it even if it saw every handshake byte.
    /// </summary>
    public static byte[] SessionKey(byte[] hostSecret, byte[] transcriptHash, byte[]? modeSecret)
        => Mac(hostSecret, SessionLabel, transcriptHash, modeSecret ?? Array.Empty<byte>());

    public static (byte[] ClientToHost, byte[] HostToClient) DirectionKeys(byte[] sessionKey)
        => (Mac(sessionKey, ClientToHostLabel), Mac(sessionKey, HostToClientLabel));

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
/// Per-frame authentication: HMAC-SHA256 over the whole frame as sent (header, action and payload), truncated to 16 bytes
/// and appended to the frame. Each direction has its own key, so a frame can't be reflected back to its sender; the
/// sequence number inside the header stops replay and reordering. Not thread-safe: one reader and one writer use it.
/// </summary>
internal sealed class FrameMac : IDisposable
{
    public const int TagSize = 16;

    private readonly HMACSHA256 _send;
    private readonly HMACSHA256 _receive;

    public FrameMac(byte[] sendKey, byte[] receiveKey)
    {
        _send = new HMACSHA256(sendKey);
        _receive = new HMACSHA256(receiveKey);
    }

    /// <summary>Writes the tag of buffer[0..length) into buffer[length..length+16).</summary>
    public void Sign(byte[] buffer, int length)
    {
        _send.Initialize();
        byte[] tag = _send.ComputeHash(buffer, 0, length);
        Buffer.BlockCopy(tag, 0, buffer, length, TagSize);
    }

    public bool Verify(byte[] header, byte[] action, byte[] payload, byte[] tag)
    {
        _receive.Initialize();
        _receive.TransformBlock(header, 0, header.Length, null, 0);
        _receive.TransformBlock(action, 0, action.Length, null, 0);
        _receive.TransformBlock(payload, 0, payload.Length, null, 0);
        _receive.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
        byte[] expected = _receive.Hash!;

        int diff = 0;
        for (int i = 0; i < TagSize; i++)
        {
            diff |= expected[i] ^ tag[i];
        }

        return diff == 0;
    }

    public void Dispose()
    {
        _send.Dispose();
        _receive.Dispose();
    }
}
