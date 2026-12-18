using System;
using System.Linq;

namespace WinIPC;

/// <summary>How the peers prove themselves during the handshake. Both sides must use the same mode.</summary>
public enum IpcHandshakeMode : byte
{
    /// <summary>OS identity only (pipe permissions and peer rules). Default.</summary>
    OsIdentity = 1,
    /// <summary>A one-time secret handed to a child process the host starts. See <c>IpcHost.PrepareChild</c>.</summary>
    ParentChild = 2,
    /// <summary>Both sides prove they know a key provisioned ahead of time (mutual HMAC challenge).</summary>
    PreSharedKey = 3,
    /// <summary>Your own <see cref="IIpcHandshakeAuthenticator"/>.</summary>
    Custom = 4,
}

/// <summary>
/// Checks on every frame after the handshake: a 16-byte tag with per-session, per-direction keys, plus sequence numbers.
/// The two sides must agree: <see cref="None"/> only connects to <see cref="None"/>, and <see cref="Auto"/> settles on
/// <see cref="Hmac"/> or <see cref="AesGcm"/>. WinIPC never falls back to <see cref="None"/>.
/// </summary>
public enum IpcMessageIntegrity : byte
{
    /// <summary>No per-frame check. Only for transports that are already authenticated end to end, or for debugging.</summary>
    None = 0,

    /// <summary>HMAC-SHA256, truncated to 16 bytes. Works everywhere, including .NET Framework; about 1.3 GB/s per core.</summary>
    Hmac = 1,

    /// <summary>
    /// AES-256-GCM used as a MAC (GMAC), with the frame's sequence number as the nonce. Only on the .NET 8 build and CPUs
    /// with AES instructions; roughly 15 times faster than <see cref="Hmac"/>, which matters for large messages.
    /// </summary>
    AesGcm = 2,

    /// <summary>
    /// Default. <see cref="AesGcm"/> when both sides support it, otherwise <see cref="Hmac"/>. Connects to peers set to
    /// <see cref="Hmac"/> or <see cref="AesGcm"/>, and to older WinIPC versions that only know <see cref="Hmac"/>.
    /// </summary>
    Auto = 3,
}

/// <summary>The handshake mode and the material it needs. Immutable.</summary>
public sealed class IpcHandshake
{
    private readonly byte[]? _key;

    private IpcHandshake(IpcHandshakeMode mode, byte[]? key, IIpcHandshakeAuthenticator? authenticator)
    {
        Mode = mode;
        _key = key;
        Authenticator = authenticator;
    }

    /// <summary>The mode.</summary>
    public IpcHandshakeMode Mode { get; }

    /// <summary>The authenticator of a <see cref="IpcHandshakeMode.Custom"/> handshake.</summary>
    public IIpcHandshakeAuthenticator? Authenticator { get; }

    /// <summary>OS identity only: the host sends a fresh session key once its checks pass. Default.</summary>
    public static IpcHandshake OsIdentity { get; } = new(IpcHandshakeMode.OsIdentity, null, null);

    /// <summary>
    /// Mutual proof of a key both sides already have (for example, provisioned at install time). The key never crosses
    /// the pipe; a peer without it can't finish the handshake or derive the session key. At least 16 bytes; use 32 random bytes.
    /// </summary>
    public static IpcHandshake PreSharedKey(byte[] key)
    {
        if (key is null || key.Length < 16)
        {
            throw new ArgumentException("The pre-shared key must be at least 16 bytes.", nameof(key));
        }

        if (key.All(b => b == key[0]))
        {
            throw new ArgumentException("The pre-shared key looks constant; use random bytes.", nameof(key));
        }

        return new(IpcHandshakeMode.PreSharedKey, (byte[])key.Clone(), null);
    }

    /// <summary>
    /// Host side of the parent-child handshake: only processes started with a secret from <c>IpcHost.PrepareChild</c>
    /// can connect, each exactly once. The child uses <c>IpcClientBuilder.UseParentSecret()</c>.
    /// </summary>
    public static IpcHandshake ParentChild() => new(IpcHandshakeMode.ParentChild, null, null);

    /// <summary>A handshake decided by your own code.</summary>
    public static IpcHandshake Custom(IIpcHandshakeAuthenticator authenticator)
        => new(IpcHandshakeMode.Custom, null, authenticator ?? throw new ArgumentNullException(nameof(authenticator)));

    /// <summary>Client side of the parent-child handshake, with the secret the parent handed over.</summary>
    internal static IpcHandshake ParentChildClient(byte[] secret) => new(IpcHandshakeMode.ParentChild, secret, null);

    /// <summary>The shared key (pre-shared key, or the child's secret). Null for other modes.</summary>
    internal byte[]? Key => _key;

    /// <inheritdoc />
    public override string ToString() => Mode.ToString();
}

/// <summary>Context handed to an <see cref="IIpcHandshakeAuthenticator"/>.</summary>
public sealed class IpcHandshakeContext
{
    internal IpcHandshakeContext(IpcPeerRole peerRole, IpcPeerInfo peer, byte[] clientNonce, byte[] hostNonce, byte[] transcriptHash)
    {
        // Copies: an authenticator can't change the bytes the session derives its keys from.
        PeerRole = peerRole;
        Peer = peer;
        ClientNonce = (byte[])clientNonce.Clone();
        HostNonce = (byte[])hostNonce.Clone();
        TranscriptHash = (byte[])transcriptHash.Clone();
    }

    /// <summary>The role of the other side.</summary>
    public IpcPeerRole PeerRole { get; }

    /// <summary>The other side, with its OS identity.</summary>
    public IpcPeerInfo Peer { get; }

    /// <summary>The client's fresh 32-byte nonce.</summary>
    public byte[] ClientNonce { get; }

    /// <summary>The host's fresh 32-byte nonce.</summary>
    public byte[] HostNonce { get; }

    /// <summary>
    /// SHA-256 of the handshake so far: Hello for the host proof; Hello and HelloAck for the client proof. Sign this to bind
    /// a proof to this connection.
    /// </summary>
    public byte[] TranscriptHash { get; }
}

/// <summary>
/// Custom handshake. The host proves itself first (optional: return an empty array), then the client. Each proof may be up
/// to 4096 bytes. Methods run on a thread-pool thread during the handshake and must not block for long.
/// </summary>
public interface IIpcHandshakeAuthenticator
{
    /// <summary>Host: builds its proof. Return an empty array if the host doesn't prove anything.</summary>
    byte[] CreateHostProof(IpcHandshakeContext context);

    /// <summary>Client: checks the host's proof. Return false to abort.</summary>
    bool VerifyHostProof(IpcHandshakeContext context, byte[] proof);

    /// <summary>Client: builds its proof.</summary>
    byte[] CreateClientProof(IpcHandshakeContext context);

    /// <summary>Host: checks the client's proof. Return false to reject.</summary>
    bool VerifyClientProof(IpcHandshakeContext context, byte[] proof);

    /// <summary>
    /// A secret both sides know after the proofs (or null). It is mixed into the session key, so a party that only saw the
    /// handshake bytes can't derive it.
    /// </summary>
    byte[]? GetSessionSecret(IpcHandshakeContext context);
}
