using System;
using System.Linq;

namespace WinIPC;

/// <summary>How the peers prove themselves during the handshake. Both sides must use the same mode.</summary>
public enum IpcHandshakeMode : byte
{
    /// <summary>OS identity only (pipe permissions and peer rules). Default. See <see cref="IpcHandshake.OsIdentity"/>.</summary>
    OsIdentity = 1,
    /// <summary>A one-time secret handed to a child process the host starts. See <see cref="IpcHandshake.ParentChild"/>.</summary>
    ParentChild = 2,
    /// <summary>Both sides prove they know a key provisioned ahead of time (mutual HMAC challenge). See <see cref="IpcHandshake.PreSharedKey"/>.</summary>
    PreSharedKey = 3,
    /// <summary>Your own <see cref="IIpcHandshakeAuthenticator"/>.</summary>
    Custom = 4,
    /// <summary>
    /// The host signs the handshake with a key the client has pinned. See <see cref="IpcHandshake.HostKey"/> and
    /// <see cref="IpcHandshake.PinnedHostKey(byte[][])"/>.
    /// </summary>
    PinnedHostKey = 5,
}

/// <summary>
/// Checks on every frame after the handshake: a 16-byte tag with per-session, per-direction keys, plus sequence numbers.
/// The two sides must agree: <see cref="None"/> only connects to <see cref="None"/>, and <see cref="Auto"/> settles on
/// <see cref="Hmac"/> or <see cref="AesGcm"/>. WinIPC never falls back to <see cref="None"/>.
/// </summary>
/// <remarks>
/// <b>Recommendation:</b> keep <see cref="Auto"/>. Force <see cref="Hmac"/> only if a policy requires a specific
/// algorithm, and <see cref="AesGcm"/> only if you'd rather fail than use HMAC. None of these encrypt payloads; see
/// <see cref="IpcEncryption"/> for that.
/// </remarks>
public enum IpcMessageIntegrity : byte
{
    /// <summary>
    /// No per-frame check. Only for transports that are already authenticated end to end, or for debugging.
    /// <b>Risk:</b> a process holding a duplicate of the connection handle can inject, change, replay or drop frames.
    /// </summary>
    None = 0,

    /// <summary>HMAC-SHA256, truncated to 16 bytes. Works everywhere, including .NET Framework; about 2 GB/s per core.</summary>
    Hmac = 1,

    /// <summary>
    /// AES-256-GCM used as a MAC (GMAC), with the frame's sequence number as the nonce. About 4 to 5 times faster than
    /// <see cref="Hmac"/> (around 10 GB/s per core), which matters for large messages. Available on the .NET 8 build with
    /// a CPU that has AES instructions, and on the .NET Framework (netstandard2.0) build on Windows through CNG, once the
    /// named-pipe transport has been created (WinIPC.Windows registers it then). Both builds give the same tags, so they
    /// interoperate. Setting it where it isn't available throws <see cref="PlatformNotSupportedException"/> from
    /// <c>Build()</c>.
    /// </summary>
    AesGcm = 2,

    /// <summary>
    /// Default. <see cref="AesGcm"/> when both sides support it, otherwise <see cref="Hmac"/>. Connects to peers set to
    /// <see cref="Hmac"/> or <see cref="AesGcm"/>, and to older WinIPC versions that only know <see cref="Hmac"/>.
    /// </summary>
    Auto = 3,
}

/// <summary>
/// Whether frame contents are encrypted after the handshake. Encryption uses AES-256-GCM with per-session,
/// per-direction keys, and replaces the frame tag: the same 16 bytes then both authenticate and decrypt the frame.
/// </summary>
/// <remarks>
/// <para><b>What is encrypted:</b> the action name (or event topic) and the payload of every frame after the handshake,
/// on the session and on its stream connections (file transfers). The frame header stays readable, so the frame's kind,
/// sizes, sequence number and timing are visible to whoever can read the connection.</para>
/// <para><b>What it protects against:</b> a process that can read the connection's bytes without holding the session key:
/// one that duplicated the connection handle, a tool that captures pipe traffic, or memory dumps of buffers inside the
/// pipe. It doesn't hide anything from the peer itself, from an administrator who can read either process's memory, or
/// from a peer that knows the session key (with <see cref="IpcHandshakeMode.OsIdentity"/>, the key comes from the
/// handshake bytes plus the host's secret, so only the two ends know it).</para>
/// <para><b>Cost:</b> AES-GCM runs at several GB/s per core with AES instructions. Large messages are copied once more on
/// each side (frames can't be encrypted inside a buffer the caller still owns), so a 1 MB message takes somewhat longer
/// than with <see cref="IpcMessageIntegrity.AesGcm"/> alone. Small messages cost about the same.</para>
/// <para><b>Availability:</b> the .NET 8 build with a CPU that has AES instructions, and the netstandard2.0 build on
/// Windows through CNG once the named-pipe transport has been created, as for <see cref="IpcMessageIntegrity.AesGcm"/>.
/// Encryption needs <see cref="IpcSecurityOptions.MessageIntegrity"/> set to <see cref="IpcMessageIntegrity.Auto"/> or
/// <see cref="IpcMessageIntegrity.AesGcm"/>.</para>
/// </remarks>
public enum IpcEncryption : byte
{
    /// <summary>
    /// Default. Frames aren't encrypted. Connects to peers set to <see cref="Off"/> or <see cref="Preferred"/>; a peer set
    /// to <see cref="Required"/> refuses the connection. Same behaviour as WinIPC versions without encryption.
    /// </summary>
    Off = 0,

    /// <summary>
    /// Encrypt when the peer allows it and both sides can; otherwise connect without encryption. Use it to roll
    /// encryption out gradually, before switching to <see cref="Required"/>. <b>Risk:</b> it accepts unencrypted
    /// sessions, so on its own it doesn't guarantee confidentiality.
    /// </summary>
    Preferred = 1,

    /// <summary>
    /// Every session is encrypted; a peer that can't or won't encrypt (including WinIPC versions without encryption) is
    /// refused with <see cref="IpcSecurityMismatchException"/>. Setting it where AES-GCM isn't available throws
    /// <see cref="PlatformNotSupportedException"/> from <c>Build()</c>.
    /// </summary>
    Required = 2,
}

/// <summary>The handshake mode and the material it needs. Immutable.</summary>
/// <remarks>
/// <para>Which mode to choose:</para>
/// <list type="bullet">
/// <item><see cref="OsIdentity"/> (default): who may connect is decided by OS identity alone (pipe access and peer
/// rules). Enough for most apps.</item>
/// <item><see cref="ParentChild"/>: the host starts the client itself. Strongest for helper processes.</item>
/// <item><see cref="PreSharedKey"/>: both sides got a key at install time. Use it when OS identity can't tell your apps
/// apart from others, or the session key must not be derivable from pipe bytes.</item>
/// <item><see cref="HostKey"/> / <see cref="PinnedHostKey(byte[][])"/>: clients must be sure they reach the real host
/// (for example a service), not a process that took the pipe name first.</item>
/// <item><see cref="Custom"/>: tokens, certificates or anything else your code checks.</item>
/// </list>
/// <para>Every mode still applies pipe access and peer rules; key-based modes add to them.</para>
/// </remarks>
public sealed class IpcHandshake
{
    private readonly byte[]? _key;

    private IpcHandshake(IpcHandshakeMode mode, byte[]? key, IIpcHandshakeAuthenticator? authenticator, IpcHostKey? hostKey = null, byte[][]? pins = null)
    {
        Mode = mode;
        _key = key;
        Authenticator = authenticator;
        SigningKey = hostKey;
        Pins = pins;
    }

    /// <summary>The mode.</summary>
    public IpcHandshakeMode Mode { get; }

    /// <summary>The authenticator of a <see cref="IpcHandshakeMode.Custom"/> handshake.</summary>
    public IIpcHandshakeAuthenticator? Authenticator { get; }

    /// <summary>OS identity only: the host sends a fresh session key once its checks pass. Default.</summary>
    /// <remarks>
    /// <para><b>Risks:</b> the secret the session key comes from crosses the pipe in clear. Only the two endpoints can
    /// read the pipe, so this matters only against a process that already holds a duplicate of the connection handle
    /// (same-user code with handle-duplication rights). Any process the pipe access and peer rules admit can connect.</para>
    /// <para><b>Recommended</b> together with pipe access and peer rules for most apps.</para>
    /// </remarks>
    public static IpcHandshake OsIdentity { get; } = new(IpcHandshakeMode.OsIdentity, null, null);

    /// <summary>
    /// Mutual proof of a key both sides already have (for example, provisioned at install time). The key never crosses
    /// the pipe; a peer without it can't finish the handshake or derive the session key. At least 16 bytes; use 32 random bytes.
    /// </summary>
    /// <remarks>
    /// <para><b>Risks:</b> the key is only as safe as where you store it. A key in a file the user can read, or embedded
    /// in the executable, is readable by any process of that user. Anyone with the key can act as either side.</para>
    /// <para><b>Recommendation:</b> generate it with <c>RandomNumberGenerator</c>, store it protected (DPAPI, an ACL'd
    /// file or the registry of a service account), and use a different key per installation.</para>
    /// </remarks>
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
    /// <remarks>
    /// <para><b>Behaviour:</b> the secret goes to the child through an inherited anonymous pipe and is bound to the
    /// child's process ID once <c>IpcChildLaunch.ChildStarted</c> is called. Unused secrets expire after
    /// <c>IpcHostOptions.ChildConnectTimeout</c>.</para>
    /// <para><b>Risks:</b> only processes the host started can connect, so other clients can't. Same-user code that
    /// reads the child's memory before it connects can take the secret (known limit 1 in docs/SECURITY.md).</para>
    /// </remarks>
    public static IpcHandshake ParentChild() => new(IpcHandshakeMode.ParentChild, null, null);

    /// <summary>A handshake decided by your own code.</summary>
    /// <remarks>
    /// <b>Risks:</b> the strength is whatever your authenticator provides. Bind proofs to
    /// <see cref="IpcHandshakeContext.TranscriptHash"/> so they can't be replayed on another connection, compare secrets in
    /// constant time, and return a session secret so the session key doesn't depend on pipe bytes alone.
    /// </remarks>
    public static IpcHandshake Custom(IIpcHandshakeAuthenticator authenticator)
        => new(IpcHandshakeMode.Custom, null, authenticator ?? throw new ArgumentNullException(nameof(authenticator)));

    /// <summary>
    /// Host side of the pinned-host-key handshake: the host signs every handshake with <paramref name="key"/>, and
    /// clients that pinned its public key (<see cref="PinnedHostKey(byte[][])"/>) check the signature.
    /// </summary>
    /// <remarks>
    /// <para><b>Behaviour:</b> the host signs the client's Hello, its own nonce and a fresh ECDH P-256 key. The client
    /// refuses a host whose key isn't pinned or whose signature is wrong, before it sends anything about itself. Both
    /// sides mix the ECDH secret into the session key, so a process that relays the handshake can't read or change
    /// frames afterwards. Clients are still admitted by OS identity (pipe access and peer rules), as in
    /// <see cref="OsIdentity"/>; this mode authenticates the host only.</para>
    /// <para><b>Risks:</b> the host is only as authentic as its private key is safe (see <see cref="IpcHostKey"/>).
    /// Replacing the key means updating every client's pin, so pin the next key too before rotating. Keep
    /// <paramref name="key"/> undisposed while the host runs; handshakes fail once it is disposed.</para>
    /// <para><b>Availability:</b> the .NET 8 build, and the netstandard2.0 build on Windows once the named-pipe transport
    /// has been created (ECDH through CNG).</para>
    /// </remarks>
    public static IpcHandshake HostKey(IpcHostKey key)
        => new(IpcHandshakeMode.PinnedHostKey, null, null, hostKey: key ?? throw new ArgumentNullException(nameof(key)));

    /// <summary>
    /// Client side of the pinned-host-key handshake: connect only to a host that proves it holds one of these keys
    /// (<see cref="IpcHostKey.PublicKey"/>, 65 bytes each). Pin more than one to rotate keys without breaking clients.
    /// </summary>
    /// <remarks>
    /// <para><b>Protects against:</b> a process that registers the pipe name before the real host (name squatting), or
    /// that sits between the two: it can't produce the signature, so the client fails with
    /// <see cref="IpcHandshakeException"/> without sending its own credentials. Combine it with <c>TrustHosts</c> rules,
    /// which check the host's OS identity, for defence in depth.</para>
    /// <para><b>Risks:</b> a pinned key you can no longer use (lost or replaced) locks clients out until they get a new
    /// pin. Public keys aren't secret; ship them with the client.</para>
    /// </remarks>
    public static IpcHandshake PinnedHostKey(params byte[][] publicKeys)
    {
        if (publicKeys is null || publicKeys.Length == 0)
        {
            throw new ArgumentException("Pin at least one host public key.", nameof(publicKeys));
        }

        var pins = new byte[publicKeys.Length][];
        for (int i = 0; i < publicKeys.Length; i++)
        {
            try
            {
                Protocol.KeyAgreement.CheckPoint(publicKeys[i]);
            }
            catch (Protocol.IpcProtocolViolationException)
            {
                throw new ArgumentException($"Host public key {i} is not a 65-byte P-256 public key (IpcHostKey.PublicKey).", nameof(publicKeys));
            }

            pins[i] = Protocol.HandshakeCrypto.Hash(publicKeys[i]);
        }

        return new(IpcHandshakeMode.PinnedHostKey, null, null, pins: pins);
    }

    /// <summary>
    /// Like <see cref="PinnedHostKey(byte[][])"/>, with the keys' fingerprints (<see cref="IpcHostKey.Fingerprint"/>: 64 hex
    /// digits, SHA-256 of the public key), which fit in a configuration file.
    /// </summary>
    public static IpcHandshake PinnedHostKeyFingerprints(params string[] fingerprints)
    {
        if (fingerprints is null || fingerprints.Length == 0)
        {
            throw new ArgumentException("Pin at least one host key fingerprint.", nameof(fingerprints));
        }

        var pins = new byte[fingerprints.Length][];
        for (int i = 0; i < fingerprints.Length; i++)
        {
            pins[i] = ParseFingerprint(fingerprints[i]) ?? throw new ArgumentException($"Fingerprint {i} is not 64 hex digits (IpcHostKey.Fingerprint).", nameof(fingerprints));
        }

        return new(IpcHandshakeMode.PinnedHostKey, null, null, pins: pins);
    }

    /// <summary>The host's signing key of a <see cref="IpcHandshakeMode.PinnedHostKey"/> handshake, on the host side.</summary>
    internal IpcHostKey? SigningKey { get; }

    /// <summary>SHA-256 of each pinned host public key, on the client side.</summary>
    internal byte[][]? Pins { get; }

    /// <summary>True when <paramref name="publicKey"/> is pinned.</summary>
    internal bool IsPinned(byte[] publicKey)
    {
        byte[] hash = Protocol.HandshakeCrypto.Hash(publicKey);
        return Pins is not null && Pins.Any(pin => pin.AsSpan().SequenceEqual(hash));
    }

    private static byte[]? ParseFingerprint(string? text)
    {
        if (text is null)
        {
            return null;
        }

        text = text.Trim().Replace(":", string.Empty);
        if (text.Length != 64)
        {
            return null;
        }

        byte[] result = new byte[32];
        for (int i = 0; i < 32; i++)
        {
            int high = HexValue(text[2 * i]);
            int low = HexValue(text[(2 * i) + 1]);
            if (high < 0 || low < 0)
            {
                return null;
            }

            result[i] = (byte)((high << 4) | low);
        }

        return result;
    }

    private static int HexValue(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'a' and <= 'f' => c - 'a' + 10,
        >= 'A' and <= 'F' => c - 'A' + 10,
        _ => -1,
    };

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
