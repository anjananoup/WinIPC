using System;

namespace WinIPC;

/// <summary>Which side is checking.</summary>
public enum IpcPeerRole
{
    /// <summary>The host is checking a client.</summary>
    Client,
    /// <summary>The client is checking the host.</summary>
    Host,
}

/// <summary>
/// What a peer rule or validator gets to decide on: the OS-verified identity of the peer, plus slower facts (executable
/// hash and signer) that are computed only when asked for and then cached.
/// </summary>
public sealed class IpcPeerCheck
{
    private readonly IIpcPeerInspector? _inspector;
    private readonly object _lock = new();
    private bool _hashRead;
    private string? _hash;
    private bool _signerRead;
    private IpcSignerInfo? _signer;
    private PeerIdentity? _local;

    /// <summary>Creates a check. Tests and custom transports can build one directly.</summary>
    public IpcPeerCheck(IpcPeerRole role, PeerIdentity identity, string claimedAppName, IIpcPeerInspector? inspector = null)
    {
        Role = role;
        Identity = identity ?? throw new ArgumentNullException(nameof(identity));
        ClaimedAppName = claimedAppName ?? string.Empty;
        _inspector = inspector;
    }

    /// <summary>Whether a host is checking a client, or a client is checking the host.</summary>
    public IpcPeerRole Role { get; }

    /// <summary>The peer's identity, read from the OS.</summary>
    public PeerIdentity Identity { get; }

    /// <summary>The app name the peer sent. The peer can put anything here: never base a decision on it alone.</summary>
    public string ClaimedAppName { get; }

    /// <summary>This process's own identity, or <see cref="PeerIdentity.Unknown"/> when the transport can't tell.</summary>
    public PeerIdentity LocalIdentity
    {
        get
        {
            lock (_lock)
            {
                return _local ??= _inspector?.GetLocalIdentity() ?? PeerIdentity.Unknown;
            }
        }
    }

    /// <summary>SHA-256 of the peer's executable (upper-case hex), or null. Computed on first use.</summary>
    public string? ImageSha256
    {
        get
        {
            lock (_lock)
            {
                if (!_hashRead)
                {
                    _hash = _inspector?.GetPeerImageSha256();
                    _hashRead = true;
                }

                return _hash;
            }
        }
    }

    /// <summary>The peer executable's Authenticode signer, or null. Computed on first use.</summary>
    public IpcSignerInfo? Signer
    {
        get
        {
            lock (_lock)
            {
                if (!_signerRead)
                {
                    _signer = _inspector?.GetPeerSigner();
                    _signerRead = true;
                }

                return _signer;
            }
        }
    }
}
