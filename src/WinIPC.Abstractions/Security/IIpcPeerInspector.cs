namespace WinIPC;

/// <summary>
/// Optional interface for an <see cref="IIpcConnection"/> that can look deeper at the peer: its executable's hash and
/// signer, and this process's own identity. Peer rules that need these fail closed when the connection doesn't offer them.
/// </summary>
public interface IIpcPeerInspector
{
    /// <summary>This process's own identity (user, session, integrity, ...). Must not throw.</summary>
    PeerIdentity GetLocalIdentity();

    /// <summary>SHA-256 of the peer's executable file, upper-case hex, or null if it can't be read. Must not throw.</summary>
    string? GetPeerImageSha256();

    /// <summary>The Authenticode signer of the peer's executable, or null if it is unsigned or can't be read. Must not throw.</summary>
    IpcSignerInfo? GetPeerSigner();
}
