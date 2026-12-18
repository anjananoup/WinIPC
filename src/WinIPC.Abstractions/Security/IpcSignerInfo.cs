namespace WinIPC;

/// <summary>The Authenticode signer of a peer's executable.</summary>
public sealed class IpcSignerInfo
{
    /// <summary>Creates signer information.</summary>
    public IpcSignerInfo(string thumbprint, string sha256Thumbprint, string subject, bool isTrusted)
    {
        Thumbprint = thumbprint;
        Sha256Thumbprint = sha256Thumbprint;
        Subject = subject;
        IsTrusted = isTrusted;
    }

    /// <summary>SHA-1 thumbprint of the signing certificate, upper-case hex (what Windows shows as "Thumbprint").</summary>
    public string Thumbprint { get; }

    /// <summary>SHA-256 hash of the signing certificate, upper-case hex.</summary>
    public string Sha256Thumbprint { get; }

    /// <summary>Subject of the signing certificate.</summary>
    public string Subject { get; }

    /// <summary>True when Windows verified the signature and the certificate chain (WinVerifyTrust succeeded).</summary>
    public bool IsTrusted { get; }

    /// <inheritdoc />
    public override string ToString() => $"{Subject} ({Thumbprint}{(IsTrusted ? string.Empty : ", not trusted")})";
}
