namespace WinIPC.Protocol;

/// <summary>
/// Agrees on the per-frame MAC during the handshake. The client's Hello carries a concrete algorithm (<c>None</c>,
/// <c>Hmac</c> or <c>AesGcm</c>) plus, in its features field, whether it also accepts AES-GCM. A client set to
/// <see cref="IpcMessageIntegrity.Auto"/> offers <c>Hmac</c> with that feature bit, so hosts that predate AES-GCM (they
/// ignore the features field and require an exact match) still accept it. The host answers with the algorithm both
/// will use. Both Hello and HelloAck are part of the transcript the session key is derived from, so a changed offer or
/// answer breaks the session instead of weakening it; and <c>None</c> is only ever chosen when both sides set it.
/// </summary>
internal static class IntegrityNegotiation
{
    /// <summary>Hello and HelloAck feature bit: this side can use AES-GCM frame tags.</summary>
    public const int FeatureAesGcm = 1;

    /// <summary>
    /// In Hello: the client allows encryption and can do it. In HelloAck: the host chose encryption (the algorithm is then
    /// AES-GCM). Hosts that predate encryption ignore it and never set it.
    /// </summary>
    public const int FeatureEncryption = 2;

    /// <summary>In Hello: the client refuses a session that isn't encrypted (so the host can say why it fails).</summary>
    public const int FeatureEncryptionRequired = 4;

    /// <summary>
    /// Hello and HelloAck feature bit: this side understands the handle-passing frames (kinds 64–67). It answers them,
    /// even if only to refuse. Peers from before handle passing treat those frames as a protocol violation and close the
    /// session, so nothing sends them to a peer that didn't announce this bit.
    /// </summary>
    public const int FeatureHandleFrames = 8;

    /// <summary>Features a host announces in HelloAck (for diagnostics; the host's choice is what counts).</summary>
    public static int LocalFeatures => FrameMac.AesGcmSupported ? FeatureAesGcm : 0;

    /// <summary>Features a client announces in Hello: AES-GCM only when its setting allows it and it can use it.</summary>
    public static int ClientFeatures(IpcMessageIntegrity setting)
        => setting is IpcMessageIntegrity.Auto or IpcMessageIntegrity.AesGcm && FrameMac.AesGcmSupported ? FeatureAesGcm : 0;

    /// <summary>Features a client announces in Hello, with its encryption setting.</summary>
    public static int ClientFeatures(IpcMessageIntegrity setting, IpcEncryption encryption)
    {
        int features = ClientFeatures(setting);
        if (encryption != IpcEncryption.Off && (features & FeatureAesGcm) != 0 && FrameMac.EncryptionSupported)
        {
            features |= FeatureEncryption;
        }

        if (encryption == IpcEncryption.Required)
        {
            features |= FeatureEncryptionRequired;
        }

        return features;
    }

    /// <summary>
    /// Host side: whether the session is encrypted, given the algorithm already chosen. Null, with
    /// <paramref name="reason"/>, when one side requires encryption and the session can't have it.
    /// </summary>
    public static bool? HostEncrypts(IpcEncryption hostSetting, IpcMessageIntegrity chosen, int clientFeatures, out string? reason)
    {
        reason = null;
        bool clientAllows = (clientFeatures & FeatureEncryption) != 0;
        bool clientRequires = (clientFeatures & FeatureEncryptionRequired) != 0;
        if (clientAllows && hostSetting != IpcEncryption.Off && chosen == IpcMessageIntegrity.AesGcm && FrameMac.EncryptionSupported)
        {
            return true;
        }

        if (hostSetting == IpcEncryption.Required)
        {
            reason = clientAllows
                ? "the host requires encryption, which needs AES-GCM on both sides."
                : "the host requires encryption; the client doesn't allow it, can't do it here, or is a WinIPC version without encryption.";
            return null;
        }

        if (clientRequires)
        {
            reason = hostSetting == IpcEncryption.Off
                ? "the client requires encryption; the host has it turned off."
                : "the client requires encryption, which needs AES-GCM on both sides.";
            return null;
        }

        return false;
    }

    /// <summary>
    /// Client side: whether the host's answer is acceptable. Null when the host chose encryption it wasn't offered or
    /// without AES-GCM (a protocol violation), false when the session isn't encrypted but this client requires it.
    /// </summary>
    public static bool? ClientChecksEncryption(IpcEncryption clientSetting, int clientFeatures, IpcMessageIntegrity chosen, int hostFeatures, out bool encrypted)
    {
        encrypted = (hostFeatures & FeatureEncryption) != 0;
        if (encrypted && ((clientFeatures & FeatureEncryption) == 0 || chosen != IpcMessageIntegrity.AesGcm))
        {
            return null;
        }

        return encrypted || clientSetting != IpcEncryption.Required;
    }

    /// <summary>The algorithm a client puts in its Hello for its setting.</summary>
    public static IpcMessageIntegrity ClientOffer(IpcMessageIntegrity setting)
        => setting == IpcMessageIntegrity.Auto ? IpcMessageIntegrity.Hmac : setting;

    /// <summary>The algorithm the host uses, or null when the client's offer doesn't fit the host's setting.</summary>
    public static IpcMessageIntegrity? HostChoose(IpcMessageIntegrity hostSetting, IpcMessageIntegrity offered, int clientFeatures)
    {
        bool clientHmac = offered == IpcMessageIntegrity.Hmac;
        bool clientGcm = offered == IpcMessageIntegrity.AesGcm || (clientHmac && (clientFeatures & FeatureAesGcm) != 0);
        switch (hostSetting)
        {
            case IpcMessageIntegrity.None:
                return offered == IpcMessageIntegrity.None ? IpcMessageIntegrity.None : null;
            case IpcMessageIntegrity.Hmac:
                return clientHmac ? IpcMessageIntegrity.Hmac : null;
            case IpcMessageIntegrity.AesGcm:
                return clientGcm ? IpcMessageIntegrity.AesGcm : null;
            case IpcMessageIntegrity.Auto:
                if (clientGcm && FrameMac.AesGcmSupported)
                {
                    return IpcMessageIntegrity.AesGcm;
                }

                return clientHmac ? IpcMessageIntegrity.Hmac : null;
            default:
                return null;
        }
    }

    /// <summary>True when the client's setting allows the algorithm the host chose.</summary>
    public static bool ClientAccepts(IpcMessageIntegrity clientSetting, IpcMessageIntegrity chosen) => clientSetting switch
    {
        IpcMessageIntegrity.Auto => chosen == IpcMessageIntegrity.Hmac || (chosen == IpcMessageIntegrity.AesGcm && FrameMac.AesGcmSupported),
        _ => chosen == clientSetting,
    };
}
