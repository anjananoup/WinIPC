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

    /// <summary>Features a host announces in HelloAck (for diagnostics; the host's choice is what counts).</summary>
    public static int LocalFeatures => FrameMac.AesGcmSupported ? FeatureAesGcm : 0;

    /// <summary>Features a client announces in Hello: AES-GCM only when its setting allows it and it can use it.</summary>
    public static int ClientFeatures(IpcMessageIntegrity setting)
        => setting is IpcMessageIntegrity.Auto or IpcMessageIntegrity.AesGcm && FrameMac.AesGcmSupported ? FeatureAesGcm : 0;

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
