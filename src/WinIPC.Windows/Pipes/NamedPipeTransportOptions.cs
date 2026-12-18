using System;

namespace WinIPC.Windows;

/// <summary>
/// Settings for <see cref="NamedPipeTransport"/>. The defaults keep the baseline protections on
/// (see docs/DESIGN.md §4.3). Each <c>Allow…</c> option turns one protection off; only set it when you need to.
/// </summary>
public sealed class NamedPipeTransportOptions
{
    /// <summary>
    /// Accept clients from other machines. Default false: the pipe is created with <c>PIPE_REJECT_REMOTE_CLIENTS</c>.
    /// </summary>
    /// <remarks>
    /// <para><b>Risks:</b> exposes the host over SMB to every machine that can reach it. Frames are authenticated but not
    /// encrypted, and in the default OS-identity handshake the session key is derived from bytes on the wire, so a
    /// network observer could read and forge traffic. <see cref="PipeAccess.CurrentUser"/>, <see cref="PipeAccess.CurrentSession"/>
    /// and <see cref="PipeAccess.Users"/> still deny network logons, so this only has an effect with
    /// <see cref="PipeAccess.NamedPipeDefault"/> or <see cref="PipeAccess.Sddl"/>.</para>
    /// <para><b>Recommendation:</b> leave it off. WinIPC is designed for one machine; use a network protocol with TLS between machines.</para>
    /// </remarks>
    public bool AllowRemoteClients { get; set; }

    /// <summary>
    /// Let the host impersonate the client. Default false: the client opens the pipe with
    /// <c>SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION</c>, so the host can read the client's identity but not act as it.
    /// </summary>
    /// <remarks>
    /// <para><b>Risks:</b> a client-side setting. With it on, a host (or a process squatting on the pipe name) can act as
    /// this client's user, for example open its files. A host that holds <c>SeImpersonatePrivilege</c> (services do) can
    /// use the token of any client, including an elevated one.</para>
    /// <para><b>Recommendation:</b> leave it off. Turn it on only when the host really impersonates clients and the client
    /// checks the host first (<c>IpcClientBuilder.TrustHosts</c>).</para>
    /// </remarks>
    public bool AllowHostImpersonation { get; set; }

    /// <summary>
    /// Start the host even if the pipe name already exists. Default false: the first pipe instance is created with
    /// <c>FILE_FLAG_FIRST_PIPE_INSTANCE</c>, so the host fails if another process already holds the name.
    /// </summary>
    /// <remarks>
    /// <para><b>Risks:</b> if another process created the pipe first, clients may connect to it instead of to this host,
    /// and the host doesn't notice.</para>
    /// <para><b>Recommendation:</b> leave it off. Use it only when several host processes must serve one name on purpose,
    /// and have clients check the host with <c>TrustHosts</c>.</para>
    /// </remarks>
    public bool AllowSharedPipeName { get; set; }

    /// <summary>
    /// Who may open the pipe (host only). Default <see cref="PipeAccess.NamedPipeDefault"/>, Windows' own default.
    /// See <see cref="PipeAccess"/> for the modes, their risks and the recommended choices.
    /// </summary>
    public PipeAccess Access { get; set; } = PipeAccess.NamedPipeDefault;

    /// <summary>
    /// The most pipe instances (connected clients plus one waiting instance). 1 to 255; 255 means unlimited. Default 255.
    /// Windows enforces it before the handshake; <c>IpcHostOptions.MaxConnections</c> limits sessions after it.
    /// </summary>
    public int MaxInstances { get; set; } = 255;

    /// <summary>Size of the pipe's input and output buffers in bytes. Default 64 KB.</summary>
    public int BufferSize { get; set; } = 64 * 1024;

    internal void Validate()
    {
        if (Access is null)
        {
            throw new ArgumentException("Access must not be null.");
        }

        if (MaxInstances < 1 || MaxInstances > 255)
        {
            throw new ArgumentException("MaxInstances must be between 1 and 255.");
        }

        if (BufferSize < 1024 || BufferSize > 16 * 1024 * 1024)
        {
            throw new ArgumentException("BufferSize must be between 1 KB and 16 MB.");
        }
    }
}
