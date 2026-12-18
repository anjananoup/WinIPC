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
    public bool AllowRemoteClients { get; set; }

    /// <summary>
    /// Let the host impersonate the client. Default false: the client opens the pipe with
    /// <c>SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION</c>, so the host can read the client's identity but not act as it.
    /// </summary>
    public bool AllowHostImpersonation { get; set; }

    /// <summary>
    /// Start the host even if the pipe name already exists. Default false: the first pipe instance is created with
    /// <c>FILE_FLAG_FIRST_PIPE_INSTANCE</c>, so the host fails if another process already holds the name.
    /// </summary>
    public bool AllowSharedPipeName { get; set; }

    /// <summary>
    /// Who may open the pipe (host only). Default <see cref="PipeAccess.NamedPipeDefault"/>. See <see cref="PipeAccess"/> for the modes.
    /// </summary>
    public PipeAccess Access { get; set; } = PipeAccess.NamedPipeDefault;

    /// <summary>The most pipe instances (connected clients plus one waiting instance). 1 to 255; 255 means unlimited. Default 255.</summary>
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
