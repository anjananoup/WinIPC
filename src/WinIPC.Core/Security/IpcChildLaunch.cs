using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Threading;
using WinIPC.Internal;
using WinIPC.Protocol;

namespace WinIPC;

/// <summary>
/// A one-time secret for a child process the host is about to start (parent-child handshake). The secret travels through an
/// anonymous pipe the child inherits; only its handle number goes into the child's environment.
/// </summary>
/// <example>
/// <code>
/// using IpcChildLaunch launch = host.PrepareChild();
/// var psi = new ProcessStartInfo("helper.exe") { UseShellExecute = false };
/// launch.ApplyTo(psi);
/// using Process child = Process.Start(psi)!;
/// launch.ChildStarted(child.Id);
/// // In the child: new IpcClientBuilder(name).UseNamedPipes().UseParentSecret().Build();
/// </code>
/// </example>
public sealed class IpcChildLaunch : IDisposable
{
    /// <summary>The environment variable that carries the inherited pipe handle to the child.</summary>
    public const string EnvironmentVariable = "WINIPC_PARENT_SECRET";

    private readonly AnonymousPipeServerStream _pipe;
    private readonly long _expiresAtMs;
    private int _processId;
    private int _used;

    internal IpcChildLaunch(TimeSpan validFor)
    {
        Secret = HandshakeCrypto.RandomBytes(Handshake.SecretSize);
        _expiresAtMs = MonotonicClock.NowMs + (long)validFor.TotalMilliseconds;
        _pipe = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.Inheritable);

        // The pipe buffer holds the secret until the child reads it.
        _pipe.Write(Secret, 0, Secret.Length);
        _pipe.Flush();
        HandleArgument = _pipe.GetClientHandleAsString();
    }

    /// <summary>The inheritable handle of the pipe's read end, as a string. Pass it to the child (ApplyTo does this).</summary>
    public string HandleArgument { get; }

    /// <summary>The child's process ID once <see cref="ChildStarted"/> was called; 0 before.</summary>
    public int ProcessId => Volatile.Read(ref _processId);

    internal byte[] Secret { get; }

    internal bool IsExpired => MonotonicClock.NowMs > _expiresAtMs;

    internal bool IsUsed => Volatile.Read(ref _used) == 1;

    /// <summary>
    /// Puts the handle into the start info's environment. The process must be started with <c>UseShellExecute = false</c>
    /// so it inherits the handle.
    /// </summary>
    public void ApplyTo(ProcessStartInfo startInfo)
    {
        if (startInfo is null)
        {
            throw new ArgumentNullException(nameof(startInfo));
        }

        if (startInfo.UseShellExecute)
        {
            throw new ArgumentException("Set UseShellExecute = false so the child inherits the secret's pipe handle.", nameof(startInfo));
        }

        startInfo.Environment[EnvironmentVariable] = HandleArgument;
    }

    /// <summary>
    /// Call right after the child started. Binds the secret to that process ID (the host then accepts it only from that
    /// process) and closes this process's copy of the pipe's read end.
    /// </summary>
    public void ChildStarted(int processId)
    {
        if (processId <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(processId));
        }

        Volatile.Write(ref _processId, processId);
        _pipe.DisposeLocalCopyOfClientHandle();
    }

    /// <summary>Releases the pipe. The secret stays valid until the child uses it or it expires.</summary>
    public void Dispose() => _pipe.Dispose();

    /// <summary>Marks the secret used. Returns false if it was already used.</summary>
    internal bool TryConsume() => Interlocked.Exchange(ref _used, 1) == 0;
}

/// <summary>Reads the secret a parent handed over (child side of the parent-child handshake).</summary>
internal static class IpcParentSecret
{
    public static byte[] Read(string? handle)
    {
        if (string.IsNullOrEmpty(handle))
        {
            throw new InvalidOperationException($"No parent secret: the {IpcChildLaunch.EnvironmentVariable} environment variable is not set. Start this process through IpcHost.PrepareChild.");
        }

        byte[] secret = new byte[Handshake.SecretSize];
        try
        {
            using var pipe = new AnonymousPipeClientStream(PipeDirection.In, handle!);
            int total = 0;
            while (total < secret.Length)
            {
                int read = pipe.Read(secret, total, secret.Length - total);
                if (read == 0)
                {
                    throw new InvalidOperationException("The parent secret pipe closed before the whole secret arrived.");
                }

                total += read;
            }
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException("Reading the parent secret failed.", ex);
        }

        return secret;
    }
}
