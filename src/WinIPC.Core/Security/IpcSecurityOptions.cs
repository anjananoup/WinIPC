using System;
using System.Collections.Generic;
using System.Linq;

namespace WinIPC;

/// <summary>Who may connect and what each peer may do. Part of <see cref="IpcOptions.Security"/>.</summary>
/// <remarks>
/// Every setting has a default that works out of the box. Each property says what it does, what the risks of each
/// choice are, and what we recommend; docs/SECURITY.md, "Choosing security settings", compares them in one table.
/// </remarks>
public sealed class IpcSecurityOptions
{
    private readonly List<KeyValuePair<string, string>> _required = new();
    private volatile IIpcPeerValidator? _peerValidator;

    /// <summary>
    /// Checks the peer during the handshake. On a host it decides which clients may connect; on a client it decides
    /// whether to trust the host (checked before anything is sent). Null (default) admits any peer the transport lets
    /// through, with every permission.
    /// </summary>
    /// <remarks>
    /// <para><b>Behaviour:</b> the validator sees the peer's identity as the OS reports it (process, user, integrity,
    /// package, signer); nothing the peer claims about itself is used. It returns allow (with permissions) or reject.
    /// The peer is told only that it was refused, never which rule failed.</para>
    /// <para><b>Risks of null:</b> on a host, every process that can open the pipe gets every permission, so the pipe
    /// access is the only barrier. On a client, any process that serves the endpoint name is trusted, so a process that
    /// squats on the name can receive the client's requests.</para>
    /// <para><b>Recommendation:</b> on a host, set allowed-app rules (<see cref="AllowedApps"/> or
    /// <c>IpcHostBuilder.AllowApps</c>) that pin your apps by signer, package or hash. On a client that sends anything
    /// sensitive, check the host with <c>IpcClientBuilder.TrustHosts</c>.</para>
    /// </remarks>
    public IIpcPeerValidator? PeerValidator
    {
        get => _peerValidator;
        set => _peerValidator = value;
    }

    /// <summary>How the peers prove themselves during the handshake. Default <see cref="IpcHandshake.OsIdentity"/>. Must match on both sides.</summary>
    /// <remarks>
    /// See <see cref="IpcHandshake"/> for what each mode protects against. A mismatch fails the connection with an error
    /// on both sides; WinIPC never falls back to a weaker mode.
    /// </remarks>
    public IpcHandshake Handshake { get; set; } = IpcHandshake.OsIdentity;

    /// <summary>
    /// Checks on every frame after the handshake. Default <see cref="IpcMessageIntegrity.Auto"/>: AES-GCM when both sides
    /// support it, otherwise HMAC-SHA256. See <see cref="IpcMessageIntegrity"/> for which settings connect to which.
    /// </summary>
    /// <remarks>
    /// <para><b>Risks of <see cref="IpcMessageIntegrity.None"/>:</b> a process that holds a duplicate of the connection
    /// handle can inject, change, replay or drop frames, and stolen handles stay usable after the peer exits.</para>
    /// <para><b>Recommendation:</b> keep <see cref="IpcMessageIntegrity.Auto"/>. It costs well under a microsecond per
    /// small frame. Integrity is not encryption: frames are readable by anyone who can read the pipe, unless
    /// <see cref="Encryption"/> is on.</para>
    /// </remarks>
    public IpcMessageIntegrity MessageIntegrity { get; set; } = IpcMessageIntegrity.Auto;

    /// <summary>
    /// Whether frame contents (action names and payloads) are encrypted. Default <see cref="IpcEncryption.Off"/>. See
    /// <see cref="IpcEncryption"/> for what is protected and which settings connect to which.
    /// </summary>
    /// <remarks>
    /// <para><b>Behaviour:</b> agreed during the handshake, which can't be tampered with without breaking the session key.
    /// <see cref="IpcEncryption.Preferred"/> on one side and <see cref="IpcEncryption.Off"/> on the other connects
    /// unencrypted; <see cref="IpcEncryption.Required"/> on either side refuses a session that wouldn't be encrypted.</para>
    /// <para><b>Risks of <see cref="IpcEncryption.Off"/>:</b> with the default integrity, nobody can change frames, but a
    /// process that can read the connection (a duplicated handle, a capture tool running with enough rights) can read them.
    /// Pipe access and peer rules decide who can open the connection in the first place.</para>
    /// <para><b>Recommendation:</b> keep <see cref="IpcEncryption.Off"/> for most local IPC: only the two ends and
    /// highly privileged processes can see a properly secured pipe. Use <see cref="IpcEncryption.Required"/> on both sides
    /// when messages carry secrets (passwords, tokens, keys, personal data) or a policy demands encryption in transit, and
    /// <see cref="IpcEncryption.Preferred"/> while upgrading peers. Needs <see cref="MessageIntegrity"/>
    /// <see cref="IpcMessageIntegrity.Auto"/> or <see cref="IpcMessageIntegrity.AesGcm"/>.</para>
    /// </remarks>
    public IpcEncryption Encryption { get; set; } = IpcEncryption.Off;

    /// <summary>
    /// Close the session when frames keep arriving after the peer's process exited, which means another process holds its
    /// connection handle. Needs a transport that tracks the peer process (named pipes). Default true.
    /// </summary>
    /// <remarks>
    /// <b>Risks of turning it off:</b> a process that duplicated the peer's handle can keep using the session after the
    /// peer exits (with integrity on, it also needs the session key). <b>Recommendation:</b> leave it on; it only reads
    /// the peer's exit state.
    /// </remarks>
    public bool CheckPeerLiveness { get; set; } = true;

    /// <summary>
    /// How long after the peer exited its already-sent frames are still accepted (they may sit in the pipe buffer).
    /// Default 2 seconds. 0 to 1 minute.
    /// </summary>
    /// <remarks>
    /// A longer period lets a handle thief act for longer after the peer exits; a shorter one can drop the last frames
    /// of a peer that sends and exits at once. Keep the default unless a peer sends large messages just before exiting.
    /// </remarks>
    public TimeSpan PeerExitGracePeriod { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>
    /// Sets <see cref="PeerValidator"/> to a list of allowed-app rules: a peer is accepted when any rule matches. Replaces
    /// a validator set earlier. See <see cref="IpcAppRule"/> for how to identify an app safely.
    /// </summary>
    public IpcSecurityOptions AllowedApps(Action<IpcAppRules> configure)
    {
        if (configure is null)
        {
            throw new ArgumentNullException(nameof(configure));
        }

        var rules = new IpcAppRules();
        configure(rules);
        PeerValidator = rules;
        return this;
    }

    /// <summary>
    /// Requires a permission to call matching actions (requests and commands the peer sends to this side).
    /// <paramref name="actionPattern"/> is an exact action name, or a prefix ending in <c>*</c> (<c>"files.*"</c>, or <c>"*"</c> for every action).
    /// Peers without the permission get <see cref="IpcStatus.Denied"/>. An action matching several patterns needs all their permissions.
    /// </summary>
    /// <remarks>
    /// <para><b>Behaviour:</b> checked on every message, against the permissions the peer validator granted. A peer
    /// admitted without a validator, or by a rule with no <c>Grant</c> call, holds every permission (<c>"*"</c>) and so
    /// passes every check.</para>
    /// <para><b>Risks:</b> actions without a requirement are open to every admitted peer. Patterns match action names
    /// exactly and case-sensitively, so a typo leaves an action unprotected.</para>
    /// <para><b>Recommendation:</b> require a permission for every action that reads private data or changes state, grant
    /// permissions per rule with <c>IpcAppRule.Grant</c>, and consider <c>RequirePermission("*", …)</c> as a baseline.</para>
    /// </remarks>
    public IpcSecurityOptions RequirePermission(string actionPattern, string permission)
    {
        if (string.IsNullOrWhiteSpace(actionPattern))
        {
            throw new ArgumentException("The action pattern is empty.", nameof(actionPattern));
        }

        if (actionPattern.IndexOf('*') is int star && star >= 0 && star != actionPattern.Length - 1)
        {
            throw new ArgumentException("Only a trailing '*' is supported.", nameof(actionPattern));
        }

        if (string.IsNullOrWhiteSpace(permission))
        {
            throw new ArgumentException("The permission is empty.", nameof(permission));
        }

        _required.Add(new KeyValuePair<string, string>(actionPattern, permission));
        return this;
    }

    /// <summary>
    /// The kinds of Windows handles this side accepts from its peer through the handle-passing API in WinIPC.Windows
    /// (<c>IpcHandles</c>). Default <see cref="IpcHandleKinds.None"/>: offers are refused with <see cref="IpcStatus.Denied"/>.
    /// </summary>
    /// <remarks>
    /// <para><b>Behaviour:</b> the library moves the handle when the peer offers it, before any message refers to it.
    /// The receiver duplicates the handle out of the sender's process when Windows lets it; otherwise the sender
    /// duplicates it into the receiver, after proving it has the right to (docs/SECURITY.md, "Handle passing"). Either
    /// way the receiver checks that the object is the kind it was offered as, and keeps it in a per-session table under a
    /// token. The app sends the token in an ordinary message, and the receiving handler takes the handle with
    /// <c>session.TakeFile(token)</c> and the like. Handle values from the peer are never used, so a peer can't make
    /// this side use one of its own handles.</para>
    /// <para><b>Risks:</b> a received handle gives this process exactly the access the sender granted, to an object the
    /// peer chose: a file can be huge or change underneath, shared memory can change while it is read, an event or
    /// mutex can be used to stall this side. A peer that can duplicate handles into this process (same user without
    /// hardening, or a higher-privileged peer) could already do far more than pass a handle; WinIPC doesn't change that.</para>
    /// <para><b>Recommendation:</b> accept only the kinds you use, require <see cref="HandlePermission"/> together with
    /// allowed-app rules, and treat what you read through a received handle like any other untrusted input. Copy shared
    /// memory out before validating it.</para>
    /// </remarks>
    public IpcHandleKinds AcceptedHandles { get; set; } = IpcHandleKinds.None;

    /// <summary>
    /// A permission the peer must hold to send handles to this side (see <see cref="IpcAppRule"/> grants). Null (default):
    /// any admitted peer may send the kinds in <see cref="AcceptedHandles"/>.
    /// </summary>
    /// <remarks>
    /// A peer admitted without peer rules, or by a rule with no <c>Grant</c> call, holds every permission and passes this
    /// check, as with <see cref="RequirePermission"/>.
    /// </remarks>
    public string? HandlePermission { get; set; }

    /// <summary>The permission requirements, in the order they were added.</summary>
    public IReadOnlyList<KeyValuePair<string, string>> RequiredPermissions => _required;

    internal void Validate()
    {
        if (Handshake is null)
        {
            throw new ArgumentException("Security.Handshake must not be null.");
        }

        if (MessageIntegrity is not (IpcMessageIntegrity.None or IpcMessageIntegrity.Hmac or IpcMessageIntegrity.AesGcm or IpcMessageIntegrity.Auto))
        {
            throw new ArgumentException("Security.MessageIntegrity is not a known value.");
        }

        if (MessageIntegrity == IpcMessageIntegrity.AesGcm && !Protocol.FrameMac.AesGcmSupported)
        {
            throw new PlatformNotSupportedException("Security.MessageIntegrity AesGcm needs the .NET 8 build of WinIPC with a CPU that has AES instructions, or, on .NET Framework, the named-pipe transport from WinIPC.Windows (which provides it through Windows CNG). Use Auto to fall back to Hmac.");
        }

        if (Encryption is not (IpcEncryption.Off or IpcEncryption.Preferred or IpcEncryption.Required))
        {
            throw new ArgumentException("Security.Encryption is not a known value.");
        }

        if (Encryption != IpcEncryption.Off && MessageIntegrity is not (IpcMessageIntegrity.Auto or IpcMessageIntegrity.AesGcm))
        {
            throw new ArgumentException($"Security.Encryption {Encryption} uses AES-GCM, so Security.MessageIntegrity must be Auto or AesGcm, not {MessageIntegrity}.");
        }

        if (Encryption == IpcEncryption.Required && !Protocol.FrameMac.EncryptionSupported)
        {
            throw new PlatformNotSupportedException("Security.Encryption Required needs AES-GCM: the .NET 8 build of WinIPC with a CPU that has AES instructions, or, on .NET Framework, the named-pipe transport from WinIPC.Windows (which provides it through Windows CNG). Use Preferred to connect unencrypted where it isn't available.");
        }

        if (Handshake.Mode == IpcHandshakeMode.PinnedHostKey && !Protocol.KeyAgreement.IsSupported)
        {
            throw new PlatformNotSupportedException("The pinned-host-key handshake needs ECDH P-256: the .NET 8 build of WinIPC, or, on .NET Framework, the named-pipe transport from WinIPC.Windows (which provides it through Windows CNG).");
        }

        if ((AcceptedHandles & ~IpcHandleKinds.All) != 0)
        {
            throw new ArgumentException("Security.AcceptedHandles has unknown flags.");
        }

        if (HandlePermission is not null && string.IsNullOrWhiteSpace(HandlePermission))
        {
            throw new ArgumentException("Security.HandlePermission must be null or a permission name.");
        }

        if (PeerExitGracePeriod < TimeSpan.Zero || PeerExitGracePeriod > TimeSpan.FromMinutes(1))
        {
            throw new ArgumentException("Security.PeerExitGracePeriod must be between 0 and 1 minute.");
        }
    }

    /// <summary>The first permission the action needs that the check fails, or null if all pass.</summary>
    internal string? FindMissingPermission(string action, Func<string, bool> has)
    {
        foreach (KeyValuePair<string, string> rule in _required)
        {
            if (Matches(rule.Key, action) && !has(rule.Value))
            {
                return rule.Value;
            }
        }

        return null;
    }

    private static bool Matches(string pattern, string action)
        => pattern[pattern.Length - 1] == '*'
            ? action.StartsWith(pattern.Substring(0, pattern.Length - 1), StringComparison.Ordinal)
            : string.Equals(pattern, action, StringComparison.Ordinal);
}
