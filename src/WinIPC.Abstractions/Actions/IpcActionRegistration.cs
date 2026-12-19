using System;
using System.Collections.Generic;

namespace WinIPC;

/// <summary>Where an action registration is stored.</summary>
public enum IpcActionScope
{
    /// <summary>
    /// For the current user only (on Windows, <c>HKEY_CURRENT_USER</c>). Any process of the user can add entries, so treat
    /// them as hints and check the host's identity with <c>TrustHosts</c>.
    /// </summary>
    CurrentUser = 0,

    /// <summary>
    /// For every user of the machine (on Windows, <c>HKEY_LOCAL_MACHINE</c>). Only administrators can add entries, so
    /// they are as trustworthy as the machine's installers.
    /// </summary>
    Machine = 1,
}

/// <summary>
/// One app's claim that it handles an action (Android's intent filter): which endpoint serves the action, and how the
/// router should rank it against other apps that claim the same action.
/// </summary>
public sealed class IpcActionRegistration
{
    /// <summary>Creates a registration.</summary>
    /// <param name="action">The action name, exactly as the host's handler is registered (case-sensitive).</param>
    /// <param name="endpoint">The endpoint (pipe name) the host listens on.</param>
    public IpcActionRegistration(string action, string endpoint)
    {
        if (string.IsNullOrEmpty(action))
        {
            throw new ArgumentException("The action name is empty.", nameof(action));
        }

        if (System.Text.Encoding.UTF8.GetByteCount(action) > MaxActionLength)
        {
            throw new ArgumentException($"The action name is longer than {MaxActionLength} UTF-8 bytes.", nameof(action));
        }

        if (string.IsNullOrWhiteSpace(endpoint))
        {
            throw new ArgumentException("The endpoint is empty.", nameof(endpoint));
        }

        Action = action;
        Endpoint = endpoint;
    }

    /// <summary>The longest action name, in UTF-8 bytes, as on the wire.</summary>
    public const int MaxActionLength = 256;

    /// <summary>The action name.</summary>
    public string Action { get; }

    /// <summary>The endpoint the host listens on.</summary>
    public string Endpoint { get; }

    /// <summary>A name to show for the app, for logs and choosers. Not checked: never use it for trust decisions.</summary>
    public string? AppName { get; set; }

    /// <summary>
    /// Higher ranks first when several apps handle the action. Default 0. Like the rest of the registration, it is
    /// whatever the registering process wrote.
    /// </summary>
    public int Priority { get; set; }

    /// <summary>
    /// How to start the app when it isn't running, or null if it can't be started (the default). Used by a router with an
    /// <see cref="IIpcActivator"/>.
    /// </summary>
    public IpcActivation? Activation { get; set; }

    /// <summary>Where the registration is stored. Set by the registry when it reads the entry.</summary>
    public IpcActionScope Scope { get; set; }

    /// <summary>When the registration was written. Set by the registry when it is stored.</summary>
    public DateTimeOffset RegisteredAt { get; set; }

    /// <summary>
    /// Extra text values for the app's own use or for later features (at most 32, names up to 64 characters, values up to
    /// 1024 characters).
    /// </summary>
    public IDictionary<string, string> Properties { get; } = new Dictionary<string, string>(StringComparer.Ordinal);

    /// <inheritdoc />
    public override string ToString() => $"{Action} → {Endpoint} ({Scope}{(AppName is null ? string.Empty : ", " + AppName)})";

    /// <summary>Checks the optional values before a registry stores them.</summary>
    /// <exception cref="ArgumentException">A value is too long or there are too many properties.</exception>
    public void Validate()
    {
        if (AppName is { Length: > 256 })
        {
            throw new ArgumentException("AppName is longer than 256 characters.");
        }

        if (Properties.Count > 32)
        {
            throw new ArgumentException("A registration has at most 32 properties.");
        }

        foreach (KeyValuePair<string, string> property in Properties)
        {
            if (string.IsNullOrEmpty(property.Key) || property.Key.Length > 64 || property.Value is null || property.Value.Length > 1024)
            {
                throw new ArgumentException($"Property '{property.Key}' is invalid: names are 1 to 64 characters, values at most 1024.");
            }
        }
    }

    /// <summary>A copy, so a registry can hand out entries without sharing them.</summary>
    public IpcActionRegistration Clone()
    {
        var copy = new IpcActionRegistration(Action, Endpoint) { AppName = AppName, Priority = Priority, Activation = Activation, Scope = Scope, RegisteredAt = RegisteredAt };
        foreach (KeyValuePair<string, string> property in Properties)
        {
            copy.Properties[property.Key] = property.Value;
        }

        return copy;
    }
}

/// <summary>
/// Where apps record the actions they handle, so clients can send to an action without naming the host
/// (<c>IpcActionRouter</c>). WinIPC.Windows stores registrations in the Windows registry
/// (<c>WindowsActionRegistry</c>); <c>InMemoryActionRegistry</c> is for tests.
/// </summary>
/// <remarks>
/// <b>Security:</b> a registry says who <i>claims</i> an action, not who may serve it. A per-user registry can be written
/// by every process of the user, so a client must still decide whom it trusts (<c>TrustHosts</c>, or a
/// <c>PinnedHostKey</c> handshake); the router skips hosts that fail those checks.
/// </remarks>
public interface IIpcActionRegistry
{
    /// <summary>Adds or replaces the registration for its action and endpoint.</summary>
    void Register(IpcActionRegistration registration);

    /// <summary>Removes the registration for <paramref name="action"/> and <paramref name="endpoint"/>; false if there was none.</summary>
    bool Unregister(string action, string endpoint);

    /// <summary>Every registration for <paramref name="action"/>, in no particular order. Empty when there is none.</summary>
    IReadOnlyList<IpcActionRegistration> Find(string action);
}
