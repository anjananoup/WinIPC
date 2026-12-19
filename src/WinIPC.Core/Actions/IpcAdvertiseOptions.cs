using System;
using System.Collections.Generic;

namespace WinIPC;

/// <summary>How a host advertises its actions in a registry (<see cref="IpcHostBuilder.Advertise(IIpcActionRegistry, Action{IpcAdvertiseOptions}, string[])"/>).</summary>
public sealed class IpcAdvertiseOptions
{
    /// <summary>The name shown for the app. Default: the host's <see cref="IpcOptions.AppName"/>.</summary>
    public string? AppName { get; set; }

    /// <summary>The registrations' <see cref="IpcActionRegistration.Priority"/>. Default 0.</summary>
    public int Priority { get; set; }

    /// <summary>
    /// Keep the registrations after the host stops, so clients find the app while it isn't running (for activation).
    /// Default false: they are removed when the host stops or is disposed. A process that crashes leaves them either way;
    /// the router skips hosts that don't answer.
    /// </summary>
    public bool KeepAfterStop { get; set; }

    /// <summary>
    /// How a router may start this app when it isn't running, for example
    /// <c>IpcActivation.Executable(Environment.ProcessPath!, "--background")</c>. Default null. Useful with
    /// <see cref="KeepAfterStop"/>, so the entry stays while the app is closed.
    /// </summary>
    public IpcActivation? Activation { get; set; }

    /// <summary>Extra values copied into each registration's <see cref="IpcActionRegistration.Properties"/>.</summary>
    public IDictionary<string, string> Properties { get; } = new Dictionary<string, string>(StringComparer.Ordinal);
}

/// <summary>One <c>Advertise</c> call, kept until the host starts.</summary>
internal sealed class IpcAdvertisement
{
    public IpcAdvertisement(IIpcActionRegistry registry, IpcAdvertiseOptions options, string[] actions)
    {
        Registry = registry;
        Options = options;
        Actions = actions;
    }

    public IIpcActionRegistry Registry { get; }

    public IpcAdvertiseOptions Options { get; }

    public string[] Actions { get; }
}
