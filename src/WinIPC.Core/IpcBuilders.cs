using System;

namespace WinIPC;

/// <summary>Configures and creates an <see cref="IpcHost"/>.</summary>
public sealed class IpcHostBuilder
{
    private IIpcTransport? _transport;

    /// <summary>Starts building a host for <paramref name="endpoint"/>, for example a pipe name such as "com.contoso.agent".</summary>
    public IpcHostBuilder(string endpoint)
    {
        Endpoint = IpcBuilderHelpers.ValidateEndpoint(endpoint);
    }

    /// <summary>The endpoint name.</summary>
    public string Endpoint { get; }

    /// <summary>The options. Change them directly or through <see cref="Configure"/>.</summary>
    public IpcHostOptions Options { get; } = new IpcHostOptions();

    /// <summary>Sets the transport, for example a named pipe transport.</summary>
    public IpcHostBuilder UseTransport(IIpcTransport transport)
    {
        _transport = transport ?? throw new ArgumentNullException(nameof(transport));
        return this;
    }

    /// <summary>Sets the logger.</summary>
    public IpcHostBuilder UseLogger(IIpcLogger logger)
    {
        Options.Logger = logger ?? throw new ArgumentNullException(nameof(logger));
        return this;
    }

    /// <summary>Changes options.</summary>
    public IpcHostBuilder Configure(Action<IpcHostOptions> configure)
    {
        if (configure is null)
        {
            throw new ArgumentNullException(nameof(configure));
        }

        configure(Options);
        return this;
    }

    /// <summary>Admits only clients that match at least one of these rules. See <see cref="IpcAppRules"/>.</summary>
    public IpcHostBuilder AllowApps(Action<IpcAppRules> configure)
    {
        Options.Security.AllowedApps(configure);
        return this;
    }

    /// <summary>Validates the settings and creates the host.</summary>
    public IpcHost Build()
    {
        IIpcTransport transport = _transport ?? throw new InvalidOperationException("No transport configured. Call UseTransport, UseNamedPipes or UseInMemory.");
        Options.Validate();
        return new IpcHost(Endpoint, transport, Options);
    }
}

/// <summary>Configures and creates an <see cref="IpcClient"/>.</summary>
public sealed class IpcClientBuilder
{
    private IIpcTransport? _transport;

    /// <summary>Starts building a client for <paramref name="endpoint"/>, for example a pipe name such as "com.contoso.agent".</summary>
    public IpcClientBuilder(string endpoint)
    {
        Endpoint = IpcBuilderHelpers.ValidateEndpoint(endpoint);
    }

    /// <summary>The endpoint name.</summary>
    public string Endpoint { get; }

    /// <summary>The options. Change them directly or through <see cref="Configure"/>.</summary>
    public IpcClientOptions Options { get; } = new IpcClientOptions();

    /// <summary>Sets the transport, for example a named pipe transport.</summary>
    public IpcClientBuilder UseTransport(IIpcTransport transport)
    {
        _transport = transport ?? throw new ArgumentNullException(nameof(transport));
        return this;
    }

    /// <summary>Sets the logger.</summary>
    public IpcClientBuilder UseLogger(IIpcLogger logger)
    {
        Options.Logger = logger ?? throw new ArgumentNullException(nameof(logger));
        return this;
    }

    /// <summary>Changes options.</summary>
    public IpcClientBuilder Configure(Action<IpcClientOptions> configure)
    {
        if (configure is null)
        {
            throw new ArgumentNullException(nameof(configure));
        }

        configure(Options);
        return this;
    }

    /// <summary>
    /// Uses the parent-child handshake with the secret the parent host handed to this process (see
    /// <c>IpcHost.PrepareChild</c>). Reads it from the inherited pipe named in the
    /// <see cref="IpcChildLaunch.EnvironmentVariable"/> environment variable, then clears the variable so processes this
    /// one starts don't see it.
    /// </summary>
    public IpcClientBuilder UseParentSecret()
    {
        string? handle = Environment.GetEnvironmentVariable(IpcChildLaunch.EnvironmentVariable);
        IpcClientBuilder result = UseParentSecret(handle!);
        Environment.SetEnvironmentVariable(IpcChildLaunch.EnvironmentVariable, null);
        return result;
    }

    /// <summary>Uses the parent-child handshake with the secret behind this inherited pipe handle.</summary>
    public IpcClientBuilder UseParentSecret(string handleArgument)
    {
        Options.Security.Handshake = IpcHandshake.ParentChildClient(IpcParentSecret.Read(handleArgument));
        return this;
    }

    /// <summary>Connects only to a host that matches at least one of these rules (checked before anything is sent).</summary>
    public IpcClientBuilder TrustHosts(Action<IpcAppRules> configure)
    {
        Options.Security.AllowedApps(configure);
        return this;
    }

    /// <summary>Validates the settings and creates the client.</summary>
    public IpcClient Build()
    {
        IIpcTransport transport = _transport ?? throw new InvalidOperationException("No transport configured. Call UseTransport, UseNamedPipes or UseInMemory.");
        Options.Validate();
        return new IpcClient(Endpoint, transport, Options);
    }
}

internal static class IpcBuilderHelpers
{
    public static string ValidateEndpoint(string endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint))
        {
            throw new ArgumentException("The endpoint name must not be empty.", nameof(endpoint));
        }

        if (endpoint.Length > 200)
        {
            throw new ArgumentException("The endpoint name must be at most 200 characters.", nameof(endpoint));
        }

        foreach (char c in endpoint)
        {
            if (c == '\\' || c == '/' || char.IsControl(c))
            {
                throw new ArgumentException("The endpoint name must not contain slashes, backslashes or control characters.", nameof(endpoint));
            }
        }

        return endpoint;
    }
}
