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

    /// <summary>
    /// Admits only clients that match at least one of these rules. See <see cref="IpcAppRules"/>, and
    /// <see cref="IpcAppRule"/> for how strongly each kind of rule identifies an app.
    /// </summary>
    /// <remarks>
    /// <b>Recommended</b> for every production host: without rules, any process the pipe access admits is accepted with
    /// every permission. Rules can be replaced while the host runs with <c>IpcHost.UpdateAllowedApps</c>.
    /// </remarks>
    public IpcHostBuilder AllowApps(Action<IpcAppRules> configure)
    {
        Options.Security.AllowedApps(configure);
        return this;
    }

    /// <summary>
    /// Registers <paramref name="actions"/> for this host's endpoint in <paramref name="registry"/> when the host starts,
    /// and removes them when it stops, so <see cref="IpcActionRouter"/> clients find it without knowing the endpoint.
    /// </summary>
    /// <remarks>
    /// <para><b>Behaviour:</b> registration happens in <see cref="IpcHost.StartAsync"/>, after the endpoint is listening; if
    /// it fails (for example, no write access to a machine-wide registry), the host stops and the error is thrown. An
    /// action without a request or command handler at that point is logged as a warning.</para>
    /// <para><b>Risks:</b> per-user registrations can be added by any process of the user, including for your actions, so
    /// they announce, not authorize. Clients still decide whom to trust. For install-time, machine-wide registrations, an
    /// installer can call <see cref="IIpcActionRegistry.Register"/> directly instead.</para>
    /// </remarks>
    public IpcHostBuilder Advertise(IIpcActionRegistry registry, params string[] actions)
        => Advertise(registry, _ => { }, actions);

    /// <summary>Like <see cref="Advertise(IIpcActionRegistry, string[])"/>, with settings for the registrations.</summary>
    public IpcHostBuilder Advertise(IIpcActionRegistry registry, Action<IpcAdvertiseOptions> configure, params string[] actions)
    {
        if (registry is null)
        {
            throw new ArgumentNullException(nameof(registry));
        }

        if (configure is null)
        {
            throw new ArgumentNullException(nameof(configure));
        }

        if (actions is null || actions.Length == 0)
        {
            throw new ArgumentException("Name at least one action to advertise.", nameof(actions));
        }

        var options = new IpcAdvertiseOptions();
        configure(options);
        foreach (string action in actions)
        {
            // Checks the action name and the options now rather than at start.
            new IpcActionRegistration(action, Endpoint) { AppName = options.AppName, Priority = options.Priority }.Validate();
        }

        Options.Advertisements.Add(new IpcAdvertisement(registry, options, (string[])actions.Clone()));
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
    /// <remarks>
    /// <para><b>Behaviour:</b> the client reads the server process's identity from the OS when it opens the pipe and
    /// checks it before sending its Hello, so a process that took the pipe name first gets nothing.</para>
    /// <para><b>Risks without it:</b> the client talks to whichever process serves the name. A same-user process that
    /// starts before the real host can receive requests and send forged responses and events.</para>
    /// <para><b>Recommended</b> whenever requests carry private data or responses are acted on, for example
    /// <c>r.Publisher(thumbprint)</c> or <c>r.Executable(path).SignedBy(thumbprint)</c>; for a service host,
    /// <c>r.AnyProcess().User("S-1-5-18")</c> (LocalSystem).</para>
    /// </remarks>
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
