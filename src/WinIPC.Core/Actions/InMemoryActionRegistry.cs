using System;
using System.Collections.Generic;
using System.Linq;

namespace WinIPC;

/// <summary>An action registry in memory, for tests and for apps in one process. Thread-safe.</summary>
public sealed class InMemoryActionRegistry : IIpcActionRegistry
{
    private readonly Dictionary<(string Action, string Endpoint), IpcActionRegistration> _entries = new();
    private readonly IpcActionScope _scope;
    private readonly Func<DateTimeOffset> _clock;

    /// <summary>Creates an empty registry whose entries report <paramref name="scope"/>.</summary>
    public InMemoryActionRegistry(IpcActionScope scope = IpcActionScope.CurrentUser)
        : this(scope, () => DateTimeOffset.UtcNow)
    {
    }

    internal InMemoryActionRegistry(IpcActionScope scope, Func<DateTimeOffset> clock)
    {
        _scope = scope;
        _clock = clock;
    }

    /// <inheritdoc />
    public void Register(IpcActionRegistration registration)
    {
        if (registration is null)
        {
            throw new ArgumentNullException(nameof(registration));
        }

        registration.Validate();
        IpcActionRegistration copy = registration.Clone();
        copy.Scope = _scope;
        copy.RegisteredAt = _clock();
        lock (_entries)
        {
            _entries[(copy.Action, copy.Endpoint)] = copy;
        }
    }

    /// <inheritdoc />
    public bool Unregister(string action, string endpoint)
    {
        lock (_entries)
        {
            return _entries.Remove((action, endpoint));
        }
    }

    /// <inheritdoc />
    public IReadOnlyList<IpcActionRegistration> Find(string action)
    {
        lock (_entries)
        {
            return _entries.Values.Where(e => string.Equals(e.Action, action, StringComparison.Ordinal)).Select(e => e.Clone()).ToList();
        }
    }
}
