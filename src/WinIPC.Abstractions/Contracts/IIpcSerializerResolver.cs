using System;
using System.Collections.Generic;

namespace WinIPC;

/// <summary>Gives the serializer for a message type. Used by generated contract clients and registrations.</summary>
public interface IIpcSerializerResolver
{
    /// <summary>The serializer for <typeparamref name="T"/>, or null when this resolver has none.</summary>
    IIpcSerializer<T>? GetSerializer<T>();
}

/// <summary>
/// A resolver built from serializers added one by one, with the built-in ones (<c>byte[]</c>, <c>string</c>,
/// <see cref="IpcVoid"/>, <see cref="IpcPayload"/>) already present. Optionally falls back to another resolver, such as
/// <c>IpcJson.Resolver(context)</c>. Add serializers before the resolver is used; it isn't meant to change afterwards.
/// </summary>
public sealed class IpcSerializerResolver : IIpcSerializerResolver
{
    private readonly Dictionary<Type, object> _serializers = new()
    {
        [typeof(byte[])] = IpcSerializers.Bytes,
        [typeof(string)] = IpcSerializers.Utf8String,
        [typeof(IpcVoid)] = IpcSerializers.Void,
        [typeof(IpcPayload)] = IpcSerializers.Payload,
    };

    private readonly IIpcSerializerResolver? _fallback;

    /// <summary>Creates a resolver with the built-in serializers.</summary>
    /// <param name="fallback">Asked for types this resolver has no serializer for.</param>
    public IpcSerializerResolver(IIpcSerializerResolver? fallback = null) => _fallback = fallback;

    /// <summary>Adds or replaces the serializer for <typeparamref name="T"/>.</summary>
    public IpcSerializerResolver Add<T>(IIpcSerializer<T> serializer)
    {
        _serializers[typeof(T)] = serializer ?? throw new ArgumentNullException(nameof(serializer));
        return this;
    }

    /// <inheritdoc />
    public IIpcSerializer<T>? GetSerializer<T>()
        => _serializers.TryGetValue(typeof(T), out object? serializer) ? (IIpcSerializer<T>)serializer : _fallback?.GetSerializer<T>();

    /// <summary>
    /// The serializer for <typeparamref name="T"/> from <paramref name="resolver"/>; throws when it has none. Generated
    /// code calls this once per type when a client or registration is created, so a missing serializer fails early.
    /// </summary>
    /// <exception cref="InvalidOperationException">The resolver has no serializer for <typeparamref name="T"/>.</exception>
    public static IIpcSerializer<T> Require<T>(IIpcSerializerResolver resolver)
    {
        if (resolver is null)
        {
            throw new ArgumentNullException(nameof(resolver));
        }

        return resolver.GetSerializer<T>() ?? throw new InvalidOperationException($"No serializer for {typeof(T).FullName}. Add one to the resolver passed to the generated client or registration.");
    }
}
