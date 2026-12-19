using System;
using System.Buffers;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace WinIPC;

/// <summary>
/// System.Text.Json serializers. Pass the <see cref="JsonTypeInfo{T}"/> from a source-generated
/// <c>JsonSerializerContext</c>, so no reflection is needed (trimming and Native AOT safe):
/// <code>
/// [JsonSerializable(typeof(Order))]
/// partial class AppJson : JsonSerializerContext { }
///
/// IIpcSerializer&lt;Order&gt; orders = IpcJson.Serializer(AppJson.Default.Order);
/// </code>
/// </summary>
public static class IpcJson
{
    /// <summary>
    /// Creates a serializer for <typeparamref name="T"/> from source-generated metadata. It is an
    /// <see cref="IIpcBufferSerializer{T}"/>: requests, responses and commands are written straight into pooled buffers.
    /// </summary>
    public static IIpcBufferSerializer<T> Serializer<T>(JsonTypeInfo<T> typeInfo)
        => new JsonIpcSerializer<T>(typeInfo ?? throw new ArgumentNullException(nameof(typeInfo)));

    /// <summary>
    /// A resolver for generated contract clients and registrations that serializes every type
    /// <paramref name="context"/> knows (its <c>[JsonSerializable]</c> types) with System.Text.Json. The built-in
    /// serializers (<c>byte[]</c>, <c>string</c>, <see cref="IpcVoid"/>, <see cref="IpcPayload"/>) take precedence.
    /// Serializers are created once per type and cached.
    /// </summary>
    /// <remarks>Trimming and Native AOT safe: type metadata comes from the source-generated context.</remarks>
    public static IIpcSerializerResolver Resolver(JsonSerializerContext context)
        => new IpcSerializerResolver(new ContextResolver(context ?? throw new ArgumentNullException(nameof(context))));

    private sealed class ContextResolver : IIpcSerializerResolver
    {
        private readonly JsonSerializerContext _context;
        private readonly System.Collections.Concurrent.ConcurrentDictionary<Type, object> _cache = new();

        public ContextResolver(JsonSerializerContext context) => _context = context;

        public IIpcSerializer<T>? GetSerializer<T>()
        {
            if (_cache.TryGetValue(typeof(T), out object? cached))
            {
                return (IIpcSerializer<T>)cached;
            }

            if (_context.GetTypeInfo(typeof(T)) is not JsonTypeInfo<T> typeInfo)
            {
                return null;
            }

            return (IIpcSerializer<T>)_cache.GetOrAdd(typeof(T), new JsonIpcSerializer<T>(typeInfo));
        }
    }

    private sealed class JsonIpcSerializer<T> : IIpcBufferSerializer<T>
    {
        private readonly JsonTypeInfo<T> _typeInfo;

        public JsonIpcSerializer(JsonTypeInfo<T> typeInfo)
        {
            _typeInfo = typeInfo;
        }

        public byte[] Serialize(T value) => JsonSerializer.SerializeToUtf8Bytes(value, _typeInfo);

        public void Serialize(T value, IBufferWriter<byte> destination)
        {
            using var writer = new Utf8JsonWriter(destination);
            JsonSerializer.Serialize(writer, value, _typeInfo);
        }

        // A JSON "null" gives default(T); invalid JSON throws, which WinIPC reports as an invalid payload.
        public T Deserialize(ReadOnlySpan<byte> data) => JsonSerializer.Deserialize(data, _typeInfo)!;
    }
}
