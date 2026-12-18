using System;
using System.Buffers;
using System.Text.Json;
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
