using System;
using System.Buffers;
using System.Text;

namespace WinIPC;

/// <summary>Built-in serializers for simple types. All are AOT safe.</summary>
public static class IpcSerializers
{
    /// <summary>UTF-8 strings.</summary>
    public static IIpcSerializer<string> Utf8String { get; } = new StringSerializer();

    /// <summary>Raw bytes, copied as they are.</summary>
    public static IIpcSerializer<byte[]> Bytes { get; } = new BytesSerializer();

    /// <summary>A 64-bit integer, 8 bytes little-endian (for example a handle token from <c>IpcHandles</c>).</summary>
#pragma warning disable CA1720 // Named after the type it serializes, like BinaryPrimitives.ReadInt64LittleEndian.
    public static IIpcSerializer<long> Int64 { get; } = new Int64Serializer();
#pragma warning restore CA1720

    /// <summary>An empty payload.</summary>
    public static IIpcSerializer<IpcVoid> Void { get; } = new VoidSerializer();

    /// <summary>
    /// Raw bytes in pooled buffers, sent and received without copying: see <see cref="IpcPayload"/> for who owns a
    /// payload when. For requests, responses and commands, WinIPC writes a sent payload straight from its buffer and hands
    /// a received one over in the buffer it was read into. Events and stream messages copy it.
    /// </summary>
    /// <remarks>
    /// Serializing a payload, through either <c>Serialize</c> method, takes ownership of it: the payload is disposed
    /// afterwards. <c>Deserialize</c> copies the bytes into a new pooled payload, which the caller owns.
    /// </remarks>
    public static IIpcBufferSerializer<IpcPayload> Payload { get; } = new PayloadSerializer();

    private sealed class StringSerializer : IIpcSerializer<string>
    {
        public byte[] Serialize(string value)
        {
            if (value is null)
            {
                throw new ArgumentNullException(nameof(value));
            }

            return Encoding.UTF8.GetBytes(value);
        }

        public string Deserialize(ReadOnlySpan<byte> data) => data.IsEmpty ? string.Empty : Encoding.UTF8.GetString(data.ToArray());
    }

    private sealed class BytesSerializer : IIpcSerializer<byte[]>
    {
        public byte[] Serialize(byte[] value) => value ?? throw new ArgumentNullException(nameof(value));

        public byte[] Deserialize(ReadOnlySpan<byte> data) => data.ToArray();
    }

    private sealed class PayloadSerializer : IIpcBufferSerializer<IpcPayload>, IIpcPayloadTransfer<IpcPayload>
    {
        public byte[] Serialize(IpcPayload value)
        {
            using IpcPayload owned = value ?? throw new ArgumentNullException(nameof(value));
            return owned.ToArray();
        }

        public void Serialize(IpcPayload value, IBufferWriter<byte> destination)
        {
            using IpcPayload owned = value ?? throw new ArgumentNullException(nameof(value));
            destination.Write(owned.Span);
        }

        public IpcPayload Deserialize(ReadOnlySpan<byte> data) => IpcPayload.CopyOf(data);

        public bool TryTake(IpcPayload value, out byte[] array, out int offset, out int length, out bool pooled)
            => (value ?? throw new ArgumentNullException(nameof(value))).TryTake(out array, out offset, out length, out pooled);

        public IpcPayload Adopt(byte[] array, int offset, int length, bool pooled) => IpcPayload.Adopt(array, offset, length, pooled);
    }

    private sealed class Int64Serializer : IIpcSerializer<long>
    {
        public byte[] Serialize(long value)
        {
            byte[] bytes = new byte[8];
            System.Buffers.Binary.BinaryPrimitives.WriteInt64LittleEndian(bytes, value);
            return bytes;
        }

        public long Deserialize(ReadOnlySpan<byte> data)
            => data.Length == 8 ? System.Buffers.Binary.BinaryPrimitives.ReadInt64LittleEndian(data) : throw new FormatException("An Int64 payload is exactly 8 bytes.");
    }

    private sealed class VoidSerializer : IIpcSerializer<IpcVoid>
    {
        public byte[] Serialize(IpcVoid value) => Array.Empty<byte>();

        public IpcVoid Deserialize(ReadOnlySpan<byte> data) => default;
    }
}
