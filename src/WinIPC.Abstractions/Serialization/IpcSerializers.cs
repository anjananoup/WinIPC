using System;
using System.Text;

namespace WinIPC;

/// <summary>Built-in serializers for simple types. All are AOT safe.</summary>
public static class IpcSerializers
{
    /// <summary>UTF-8 strings.</summary>
    public static IIpcSerializer<string> Utf8String { get; } = new StringSerializer();

    /// <summary>Raw bytes, copied as they are.</summary>
    public static IIpcSerializer<byte[]> Bytes { get; } = new BytesSerializer();

    /// <summary>An empty payload.</summary>
    public static IIpcSerializer<IpcVoid> Void { get; } = new VoidSerializer();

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

    private sealed class VoidSerializer : IIpcSerializer<IpcVoid>
    {
        public byte[] Serialize(IpcVoid value) => Array.Empty<byte>();

        public IpcVoid Deserialize(ReadOnlySpan<byte> data) => default;
    }
}
