using System;

namespace WinIPC;

/// <summary>
/// Converts a message type to and from bytes. Implementations must not use reflection, so that
/// apps stay Native AOT compatible: use source-generated serializers or hand-written code.
/// Implementations must be thread-safe.
/// </summary>
/// <typeparam name="T">The message type.</typeparam>
public interface IIpcSerializer<T>
{
    /// <summary>Serializes <paramref name="value"/> to a new byte array.</summary>
    byte[] Serialize(T value);

    /// <summary>Deserializes a value. Throw any exception for invalid data; the library reports it as an error.</summary>
    T Deserialize(ReadOnlySpan<byte> data);
}
