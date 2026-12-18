using System.Buffers;

namespace WinIPC;

/// <summary>
/// A serializer that writes into a buffer WinIPC rents from a pool, instead of returning a new array. WinIPC detects it
/// wherever an <see cref="IIpcSerializer{T}"/> is accepted and uses this method for requests, responses and commands:
/// the message goes from your serializer to the pipe with no array allocated per message, and the buffer goes back to
/// the pool once the frame is written. Events and stream messages still use <see cref="IIpcSerializer{T}.Serialize"/>.
/// </summary>
/// <remarks>
/// Implementations must be thread-safe and must not keep a reference to <c>destination</c> after returning.
/// <c>IpcJson.Serializer</c> and <c>IpcProtobuf.Serializer</c> implement it.
/// </remarks>
/// <typeparam name="T">The message type.</typeparam>
public interface IIpcBufferSerializer<T> : IIpcSerializer<T>
{
    /// <summary>Writes <paramref name="value"/> to <paramref name="destination"/>.</summary>
    void Serialize(T value, IBufferWriter<byte> destination);
}
