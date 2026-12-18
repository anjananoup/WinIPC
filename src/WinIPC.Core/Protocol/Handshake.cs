using System;
using System.Buffers.Binary;
using System.Text;

namespace WinIPC.Protocol;

/// <summary>
/// Handshake payloads.
/// Hello:    [protocolVersion:1][maxMessageSize:4][features:4][appNameLength:2][appName UTF-8]
/// HelloAck: [accepted:1][maxMessageSize:4][features:4][reasonLength:2][reason UTF-8]
/// </summary>
internal static class Handshake
{
    public const int MaxTextBytes = 256;

    public static byte[] EncodeHello(int maxMessageSize, int features, string appName)
        => Encode(FrameCodec.ProtocolVersion, maxMessageSize, features, appName);

    public static byte[] EncodeHelloAck(bool accepted, int maxMessageSize, int features, string reason)
        => Encode(accepted ? (byte)1 : (byte)0, maxMessageSize, features, reason);

    public static HandshakeMessage Decode(byte[] payload, FrameKind kind)
    {
        if (payload.Length < 11)
        {
            throw new IpcProtocolViolationException($"{kind} payload is too short.");
        }

        ReadOnlySpan<byte> span = payload;
        byte first = span[0];
        int maxMessageSize = BinaryPrimitives.ReadInt32LittleEndian(span.Slice(1));
        int features = BinaryPrimitives.ReadInt32LittleEndian(span.Slice(5));
        int textLength = BinaryPrimitives.ReadUInt16LittleEndian(span.Slice(9));
        if (textLength > MaxTextBytes || 11 + textLength != payload.Length)
        {
            throw new IpcProtocolViolationException($"{kind} payload has an invalid text length.");
        }

        if (maxMessageSize < 1024)
        {
            throw new IpcProtocolViolationException($"{kind} announces an invalid maximum message size {maxMessageSize}.");
        }

        string text;
        try
        {
            text = new UTF8Encoding(false, true).GetString(payload, 11, textLength);
        }
        catch (ArgumentException)
        {
            throw new IpcProtocolViolationException($"{kind} text is not valid UTF-8.");
        }

        return new HandshakeMessage(first, maxMessageSize, features, text);
    }

    private static byte[] Encode(byte first, int maxMessageSize, int features, string text)
    {
        byte[] textBytes = Encoding.UTF8.GetBytes(Truncate(text ?? string.Empty));
        byte[] buffer = new byte[11 + textBytes.Length];
        Span<byte> span = buffer;
        span[0] = first;
        BinaryPrimitives.WriteInt32LittleEndian(span.Slice(1), maxMessageSize);
        BinaryPrimitives.WriteInt32LittleEndian(span.Slice(5), features);
        BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(9), (ushort)textBytes.Length);
        textBytes.CopyTo(span.Slice(11));
        return buffer;
    }

    private static string Truncate(string text)
    {
        // Keep well under MaxTextBytes even for 4-byte characters.
        return text.Length > MaxTextBytes / 4 ? text.Substring(0, MaxTextBytes / 4) : text;
    }
}

internal readonly struct HandshakeMessage
{
    public HandshakeMessage(byte first, int maxMessageSize, int features, string text)
    {
        First = first;
        MaxMessageSize = maxMessageSize;
        Features = features;
        Text = text;
    }

    /// <summary>Protocol version in Hello; accepted flag in HelloAck.</summary>
    public byte First { get; }

    public int MaxMessageSize { get; }

    public int Features { get; }

    /// <summary>App name in Hello; reject reason in HelloAck.</summary>
    public string Text { get; }
}
