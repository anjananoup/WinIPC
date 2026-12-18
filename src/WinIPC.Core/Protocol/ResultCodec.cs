using System;
using System.Buffers.Binary;
using System.Text;

namespace WinIPC.Protocol;

/// <summary>
/// Response and CommandAck payloads.
/// Success: [status=0][body]
/// Failure: [status][errorCode:4][message UTF-8]
/// </summary>
internal static class ResultCodec
{
    public const int MaxMessageChars = 1024;

    public static byte[] EncodeSuccess(byte[] body)
    {
        byte[] buffer = new byte[1 + body.Length];
        buffer[0] = (byte)IpcStatus.Success;
        Buffer.BlockCopy(body, 0, buffer, 1, body.Length);
        return buffer;
    }

    public static byte[] EncodeFailure(IpcStatus status, int errorCode, string? message)
    {
        string text = message ?? string.Empty;
        if (text.Length > MaxMessageChars)
        {
            text = text.Substring(0, MaxMessageChars);
        }

        byte[] textBytes = Encoding.UTF8.GetBytes(text);
        byte[] buffer = new byte[5 + textBytes.Length];
        buffer[0] = (byte)status;
        BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(1), errorCode);
        Buffer.BlockCopy(textBytes, 0, buffer, 5, textBytes.Length);
        return buffer;
    }

    /// <summary>The status byte of a success result, sent in front of the body without copying it.</summary>
    public static readonly byte[] SuccessPrefix = { (byte)IpcStatus.Success };

    public static DecodedResult Decode(byte[] payload) => Decode(payload, payload.Length);

    /// <summary>Decodes the first <paramref name="length"/> bytes of <paramref name="payload"/> (a pooled buffer may be longer).</summary>
    public static DecodedResult Decode(byte[] payload, int length)
    {
        if (length < 1)
        {
            throw new IpcProtocolViolationException("Result payload is empty.");
        }

        var status = (IpcStatus)payload[0];
        if (status > IpcStatus.Busy)
        {
            throw new IpcProtocolViolationException($"Unknown result status {payload[0]}.");
        }

        if (status == IpcStatus.Success)
        {
            return new DecodedResult(status, IpcErrorCodes.None, string.Empty, new ArraySegment<byte>(payload, 1, length - 1));
        }

        if (length < 5)
        {
            throw new IpcProtocolViolationException("Failure result payload is too short.");
        }

        int code = BinaryPrimitives.ReadInt32LittleEndian(payload.AsSpan(1));
        string message;
        try
        {
            message = new UTF8Encoding(false, true).GetString(payload, 5, length - 5);
        }
        catch (ArgumentException)
        {
            throw new IpcProtocolViolationException("Failure message is not valid UTF-8.");
        }

        return new DecodedResult(status, code, message, default);
    }
}

internal readonly struct DecodedResult
{
    public DecodedResult(IpcStatus status, int errorCode, string message, ArraySegment<byte> body)
    {
        Status = status;
        ErrorCode = errorCode;
        Message = message;
        Body = body;
    }

    public IpcStatus Status { get; }

    public int ErrorCode { get; }

    public string Message { get; }

    public ArraySegment<byte> Body { get; }
}
