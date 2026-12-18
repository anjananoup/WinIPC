using System;
using System.Buffers.Binary;
using System.Text;

namespace WinIPC.Protocol;

/// <summary>
/// Event frame payload: the host-stamped sender, then the body.
/// <code>[flags:1 (bit0 = host)][sessionId:8][processId:4 (-1 unknown)][pfnLen:1][pfn UTF-8][appLen:1][app UTF-8][body]</code>
/// </summary>
internal static class EventCodec
{
    private const int MaxTextBytes = 255;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public static byte[] Encode(IpcEventSender sender, byte[] body)
    {
        byte[] pfn = Text(sender.PackageFamilyName);
        byte[] app = Text(sender.AppName);
        byte[] buffer = new byte[1 + 8 + 4 + 1 + pfn.Length + 1 + app.Length + body.Length];
        Span<byte> span = buffer;
        span[0] = sender.IsHost ? (byte)1 : (byte)0;
        BinaryPrimitives.WriteInt64LittleEndian(span.Slice(1), sender.SessionId);
        BinaryPrimitives.WriteInt32LittleEndian(span.Slice(9), sender.ProcessId ?? -1);
        int offset = 13;
        span[offset++] = (byte)pfn.Length;
        pfn.CopyTo(span.Slice(offset));
        offset += pfn.Length;
        span[offset++] = (byte)app.Length;
        app.CopyTo(span.Slice(offset));
        offset += app.Length;
        body.CopyTo(span.Slice(offset));
        return buffer;
    }

    /// <summary>Splits an event payload into sender and body. Returns the offset where the body starts.</summary>
    public static IpcEventSender Decode(byte[] payload, out int bodyOffset)
    {
        try
        {
            ReadOnlySpan<byte> span = payload;
            if (span.Length < 15 || (span[0] & ~1) != 0)
            {
                throw new IpcProtocolViolationException("Malformed event sender.");
            }

            bool isHost = span[0] == 1;
            long sessionId = BinaryPrimitives.ReadInt64LittleEndian(span.Slice(1));
            int pid = BinaryPrimitives.ReadInt32LittleEndian(span.Slice(9));
            int offset = 13;
            int pfnLength = span[offset++];
            string? pfn = pfnLength == 0 ? null : StrictUtf8.GetString(payload, offset, pfnLength);
            offset += pfnLength;
            int appLength = span[offset++];
            string app = StrictUtf8.GetString(payload, offset, appLength);
            offset += appLength;
            if (offset > payload.Length)
            {
                throw new IpcProtocolViolationException("Malformed event sender.");
            }

            bodyOffset = offset;
            return new IpcEventSender(isHost, sessionId, pid < 0 ? null : pid, pfn, app);
        }
        catch (Exception ex) when (ex is ArgumentException or IndexOutOfRangeException)
        {
            throw new IpcProtocolViolationException("Malformed event sender.");
        }
    }

    private static byte[] Text(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return Array.Empty<byte>();
        }

        string text = value!.Length > MaxTextBytes / 4 ? value.Substring(0, MaxTextBytes / 4) : value;
        return Encoding.UTF8.GetBytes(text);
    }
}
