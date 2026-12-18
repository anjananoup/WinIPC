using System;
using System.Buffers.Binary;
using System.Text;
using System.Threading;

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
    /// <param name="payload">The event frame's payload.</param>
    /// <param name="bodyOffset">Where the body starts.</param>
    /// <param name="cache">
    /// The last sender decoded on this connection, or null. A publisher usually sends many events in a row, so its
    /// sender bytes repeat; they are then compared, not decoded again.
    /// </param>
    public static IpcEventSender Decode(byte[] payload, out int bodyOffset, EventSenderCache? cache = null)
    {
        try
        {
            ReadOnlySpan<byte> span = payload;
            if (span.Length < 15 || (span[0] & ~1) != 0)
            {
                throw new IpcProtocolViolationException("Malformed event sender.");
            }

            int pfnLength = span[13];
            int appLengthAt = 14 + pfnLength;
            int appLength = span[appLengthAt];
            int end = appLengthAt + 1 + appLength;
            if (end > payload.Length)
            {
                throw new IpcProtocolViolationException("Malformed event sender.");
            }

            bodyOffset = end;
            ReadOnlySpan<byte> raw = span.Slice(0, end);
            EventSenderCache.Entry? last = cache?.Last;
            if (last is not null && raw.SequenceEqual(last.Raw))
            {
                return last.Sender;
            }

            bool isHost = span[0] == 1;
            long sessionId = BinaryPrimitives.ReadInt64LittleEndian(span.Slice(1));
            int pid = BinaryPrimitives.ReadInt32LittleEndian(span.Slice(9));
            string? pfn = pfnLength == 0 ? null : StrictUtf8.GetString(payload, 14, pfnLength);
            string app = StrictUtf8.GetString(payload, appLengthAt + 1, appLength);
            var sender = new IpcEventSender(isHost, sessionId, pid < 0 ? null : pid, pfn, app);
            if (cache is not null)
            {
                cache.Last = new EventSenderCache.Entry(raw.ToArray(), sender);
            }

            return sender;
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

/// <summary>The last event sender decoded on a connection, with its encoded bytes. Safe to share between threads.</summary>
internal sealed class EventSenderCache
{
    private Entry? _last;

    public Entry? Last
    {
        get => Volatile.Read(ref _last);
        set => Volatile.Write(ref _last, value);
    }

    internal sealed class Entry
    {
        public Entry(byte[] raw, IpcEventSender sender)
        {
            Raw = raw;
            Sender = sender;
        }

        public byte[] Raw { get; }

        public IpcEventSender Sender { get; }
    }
}
