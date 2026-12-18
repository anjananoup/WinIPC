using System;
using System.Buffers.Binary;
using System.Text;

namespace WinIPC.Protocol;

/// <summary>Payloads of stream frames (see docs/DESIGN.md §7.3). All integers little-endian.</summary>
internal static class StreamCodec
{
    public const int TicketSize = 32;
    public const int ProofSize = 32;
    public const int HashSize = 32;
    public const int ChunkIndexSize = 8;
    public const int MaxFileNameBytes = 1024;
    public const byte OpenResume = 1;

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    // ---- StreamJoin: [ticket:32][proof:32][chunkSize:4]
    public static byte[] EncodeJoin(byte[] ticket, byte[] proof, int chunkSize)
    {
        byte[] buffer = new byte[TicketSize + ProofSize + 4];
        ticket.CopyTo(buffer, 0);
        proof.CopyTo(buffer, TicketSize);
        BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(TicketSize + ProofSize), chunkSize);
        return buffer;
    }

    public static (byte[] Ticket, byte[] Proof, int ChunkSize) DecodeJoin(byte[] payload)
    {
        Require(payload.Length == TicketSize + ProofSize + 4, "StreamJoin");
        return (Slice(payload, 0, TicketSize), Slice(payload, TicketSize, ProofSize), BinaryPrimitives.ReadInt32LittleEndian(payload.AsSpan(TicketSize + ProofSize)));
    }

    // ---- StreamJoined: [accepted:1][chunkSize:4][proof:32] or [0][reason UTF-8]
    public static byte[] EncodeJoined(int chunkSize, byte[] proof)
    {
        byte[] buffer = new byte[1 + 4 + ProofSize];
        buffer[0] = 1;
        BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(1), chunkSize);
        proof.CopyTo(buffer, 5);
        return buffer;
    }

    public static byte[] EncodeJoinRefused(string reason)
    {
        byte[] text = Encoding.UTF8.GetBytes(reason);
        byte[] buffer = new byte[1 + text.Length];
        text.CopyTo(buffer, 1);
        return buffer;
    }

    public static (bool Accepted, int ChunkSize, byte[] Proof, string Reason) DecodeJoined(byte[] payload)
    {
        Require(payload.Length >= 1 && payload[0] <= 1, "StreamJoined");
        if (payload[0] == 0)
        {
            return (false, 0, Array.Empty<byte>(), Text(payload, 1, payload.Length - 1));
        }

        Require(payload.Length == 1 + 4 + ProofSize, "StreamJoined");
        return (true, BinaryPrimitives.ReadInt32LittleEndian(payload.AsSpan(1)), Slice(payload, 5, ProofSize), string.Empty);
    }

    // ---- StreamOpen: [flags:1][totalSize:8, -1 unknown][nameLength:2][name UTF-8][message]
    public static byte[] EncodeOpen(bool resume, long totalSize, string fileName, byte[] message)
    {
        byte[] name = Encoding.UTF8.GetBytes(fileName);
        if (name.Length > MaxFileNameBytes)
        {
            throw new ArgumentException($"The file name is longer than {MaxFileNameBytes} UTF-8 bytes.", nameof(fileName));
        }

        byte[] buffer = new byte[1 + 8 + 2 + name.Length + message.Length];
        buffer[0] = resume ? OpenResume : (byte)0;
        BinaryPrimitives.WriteInt64LittleEndian(buffer.AsSpan(1), totalSize);
        BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(9), (ushort)name.Length);
        name.CopyTo(buffer, 11);
        message.CopyTo(buffer, 11 + name.Length);
        return buffer;
    }

    public static OpenMessage DecodeOpen(byte[] payload)
    {
        Require(payload.Length >= 11 && (payload[0] & ~OpenResume) == 0, "StreamOpen");
        long total = BinaryPrimitives.ReadInt64LittleEndian(payload.AsSpan(1));
        int nameLength = BinaryPrimitives.ReadUInt16LittleEndian(payload.AsSpan(9));
        Require(total >= -1 && nameLength <= MaxFileNameBytes && 11 + nameLength <= payload.Length, "StreamOpen");
        string name = Text(payload, 11, nameLength);
        return new OpenMessage((payload[0] & OpenResume) != 0, total, name, Slice(payload, 11 + nameLength, payload.Length - 11 - nameLength));
    }

    // ---- StreamAccept: [resumeFromChunk:8][window:4][result]
    public static byte[] EncodeAccept(long resumeFrom, int window, byte[] result)
    {
        byte[] buffer = new byte[12 + result.Length];
        BinaryPrimitives.WriteInt64LittleEndian(buffer, resumeFrom);
        BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(8), window);
        result.CopyTo(buffer, 12);
        return buffer;
    }

    public static (long ResumeFrom, int Window, DecodedResult Result) DecodeAccept(byte[] payload)
    {
        Require(payload.Length >= 13, "StreamAccept");
        long resumeFrom = BinaryPrimitives.ReadInt64LittleEndian(payload);
        int window = BinaryPrimitives.ReadInt32LittleEndian(payload.AsSpan(8));
        DecodedResult result = ResultCodec.Decode(Slice(payload, 12, payload.Length - 12));
        Require(resumeFrom >= 0 && (result.Status != IpcStatus.Success || (window >= 1 && window <= 64)), "StreamAccept");
        return (resumeFrom, window, result);
    }

    // ---- StreamAck: [upToIndex:8]
    public static byte[] EncodeAck(long index)
    {
        byte[] buffer = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(buffer, index);
        return buffer;
    }

    public static long DecodeAck(byte[] payload)
    {
        Require(payload.Length == 8, "StreamAck");
        return BinaryPrimitives.ReadInt64LittleEndian(payload);
    }

    // ---- StreamEnd: [totalBytes:8][sha256:32]
    public static byte[] EncodeEnd(long totalBytes, byte[] sha256)
    {
        byte[] buffer = new byte[8 + HashSize];
        BinaryPrimitives.WriteInt64LittleEndian(buffer, totalBytes);
        sha256.CopyTo(buffer, 8);
        return buffer;
    }

    public static (long TotalBytes, byte[] Sha256) DecodeEnd(byte[] payload)
    {
        Require(payload.Length == 8 + HashSize, "StreamEnd");
        return (BinaryPrimitives.ReadInt64LittleEndian(payload), Slice(payload, 8, HashSize));
    }

    private static void Require(bool condition, string what)
    {
        if (!condition)
        {
            throw new IpcProtocolViolationException($"Malformed {what} payload.");
        }
    }

    private static byte[] Slice(byte[] source, int offset, int count)
    {
        byte[] result = new byte[count];
        Buffer.BlockCopy(source, offset, result, 0, count);
        return result;
    }

    private static string Text(byte[] source, int offset, int count)
    {
        try
        {
            return StrictUtf8.GetString(source, offset, count);
        }
        catch (ArgumentException)
        {
            throw new IpcProtocolViolationException("A stream frame contains invalid UTF-8.");
        }
    }

    internal sealed class OpenMessage
    {
        public OpenMessage(bool resume, long totalSize, string fileName, byte[] message)
        {
            Resume = resume;
            TotalSize = totalSize;
            FileName = fileName;
            Message = message;
        }

        public bool Resume { get; }

        public long TotalSize { get; }

        public string FileName { get; }

        public byte[] Message { get; }
    }
}
