using System;
using System.Buffers.Binary;
using System.Text;

namespace WinIPC.Protocol;

/// <summary>
/// Handshake payloads (little-endian). Four messages, see docs/DESIGN.md §5.4 and §10:
/// <code>
/// Hello      C→H  [version:1][maxMessageSize:4][features:4][mode:1][integrity:1][clientNonce:32][textLen:2][appName]
/// HelloAck   H→C  [status:1][maxMessageSize:4][features:4][mode:1][integrity:1][hostNonce:32][authLen:2][hostProof][textLen:2][appName or reason]
/// HelloProof C→H  [authLen:2][clientProof]                                   + [keyLen:2][clientKey] when encrypted
/// HelloDone  H→C  [status:1][secretLen:2][hostSecret][textLen:2][reason]    + [keyLen:2][hostKey] when accepted and encrypted
/// </code>
/// "Encrypted" means the HelloAck carries the encryption feature bit; only then do the two extensions appear, so peers
/// that predate encryption never see them. The keys are P-256 public keys (<see cref="KeyAgreement"/>). The
/// pinned-host-key handshake never uses the extensions: its proofs carry the keys (hostProof is
/// [alg:1][hostPublicKey:65][hostAgreementKey:65][signature:64], clientProof is the client's agreement key).
/// </summary>
internal static class Handshake
{
    public const int NonceSize = 32;
    public const int SecretSize = 32;
    public const int MaxTextBytes = 256;
    public const int MaxAuthBytes = 4096;

    /// <summary>Largest handshake payload a reader accepts.</summary>
    public const int MaxPayload = 64 + NonceSize + MaxAuthBytes + MaxTextBytes;

    public const byte Rejected = 0;
    public const byte Accepted = 1;
    public const byte RejectedMismatch = 2;

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public static byte[] EncodeHello(HelloMessage m)
    {
        var w = new Writer();
        w.Byte(m.Version).Int(m.MaxMessageSize).Int(m.Features).Byte((byte)m.Mode).Byte((byte)m.Integrity).Fixed(m.Nonce, NonceSize).Text(m.Text);
        return w.ToArray();
    }

    public static HelloMessage DecodeHello(byte[] payload)
    {
        var r = new Reader(payload, FrameKind.Hello);
        var m = new HelloMessage(r.Byte(), r.Int(), r.Int(), (IpcHandshakeMode)r.Byte(), (IpcMessageIntegrity)r.Byte(), r.Fixed(NonceSize), r.Text());
        r.End();
        CheckMaxMessageSize(m.MaxMessageSize, FrameKind.Hello);
        return m;
    }

    public static byte[] EncodeHelloAck(HelloAckMessage m)
    {
        var w = new Writer();
        w.Byte(m.Status).Int(m.MaxMessageSize).Int(m.Features).Byte((byte)m.Mode).Byte((byte)m.Integrity).Fixed(m.Nonce, NonceSize).Blob(m.Auth).Text(m.Text);
        return w.ToArray();
    }

    public static HelloAckMessage DecodeHelloAck(byte[] payload)
    {
        var r = new Reader(payload, FrameKind.HelloAck);
        var m = new HelloAckMessage(r.Byte(), r.Int(), r.Int(), (IpcHandshakeMode)r.Byte(), (IpcMessageIntegrity)r.Byte(), r.Fixed(NonceSize), r.Blob(), r.Text());
        r.End();
        if (m.Status == Accepted)
        {
            CheckMaxMessageSize(m.MaxMessageSize, FrameKind.HelloAck);
        }

        return m;
    }

    /// <summary>The only signature algorithm of the pinned-host-key proof: ECDSA P-256 with SHA-256, r then s.</summary>
    public const byte PinnedAlgorithmP256 = 1;

    /// <summary>Size of the pinned-host-key proof: algorithm, host public key, agreement key, signature.</summary>
    public const int PinnedProofSize = 1 + (2 * KeyAgreement.PublicKeySize) + 64;

    /// <summary>HelloAck's host proof in the pinned-host-key handshake.</summary>
    public static byte[] EncodePinnedProof(byte[] hostPublicKey, byte[] agreementKey, byte[] signature)
    {
        byte[] proof = new byte[PinnedProofSize];
        proof[0] = PinnedAlgorithmP256;
        Buffer.BlockCopy(hostPublicKey, 0, proof, 1, KeyAgreement.PublicKeySize);
        Buffer.BlockCopy(agreementKey, 0, proof, 1 + KeyAgreement.PublicKeySize, KeyAgreement.PublicKeySize);
        Buffer.BlockCopy(signature, 0, proof, 1 + (2 * KeyAgreement.PublicKeySize), 64);
        return proof;
    }

    /// <summary>Splits a pinned-host-key proof; null when it has the wrong size or algorithm.</summary>
    public static (byte[] HostPublicKey, byte[] AgreementKey, byte[] Signature)? DecodePinnedProof(byte[] proof)
    {
        if (proof.Length != PinnedProofSize || proof[0] != PinnedAlgorithmP256)
        {
            return null;
        }

        byte[] hostKey = new byte[KeyAgreement.PublicKeySize];
        byte[] agreementKey = new byte[KeyAgreement.PublicKeySize];
        byte[] signature = new byte[64];
        Buffer.BlockCopy(proof, 1, hostKey, 0, hostKey.Length);
        Buffer.BlockCopy(proof, 1 + KeyAgreement.PublicKeySize, agreementKey, 0, agreementKey.Length);
        Buffer.BlockCopy(proof, 1 + (2 * KeyAgreement.PublicKeySize), signature, 0, signature.Length);
        return (hostKey, agreementKey, signature);
    }

    public static byte[] EncodeProof(byte[] auth, byte[]? key = null)
    {
        Writer w = new Writer().Blob(auth);
        return (key is null ? w : w.Blob(key)).ToArray();
    }

    public static byte[] DecodeProof(byte[] payload) => DecodeProof(payload, encrypted: false).Auth;

    /// <summary>Decodes HelloProof; an encrypted session's carries the client's key-agreement public key.</summary>
    public static (byte[] Auth, byte[]? Key) DecodeProof(byte[] payload, bool encrypted)
    {
        var r = new Reader(payload, FrameKind.HelloProof);
        byte[] auth = r.Blob();
        byte[]? key = encrypted ? r.Blob() : null;
        r.End();
        return (auth, key);
    }

    public static byte[] EncodeDone(byte status, byte[] secret, string text, byte[]? key = null)
    {
        Writer w = new Writer().Byte(status).Blob(secret).Text(text);
        return (key is null ? w : w.Blob(key)).ToArray();
    }

    public static (byte Status, byte[] Secret, string Text) DecodeDone(byte[] payload)
    {
        (byte status, byte[] secret, string text, _) = DecodeDone(payload, encrypted: false);
        return (status, secret, text);
    }

    /// <summary>Decodes HelloDone; an accepted, encrypted session's carries the host's key-agreement public key.</summary>
    public static (byte Status, byte[] Secret, string Text, byte[]? Key) DecodeDone(byte[] payload, bool encrypted)
    {
        var r = new Reader(payload, FrameKind.HelloDone);
        byte status = r.Byte();
        byte[] secret = r.Blob();
        string text = r.Text();
        byte[]? key = encrypted && status == Accepted ? r.Blob() : null;
        r.End();
        if (status == Accepted && secret.Length != SecretSize)
        {
            throw new IpcProtocolViolationException("HelloDone carries a session secret of the wrong size.");
        }

        return (status, secret, text, key);
    }

    private static void CheckMaxMessageSize(int value, FrameKind kind)
    {
        if (value < 1024)
        {
            throw new IpcProtocolViolationException($"{kind} announces an invalid maximum message size {value}.");
        }
    }

    private sealed class Writer
    {
        private readonly System.Collections.Generic.List<byte> _bytes = new();

        public Writer Byte(byte value)
        {
            _bytes.Add(value);
            return this;
        }

        public Writer Int(int value)
        {
            byte[] b = new byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(b, value);
            _bytes.AddRange(b);
            return this;
        }

        public Writer Fixed(byte[] value, int size)
        {
            if (value.Length != size)
            {
                throw new ArgumentException($"Expected {size} bytes.");
            }

            _bytes.AddRange(value);
            return this;
        }

        public Writer Blob(byte[] value)
        {
            if (value.Length > MaxAuthBytes)
            {
                throw new ArgumentException($"Handshake data is larger than {MaxAuthBytes} bytes.");
            }

            Short(value.Length);
            _bytes.AddRange(value);
            return this;
        }

        public Writer Text(string value)
        {
            string text = value ?? string.Empty;
            if (text.Length > MaxTextBytes / 4)
            {
                text = text.Substring(0, MaxTextBytes / 4); // stays under MaxTextBytes even for 4-byte characters
            }

            byte[] bytes = Encoding.UTF8.GetBytes(text);
            Short(bytes.Length);
            _bytes.AddRange(bytes);
            return this;
        }

        public byte[] ToArray() => _bytes.ToArray();

        private void Short(int value)
        {
            _bytes.Add((byte)value);
            _bytes.Add((byte)(value >> 8));
        }
    }

    private sealed class Reader
    {
        private readonly byte[] _data;
        private readonly FrameKind _kind;
        private int _offset;

        public Reader(byte[] data, FrameKind kind)
        {
            _data = data;
            _kind = kind;
        }

        public byte Byte()
        {
            Need(1);
            return _data[_offset++];
        }

        public int Int()
        {
            Need(4);
            int value = BinaryPrimitives.ReadInt32LittleEndian(_data.AsSpan(_offset));
            _offset += 4;
            return value;
        }

        public byte[] Fixed(int size)
        {
            Need(size);
            byte[] value = new byte[size];
            Buffer.BlockCopy(_data, _offset, value, 0, size);
            _offset += size;
            return value;
        }

        public byte[] Blob()
        {
            int length = Short();
            if (length > MaxAuthBytes)
            {
                throw new IpcProtocolViolationException($"{_kind} carries more than {MaxAuthBytes} bytes of handshake data.");
            }

            return Fixed(length);
        }

        public string Text()
        {
            int length = Short();
            if (length > MaxTextBytes)
            {
                throw new IpcProtocolViolationException($"{_kind} text is longer than {MaxTextBytes} bytes.");
            }

            Need(length);
            try
            {
                string text = StrictUtf8.GetString(_data, _offset, length);
                _offset += length;
                return text;
            }
            catch (ArgumentException)
            {
                throw new IpcProtocolViolationException($"{_kind} text is not valid UTF-8.");
            }
        }

        public void End()
        {
            if (_offset != _data.Length)
            {
                throw new IpcProtocolViolationException($"{_kind} payload has {_data.Length - _offset} unexpected trailing bytes.");
            }
        }

        private int Short()
        {
            Need(2);
            int value = _data[_offset] | (_data[_offset + 1] << 8);
            _offset += 2;
            return value;
        }

        private void Need(int count)
        {
            if (_data.Length - _offset < count)
            {
                throw new IpcProtocolViolationException($"{_kind} payload is too short.");
            }
        }
    }
}

internal sealed class HelloMessage
{
    public HelloMessage(byte version, int maxMessageSize, int features, IpcHandshakeMode mode, IpcMessageIntegrity integrity, byte[] nonce, string text)
    {
        Version = version;
        MaxMessageSize = maxMessageSize;
        Features = features;
        Mode = mode;
        Integrity = integrity;
        Nonce = nonce;
        Text = text;
    }

    public byte Version { get; }

    public int MaxMessageSize { get; }

    public int Features { get; }

    public IpcHandshakeMode Mode { get; }

    public IpcMessageIntegrity Integrity { get; }

    public byte[] Nonce { get; }

    /// <summary>The client's app name.</summary>
    public string Text { get; }
}

internal sealed class HelloAckMessage
{
    public HelloAckMessage(byte status, int maxMessageSize, int features, IpcHandshakeMode mode, IpcMessageIntegrity integrity, byte[] nonce, byte[] auth, string text)
    {
        Status = status;
        MaxMessageSize = maxMessageSize;
        Features = features;
        Mode = mode;
        Integrity = integrity;
        Nonce = nonce;
        Auth = auth;
        Text = text;
    }

    public byte Status { get; }

    public int MaxMessageSize { get; }

    public int Features { get; }

    public IpcHandshakeMode Mode { get; }

    public IpcMessageIntegrity Integrity { get; }

    public byte[] Nonce { get; }

    public byte[] Auth { get; }

    /// <summary>The host's app name when accepted; the reason when rejected.</summary>
    public string Text { get; }
}
