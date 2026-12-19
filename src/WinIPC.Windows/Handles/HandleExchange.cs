using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;
using WinIPC.Protocol;
using WinIPC.Sessions;
using WinIPC.Windows.Pipes;
using static WinIPC.Windows.Interop.HandleNativeMethods;

namespace WinIPC.Windows.Handles;

/// <summary>
/// Handle passing for one named-pipe connection (docs/PROTOCOL.md §11, docs/SECURITY.md "Handle passing").
/// </summary>
/// <remarks>
/// <para>Sending: the sender makes a copy of the handle with exactly the access it shares and offers that copy's value.
/// The receiver first tries to duplicate it out of the sender (pull). If Windows doesn't let it, and the sender says it
/// can open the receiver, the receiver creates an unnamed event and asks the sender to signal it. Only a process that may
/// duplicate handles out of the receiver can reach that event, which is the same right pushing needs; once the event is
/// signalled the sender pushes the copy into the receiver and names the value. A push that wasn't proven is refused
/// without touching the value, so a peer can't make the receiver adopt one of its own handles.</para>
/// <para>Receiving: whatever arrives is checked against the offer (object type, exact access, a file on disk, the section
/// size) and kept in this table under a token until the app takes it, it expires, or the connection closes.</para>
/// </remarks>
#if NET8_0_OR_GREATER
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
#endif
internal sealed class HandleExchange : IDisposable
{
    internal const byte Version = 1;
    internal const int OfferLength = 19;  // [version][kind][access:4][value:4][size:8][flags]
    internal const int PushLength = 13;   // [version][pushId:8][value:4]
    internal const byte Pulled = 1;
    internal const byte PushRequested = 2;
    private const byte CanPush = 1;

    private readonly NamedPipeConnection _connection;
    private readonly object _lock = new();
    private readonly Dictionary<long, Received> _received = new();
    private readonly Dictionary<long, PushWait> _pushes = new();
    private readonly List<SafeKernelHandle> _parked = new();
    private IIpcLogger _logger = NullIpcLogger.Instance;
    private Timer? _timer;
    private long _nextId;
    private bool _disposed;

    public HandleExchange(NamedPipeConnection connection) => _connection = connection;

    /// <summary>Tests: the receiver behaves as if it couldn't open the sender, so the push path runs.</summary>
    internal bool RefusePullForTests { get; set; }

    /// <summary>Handles received and not yet taken, plus pushes being proven.</summary>
    internal int PendingCount
    {
        get
        {
            lock (_lock)
            {
                return _received.Count + _pushes.Count;
            }
        }
    }

    // ---------------------------------------------------------------- receiving

    public void OnFrame(IpcSession session, Frame frame)
    {
        _logger = session.Logger;
        if (frame.Kind == FrameKind.HandleOffer)
        {
            session.SendResult(FrameKind.HandleOfferResult, frame.CorrelationId, OnOffer(session, frame.Body.Span));
        }
        else
        {
            session.SendResult(FrameKind.HandlePushResult, frame.CorrelationId, OnPush(session, frame.Body.Span));
        }
    }

    private byte[] OnOffer(IpcSession session, ReadOnlySpan<byte> offer)
    {
        if (offer.Length != OfferLength || offer[0] != Version || (offer[18] & ~CanPush) != 0)
        {
            throw new IpcProtocolViolationException("Malformed HandleOffer frame.");
        }

        var kind = (IpcHandleKinds)offer[1];
        uint access = BinaryPrimitives.ReadUInt32LittleEndian(offer.Slice(2));
        uint value = BinaryPrimitives.ReadUInt32LittleEndian(offer.Slice(6));
        long size = BinaryPrimitives.ReadInt64LittleEndian(offer.Slice(10));
        bool canPush = (offer[18] & CanPush) != 0;
        if (!HandleObjects.IsSingleKind(kind) || (kind == IpcHandleKinds.SharedMemory ? size <= 0 : size != 0))
        {
            throw new IpcProtocolViolationException("Malformed HandleOffer frame.");
        }

        IpcOptions options = session.Options;
        if ((options.Security.AcceptedHandles & kind) == 0)
        {
            return Refuse(session, IpcStatus.Denied, IpcErrorCodes.HandleNotAccepted, $"This side doesn't accept {kind} handles.");
        }

        if (options.Security.HandlePermission is string permission && !session.HasPermission(permission))
        {
            return Refuse(session, IpcStatus.Denied, IpcErrorCodes.HandleNotAccepted, "The peer isn't allowed to send handles to this side.");
        }

        lock (_lock)
        {
            if (_received.Count + _pushes.Count >= options.MaxPendingHandles)
            {
                return Refuse(session, IpcStatus.Busy, IpcErrorCodes.TooManyPendingHandles, $"This side already holds {options.MaxPendingHandles} handles that haven't been taken.");
            }
        }

        // Pull: duplicate the sender's copy into this process.
        using (SafeProcessHandle? sender = RefusePullForTests ? null : _connection.OpenPeerForDuplication())
        {
            if (sender is not null
                && DuplicateHandle(sender.DangerousGetHandle(), FromWire(value), GetCurrentProcess(), out IntPtr pulled, 0, 0, DUPLICATE_SAME_ACCESS) != 0)
            {
                var owned = new SafeKernelHandle(pulled);
                string? mismatch = HandleObjects.Check(pulled, kind, access, size);
                if (mismatch is not null)
                {
                    owned.Dispose();
                    return Refuse(session, IpcStatus.Error, IpcErrorCodes.HandleRejected, "The offered handle was refused: " + mismatch + ".");
                }

                return Store(session, owned, kind, size, pulled: true) is long token
                    ? Success(Pulled, token)
                    : ResultCodec.EncodeFailure(IpcStatus.Disconnected, IpcErrorCodes.None, "The session is closing.");
            }

            if (sender is not null)
            {
                // The sender's process could be opened, so the value itself is wrong (not a handle the sender holds).
                return Refuse(session, IpcStatus.Error, IpcErrorCodes.HandleRejected, $"The offered handle couldn't be duplicated (error {Marshal.GetLastWin32Error()}).");
            }
        }

        if (!canPush)
        {
            return Refuse(session, IpcStatus.Error, IpcErrorCodes.HandleTransferFailed, "Neither process may duplicate handles of the other (different users or integrity levels, a hardened process, or the peer exited).");
        }

        // Push: the sender proves it can reach into this process by signalling an event only that right can reach.
        IntPtr challenge = CreateEvent(IntPtr.Zero, 1, 0, IntPtr.Zero);
        if (challenge == IntPtr.Zero)
        {
            return Refuse(session, IpcStatus.Error, IpcErrorCodes.HandleTransferFailed, "Creating the push proof failed.");
        }

        var wait = new PushWait(new SafeKernelHandle(challenge), kind, access, size, Deadline(options));
        long pushId;
        lock (_lock)
        {
            if (_disposed)
            {
                wait.Challenge.Dispose();
                return ResultCodec.EncodeFailure(IpcStatus.Disconnected, IpcErrorCodes.None, "The session is closing.");
            }

            pushId = ++_nextId;
            _pushes[pushId] = wait;
            ArmTimer(options);
        }

        byte[] body = new byte[13];
        body[0] = PushRequested;
        BinaryPrimitives.WriteInt64LittleEndian(body.AsSpan(1), pushId);
        BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(9), ToWire(challenge));
        return ResultCodec.EncodeSuccess(body);
    }

    private byte[] OnPush(IpcSession session, ReadOnlySpan<byte> push)
    {
        if (push.Length != PushLength || push[0] != Version)
        {
            throw new IpcProtocolViolationException("Malformed HandlePush frame.");
        }

        long pushId = BinaryPrimitives.ReadInt64LittleEndian(push.Slice(1));
        uint value = BinaryPrimitives.ReadUInt32LittleEndian(push.Slice(9));
        PushWait? wait;
        lock (_lock)
        {
            if (_pushes.TryGetValue(pushId, out wait))
            {
                _pushes.Remove(pushId);
            }
        }

        // Until the proof holds, the value is never used: it may name one of this process's own handles.
        if (wait is null)
        {
            return Refuse(session, IpcStatus.Error, IpcErrorCodes.HandleRejected, "No push is expected with this id; it may have expired.");
        }

        bool proven;
        using (wait.Challenge)
        {
            proven = WaitForSingleObject(wait.Challenge.DangerousGetHandle(), 0) == WAIT_OBJECT_0;
        }

        if (!proven)
        {
            return Refuse(session, IpcStatus.Denied, IpcErrorCodes.HandleRejected, "The push was refused: the sender didn't prove that it may duplicate handles into this process.");
        }

        IntPtr pushed = FromWire(value);
        string? mismatch = HandleObjects.Check(pushed, wait.Kind, wait.Access, wait.Size);
        if (mismatch is not null)
        {
            // Not closed here: the sender closes what it pushed when the push fails.
            return Refuse(session, IpcStatus.Error, IpcErrorCodes.HandleRejected, "The pushed handle was refused: " + mismatch + ".");
        }

        if (Store(session, new SafeKernelHandle(pushed), wait.Kind, wait.Size, pulled: false) is not long token)
        {
            return ResultCodec.EncodeFailure(IpcStatus.Disconnected, IpcErrorCodes.None, "The session is closing.");
        }

        byte[] body = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(body, token);
        return ResultCodec.EncodeSuccess(body);
    }

    private long? Store(IpcSession session, SafeKernelHandle handle, IpcHandleKinds kind, long size, bool pulled)
    {
        long token;
        lock (_lock)
        {
            if (_disposed)
            {
                handle.Dispose();
                return null;
            }

            token = ++_nextId;
            _received[token] = new Received(handle, kind, size, Deadline(session.Options));
            ArmTimer(session.Options);
        }

        _logger.Write(IpcLogLevel.Debug, IpcEventIds.HandleReceived, $"Received a {kind} handle from {session.Peer} ({(pulled ? "pulled" : "pushed")}), token {token}.");
        return token;
    }

    private byte[] Refuse(IpcSession session, IpcStatus status, int code, string message)
    {
        // Policy refusals are routine; a handle that doesn't match its offer, or an unproven push, suggests a hostile peer.
        IpcLogLevel level = code == IpcErrorCodes.HandleRejected ? IpcLogLevel.Warning : IpcLogLevel.Information;
        _logger.Write(level, IpcEventIds.HandleRefused, $"Refused a handle from {session.Peer}: {message}");
        return ResultCodec.EncodeFailure(status, code, message);
    }

    private static byte[] Success(byte mode, long token)
    {
        byte[] body = new byte[9];
        body[0] = mode;
        BinaryPrimitives.WriteInt64LittleEndian(body.AsSpan(1), token);
        return ResultCodec.EncodeSuccess(body);
    }

    /// <summary>Takes a received handle out of the table. The caller owns it from now on.</summary>
    public SafeKernelHandle Take(long token, IpcHandleKinds expected, out long size)
    {
        lock (_lock)
        {
            if (_disposed)
            {
                throw new ObjectDisposedException(nameof(IpcSession), "The session has closed; its received handles were closed with it.");
            }

            if (!_received.TryGetValue(token, out Received? received))
            {
                throw new InvalidOperationException($"No received handle has token {token}: it wasn't sent on this session, was already taken, or expired.");
            }

            if (received.Kind != expected)
            {
                throw new InvalidOperationException($"Token {token} is a {received.Kind} handle, not a {expected} handle.");
            }

            _received.Remove(token);
            size = received.Size;
            return received.Handle;
        }
    }

    // ---------------------------------------------------------------- sending

    /// <summary>Offers a handle to the peer and, if the peer can't pull it, pushes it. Returns the peer's token.</summary>
    public async Task<IpcResult<long>> ShareAsync(IpcSession session, SafeHandle source, IpcHandleKinds kind, uint access, long size, CancellationToken cancellationToken)
    {
        SafeKernelHandle copy = HandleObjects.Restrict(source, access);
        bool park = false;
        SafeProcessHandle? receiver = null;
        try
        {
            // The offer names the copy's real access, so the receiver's exact-access check compares like with like.
            uint granted = HandleObjects.GrantedAccess(copy.DangerousGetHandle())
                ?? throw new IOException("Reading the access of the handle to share failed.");
            receiver = _connection.OpenPeerForDuplication();
            byte[] offer = new byte[OfferLength];
            offer[0] = Version;
            offer[1] = (byte)kind;
            BinaryPrimitives.WriteUInt32LittleEndian(offer.AsSpan(2), granted);
            BinaryPrimitives.WriteUInt32LittleEndian(offer.AsSpan(6), ToWire(copy.DangerousGetHandle()));
            BinaryPrimitives.WriteInt64LittleEndian(offer.AsSpan(10), size);
            offer[18] = receiver is null ? (byte)0 : CanPush;

            // Until the peer answers, it may still pull the copy by its value; if no answer comes, the copy is parked
            // until the connection closes, so the value can't be reused for another handle and pulled by mistake.
            park = true;
            IpcResult<byte[]> answer = await session.ExchangeHandleFrameAsync(FrameKind.HandleOffer, offer, cancellationToken).ConfigureAwait(false);
            if (!answer.IsSuccess)
            {
                park = !Answered(answer.Status);
                return Failed(session, answer.Status, answer.ErrorCode, answer.ErrorMessage);
            }

            park = false;
            byte[] body = answer.Value;
            if (body.Length == 9 && body[0] == Pulled)
            {
                return IpcResult<long>.Success(BinaryPrimitives.ReadInt64LittleEndian(body.AsSpan(1)));
            }

            if (body.Length != 13 || body[0] != PushRequested || receiver is null)
            {
                return Failed(session, IpcStatus.Error, IpcErrorCodes.HandleTransferFailed, "The peer sent an invalid answer to a handle offer.");
            }

            long pushId = BinaryPrimitives.ReadInt64LittleEndian(body.AsSpan(1));
            uint challenge = BinaryPrimitives.ReadUInt32LittleEndian(body.AsSpan(9));
            return await PushAsync(session, receiver, copy, pushId, challenge, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            receiver?.Dispose();
            if (park)
            {
                Park(copy);
            }
            else
            {
                copy.Dispose();
            }
        }
    }

    private static async Task<IpcResult<long>> PushAsync(IpcSession session, SafeProcessHandle receiver, SafeKernelHandle copy, long pushId, uint challenge, CancellationToken cancellationToken)
    {
        IntPtr self = GetCurrentProcess();
        IntPtr target = receiver.DangerousGetHandle();

        // The proof: reach into the receiver for its event and signal it. Only the right a push needs can do this.
        if (DuplicateHandle(target, FromWire(challenge), self, out IntPtr proof, EVENT_MODIFY_STATE, 0, 0) == 0)
        {
            return Failed(session, IpcStatus.Error, IpcErrorCodes.HandleTransferFailed, $"Proving the push failed (error {Marshal.GetLastWin32Error()}).");
        }

        try
        {
            if (SetEvent(proof) == 0)
            {
                return Failed(session, IpcStatus.Error, IpcErrorCodes.HandleTransferFailed, "Proving the push failed: the peer's proof object isn't an event.");
            }
        }
        finally
        {
            _ = CloseHandle(proof);
        }

        if (DuplicateHandle(self, copy.DangerousGetHandle(), target, out IntPtr pushed, 0, 0, DUPLICATE_SAME_ACCESS) == 0)
        {
            return Failed(session, IpcStatus.Error, IpcErrorCodes.HandleTransferFailed, $"Duplicating the handle into the peer failed (error {Marshal.GetLastWin32Error()}).");
        }

        byte[] push = new byte[PushLength];
        push[0] = Version;
        BinaryPrimitives.WriteInt64LittleEndian(push.AsSpan(1), pushId);
        BinaryPrimitives.WriteUInt32LittleEndian(push.AsSpan(9), ToWire(pushed));

        // If the exchange throws (cancelled), whether the peer adopted the handle is unknown, so it is left alone.
        IpcResult<byte[]> answer = await session.ExchangeHandleFrameAsync(FrameKind.HandlePush, push, cancellationToken).ConfigureAwait(false);
        if (answer.IsSuccess && answer.Value.Length == 8)
        {
            return IpcResult<long>.Success(BinaryPrimitives.ReadInt64LittleEndian(answer.Value));
        }

        if (answer.IsSuccess || Answered(answer.Status))
        {
            // The peer refused the push and didn't adopt the handle: close it in the peer's process.
            _ = DuplicateHandle(target, pushed, IntPtr.Zero, out _, 0, 0, DUPLICATE_CLOSE_SOURCE);
        }

        return answer.IsSuccess
            ? Failed(session, IpcStatus.Error, IpcErrorCodes.HandleTransferFailed, "The peer sent an invalid answer to a handle push.")
            : Failed(session, answer.Status, answer.ErrorCode, answer.ErrorMessage);
    }

    /// <summary>True when the status came from the peer's answer, not from this side (timeout, closed session).</summary>
    private static bool Answered(IpcStatus status) => status is IpcStatus.Error or IpcStatus.Denied or IpcStatus.Busy or IpcStatus.NotFound;

    private static IpcResult<long> Failed(IpcSession session, IpcStatus status, int code, string message)
    {
        session.Logger.Write(IpcLogLevel.Warning, IpcEventIds.HandleSendFailed, $"Sending a handle to {session.Peer} failed: {message}");
        return IpcResult<long>.Failure(status, code, message);
    }

    private void Park(SafeKernelHandle copy)
    {
        lock (_lock)
        {
            if (!_disposed)
            {
                _parked.Add(copy);
                return;
            }
        }

        copy.Dispose();
    }

    // ---------------------------------------------------------------- expiry

    private static long Deadline(IpcOptions options) => WinIPC.Internal.MonotonicClock.NowMs + (long)options.PendingHandleTimeout.TotalMilliseconds;

    private void ArmTimer(IpcOptions options)
    {
        if (_timer is null)
        {
            long period = Math.Max(50, Math.Min(5000, (long)options.PendingHandleTimeout.TotalMilliseconds / 4));
            _timer = new Timer(static state => ((HandleExchange)state!).Sweep(), this, period, period);
        }
    }

    internal void Sweep()
    {
        long now = WinIPC.Internal.MonotonicClock.NowMs;
        var expired = new List<(IpcHandleKinds Kind, SafeKernelHandle Handle)>();
        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            foreach (KeyValuePair<long, Received> pair in _received)
            {
                if (pair.Value.Deadline <= now)
                {
                    expired.Add((pair.Value.Kind, pair.Value.Handle));
                }
            }

            foreach (KeyValuePair<long, PushWait> pair in _pushes)
            {
                if (pair.Value.Deadline <= now)
                {
                    expired.Add((pair.Value.Kind, pair.Value.Challenge));
                }
            }

            RemoveWhere(_received, r => r.Deadline <= now);
            RemoveWhere(_pushes, p => p.Deadline <= now);
            if (_received.Count == 0 && _pushes.Count == 0)
            {
                _timer?.Dispose();
                _timer = null;
            }
        }

        foreach ((IpcHandleKinds kind, SafeKernelHandle handle) in expired)
        {
            handle.Dispose();
            _logger.Write(IpcLogLevel.Information, IpcEventIds.HandleExpired, $"Closed a received {kind} handle from {_connection.Peer} that wasn't taken in time.");
        }
    }

    private static void RemoveWhere<T>(Dictionary<long, T> table, Func<T, bool> predicate)
    {
        List<long>? keys = null;
        foreach (KeyValuePair<long, T> pair in table)
        {
            if (predicate(pair.Value))
            {
                (keys ??= new List<long>()).Add(pair.Key);
            }
        }

        if (keys is not null)
        {
            foreach (long key in keys)
            {
                table.Remove(key);
            }
        }
    }

    public void Dispose()
    {
        var toClose = new List<SafeKernelHandle>();
        int untaken;
        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            untaken = _received.Count;
            foreach (Received received in _received.Values)
            {
                toClose.Add(received.Handle);
            }

            foreach (PushWait wait in _pushes.Values)
            {
                toClose.Add(wait.Challenge);
            }

            toClose.AddRange(_parked);
            _received.Clear();
            _pushes.Clear();
            _parked.Clear();
            _timer?.Dispose();
            _timer = null;
        }

        foreach (SafeKernelHandle handle in toClose)
        {
            handle.Dispose();
        }

        if (untaken > 0)
        {
            _logger.Write(IpcLogLevel.Information, IpcEventIds.HandleExpired, $"Closed {untaken} received handle(s) from {_connection.Peer} that weren't taken before the session ended.");
        }
    }

    /// <summary>Handles are 32-bit values on every Windows (64-bit Windows sign-extends them), so the wire carries 32 bits.</summary>
    internal static uint ToWire(IntPtr handle) => unchecked((uint)(long)handle);

    internal static IntPtr FromWire(uint value) => new(unchecked((int)value));

    private sealed class Received
    {
        public Received(SafeKernelHandle handle, IpcHandleKinds kind, long size, long deadline)
        {
            Handle = handle;
            Kind = kind;
            Size = size;
            Deadline = deadline;
        }

        public SafeKernelHandle Handle { get; }

        public IpcHandleKinds Kind { get; }

        public long Size { get; }

        public long Deadline { get; }
    }

    private sealed class PushWait
    {
        public PushWait(SafeKernelHandle challenge, IpcHandleKinds kind, uint access, long size, long deadline)
        {
            Challenge = challenge;
            Kind = kind;
            Access = access;
            Size = size;
            Deadline = deadline;
        }

        public SafeKernelHandle Challenge { get; }

        public IpcHandleKinds Kind { get; }

        public uint Access { get; }

        public long Size { get; }

        public long Deadline { get; }
    }
}
