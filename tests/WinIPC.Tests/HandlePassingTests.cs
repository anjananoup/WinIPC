using System;
using System.Buffers.Binary;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;
using WinIPC.InMemory;
using WinIPC.Protocol;
using WinIPC.Sessions;
using WinIPC.Windows;
using WinIPC.Windows.Handles;
using WinIPC.Windows.Pipes;
using Xunit;

#pragma warning disable CA1416 // Windows-only code runs only in [WindowsFact] tests.

namespace WinIPC.Tests;

public class HandlePassingTests
{
    private static readonly IIpcSerializer<long> Token = IpcSerializers.Int64;
    private static readonly IIpcSerializer<string> Str = IpcSerializers.Utf8String;

    private static string NewPipeName() => "winipc-test-" + Guid.NewGuid().ToString("N");

    // ---------------------------------------------------------------- any platform

    [Fact]
    public void Options_validate_handle_settings()
    {
        Assert.Throws<ArgumentException>(() => new IpcHostOptions { MaxPendingHandles = 0 }.Validate());
        Assert.Throws<ArgumentException>(() => new IpcHostOptions { MaxPendingHandles = 1025 }.Validate());
        Assert.Throws<ArgumentException>(() => new IpcHostOptions { PendingHandleTimeout = TimeSpan.Zero }.Validate());

        var unknown = new IpcHostOptions();
        unknown.Security.AcceptedHandles = (IpcHandleKinds)64;
        Assert.Throws<ArgumentException>(() => unknown.Validate());

        var blank = new IpcHostOptions();
        blank.Security.HandlePermission = " ";
        Assert.Throws<ArgumentException>(() => blank.Validate());

        var fine = new IpcHostOptions();
        fine.Security.AcceptedHandles = IpcHandleKinds.All;
        fine.Security.HandlePermission = "handles";
        fine.Validate();
        Assert.Equal(IpcHandleKinds.None, new IpcHostOptions().Security.AcceptedHandles);
    }

    [Fact]
    public void Int64_serializer_round_trips_and_checks_length()
    {
        Assert.Equal(-42L, Token.Deserialize(Token.Serialize(-42L)));
        Assert.Throws<FormatException>(() => Token.Deserialize(new byte[7]));
    }

    [Fact]
    public async Task A_transport_without_handle_support_refuses_offers()
    {
        var transport = new InMemoryTransport();
        string name = NewPipeName();
        using IpcHost host = new IpcHostBuilder(name).UseInMemory(transport).Configure(o => o.Security.AcceptedHandles = IpcHandleKinds.All).Build();
        await host.StartAsync();
        using IpcClient client = new IpcClientBuilder(name).UseInMemory(transport).Build();
        await client.ConnectAsync();

        var session = (IpcSession)client.Session!;
        IpcResult<byte[]> result = await session.ExchangeHandleFrameAsync(FrameKind.HandleOffer, Offer(IpcHandleKinds.Event, 0x100000, 4, 0, canPush: false), CancellationToken.None);

        Assert.Equal(IpcStatus.Denied, result.Status);
        Assert.Equal(IpcErrorCodes.HandleNotAccepted, result.ErrorCode);
        Assert.True(client.IsConnected);
    }

    // ---------------------------------------------------------------- named pipes

    [WindowsFact]
    public async Task Client_shares_a_file_read_only_and_the_host_reads_it()
    {
        string path = Path.GetTempFileName();
        File.WriteAllText(path, "hello handles");
        try
        {
            await using var pair = await Pair.StartAsync(o => o.Security.AcceptedHandles = IpcHandleKinds.File);
            pair.Host.Requests.Handle("file.read", Token, Str, (long token, IpcRequestContext ctx) =>
            {
                using SafeFileHandle file = ctx.Session.TakeFile(token);
                using var stream = new FileStream(file, FileAccess.Read);
                using var reader = new StreamReader(stream);
                string text = reader.ReadToEnd();

                // The handle was shared read-only: Windows refuses writes through it.
                using SafeFileHandle again = new(file.DangerousGetHandle(), false);
                bool canWrite = true;
                try
                {
                    using var writer = new FileStream(again, FileAccess.Write);
                    writer.WriteByte(1);
                    writer.Flush();
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
                {
                    canWrite = false;
                }

                return text + "|" + canWrite;
            });

            long token;
            using (FileStream source = File.Open(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
            {
                token = (await pair.Client.ShareFileAsync(source.SafeFileHandle, FileAccess.Read)).GetValueOrThrow();
            }

            // The sender's own handle is already closed; the host holds its own copy.
            Assert.Equal("hello handles|False", (await pair.Client.Requests.SendAsync("file.read", token, Token, Str)).GetValueOrThrow());
        }
        finally
        {
            File.Delete(path);
        }
    }

    [WindowsFact]
    public async Task Offers_are_refused_by_default()
    {
        await using var pair = await Pair.StartAsync(_ => { });
        using var evt = new EventWaitHandle(false, EventResetMode.ManualReset);

        IpcResult<long> result = await pair.Client.ShareEventAsync(evt);

        Assert.Equal(IpcStatus.Denied, result.Status);
        Assert.Equal(IpcErrorCodes.HandleNotAccepted, result.ErrorCode);
        Assert.Equal(0, pair.HostExchange.PendingCount);
    }

    [WindowsFact]
    public async Task Only_accepted_kinds_are_taken()
    {
        await using var pair = await Pair.StartAsync(o => o.Security.AcceptedHandles = IpcHandleKinds.Event);
        using var mutex = new Mutex(false);

        IpcResult<long> refused = await pair.Client.ShareMutexAsync(mutex);
        Assert.Equal(IpcErrorCodes.HandleNotAccepted, refused.ErrorCode);
    }

    [WindowsFact]
    public async Task Handle_permission_is_required_when_set()
    {
        await using var pair = await Pair.StartAsync(o =>
        {
            o.Security.AcceptedHandles = IpcHandleKinds.Event;
            o.Security.HandlePermission = "handles";
            o.Security.PeerValidator = new GrantOnly("other");
        });
        using var evt = new EventWaitHandle(false, EventResetMode.ManualReset);

        IpcResult<long> result = await pair.Client.ShareEventAsync(evt);

        Assert.Equal(IpcStatus.Denied, result.Status);
        Assert.Equal(IpcErrorCodes.HandleNotAccepted, result.ErrorCode);
    }

    [WindowsFact]
    public async Task Host_shares_memory_and_writes_are_seen_on_both_sides()
    {
        await using var pair = await Pair.StartAsync(_ => { }, client: o => o.Security.AcceptedHandles = IpcHandleKinds.SharedMemory);
        using IpcSharedMemory memory = IpcSharedMemory.Create(4096);
        using IpcSharedMemoryView hostView = memory.Map(writable: true);
        Encoding.ASCII.GetBytes("from host").CopyTo(hostView.GetSpan());

        long writable = (await pair.HostSession.ShareMemoryAsync(memory, writable: true)).GetValueOrThrow();
        long readOnly = (await pair.HostSession.ShareMemoryAsync(memory)).GetValueOrThrow();

        using IpcSharedMemory received = pair.Client.Session!.TakeSharedMemory(writable);
        Assert.Equal(4096, received.Size);
        Assert.True(received.IsWritable);
        using (IpcSharedMemoryView view = received.Map(writable: true))
        {
            Assert.Equal("from host", Encoding.ASCII.GetString(view.GetReadOnlySpan().Slice(0, 9).ToArray()));
            Encoding.ASCII.GetBytes("from peer").CopyTo(view.GetSpan());
        }

        Assert.Equal("from peer", Encoding.ASCII.GetString(hostView.GetReadOnlySpan().Slice(0, 9).ToArray()));

        using IpcSharedMemory reader = pair.Client.Session!.TakeSharedMemory(readOnly);
        Assert.False(reader.IsWritable);
        Assert.Throws<UnauthorizedAccessException>(() => reader.Map(writable: true));
        using IpcSharedMemoryView readView = reader.Map();
        Assert.Throws<InvalidOperationException>(() => readView.GetSpan());
    }

    [WindowsFact]
    public async Task Events_mutexes_and_semaphores_can_be_shared()
    {
        await using var pair = await Pair.StartAsync(o => o.Security.AcceptedHandles = IpcHandleKinds.All);
        using var evt = new EventWaitHandle(false, EventResetMode.ManualReset);
        using var mutex = new Mutex(false);
        using var semaphore = new Semaphore(0, 5);

        long e = (await pair.Client.ShareEventAsync(evt, allowSignal: true)).GetValueOrThrow();
        long m = (await pair.Client.ShareMutexAsync(mutex)).GetValueOrThrow();
        long s = (await pair.Client.ShareSemaphoreAsync(semaphore, allowRelease: true)).GetValueOrThrow();
        IIpcSession session = pair.HostSession;

        using EventWaitHandle hostEvent = session.TakeEvent(e);
        hostEvent.Set();
        Assert.True(evt.WaitOne(0));

        using Mutex hostMutex = session.TakeMutex(m);
        Assert.True(hostMutex.WaitOne(0));
        hostMutex.ReleaseMutex();

        using Semaphore hostSemaphore = session.TakeSemaphore(s);
        hostSemaphore.Release(2);
        Assert.True(semaphore.WaitOne(0));
        Assert.True(semaphore.WaitOne(0));
        Assert.False(semaphore.WaitOne(0));
    }

    [WindowsFact]
    public async Task An_event_shared_without_signal_rights_cant_be_set()
    {
        await using var pair = await Pair.StartAsync(o => o.Security.AcceptedHandles = IpcHandleKinds.Event);
        using var evt = new EventWaitHandle(false, EventResetMode.ManualReset);

        long token = (await pair.Client.ShareEventAsync(evt)).GetValueOrThrow();
        using EventWaitHandle hostEvent = pair.HostSession.TakeEvent(token);

        Assert.ThrowsAny<Exception>(() => hostEvent.Set());
        Assert.False(hostEvent.WaitOne(0));
    }

    [WindowsFact]
    public async Task Tokens_are_taken_once_and_only_as_their_kind()
    {
        await using var pair = await Pair.StartAsync(o => o.Security.AcceptedHandles = IpcHandleKinds.All);
        using var evt = new EventWaitHandle(false, EventResetMode.ManualReset);
        long token = (await pair.Client.ShareEventAsync(evt)).GetValueOrThrow();
        IIpcSession session = pair.HostSession;

        Assert.Throws<InvalidOperationException>(() => session.TakeMutex(token));
        Assert.Throws<InvalidOperationException>(() => session.TakeEvent(token + 1000));
        session.TakeEvent(token).Dispose();
        Assert.Throws<InvalidOperationException>(() => session.TakeEvent(token));

        // A token is only valid on the session it arrived on.
        long other = (await pair.Client.ShareEventAsync(evt)).GetValueOrThrow();
        Assert.Throws<InvalidOperationException>(() => pair.Client.Session!.TakeEvent(other));
    }

    [WindowsFact]
    public async Task The_push_path_works_when_the_receiver_cant_pull()
    {
        string path = Path.GetTempFileName();
        File.WriteAllText(path, "pushed");
        try
        {
            await using var pair = await Pair.StartAsync(o => o.Security.AcceptedHandles = IpcHandleKinds.File);
            pair.HostExchange.RefusePullForTests = true;

            long token;
            using (FileStream source = File.OpenRead(path))
            {
                token = (await pair.Client.ShareFileAsync(source.SafeFileHandle, FileAccess.Read)).GetValueOrThrow();
            }

            using SafeFileHandle file = pair.HostSession.TakeFile(token);
            using var reader = new StreamReader(new FileStream(file, FileAccess.Read));
            Assert.Equal("pushed", reader.ReadToEnd());
        }
        finally
        {
            File.Delete(path);
        }
    }

    [WindowsFact]
    public async Task An_unproven_push_is_refused_and_never_touches_the_named_handle()
    {
        await using var pair = await Pair.StartAsync(o => o.Security.AcceptedHandles = IpcHandleKinds.Event);
        pair.HostExchange.RefusePullForTests = true;

        // A handle that belongs to the receiver (same process here): a forged push must not adopt or close it.
        using var victim = new EventWaitHandle(false, EventResetMode.ManualReset);
        uint victimValue = HandleExchange.ToWire(victim.SafeWaitHandle.DangerousGetHandle());
        uint access = HandleObjects.GrantedAccess(victim.SafeWaitHandle.DangerousGetHandle())!.Value;

        var client = (IpcSession)pair.Client.Session!;
        IpcResult<byte[]> offer = await client.ExchangeHandleFrameAsync(FrameKind.HandleOffer, Offer(IpcHandleKinds.Event, access, victimValue, 0, canPush: true), CancellationToken.None);
        Assert.True(offer.IsSuccess);
        Assert.Equal(HandleExchange.PushRequested, offer.Value[0]);
        long pushId = BinaryPrimitives.ReadInt64LittleEndian(offer.Value.AsSpan(1));

        // Skip the proof (don't signal the challenge) and name the victim's value.
        byte[] push = new byte[HandleExchange.PushLength];
        push[0] = HandleExchange.Version;
        BinaryPrimitives.WriteInt64LittleEndian(push.AsSpan(1), pushId);
        BinaryPrimitives.WriteUInt32LittleEndian(push.AsSpan(9), victimValue);
        IpcResult<byte[]> result = await client.ExchangeHandleFrameAsync(FrameKind.HandlePush, push, CancellationToken.None);

        Assert.Equal(IpcStatus.Denied, result.Status);
        Assert.Equal(IpcErrorCodes.HandleRejected, result.ErrorCode);
        Assert.Equal(0, pair.HostExchange.PendingCount);
        victim.Set();
        Assert.True(victim.WaitOne(0));

        // A push id can't be reused either.
        IpcResult<byte[]> again = await client.ExchangeHandleFrameAsync(FrameKind.HandlePush, push, CancellationToken.None);
        Assert.Equal(IpcErrorCodes.HandleRejected, again.ErrorCode);
    }

    [WindowsFact]
    public async Task An_object_of_another_type_than_offered_is_refused()
    {
        string path = Path.GetTempFileName();
        try
        {
            await using var pair = await Pair.StartAsync(o => o.Security.AcceptedHandles = IpcHandleKinds.Event);
            using FileStream file = File.OpenRead(path);
            IntPtr raw = file.SafeFileHandle.DangerousGetHandle();
            uint access = HandleObjects.GrantedAccess(raw)!.Value;

            var client = (IpcSession)pair.Client.Session!;
            IpcResult<byte[]> result = await client.ExchangeHandleFrameAsync(FrameKind.HandleOffer, Offer(IpcHandleKinds.Event, access, HandleExchange.ToWire(raw), 0, canPush: false), CancellationToken.None);

            Assert.Equal(IpcErrorCodes.HandleRejected, result.ErrorCode);
            Assert.Equal(0, pair.HostExchange.PendingCount);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [WindowsFact]
    public async Task Untaken_handles_expire_and_the_pending_limit_holds()
    {
        await using var pair = await Pair.StartAsync(o =>
        {
            o.Security.AcceptedHandles = IpcHandleKinds.Event;
            o.MaxPendingHandles = 1;
            o.PendingHandleTimeout = TimeSpan.FromSeconds(1.5);
        });
        using var evt = new EventWaitHandle(false, EventResetMode.ManualReset);

        long first = (await pair.Client.ShareEventAsync(evt)).GetValueOrThrow();
        IpcResult<long> second = await pair.Client.ShareEventAsync(evt);
        Assert.Equal(IpcStatus.Busy, second.Status);
        Assert.Equal(IpcErrorCodes.TooManyPendingHandles, second.ErrorCode);

        Assert.True(await TaskTestExtensions.EventuallyAsync(() => pair.HostExchange.PendingCount == 0));
        Assert.Throws<InvalidOperationException>(() => pair.HostSession.TakeEvent(first));
        Assert.True((await pair.Client.ShareEventAsync(evt)).IsSuccess);
    }

    [WindowsFact]
    public async Task Untaken_handles_are_closed_when_the_session_ends()
    {
        await using var pair = await Pair.StartAsync(o => o.Security.AcceptedHandles = IpcHandleKinds.Event);
        using var evt = new EventWaitHandle(false, EventResetMode.ManualReset);
        long token = (await pair.Client.ShareEventAsync(evt)).GetValueOrThrow();
        IIpcSession session = pair.HostSession;
        HandleExchange exchange = pair.HostExchange;
        Assert.Equal(1, exchange.PendingCount);

        await pair.Client.DisconnectAsync();

        Assert.True(await TaskTestExtensions.EventuallyAsync(() => exchange.PendingCount == 0));
        Assert.Throws<ObjectDisposedException>(() => session.TakeEvent(token));
    }

    [WindowsFact]
    public async Task Sharing_needs_a_connected_client_and_valid_handles()
    {
        await using var pair = await Pair.StartAsync(o => o.Security.AcceptedHandles = IpcHandleKinds.All);
        using IpcClient idle = new IpcClientBuilder(NewPipeName()).UseNamedPipes().Build();
        using var evt = new EventWaitHandle(false, EventResetMode.ManualReset);

        Assert.Equal(IpcStatus.Disconnected, (await idle.ShareEventAsync(evt)).Status);

        var closed = new EventWaitHandle(false, EventResetMode.ManualReset);
        closed.Dispose();
        await Assert.ThrowsAnyAsync<Exception>(() => pair.Client.ShareEventAsync(closed));

        // Clients refuse handles by default too: this one only configured the host side.
        using IpcSharedMemory memory = IpcSharedMemory.Create(64);
        IpcResult<long> toClient = await pair.HostSession.ShareMemoryAsync(memory);
        Assert.Equal(IpcStatus.Denied, toClient.Status);
        Assert.Equal(IpcErrorCodes.HandleNotAccepted, toClient.ErrorCode);
        Assert.Throws<ArgumentOutOfRangeException>(() => IpcSharedMemory.Create(0));
    }

    // ---------------------------------------------------------------- helpers

    private static byte[] Offer(IpcHandleKinds kind, uint access, uint value, long size, bool canPush)
    {
        byte[] offer = new byte[HandleExchange.OfferLength];
        offer[0] = HandleExchange.Version;
        offer[1] = (byte)kind;
        BinaryPrimitives.WriteUInt32LittleEndian(offer.AsSpan(2), access);
        BinaryPrimitives.WriteUInt32LittleEndian(offer.AsSpan(6), value);
        BinaryPrimitives.WriteInt64LittleEndian(offer.AsSpan(10), size);
        offer[18] = canPush ? (byte)1 : (byte)0;
        return offer;
    }

    private sealed class GrantOnly : IIpcPeerValidator
    {
        private readonly string _permission;

        public GrantOnly(string permission) => _permission = permission;

        public IpcPeerDecision Validate(IpcPeerCheck peer) => IpcPeerDecision.Allow(new[] { _permission });
    }

    private sealed class Pair : IAsyncDisposable
    {
        private Pair(IpcHost host, IpcClient client)
        {
            Host = host;
            Client = client;
        }

        public IpcHost Host { get; }

        public IpcClient Client { get; }

        public IIpcSession HostSession => Host.Sessions.Single();

        public HandleExchange HostExchange => ((NamedPipeConnection)((IpcSession)HostSession).Connection).Handles;

        public static async Task<Pair> StartAsync(Action<IpcHostOptions> host, Action<IpcClientOptions>? client = null)
        {
            string name = NewPipeName();
            IpcHost h = new IpcHostBuilder(name).UseNamedPipes().Configure(host).Build();
            await h.StartAsync();
            IpcClient c = new IpcClientBuilder(name).UseNamedPipes().Configure(client ?? (_ => { })).Build();
            await c.ConnectAsync();
            Assert.True(await TaskTestExtensions.EventuallyAsync(() => h.Sessions.Count == 1));
            return new Pair(h, c);
        }

        public ValueTask DisposeAsync()
        {
            Client.Dispose();
            Host.Dispose();
            return default;
        }
    }
}
