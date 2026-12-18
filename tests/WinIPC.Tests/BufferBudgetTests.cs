using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace WinIPC.Tests;

/// <summary>A peer can't make this side hold more received request and command data than MaxBufferedInboundBytes.</summary>
public class BufferBudgetTests
{
    private const int Body = 200 * 1024;

    [Fact]
    public async Task Queued_commands_over_the_byte_budget_are_refused_until_handlers_catch_up()
    {
        using var gate = new SemaphoreSlim(0);
        using InMemoryPair pair = await InMemoryPair.StartAsync(
            host => host.Commands.Handle("slow", IpcSerializers.Bytes, async (byte[] _, IpcCommandContext _, CancellationToken ct) => await gate.WaitAsync(ct)),
            hostOptions: o =>
            {
                o.MaxMessageSize = 256 * 1024;
                o.MaxBufferedInboundBytes = 1024 * 1024;
            });

        var results = new List<IpcResult>();
        for (int i = 0; i < 7; i++)
        {
            results.Add(await pair.Client.Commands.SendAsync("slow", new byte[Body], IpcSerializers.Bytes, requireAck: true));
        }

        // 5 × 200 KB fit in 1 MB (one running, four queued); the rest don't, although the command queue has room.
        Assert.All(results.Take(5), r => Assert.Equal(IpcStatus.Success, r.Status));
        Assert.All(results.Skip(5), r => Assert.Equal(IpcStatus.Busy, r.Status));
        Assert.True(pair.HostLog.Has(IpcEventIds.CommandHandlerFailed));

        // Once the handlers finish, their bytes are returned to the budget.
        gate.Release(5);
        IpcStatus status = IpcStatus.Busy;
        for (int attempt = 0; attempt < 100 && status != IpcStatus.Success; attempt++)
        {
            status = (await pair.Client.Commands.SendAsync("slow", new byte[Body], IpcSerializers.Bytes, requireAck: true)).Status;
            if (status != IpcStatus.Success)
            {
                await Task.Delay(20);
            }
        }

        Assert.Equal(IpcStatus.Success, status);
        gate.Release(10);
    }

    [Fact]
    public async Task Running_requests_over_the_byte_budget_get_busy_and_the_budget_is_returned()
    {
        using var gate = new SemaphoreSlim(0);
        int running = 0;
        using InMemoryPair pair = await InMemoryPair.StartAsync(
            host => host.Requests.Handle("slow", IpcSerializers.Bytes, IpcSerializers.Bytes, async (byte[] b, IpcRequestContext _, CancellationToken ct) =>
            {
                if (b.Length < 100)
                {
                    return new byte[] { 1 }; // small requests don't wait
                }

                Interlocked.Increment(ref running);
                await gate.WaitAsync(ct);
                return new byte[] { (byte)b.Length };
            }),
            hostOptions: o =>
            {
                o.MaxMessageSize = 256 * 1024;
                o.MaxBufferedInboundBytes = 1024 * 1024;
            });

        Task<IpcResult<byte[]>>[] big = Enumerable.Range(0, 5)
            .Select(_ => pair.Client.Requests.SendAsync("slow", new byte[Body], IpcSerializers.Bytes, IpcSerializers.Bytes))
            .ToArray();
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => Volatile.Read(ref running) == 5));

        IpcResult<byte[]> refused = await pair.Client.Requests.SendAsync("slow", new byte[Body], IpcSerializers.Bytes, IpcSerializers.Bytes);
        Assert.Equal(IpcStatus.Busy, refused.Status);

        // Small requests still fit beside the big ones.
        IpcResult<byte[]> small = await pair.Client.Requests.SendAsync("slow", new byte[10], IpcSerializers.Bytes, IpcSerializers.Bytes);
        Assert.True(small.IsSuccess, small.ToString());

        gate.Release(10);
        foreach (IpcResult<byte[]> r in await Task.WhenAll(big))
        {
            Assert.True(r.IsSuccess, r.ToString());
        }

        Assert.True((await pair.Client.Requests.SendAsync("slow", new byte[Body], IpcSerializers.Bytes, IpcSerializers.Bytes)).Status is IpcStatus.Success or IpcStatus.Timeout);
    }

    [Fact]
    public void The_budget_must_be_positive()
    {
        Assert.Throws<ArgumentException>(() => new IpcHostBuilder("x").UseInMemory(new InMemoryTransport()).Configure(o => o.MaxBufferedInboundBytes = 0).Build());
    }
}
