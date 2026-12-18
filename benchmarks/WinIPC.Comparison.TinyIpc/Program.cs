using System;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using TinyIpc;
using TinyIpc.Messaging;

// TinyIpc next to WinIPC events, in the broadcast format of WinIPC.Comparison (see Broadcast.cs).
Console.WriteLine($"Broadcast comparison (TinyIpc): {RuntimeInformation.OSDescription}, {RuntimeInformation.FrameworkDescription}, {Environment.ProcessorCount} CPUs");
if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
{
    Console.WriteLine("TinyIpc and the named-pipe transport need Windows.");
    return;
}

Broadcast.PrintHeader();
await Broadcast.RunAsync(new WinIpcBroadcastSubject()); // reference row from the same run
await Broadcast.RunAsync(new TinyIpcSubject());

/// <summary>Two TinyMessageBus instances on one channel: one publishes, the other receives (a bus skips its own messages).</summary>
internal sealed class TinyIpcSubject : IBroadcastSubject
{
    private TinyMessageBus? _publisher;
    private TinyMessageBus? _subscriber;

    public string Name => "TinyIpc 6.0.0";

    public string Setup => "TinyMessageBus defaults: memory-mapped file and named sync objects, no server; every bus on the channel gets every message";

    public Task StartAsync(string channel, Action<int> received)
    {
        IOptions<TinyIpcOptions> options = Options.Create(new TinyIpcOptions());
        _subscriber = new TinyMessageBus(channel, options, NullLogger<TinyMessageBus>.Instance);
        _subscriber.MessageReceived += (_, e) => received(e.Message.ToMemory().Length);
        _publisher = new TinyMessageBus(channel, options, NullLogger<TinyMessageBus>.Instance);
        return Task.CompletedTask;
    }

    public Task PublishAsync(byte[] body) => _publisher!.PublishAsync(BinaryData.FromBytes(body), default);

    public async ValueTask DisposeAsync()
    {
        if (_publisher is not null)
        {
            await _publisher.DisposeAsync();
        }

        if (_subscriber is not null)
        {
            await _subscriber.DisposeAsync();
        }
    }
}
