using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using Google.Protobuf.WellKnownTypes;
using Microsoft.Extensions.Logging;
using Xunit;

namespace WinIPC.Tests;

public sealed class Order
{
    public int Id { get; set; }

    public string Name { get; set; } = string.Empty;

    public string[] Tags { get; set; } = Array.Empty<string>();
}

[JsonSerializable(typeof(Order))]
internal sealed partial class TestJson : JsonSerializerContext
{
}

public class AdapterTests
{
    private static readonly IIpcSerializer<Order> Orders = IpcJson.Serializer(TestJson.Default.Order);

    [Fact]
    public async Task Json_messages_round_trip_through_a_request()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(host =>
            host.Requests.Handle("order.echo", Orders, Orders, (Order o, IpcRequestContext _) => new Order { Id = o.Id + 1, Name = o.Name.ToUpperInvariant(), Tags = o.Tags.Reverse().ToArray() }));

        IpcResult<Order> result = await pair.Client.Requests.SendAsync("order.echo", new Order { Id = 41, Name = "tea", Tags = new[] { "a", "b" } }, Orders, Orders);

        Assert.True(result.IsSuccess, result.ToString());
        Assert.Equal(42, result.Value.Id);
        Assert.Equal("TEA", result.Value.Name);
        Assert.Equal(new[] { "b", "a" }, result.Value.Tags);
    }

    [Fact]
    public async Task Invalid_json_is_reported_as_an_invalid_payload()
    {
        using InMemoryPair pair = await InMemoryPair.StartAsync(host =>
            host.Requests.Handle("order.echo", Orders, Orders, (Order o, IpcRequestContext _) => o));

        IpcResult<byte[]> result = await pair.Client.Requests.SendAsync("order.echo", System.Text.Encoding.UTF8.GetBytes("{not json"), IpcSerializers.Bytes, IpcSerializers.Bytes);

        Assert.Equal(IpcStatus.Error, result.Status);
        Assert.Equal(IpcErrorCodes.InvalidPayload, result.ErrorCode);
    }

    [Fact]
    public void Json_null_gives_default()
    {
        Assert.Null(Orders.Deserialize(System.Text.Encoding.UTF8.GetBytes("null")));
        Assert.Equal("{\"Id\":1,\"Name\":\"x\",\"Tags\":[]}", System.Text.Encoding.UTF8.GetString(Orders.Serialize(new Order { Id = 1, Name = "x" })));
    }

    [Fact]
    public async Task Protobuf_messages_round_trip_through_an_event()
    {
        IIpcSerializer<Struct> structs = IpcProtobuf.Serializer(Struct.Parser);
        using InMemoryPair pair = await InMemoryPair.StartAsync(host => host.Events.Topic("state"));
        var received = new TaskCompletionSource<Struct>(TaskCreationOptions.RunContinuationsAsynchronously);
        using IpcSubscription sub = await pair.Client.Events.SubscribeAsync("state", structs, (Struct s, IpcEventContext _) => received.TrySetResult(s));

        var state = new Struct();
        state.Fields["mode"] = Value.ForString("busy");
        state.Fields["load"] = Value.ForNumber(0.75);
        pair.Host.Events.Publish("state", state, structs);

        Struct got = await received.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(state, got);
    }

    [Fact]
    public void Protobuf_rejects_null_and_garbage()
    {
        IIpcSerializer<StringValue> strings = IpcProtobuf.Serializer(StringValue.Parser);
        Assert.Throws<ArgumentNullException>(() => strings.Serialize(null!));
        Assert.ThrowsAny<Exception>(() => strings.Deserialize(new byte[] { 0x0A, 0x05, 0x41 })); // length 5, only 1 byte
        Assert.Equal("hi", strings.Deserialize(strings.Serialize(new StringValue { Value = "hi" })).Value);
    }

    [Fact]
    public async Task Library_logs_reach_Microsoft_Extensions_Logging_with_event_ids()
    {
        var factory = new ListLoggerFactory(LogLevel.Information);
        var transport = new InMemoryTransport();
        using IpcHost host = new IpcHostBuilder("mel").UseInMemory(transport).UseMicrosoftLogging(factory).Build();
        await host.StartAsync();
        using IpcClient client = new IpcClientBuilder("mel").UseInMemory(transport).UseMicrosoftLogging(factory).Build();
        await client.ConnectAsync();

        Assert.True(await TaskTestExtensions.EventuallyAsync(() => factory.Entries.Any(e => e.EventId == IpcEventIds.PeerConnected)));
        Assert.Contains(factory.Entries, e => e.EventId == IpcEventIds.HostStarted && e.Level == LogLevel.Information && e.Category == "WinIPC");
        Assert.DoesNotContain(factory.Entries, e => e.Level < LogLevel.Information);

        var logger = new IpcMicrosoftLogger(factory);
        Assert.False(logger.IsEnabled(IpcLogLevel.Debug));
        Assert.True(logger.IsEnabled(IpcLogLevel.Error));
        Assert.False(logger.IsEnabled(IpcLogLevel.None));
    }

    [Fact]
    public async Task A_throwing_logging_provider_never_breaks_the_library()
    {
        var logger = new IpcMicrosoftLogger(new ThrowingLogger());
        Assert.False(logger.IsEnabled(IpcLogLevel.Error));
        logger.Log(IpcLogLevel.Error, 1, "boom", new InvalidOperationException());

        var transport = new InMemoryTransport();
        using IpcHost host = new IpcHostBuilder("throwing-log").UseInMemory(transport).UseLogger(logger).Build();
        host.Requests.Handle("echo", IpcSerializers.Utf8String, IpcSerializers.Utf8String, (string s, IpcRequestContext _) => s);
        await host.StartAsync();
        using IpcClient client = new IpcClientBuilder("throwing-log").UseInMemory(transport).UseLogger(logger).Build();
        await client.ConnectAsync();
        IpcResult<string> result = await client.Requests.SendAsync("echo", "ok", IpcSerializers.Utf8String, IpcSerializers.Utf8String);
        Assert.Equal("ok", result.Value);
    }

    private sealed class ThrowingLogger : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => throw new InvalidOperationException();

        public bool IsEnabled(LogLevel logLevel) => throw new InvalidOperationException("provider failed");

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => throw new InvalidOperationException("provider failed");
    }

    private sealed class ListLoggerFactory : ILoggerFactory
    {
        private readonly LogLevel _minimum;

        public ListLoggerFactory(LogLevel minimum) => _minimum = minimum;

        public ConcurrentQueue<(string Category, LogLevel Level, int EventId, string Message)> Entries { get; } = new();

        public void AddProvider(ILoggerProvider provider)
        {
        }

        public ILogger CreateLogger(string categoryName) => new ListLogger(this, categoryName);

        public void Dispose()
        {
        }

        private sealed class ListLogger : ILogger
        {
            private readonly ListLoggerFactory _owner;
            private readonly string _category;

            public ListLogger(ListLoggerFactory owner, string category)
            {
                _owner = owner;
                _category = category;
            }

            public IDisposable? BeginScope<TState>(TState state)
                where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => logLevel >= _owner._minimum;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            {
                if (IsEnabled(logLevel))
                {
                    _owner.Entries.Enqueue((_category, logLevel, eventId.Id, formatter(state, exception)));
                }
            }
        }
    }
}
