using System;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace WinIPC.Tests
{
    public sealed class AddRequest
    {
        public int A { get; set; }

        public int B { get; set; }
    }

    [IpcContract]
    public interface ICalculator
    {
        Task<int> AddAsync(AddRequest request, CancellationToken cancellationToken = default);

        Task<IpcResult<int>> DivideAsync(AddRequest request);

        Task ResetAsync();

        Task<IpcResult> ClearAsync(CancellationToken cancellationToken);

        [IpcCommand]
        Task NotifyAsync(string message);

        [IpcCommand(RequireAck = true)]
        Task<IpcResult> LogAsync(string message);

        [IpcAction("calc/version")]
        Task<string> VersionAsync();
    }

    [IpcContract(Prefix = "")]
    internal interface IPing
    {
        Task<string> Ping(string @event);
    }

    [JsonSerializable(typeof(AddRequest))]
    [JsonSerializable(typeof(int))]
    internal sealed partial class ContractJsonContext : JsonSerializerContext
    {
    }

    internal sealed class Calculator : ICalculator
    {
        private readonly TaskCompletionSource<string> _notified = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public int Resets { get; private set; }

        public Task<string> Notified => _notified.Task;

        public bool ClearFails { get; set; }

        public Task<int> AddAsync(AddRequest request, CancellationToken cancellationToken = default)
        {
            if (request.A < 0)
            {
                throw new IpcHandlerException(1001, "negative");
            }

            return Task.FromResult(request.A + request.B);
        }

        public Task<IpcResult<int>> DivideAsync(AddRequest request)
            => Task.FromResult(request.B == 0
                ? IpcResult<int>.Failure(IpcStatus.Error, 1002, "divide by zero")
                : IpcResult<int>.Success(request.A / request.B));

        public Task ResetAsync()
        {
            Resets++;
            return Task.CompletedTask;
        }

        public Task<IpcResult> ClearAsync(CancellationToken cancellationToken)
            => Task.FromResult(ClearFails ? new IpcResult(IpcStatus.Busy) : IpcResult.Success);

        public Task NotifyAsync(string message)
        {
            _notified.TrySetResult(message);
            return Task.CompletedTask;
        }

        public Task<IpcResult> LogAsync(string message) => Task.FromResult(IpcResult.Success);

        public Task<string> VersionAsync() => Task.FromResult("1.0");
    }

    public class ContractTests
    {
        private static readonly IIpcSerializerResolver Serializers = IpcJson.Resolver(ContractJsonContext.Default);

        [Fact]
        public void Action_names_come_from_the_contract()
        {
            Assert.Equal("Calculator.Add", CalculatorIpc.Actions.Add);
            Assert.Equal("Calculator.Divide", CalculatorIpc.Actions.Divide);
            Assert.Equal("Calculator.Notify", CalculatorIpc.Actions.Notify);
            Assert.Equal("calc/version", CalculatorIpc.Actions.Version);
            Assert.Equal("Ping", PingIpc.Actions.Ping);
        }

        [Fact]
        public async Task Client_calls_the_registered_implementation()
        {
            var calculator = new Calculator();
            using InMemoryPair pair = await InMemoryPair.StartAsync(host => CalculatorIpc.Register(host, calculator, Serializers));
            ICalculator client = new CalculatorClient(pair.Client, Serializers);

            Assert.Equal(5, await client.AddAsync(new AddRequest { A = 2, B = 3 }));
            Assert.Equal(4, (await client.DivideAsync(new AddRequest { A = 8, B = 2 })).Value);
            await client.ResetAsync();
            Assert.Equal(1, calculator.Resets);
            Assert.True((await client.ClearAsync(CancellationToken.None)).IsSuccess);
            Assert.Equal("1.0", await client.VersionAsync());

            await client.NotifyAsync("hello");
            Assert.Equal("hello", await calculator.Notified.WaitAsync(TimeSpan.FromSeconds(10)));
            Assert.True((await client.LogAsync("acked")).IsSuccess);
        }

        [Fact]
        public async Task Failures_throw_or_are_returned_as_the_method_declares()
        {
            var calculator = new Calculator { ClearFails = true };
            using InMemoryPair pair = await InMemoryPair.StartAsync(host => CalculatorIpc.Register(host, calculator, Serializers));
            var client = new CalculatorClient(pair.Client, Serializers);

            IpcRequestFailedException thrown = await Assert.ThrowsAsync<IpcRequestFailedException>(() => client.AddAsync(new AddRequest { A = -1 }));
            Assert.Equal(IpcStatus.Error, thrown.Status);
            Assert.Equal(1001, thrown.ErrorCode);

            IpcResult<int> divided = await client.DivideAsync(new AddRequest { A = 1, B = 0 });
            Assert.Equal(IpcStatus.Error, divided.Status);
            Assert.Equal(1002, divided.ErrorCode);
            Assert.Equal("divide by zero", divided.ErrorMessage);

            // A non-Error status returned by the implementation reaches the caller as HandlerFailed, naming the status.
            IpcResult cleared = await client.ClearAsync(CancellationToken.None);
            Assert.Equal(IpcStatus.Error, cleared.Status);
            Assert.Equal(IpcErrorCodes.HandlerFailed, cleared.ErrorCode);
            Assert.Contains("Busy", cleared.ErrorMessage, StringComparison.Ordinal);
        }

        [Fact]
        public async Task Unregistered_actions_are_not_found()
        {
            var calculator = new Calculator();
            using InMemoryPair pair = await InMemoryPair.StartAsync(host => CalculatorIpc.Register(host, calculator, Serializers));
            CalculatorIpc.Unregister(pair.Host.Requests, pair.Host.Commands);
            var client = new CalculatorClient(pair.Client, Serializers);

            IpcRequestFailedException thrown = await Assert.ThrowsAsync<IpcRequestFailedException>(() => client.VersionAsync());
            Assert.Equal(IpcStatus.NotFound, thrown.Status);
            Assert.False((await client.LogAsync("nobody")).IsSuccess);
        }

        [Fact]
        public async Task Host_can_call_a_contract_the_client_implements()
        {
            var calculator = new Calculator();
            using InMemoryPair pair = await InMemoryPair.StartAsync(registerClient: client => CalculatorIpc.Register(client, calculator, Serializers));
            var hostSide = new CalculatorClient(pair.HostSession, Serializers, TimeSpan.FromSeconds(10));

            Assert.Equal(7, await hostSide.AddAsync(new AddRequest { A = 3, B = 4 }));
        }

        [Fact]
        public async Task Keyword_parameter_names_and_an_empty_prefix_work()
        {
            using InMemoryPair pair = await InMemoryPair.StartAsync(host => PingIpc.Register(host, new Pinger(), new IpcSerializerResolver()));
            IPing client = new PingClient(pair.Client, new IpcSerializerResolver());

            Assert.Equal("pong:x", await client.Ping("x"));
        }

        [Fact]
        public void A_missing_serializer_fails_when_the_client_is_created()
        {
            var transport = new InMemoryTransport();
            using IpcClient client = new IpcClientBuilder("unused").UseInMemory(transport).Build();

            InvalidOperationException error = Assert.Throws<InvalidOperationException>(() => new CalculatorClient(client, new IpcSerializerResolver()));
            Assert.Contains(typeof(AddRequest).FullName!, error.Message, StringComparison.Ordinal);
        }

        private sealed class Pinger : IPing
        {
            public Task<string> Ping(string @event) => Task.FromResult("pong:" + @event);
        }
    }
}
