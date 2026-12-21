using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Linq;
using System.Threading.Tasks;
using WinIPC.InMemory;
using WinIPC.Windows;
using Xunit;

namespace WinIPC.Tests;

/// <summary>The security audit sink: what it receives, and that it never changes what the logger or IPC does.</summary>
public class AuditTests
{
    private static readonly IIpcSerializer<string> Str = IpcSerializers.Utf8String;

    internal sealed class RecordingSink : IIpcSecurityAuditSink
    {
        public ConcurrentQueue<IpcSecurityAuditEvent> Events { get; } = new();

        public void Write(IpcSecurityAuditEvent auditEvent) => Events.Enqueue(auditEvent);

        public bool Has(int eventId) => Events.Any(e => e.EventId == eventId);
    }

    private sealed class ThrowingSink : IIpcSecurityAuditSink
    {
        public int Calls;

        public void Write(IpcSecurityAuditEvent auditEvent)
        {
            Calls++;
            throw new InvalidOperationException("sink down");
        }
    }

    /// <summary>A logger that wants warnings and errors only.</summary>
    private sealed class WarningLogger : IIpcLogger
    {
        public ConcurrentQueue<(IpcLogLevel Level, int EventId)> Entries { get; } = new();

        public bool IsEnabled(IpcLogLevel level) => level >= IpcLogLevel.Warning;

        public void Log(IpcLogLevel level, int eventId, string message, Exception? exception = null) => Entries.Enqueue((level, eventId));
    }

    private static int SelfPid()
    {
        using Process self = Process.GetCurrentProcess();
        return self.Id;
    }

    [Fact]
    public void Security_events_have_a_category_and_ordinary_ones_dont()
    {
        Assert.Equal(IpcSecurityAuditCategory.Authentication, IpcSecurityAudit.CategoryOf(IpcEventIds.PeerRejected));
        Assert.Equal(IpcSecurityAuditCategory.Authorization, IpcSecurityAudit.CategoryOf(IpcEventIds.PermissionDenied));
        Assert.Equal(IpcSecurityAuditCategory.Integrity, IpcSecurityAudit.CategoryOf(IpcEventIds.FrameAuthenticationFailed));
        Assert.Equal(IpcSecurityAuditCategory.Connection, IpcSecurityAudit.CategoryOf(IpcEventIds.PeerConnected));
        Assert.Equal(IpcSecurityAuditCategory.Limit, IpcSecurityAudit.CategoryOf(IpcEventIds.ConnectionLimitReached));
        Assert.Equal(IpcSecurityAuditCategory.Activation, IpcSecurityAudit.CategoryOf(IpcEventIds.ActionCandidateSkipped));
        Assert.Equal(IpcSecurityAuditCategory.Handle, IpcSecurityAudit.CategoryOf(IpcEventIds.HandleRefused));
        Assert.Equal(IpcSecurityAuditCategory.Broker, IpcSecurityAudit.CategoryOf(IpcEventIds.BusBrokerElected));

        Assert.Null(IpcSecurityAudit.CategoryOf(IpcEventIds.RequestHandlerFailed));
        Assert.Null(IpcSecurityAudit.CategoryOf(IpcEventIds.StreamReceived));
        Assert.Null(IpcSecurityAudit.CategoryOf(IpcEventIds.HostStarted));
        Assert.Null(IpcSecurityAudit.CategoryOf(0));
    }

    [Fact]
    public void Without_a_sink_the_library_writes_to_the_users_logger_itself()
    {
        var log = new TestLogger();
        var options = new IpcHostOptions { Logger = log };
        Assert.Same(log, options.ActiveLogger);

        options.AuditSink = new RecordingSink();
        Assert.NotSame(log, options.ActiveLogger);
        Assert.Same(options.ActiveLogger, options.ActiveLogger);   // cached

        options.AuditSink = null;
        Assert.Same(log, options.ActiveLogger);
    }

    [Fact]
    public async Task A_refused_client_is_audited_and_logged_exactly_as_before()
    {
        var transport = new InMemoryTransport();
        var log = new TestLogger();
        var sink = new RecordingSink();
        using IpcHost host = new IpcHostBuilder("audit-rules").UseInMemory(transport).UseLogger(log)
            .AllowApps(r => r.Package("Contoso.Agent_8wekyb3d8bbwe"))
            .Configure(o => o.AuditSink = sink)
            .Build();
        await host.StartAsync();

        using IpcClient client = new IpcClientBuilder("audit-rules").UseInMemory(transport).Configure(o => o.AppName = "intruder").Build();
        await Assert.ThrowsAsync<IpcHandshakeException>(() => client.ConnectAsync());

        Assert.True(await TaskTestExtensions.EventuallyAsync(() => sink.Has(IpcEventIds.PeerRejected)));
        IpcSecurityAuditEvent e = sink.Events.First(x => x.EventId == IpcEventIds.PeerRejected);
        Assert.Equal(IpcSecurityAuditCategory.Authentication, e.Category);
        Assert.Equal(IpcSecurityAuditSource.Host, e.Source);
        Assert.Equal("audit-rules", e.Endpoint);
        Assert.Contains("intruder", e.Message, StringComparison.Ordinal);
        Assert.True(e.Timestamp > DateTimeOffset.UtcNow.AddMinutes(-1));

        // The logger still gets the same entry, and the sink got nothing that isn't a security event.
        Assert.True(log.Has(IpcEventIds.PeerRejected));
        Assert.True(log.Has(IpcEventIds.HostStarted));
        Assert.False(sink.Has(IpcEventIds.HostStarted));
        Assert.All(sink.Events, x => Assert.NotNull(IpcSecurityAudit.CategoryOf(x.EventId)));
    }

    [Fact]
    public async Task Connections_and_denied_permissions_are_audited_on_both_sides()
    {
        var hostSink = new RecordingSink();
        var clientSink = new RecordingSink();
        using InMemoryPair pair = await InMemoryPair.StartAsync(
            host => host.Requests.Handle("admin.reset", Str, Str, (string s, IpcRequestContext _) => "reset"),
            hostOptions: o =>
            {
                o.AuditSink = hostSink;
                o.Security
                    .AllowedApps(r => r.Add(IpcAppRule.Custom("this process", c => c.Identity.ProcessId == SelfPid()).Grant("files")))
                    .RequirePermission("admin.*", "admin");
            },
            clientOptions: o => o.AuditSink = clientSink);

        Assert.Equal(IpcStatus.Denied, (await pair.Client.Requests.SendAsync("admin.reset", "x", Str, Str)).Status);

        Assert.True(await TaskTestExtensions.EventuallyAsync(() => hostSink.Has(IpcEventIds.PermissionDenied)));
        Assert.True(hostSink.Has(IpcEventIds.PeerConnected));
        Assert.Equal(IpcSecurityAuditCategory.Authorization, hostSink.Events.First(x => x.EventId == IpcEventIds.PermissionDenied).Category);
        Assert.True(clientSink.Has(IpcEventIds.ClientConnected));
        Assert.All(clientSink.Events, x => Assert.Equal(IpcSecurityAuditSource.Client, x.Source));
        Assert.True(pair.HostLog.Has(IpcEventIds.PermissionDenied));
    }

    [Fact]
    public async Task The_sink_sees_security_events_below_the_loggers_level_and_the_logger_still_filters()
    {
        var transport = new InMemoryTransport();
        var logger = new WarningLogger();
        var sink = new RecordingSink();
        using IpcHost host = new IpcHostBuilder("audit-levels").UseInMemory(transport).UseLogger(logger)
            .Configure(o => o.AuditSink = sink).Build();
        await host.StartAsync();
        using IpcClient client = new IpcClientBuilder("audit-levels").UseInMemory(transport).Build();
        await client.ConnectAsync();

        // PeerConnected is logged at Information: audited, but not passed to a warnings-only logger.
        Assert.True(await TaskTestExtensions.EventuallyAsync(() => sink.Has(IpcEventIds.PeerConnected)));
        Assert.All(logger.Entries, x => Assert.True(x.Level >= IpcLogLevel.Warning));
        Assert.DoesNotContain(logger.Entries, x => x.EventId == IpcEventIds.PeerConnected);
    }

    [WindowsFact]
    public async Task Over_named_pipes_the_peer_identity_is_audited_even_at_debug_level()
    {
        string name = PipeSecurityTests.NewPipeName();
        var sink = new RecordingSink();
        var logger = new WarningLogger();
#pragma warning disable CA1416 // [WindowsFact]
        using IpcHost host = new IpcHostBuilder(name).UseNamedPipes().UseLogger(logger).Configure(o => o.AuditSink = sink).Build();
        host.Requests.Handle("echo", Str, Str, (string s, IpcRequestContext _) => s);
        await host.StartAsync();
        using IpcClient client = new IpcClientBuilder(name).UseNamedPipes().Build();
#pragma warning restore CA1416
        await client.ConnectAsync();
        Assert.Equal("x", (await client.Requests.SendAsync("echo", "x", Str, Str)).Value);

        Assert.True(await TaskTestExtensions.EventuallyAsync(() => sink.Has(IpcEventIds.PeerConnected)));
        IpcSecurityAuditEvent identity = Assert.Single(sink.Events, e => e.EventId == IpcEventIds.PeerIdentityResolved);
        Assert.Equal(IpcLogLevel.Debug, identity.Level);
        Assert.Equal(IpcSecurityAuditCategory.Connection, identity.Category);
        Assert.Contains(SelfPid().ToString(System.Globalization.CultureInfo.InvariantCulture), identity.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(logger.Entries, e => e.Level < IpcLogLevel.Warning);
    }

    [Fact]
    public async Task A_throwing_sink_never_breaks_ipc_or_the_logger()
    {
        var sink = new ThrowingSink();
        using InMemoryPair pair = await InMemoryPair.StartAsync(
            host => host.Requests.Handle("echo", Str, Str, (string s, IpcRequestContext _) => s),
            hostOptions: o => o.AuditSink = sink,
            clientOptions: o => o.AuditSink = sink);

        Assert.Equal("x", (await pair.Client.Requests.SendAsync("echo", "x", Str, Str)).Value);
        Assert.True(sink.Calls > 0);
        Assert.True(pair.HostLog.Has(IpcEventIds.PeerConnected));
        Assert.True(pair.ClientLog.Has(IpcEventIds.ClientConnected));
    }
}
