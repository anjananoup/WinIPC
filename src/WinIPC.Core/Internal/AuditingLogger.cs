using System;

namespace WinIPC;

/// <summary>
/// Passes every entry to the user's logger as before, and copies security events (<see cref="IpcSecurityAudit.CategoryOf"/>)
/// to an <see cref="IIpcSecurityAuditSink"/>. The logger and the sink are called independently, so a failure in one
/// doesn't stop the other, and neither can break IPC.
/// </summary>
internal sealed class AuditingLogger : IIpcLogger
{
    private readonly IIpcSecurityAuditSink _sink;
    private readonly IpcSecurityAuditSource _source;
    private readonly string _endpoint;

    public AuditingLogger(IIpcLogger inner, IIpcSecurityAuditSink sink, IpcSecurityAuditSource source, string endpoint)
    {
        Inner = inner;
        _sink = sink;
        _source = source;
        _endpoint = endpoint;
    }

    public IIpcLogger Inner { get; }

    public IIpcSecurityAuditSink Sink => _sink;

    /// <summary>Security events exist at every level, so every entry is built; only those the logger wants reach it.</summary>
    public bool IsEnabled(IpcLogLevel level) => true;

    public void Log(IpcLogLevel level, int eventId, string message, Exception? exception = null)
    {
        IpcSecurityAuditCategory? category = IpcSecurityAudit.CategoryOf(eventId);
        if (category is not null)
        {
            try
            {
                _sink.Write(new IpcSecurityAuditEvent(DateTimeOffset.UtcNow, eventId, category.Value, level, _source, _endpoint, message, exception));
            }
#pragma warning disable CA1031 // A faulty audit sink must never break IPC.
            catch
            {
            }
#pragma warning restore CA1031
        }

        Inner.Write(level, eventId, message, exception);   // checks the logger's own level and catches its exceptions
    }

    /// <summary>The logger to use: <paramref name="logger"/> itself without a sink, otherwise one that also audits.</summary>
    public static IIpcLogger Wrap(IIpcLogger logger, IIpcSecurityAuditSink? sink, IpcSecurityAuditSource source, string endpoint)
    {
        if (logger is AuditingLogger existing)
        {
            logger = existing.Inner;
        }

        return sink is null ? logger : new AuditingLogger(logger, sink, source, endpoint);
    }
}
