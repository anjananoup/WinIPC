using System;

namespace WinIPC;

/// <summary>
/// Marks an interface as an IPC contract. With the WinIPC.Generators package referenced, the build generates for each
/// contract <c>I<i>Name</i></c>:
/// <list type="bullet">
/// <item>a typed client, <c><i>Name</i>Client</c>, which implements the interface by sending requests and commands;</item>
/// <item>a static class, <c><i>Name</i>Ipc</c>, with the action names as constants and, when WinIPC.Core is referenced,
/// <c>Register</c>, which routes those actions to an implementation of the interface.</item>
/// </list>
/// The generated code uses no reflection, so it works with trimming and Native AOT.
/// </summary>
/// <remarks>
/// <para>Each method must return <see cref="System.Threading.Tasks.Task"/> or <c>Task&lt;T&gt;</c>, take at most one message
/// parameter and, optionally, a <see cref="System.Threading.CancellationToken"/> as its last parameter:</para>
/// <list type="bullet">
/// <item><c>Task&lt;TResponse&gt; M(TRequest request, CancellationToken token = default)</c>: a request. A failure (timeout,
/// remote error, disconnect) throws <see cref="IpcRequestFailedException"/>.</item>
/// <item><c>Task&lt;IpcResult&lt;TResponse&gt;&gt; M(...)</c>: a request whose failures are returned, not thrown.</item>
/// <item><c>Task M(...)</c>: a request with no response value; it completes when the handler has finished.</item>
/// <item><c>Task&lt;IpcResult&gt; M(...)</c>: a request with no response value whose failures are returned.</item>
/// <item><c>[IpcCommand] Task M(...)</c> or <c>Task&lt;IpcResult&gt;</c>: a one-way command.</item>
/// </list>
/// On the implementing side, an exception from the implementation reaches the caller as it does from a hand-written
/// handler (<see cref="IpcHandlerException"/> keeps its code and message). A failed <see cref="IpcResult"/> or
/// <c>IpcResult&lt;T&gt;</c> returned by the implementation reaches the caller as <see cref="IpcStatus.Error"/> with its
/// error code and message; a status other than <see cref="IpcStatus.Error"/> becomes
/// <see cref="IpcErrorCodes.HandlerFailed"/>, with the status in the message.
/// A method with no message parameter sends <see cref="IpcVoid"/>. Generic methods, properties and events aren't
/// supported; the generator reports them as errors.
/// <para><b>Security:</b> a contract changes nothing about who may call: actions are checked by the host's peer rules
/// and per-action permissions (<c>IpcSecurityOptions.RequirePermission</c>) exactly as hand-registered handlers are.
/// The implementation doesn't see the caller; when a handler must know who called (to scope data to that caller, for
/// example), register that action by hand and use <see cref="IpcRequestContext.Sender"/>.</para>
/// </remarks>
[AttributeUsage(AttributeTargets.Interface, Inherited = false)]
public sealed class IpcContractAttribute : Attribute
{
    /// <summary>
    /// The prefix of every action name: <c><i>Prefix</i>.<i>Method</i></c>. Default: the interface name without its
    /// leading <c>I</c> (<c>ICalculator</c> gives <c>Calculator</c>). A method's trailing <c>Async</c> is dropped.
    /// </summary>
    public string? Prefix { get; set; }
}

/// <summary>Sets the action name of a contract method, replacing <c><i>Prefix</i>.<i>Method</i></c>.</summary>
[AttributeUsage(AttributeTargets.Method, Inherited = false)]
public sealed class IpcActionAttribute : Attribute
{
    /// <summary>Sets the action name.</summary>
    /// <param name="name">The action name, at most 256 UTF-8 bytes.</param>
    public IpcActionAttribute(string name) => Name = name;

    /// <summary>The action name.</summary>
    public string Name { get; }
}

/// <summary>
/// Makes a contract method a one-way command instead of a request. The method returns <see cref="System.Threading.Tasks.Task"/>,
/// which completes once the command is sent (or acknowledged, with <see cref="RequireAck"/>), or <c>Task&lt;IpcResult&gt;</c>.
/// The implementing side runs the implementation as a command handler; the caller doesn't wait for it to finish.
/// </summary>
[AttributeUsage(AttributeTargets.Method, Inherited = false)]
public sealed class IpcCommandAttribute : Attribute
{
    /// <summary>
    /// When true, the call waits until the peer confirms it received the command (not that it finished handling it), so
    /// a missing handler or a lost connection is reported. When false, only a failure to send (not connected, for
    /// example) is. A method returning <see cref="System.Threading.Tasks.Task"/> throws
    /// <see cref="IpcRequestFailedException"/> on a failure; one returning <c>Task&lt;IpcResult&gt;</c> returns it. Default false.
    /// </summary>
    public bool RequireAck { get; set; }
}
