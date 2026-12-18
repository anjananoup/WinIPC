using Microsoft.CodeAnalysis;

namespace WinIPC.Generators;

/// <summary>The errors the generator reports. Each one stops code generation for the contract it is in.</summary>
internal static class Diagnostics
{
    private const string Category = "WinIPC.Generators";

    public static readonly DiagnosticDescriptor UnsupportedReturnType = new(
        "WINIPC001",
        "Unsupported return type",
        "IPC contract method '{0}' returns '{1}'; a contract method must return Task, Task<T>, Task<IpcResult> or Task<IpcResult<T>>",
        Category,
        DiagnosticSeverity.Error,
        isEnabledByDefault: true);

    public static readonly DiagnosticDescriptor UnsupportedParameters = new(
        "WINIPC002",
        "Unsupported parameters",
        "IPC contract method '{0}' {1}; a contract method takes at most one message parameter and, optionally, a CancellationToken as its last parameter",
        Category,
        DiagnosticSeverity.Error,
        isEnabledByDefault: true);

    public static readonly DiagnosticDescriptor GenericMethod = new(
        "WINIPC003",
        "Generic method",
        "IPC contract method '{0}' is generic; contract methods can't be generic, because each action has one fixed message type",
        Category,
        DiagnosticSeverity.Error,
        isEnabledByDefault: true);

    public static readonly DiagnosticDescriptor UnsupportedMember = new(
        "WINIPC004",
        "Unsupported member",
        "IPC contract member '{0}' is a {1}; a contract can only contain methods",
        Category,
        DiagnosticSeverity.Error,
        isEnabledByDefault: true);

    public static readonly DiagnosticDescriptor DuplicateAction = new(
        "WINIPC005",
        "Duplicate action name",
        "IPC contract method '{0}' uses action name '{1}', which method '{2}' already uses; rename the method or give it a different name with [IpcAction]",
        Category,
        DiagnosticSeverity.Error,
        isEnabledByDefault: true);

    public static readonly DiagnosticDescriptor UnsupportedInterface = new(
        "WINIPC006",
        "Unsupported contract interface",
        "IPC contract '{0}' {1}",
        Category,
        DiagnosticSeverity.Error,
        isEnabledByDefault: true);

    public static readonly DiagnosticDescriptor InvalidActionName = new(
        "WINIPC007",
        "Invalid action name",
        "IPC contract method '{0}' has action name '{1}', which is {2}; an action name must be 1 to 256 UTF-8 bytes",
        Category,
        DiagnosticSeverity.Error,
        isEnabledByDefault: true);

    public static readonly DiagnosticDescriptor CommandReturnType = new(
        "WINIPC008",
        "Command returns a value",
        "IPC contract method '{0}' is marked [IpcCommand] but returns '{1}'; a command has no response, so it must return Task or Task<IpcResult>",
        Category,
        DiagnosticSeverity.Error,
        isEnabledByDefault: true);
}
