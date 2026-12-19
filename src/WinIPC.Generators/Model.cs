using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Text;

namespace WinIPC.Generators;

/// <summary>How a contract method maps to the wire.</summary>
internal enum MethodKind
{
    /// <summary><c>Task&lt;T&gt;</c>: a request; failures throw.</summary>
    Request,

    /// <summary><c>Task&lt;IpcResult&lt;T&gt;&gt;</c>: a request; failures are returned.</summary>
    RequestResult,

    /// <summary><c>Task</c>: a request with an <c>IpcVoid</c> response; failures throw.</summary>
    RequestVoid,

    /// <summary><c>Task&lt;IpcResult&gt;</c>: a request with an <c>IpcVoid</c> response; failures are returned.</summary>
    RequestVoidResult,

    /// <summary><c>[IpcCommand] Task</c>: a command; failures throw.</summary>
    Command,

    /// <summary><c>[IpcCommand] Task&lt;IpcResult&gt;</c>: a command; failures are returned.</summary>
    CommandResult,
}

/// <summary>An immutable array compared by its items, so incremental generator outputs cache correctly.</summary>
internal readonly struct EquatableArray<T> : IEquatable<EquatableArray<T>>, IEnumerable<T>
    where T : IEquatable<T>
{
    private readonly ImmutableArray<T> _items;

    public EquatableArray(ImmutableArray<T> items) => _items = items;

    public ImmutableArray<T> Items => _items.IsDefault ? ImmutableArray<T>.Empty : _items;

    public int Count => Items.Length;

    public bool Equals(EquatableArray<T> other) => Items.SequenceEqual(other.Items);

    public override bool Equals(object? obj) => obj is EquatableArray<T> other && Equals(other);

    public override int GetHashCode()
    {
        int hash = 17;
        foreach (T item in Items)
        {
            hash = unchecked((hash * 31) + item.GetHashCode());
        }

        return hash;
    }

    public IEnumerator<T> GetEnumerator() => ((IEnumerable<T>)Items).GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
}

/// <summary>A source location without a reference to the syntax tree, so it can be cached.</summary>
internal sealed class LocationInfo : IEquatable<LocationInfo>
{
    public LocationInfo(string filePath, TextSpan span, LinePositionSpan lineSpan)
    {
        FilePath = filePath;
        Span = span;
        LineSpan = lineSpan;
    }

    public string FilePath { get; }

    public TextSpan Span { get; }

    public LinePositionSpan LineSpan { get; }

    public static LocationInfo? From(ISymbol symbol)
    {
        Location? location = symbol.Locations.FirstOrDefault(l => l.IsInSource);
        return location is null ? null : new LocationInfo(location.SourceTree!.FilePath, location.SourceSpan, location.GetLineSpan().Span);
    }

    public Location ToLocation() => Location.Create(FilePath, Span, LineSpan);

    public bool Equals(LocationInfo? other)
        => other is not null && FilePath == other.FilePath && Span == other.Span && LineSpan.Equals(other.LineSpan);

    public override bool Equals(object? obj) => Equals(obj as LocationInfo);

    public override int GetHashCode() => unchecked((FilePath.GetHashCode() * 31) + Span.GetHashCode());
}

/// <summary>A diagnostic to report, kept as plain data.</summary>
internal sealed class DiagnosticInfo : IEquatable<DiagnosticInfo>
{
    public DiagnosticInfo(DiagnosticDescriptor descriptor, LocationInfo? location, string[] arguments)
    {
        Descriptor = descriptor;
        Location = location;
        Arguments = arguments;
    }

    public DiagnosticDescriptor Descriptor { get; }

    public LocationInfo? Location { get; }

    public string[] Arguments { get; }

    public Diagnostic ToDiagnostic() => Diagnostic.Create(Descriptor, Location?.ToLocation(), Arguments);

    public bool Equals(DiagnosticInfo? other)
        => other is not null && Descriptor.Id == other.Descriptor.Id && Equals(Location, other.Location) && Arguments.SequenceEqual(other.Arguments);

    public override bool Equals(object? obj) => Equals(obj as DiagnosticInfo);

    public override int GetHashCode() => unchecked((Descriptor.Id.GetHashCode() * 31) + (Location?.GetHashCode() ?? 0));
}

/// <summary>One contract method, as the emitter needs it.</summary>
internal sealed class MethodModel : IEquatable<MethodModel>
{
    public MethodModel(
        string name,
        string constantName,
        string actionName,
        MethodKind kind,
        string returnType,
        string? messageType,
        string? messageName,
        string? tokenName,
        bool tokenHasDefault,
        string? responseType,
        bool requireAck)
    {
        Name = name;
        ConstantName = constantName;
        ActionName = actionName;
        Kind = kind;
        ReturnType = returnType;
        MessageType = messageType;
        MessageName = messageName;
        TokenName = tokenName;
        TokenHasDefault = tokenHasDefault;
        ResponseType = responseType;
        RequireAck = requireAck;
    }

    /// <summary>The method name, as declared.</summary>
    public string Name { get; }

    /// <summary>The name of the action-name constant in <c><i>Name</i>Ipc.Actions</c>.</summary>
    public string ConstantName { get; }

    public string ActionName { get; }

    public MethodKind Kind { get; }

    /// <summary>The declared return type, fully qualified.</summary>
    public string ReturnType { get; }

    /// <summary>The message parameter's type, fully qualified, or null when the method has none (IpcVoid is sent).</summary>
    public string? MessageType { get; }

    /// <summary>The message parameter's name, escaped for use in code.</summary>
    public string? MessageName { get; }

    /// <summary>The CancellationToken parameter's name, escaped, or null when the method has none.</summary>
    public string? TokenName { get; }

    public bool TokenHasDefault { get; }

    /// <summary>The response type for <see cref="MethodKind.Request"/> and <see cref="MethodKind.RequestResult"/>.</summary>
    public string? ResponseType { get; }

    public bool RequireAck { get; }

    public bool Equals(MethodModel? other)
        => other is not null
            && Name == other.Name
            && ConstantName == other.ConstantName
            && ActionName == other.ActionName
            && Kind == other.Kind
            && ReturnType == other.ReturnType
            && MessageType == other.MessageType
            && MessageName == other.MessageName
            && TokenName == other.TokenName
            && TokenHasDefault == other.TokenHasDefault
            && ResponseType == other.ResponseType
            && RequireAck == other.RequireAck;

    public override bool Equals(object? obj) => Equals(obj as MethodModel);

    public override int GetHashCode() => unchecked((Name.GetHashCode() * 31) + ActionName.GetHashCode());
}

/// <summary>One <c>[IpcContract]</c> interface.</summary>
internal sealed class ContractModel : IEquatable<ContractModel>
{
    public ContractModel(
        string? @namespace,
        string interfaceType,
        string baseName,
        bool isPublic,
        EquatableArray<MethodModel> methods,
        EquatableArray<DiagnosticInfo> diagnostics,
        bool canEmit)
    {
        Namespace = @namespace;
        InterfaceType = interfaceType;
        BaseName = baseName;
        IsPublic = isPublic;
        Methods = methods;
        Diagnostics = diagnostics;
        CanEmit = canEmit;
    }

    /// <summary>The interface's namespace, or null for the global namespace.</summary>
    public string? Namespace { get; }

    /// <summary>The interface type, fully qualified with <c>global::</c>.</summary>
    public string InterfaceType { get; }

    /// <summary>The interface name without its leading <c>I</c>: the generated types are <c><i>BaseName</i>Client</c> and <c><i>BaseName</i>Ipc</c>.</summary>
    public string BaseName { get; }

    public bool IsPublic { get; }

    public EquatableArray<MethodModel> Methods { get; }

    public EquatableArray<DiagnosticInfo> Diagnostics { get; }

    /// <summary>False when an error makes generating code pointless (it wouldn't compile).</summary>
    public bool CanEmit { get; }

    public bool Equals(ContractModel? other)
        => other is not null
            && Namespace == other.Namespace
            && InterfaceType == other.InterfaceType
            && BaseName == other.BaseName
            && IsPublic == other.IsPublic
            && Methods.Equals(other.Methods)
            && Diagnostics.Equals(other.Diagnostics)
            && CanEmit == other.CanEmit;

    public override bool Equals(object? obj) => Equals(obj as ContractModel);

    public override int GetHashCode() => InterfaceType.GetHashCode();
}
