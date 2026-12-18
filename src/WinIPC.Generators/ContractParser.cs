using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Text;
using System.Threading;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;

namespace WinIPC.Generators;

/// <summary>Turns an <c>[IpcContract]</c> interface symbol into a <see cref="ContractModel"/>.</summary>
internal static class ContractParser
{
    private const int MaxActionBytes = 256;

    private static readonly SymbolDisplayFormat TypeFormat = SymbolDisplayFormat.FullyQualifiedFormat
        .AddMiscellaneousOptions(SymbolDisplayMiscellaneousOptions.IncludeNullableReferenceTypeModifier);

    public static ContractModel? Parse(GeneratorAttributeSyntaxContext context, CancellationToken cancellationToken)
    {
        if (context.TargetSymbol is not INamedTypeSymbol contract || contract.TypeKind != TypeKind.Interface)
        {
            return null;
        }

        Compilation compilation = context.SemanticModel.Compilation;
        var known = new KnownTypes(compilation);
        var diagnostics = new List<DiagnosticInfo>();
        bool canEmit = true;
        string interfaceName = contract.ToDisplayString(SymbolDisplayFormat.CSharpErrorMessageFormat);
        LocationInfo? contractLocation = LocationInfo.From(contract);

        void InterfaceError(string reason)
        {
            diagnostics.Add(new DiagnosticInfo(Diagnostics.UnsupportedInterface, contractLocation, new[] { interfaceName, reason }));
            canEmit = false;
        }

        bool isPublic = true;
        for (INamedTypeSymbol? type = contract; type is not null; type = type.ContainingType)
        {
            if (type.IsGenericType)
            {
                InterfaceError(type.Equals(contract, SymbolEqualityComparer.Default)
                    ? "is generic; a contract can't be generic, because each action has one fixed message type"
                    : "is nested in a generic type, which isn't supported");
                break;
            }

            switch (type.DeclaredAccessibility)
            {
                case Accessibility.Public:
                    break;
                case Accessibility.Internal:
                case Accessibility.ProtectedOrInternal:
                    isPublic = false;
                    break;
                default:
                    InterfaceError("is private or protected; the generated client and registration live in the namespace, so the contract must be public or internal");
                    break;
            }
        }

        foreach (INamedTypeSymbol baseInterface in contract.AllInterfaces)
        {
            if (baseInterface.GetMembers().Any(IsInstanceMember))
            {
                InterfaceError($"inherits '{baseInterface.ToDisplayString(SymbolDisplayFormat.CSharpErrorMessageFormat)}', which has members; declare every contract method on the contract itself");
                break;
            }
        }

        string baseName = StripInterfacePrefix(contract.Name);
        string prefix = baseName;
        foreach (KeyValuePair<string, TypedConstant> argument in context.Attributes[0].NamedArguments)
        {
            if (argument.Key == "Prefix" && argument.Value.Value is string value)
            {
                prefix = value;
            }
        }

        var methods = ImmutableArray.CreateBuilder<MethodModel>();
        var actions = new Dictionary<string, string>(System.StringComparer.Ordinal);
        var constants = new HashSet<string>(System.StringComparer.Ordinal) { "Actions" };

        foreach (ISymbol member in contract.GetMembers())
        {
            cancellationToken.ThrowIfCancellationRequested();
            LocationInfo? location = LocationInfo.From(member) ?? contractLocation;
            string memberName = member.ToDisplayString(SymbolDisplayFormat.CSharpErrorMessageFormat);

            switch (member)
            {
                case IMethodSymbol { MethodKind: Microsoft.CodeAnalysis.MethodKind.Ordinary } method:
                    if (method.IsStatic && !method.IsAbstract && !method.IsVirtual)
                    {
                        continue; // a static helper; not part of the contract
                    }

                    if (method.IsStatic)
                    {
                        diagnostics.Add(new DiagnosticInfo(Diagnostics.UnsupportedMember, location, new[] { memberName, "static abstract method" }));
                        canEmit = false;
                        continue;
                    }

                    MethodModel? model = ParseMethod(method, memberName, location, prefix, known, diagnostics, actions, constants);
                    if (model is null)
                    {
                        canEmit = false;
                    }
                    else
                    {
                        methods.Add(model);
                    }

                    break;

                case IMethodSymbol:
                    continue; // accessors, handled with their property or event

                case IPropertySymbol property when !property.IsStatic || property.IsAbstract || property.IsVirtual:
                    diagnostics.Add(new DiagnosticInfo(Diagnostics.UnsupportedMember, location, new[] { memberName, property.IsIndexer ? "indexer" : "property" }));
                    canEmit = false;
                    break;

                case IEventSymbol @event when !@event.IsStatic || @event.IsAbstract || @event.IsVirtual:
                    diagnostics.Add(new DiagnosticInfo(Diagnostics.UnsupportedMember, location, new[] { memberName, "event" }));
                    canEmit = false;
                    break;
            }
        }

        string? ns = contract.ContainingNamespace.IsGlobalNamespace ? null : contract.ContainingNamespace.ToDisplayString();
        return new ContractModel(
            ns,
            contract.ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat),
            baseName,
            isPublic,
            new EquatableArray<MethodModel>(methods.ToImmutable()),
            new EquatableArray<DiagnosticInfo>(diagnostics.ToImmutableArray()),
            canEmit);
    }

    private static MethodModel? ParseMethod(
        IMethodSymbol method,
        string memberName,
        LocationInfo? location,
        string prefix,
        KnownTypes known,
        List<DiagnosticInfo> diagnostics,
        Dictionary<string, string> actions,
        HashSet<string> constants)
    {
        bool ok = true;

        void Error(DiagnosticDescriptor descriptor, params string[] arguments)
        {
            diagnostics.Add(new DiagnosticInfo(descriptor, location, arguments));
            ok = false;
        }

        if (method.IsGenericMethod)
        {
            Error(Diagnostics.GenericMethod, memberName);
        }

        // Parameters: at most one message, then an optional CancellationToken.
        IParameterSymbol? message = null;
        IParameterSymbol? token = null;
        for (int i = 0; i < method.Parameters.Length; i++)
        {
            IParameterSymbol parameter = method.Parameters[i];
            if (parameter.RefKind != RefKind.None || parameter.IsParams)
            {
                Error(Diagnostics.UnsupportedParameters, memberName, $"has a ref, out, in or params parameter ('{parameter.Name}')");
                break;
            }

            if (known.CancellationToken is not null && SymbolEqualityComparer.Default.Equals(parameter.Type, known.CancellationToken))
            {
                if (i != method.Parameters.Length - 1)
                {
                    Error(Diagnostics.UnsupportedParameters, memberName, "has a CancellationToken that isn't its last parameter");
                    break;
                }

                token = parameter;
            }
            else if (message is null)
            {
                message = parameter;
            }
            else
            {
                Error(Diagnostics.UnsupportedParameters, memberName, "has more than one message parameter; put the values in one type");
                break;
            }
        }

        // Return type.
        AttributeData? command = method.GetAttributes().FirstOrDefault(a => SymbolEqualityComparer.Default.Equals(a.AttributeClass, known.CommandAttribute));
        bool requireAck = command?.NamedArguments.Any(a => a.Key == "RequireAck" && a.Value.Value is true) == true;
        string returnType = method.ReturnType.ToDisplayString(TypeFormat);
        string returnDisplay = method.ReturnType.ToDisplayString(SymbolDisplayFormat.CSharpErrorMessageFormat);
        MethodKind kind = MethodKind.Request;
        string? responseType = null;

        if (method.ReturnType is INamedTypeSymbol returned && known.Task is not null && SymbolEqualityComparer.Default.Equals(returned, known.Task))
        {
            kind = command is null ? MethodKind.RequestVoid : MethodKind.Command;
        }
        else if (method.ReturnType is INamedTypeSymbol { IsGenericType: true } generic
            && known.TaskOfT is not null
            && SymbolEqualityComparer.Default.Equals(generic.OriginalDefinition, known.TaskOfT))
        {
            ITypeSymbol inner = generic.TypeArguments[0];
            if (known.Result is not null && SymbolEqualityComparer.Default.Equals(inner, known.Result))
            {
                kind = command is null ? MethodKind.RequestVoidResult : MethodKind.CommandResult;
            }
            else if (command is not null)
            {
                Error(Diagnostics.CommandReturnType, memberName, returnDisplay);
            }
            else if (inner is INamedTypeSymbol { IsGenericType: true } innerGeneric
                && known.ResultOfT is not null
                && SymbolEqualityComparer.Default.Equals(innerGeneric.OriginalDefinition, known.ResultOfT))
            {
                kind = MethodKind.RequestResult;
                responseType = innerGeneric.TypeArguments[0].ToDisplayString(TypeFormat);
            }
            else
            {
                kind = MethodKind.Request;
                responseType = inner.ToDisplayString(TypeFormat);
            }
        }
        else
        {
            Error(Diagnostics.UnsupportedReturnType, memberName, returnDisplay);
        }

        // Action name.
        string shortName = StripAsync(method.Name);
        string? explicitName = method.GetAttributes()
            .FirstOrDefault(a => SymbolEqualityComparer.Default.Equals(a.AttributeClass, known.ActionAttribute))?
            .ConstructorArguments.FirstOrDefault().Value as string;
        string action = explicitName ?? (prefix.Length == 0 ? shortName : prefix + "." + shortName);
        int bytes = Encoding.UTF8.GetByteCount(action);
        if (bytes == 0 || bytes > MaxActionBytes)
        {
            Error(Diagnostics.InvalidActionName, memberName, action, bytes == 0 ? "empty" : $"{bytes} UTF-8 bytes");
        }
        else if (actions.TryGetValue(action, out string? other))
        {
            Error(Diagnostics.DuplicateAction, memberName, action, other);
        }
        else
        {
            actions.Add(action, memberName);
        }

        if (!ok)
        {
            return null;
        }

        string constant = shortName;
        for (int n = 2; !constants.Add(constant); n++)
        {
            constant = shortName + "_" + n;
        }

        return new MethodModel(
            method.Name,
            constant,
            action,
            kind,
            returnType,
            message?.Type.ToDisplayString(TypeFormat),
            message is null ? null : Escape(message.Name),
            token is null ? null : Escape(token.Name),
            token?.HasExplicitDefaultValue == true,
            responseType,
            requireAck);
    }

    private static bool IsInstanceMember(ISymbol member) => !member.IsStatic || member.IsAbstract || member.IsVirtual;

    /// <summary><c>ICalculator</c> gives <c>Calculator</c>; <c>Index</c> stays <c>Index</c>.</summary>
    internal static string StripInterfacePrefix(string name)
        => name.Length > 1 && name[0] == 'I' && char.IsUpper(name[1]) ? name.Substring(1) : name;

    internal static string StripAsync(string name)
        => name.Length > 5 && name.EndsWith("Async", System.StringComparison.Ordinal) ? name.Substring(0, name.Length - 5) : name;

    private static string Escape(string name)
        => SyntaxFacts.GetKeywordKind(name) != SyntaxKind.None || SyntaxFacts.GetContextualKeywordKind(name) == SyntaxKind.AwaitKeyword ? "@" + name : name;

    private sealed class KnownTypes
    {
        public KnownTypes(Compilation compilation)
        {
            Task = compilation.GetTypeByMetadataName("System.Threading.Tasks.Task");
            TaskOfT = compilation.GetTypeByMetadataName("System.Threading.Tasks.Task`1");
            CancellationToken = compilation.GetTypeByMetadataName("System.Threading.CancellationToken");
            Result = compilation.GetTypeByMetadataName("WinIPC.IpcResult");
            ResultOfT = compilation.GetTypeByMetadataName("WinIPC.IpcResult`1");
            CommandAttribute = compilation.GetTypeByMetadataName("WinIPC.IpcCommandAttribute");
            ActionAttribute = compilation.GetTypeByMetadataName("WinIPC.IpcActionAttribute");
        }

        public INamedTypeSymbol? Task { get; }

        public INamedTypeSymbol? TaskOfT { get; }

        public INamedTypeSymbol? CancellationToken { get; }

        public INamedTypeSymbol? Result { get; }

        public INamedTypeSymbol? ResultOfT { get; }

        public INamedTypeSymbol? CommandAttribute { get; }

        public INamedTypeSymbol? ActionAttribute { get; }
    }
}
