using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace WinIPC.Generators;

/// <summary>
/// Generates a typed client (<c><i>Name</i>Client</c>) and a registration class (<c><i>Name</i>Ipc</c>) for each
/// interface marked <c>[WinIPC.IpcContract]</c>. See <c>docs/DESIGN.md</c>, "Typed contracts".
/// </summary>
[Generator(LanguageNames.CSharp)]
public sealed class ContractGenerator : IIncrementalGenerator
{
    /// <inheritdoc />
    public void Initialize(IncrementalGeneratorInitializationContext context)
    {
        IncrementalValuesProvider<ContractModel> contracts = context.SyntaxProvider
            .ForAttributeWithMetadataName(
                "WinIPC.IpcContractAttribute",
                static (node, _) => node is InterfaceDeclarationSyntax,
                static (ctx, ct) => ContractParser.Parse(ctx, ct))
            .Where(static model => model is not null)!;

        // Register helpers need WinIPC.Core; a contracts-only assembly that references just WinIPC.Abstractions gets the
        // client and the action names.
        IncrementalValueProvider<bool> hasCore = context.CompilationProvider
            .Select(static (compilation, _) => compilation.GetTypeByMetadataName("WinIPC.IpcRequestHandlers") is not null);

        // netstandard2.0 and .NET Framework projects default to C# 7.3, which has no nullable annotations.
        IncrementalValueProvider<bool> nullable = context.ParseOptionsProvider
            .Select(static (options, _) => options is CSharpParseOptions { LanguageVersion: >= LanguageVersion.CSharp8 });

        context.RegisterSourceOutput(contracts.Combine(hasCore.Combine(nullable)), static (output, pair) =>
        {
            ContractModel contract = pair.Left;
            foreach (DiagnosticInfo diagnostic in contract.Diagnostics)
            {
                output.ReportDiagnostic(diagnostic.ToDiagnostic());
            }

            if (contract.CanEmit)
            {
                // Named after the interface's full name, so two nested contracts with the same name don't collide here.
                string hint = contract.InterfaceType.Replace("global::", string.Empty) + ".WinIPC.g.cs";
                output.AddSource(hint, ContractEmitter.Emit(contract, pair.Right.Left, pair.Right.Right));
            }
        });
    }
}
