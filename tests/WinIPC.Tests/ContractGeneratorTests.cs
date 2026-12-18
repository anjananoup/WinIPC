#if NET
using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.IO;
using System.Linq;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using WinIPC.Generators;
using Xunit;

namespace WinIPC.Tests
{
    /// <summary>Runs the generator on source text: its diagnostics, and whether what it writes compiles.</summary>
    public class ContractGeneratorTests
    {
        private const string Usings = "using System.Threading; using System.Threading.Tasks; using WinIPC;\n";

        [Fact]
        public void A_valid_contract_compiles_without_diagnostics()
        {
            (ImmutableArray<Diagnostic> generator, ImmutableArray<Diagnostic> compile, string[] files) = Run(Usings + """
                namespace Demo;
                public sealed class Item { public string? Name { get; set; } }
                [IpcContract]
                public interface IStore
                {
                    Task<Item?> GetAsync(string id, CancellationToken cancellationToken = default);
                    Task<IpcResult<int>> CountAsync();
                    Task PutAsync(Item item);
                    Task<IpcResult> ClearAsync(CancellationToken token);
                    [IpcCommand] Task TouchAsync(string id);
                    [IpcCommand(RequireAck = true)] Task<IpcResult> FlushAsync();
                    [IpcAction("store/get-all")] Task<Item[]> GetAsync();
                    static int Helper() => 1;
                }
                """);

            Assert.Empty(generator);
            Assert.Empty(compile.Where(d => d.Severity >= DiagnosticSeverity.Warning));
            Assert.Equal(new[] { "Demo.IStore.WinIPC.g.cs" }, files);
        }

        [Fact]
        public void A_contract_in_the_global_namespace_compiles()
        {
            (ImmutableArray<Diagnostic> generator, ImmutableArray<Diagnostic> compile, string[] files) = Run(Usings + "/// <summary>A clock.</summary>\n[IpcContract] public interface IClock { /// <summary>Now.</summary>\nTask<long> NowAsync(); }");

            Assert.Empty(generator);
            Assert.Empty(compile.Where(d => d.Severity >= DiagnosticSeverity.Warning));
            Assert.Equal(new[] { "IClock.WinIPC.g.cs" }, files);
        }

        [Fact]
        public void A_contract_compiles_in_CSharp_7_3()
        {
            // The default for netstandard2.0 and .NET Framework projects: no #nullable, no null-forgiving operator.
            (ImmutableArray<Diagnostic> generator, ImmutableArray<Diagnostic> compile, _, string source) = RunWithSource(
                Usings + "namespace Old { public class Item { } [IpcContract] public interface IOld { Task<Item> GetAsync(string id, CancellationToken token = default); [IpcCommand] Task PokeAsync(); } }",
                includeCore: true,
                new CSharpParseOptions(LanguageVersion.CSharp7_3, DocumentationMode.Diagnose));

            Assert.Empty(generator);
            Assert.Empty(compile.Where(d => d.Severity >= DiagnosticSeverity.Warning));
            Assert.DoesNotContain("#nullable", source, StringComparison.Ordinal);
        }

        [Fact]
        public void Without_WinIPC_Core_only_the_client_and_action_names_are_generated()
        {
            (ImmutableArray<Diagnostic> generator, ImmutableArray<Diagnostic> compile, string[] _, string source) = RunWithSource(
                Usings + "[IpcContract] public interface IClock { Task<long> NowAsync(); }",
                includeCore: false);

            Assert.Empty(generator);
            Assert.Empty(compile.Where(d => d.Severity >= DiagnosticSeverity.Warning));
            Assert.Contains("class ClockClient", source, StringComparison.Ordinal);
            Assert.DoesNotContain("Register", source, StringComparison.Ordinal);
        }

        [Theory]
        [InlineData("ValueTask<int> GetAsync();", "WINIPC001")]
        [InlineData("int Get();", "WINIPC001")]
        [InlineData("Task<int> GetAsync(int a, int b);", "WINIPC002")]
        [InlineData("Task<int> GetAsync(CancellationToken token, int a);", "WINIPC002")]
        [InlineData("Task<int> GetAsync(ref int a);", "WINIPC002")]
        [InlineData("Task<T> GetAsync<T>(T value);", "WINIPC003")]
        [InlineData("int Count { get; }", "WINIPC004")]
        [InlineData("event System.EventHandler Changed;", "WINIPC004")]
        [InlineData("Task<int> GetAsync(); Task<int> Get(string id);", "WINIPC005")]
        [InlineData("[IpcAction(\"\")] Task GetAsync();", "WINIPC007")]
        [InlineData("[IpcCommand] Task<int> GetAsync();", "WINIPC008")]
        [InlineData("[IpcCommand] Task<IpcResult<int>> GetAsync();", "WINIPC008")]
        public void Unsupported_members_are_reported(string member, string id)
        {
            (ImmutableArray<Diagnostic> generator, ImmutableArray<Diagnostic> _, string[] files) = Run(
                Usings + "[IpcContract] public interface IBad { " + member + " }");

            Diagnostic diagnostic = Assert.Single(generator);
            Assert.Equal(id, diagnostic.Id);
            Assert.Equal(DiagnosticSeverity.Error, diagnostic.Severity);
            Assert.Equal("Contract.cs", diagnostic.Location.GetLineSpan().Path);
            Assert.Empty(files);
        }

        [Fact]
        public void An_action_name_longer_than_256_bytes_is_reported()
        {
            string name = new string('a', 257);
            (ImmutableArray<Diagnostic> generator, _, _) = Run(Usings + "[IpcContract] public interface IBad { [IpcAction(\"" + name + "\")] Task GetAsync(); }");

            Assert.Equal("WINIPC007", Assert.Single(generator).Id);
        }

        [Theory]
        [InlineData("[IpcContract] public interface IBad<T> { Task GetAsync(); }")]
        [InlineData("public interface IBase { Task GetAsync(); } [IpcContract] public interface IBad : IBase { }")]
        [InlineData("public class Outer { [IpcContract] private interface IBad { Task GetAsync(); } }")]
        public void Unsupported_interfaces_are_reported(string source)
        {
            (ImmutableArray<Diagnostic> generator, _, string[] files) = Run(Usings + source);

            Assert.Equal("WINIPC006", Assert.Single(generator).Id);
            Assert.Empty(files);
        }

        [Fact]
        public void Internal_and_nested_contracts_get_internal_types()
        {
            (ImmutableArray<Diagnostic> generator, ImmutableArray<Diagnostic> compile, _, string source) = RunWithSource(
                Usings + "public class Outer { [IpcContract] internal interface INested { Task GetAsync(); } }", includeCore: true);

            Assert.Empty(generator);
            Assert.Empty(compile.Where(d => d.Severity >= DiagnosticSeverity.Warning));
            Assert.Contains("internal sealed partial class NestedClient : global::Outer.INested", source, StringComparison.Ordinal);
        }

        [Fact]
        public void Overloads_with_distinct_action_names_get_distinct_constants()
        {
            (ImmutableArray<Diagnostic> generator, ImmutableArray<Diagnostic> compile, _, string source) = RunWithSource(
                Usings + "[IpcContract] public interface IOver { Task<int> GetAsync(); [IpcAction(\"Over.GetById\")] Task<int> GetAsync(string id); [IpcAction(\"x\")] Task Actions(); }",
                includeCore: true);

            Assert.Empty(generator);
            Assert.Empty(compile.Where(d => d.Severity >= DiagnosticSeverity.Warning));
            Assert.Contains("public const string Get = \"Over.Get\";", source, StringComparison.Ordinal);
            Assert.Contains("public const string Get_2 = \"Over.GetById\";", source, StringComparison.Ordinal);
            Assert.Contains("public const string Actions_2 = \"x\";", source, StringComparison.Ordinal);
        }

        [Fact]
        public void The_generator_is_incremental()
        {
            CSharpCompilation compilation = Compile(Usings + "[IpcContract] public interface IClock { Task<long> NowAsync(); }", includeCore: true);
            GeneratorDriver driver = CSharpGeneratorDriver.Create(new[] { new ContractGenerator().AsSourceGenerator() }, driverOptions: new GeneratorDriverOptions(IncrementalGeneratorOutputKind.None, trackIncrementalGeneratorSteps: true));
            driver = driver.RunGenerators(compilation);

            // An edit elsewhere in the compilation leaves the contract model unchanged, so nothing is regenerated.
            driver = driver.RunGenerators(compilation.AddSyntaxTrees(CSharpSyntaxTree.ParseText("class Unrelated { }", Options)));
            GeneratorRunResult result = driver.GetRunResult().Results.Single();
            Assert.All(
                result.TrackedOutputSteps.SelectMany(step => step.Value).SelectMany(step => step.Outputs),
                output => Assert.True(output.Reason is IncrementalStepRunReason.Cached or IncrementalStepRunReason.Unchanged, output.Reason.ToString()));
        }

        // Diagnose mode checks the generated XML docs too (crefs that don't resolve, or resolve to several overloads).
        private static readonly CSharpParseOptions Options = new(LanguageVersion.Latest, DocumentationMode.Diagnose);

        private static (ImmutableArray<Diagnostic> Generator, ImmutableArray<Diagnostic> Compile, string[] Files) Run(string source)
        {
            (ImmutableArray<Diagnostic> generator, ImmutableArray<Diagnostic> compile, string[] files, _) = RunWithSource(source, includeCore: true);
            return (generator, compile, files);
        }

        private static (ImmutableArray<Diagnostic> Generator, ImmutableArray<Diagnostic> Compile, string[] Files, string Source) RunWithSource(string source, bool includeCore, CSharpParseOptions? options = null)
        {
            CSharpCompilation compilation = Compile(source, includeCore, options);
            GeneratorDriver driver = CSharpGeneratorDriver.Create(new[] { new ContractGenerator().AsSourceGenerator() }, parseOptions: options ?? Options);
            driver = driver.RunGeneratorsAndUpdateCompilation(compilation, out Compilation output, out ImmutableArray<Diagnostic> generatorDiagnostics);
            GeneratorDriverRunResult run = driver.GetRunResult();
            string[] files = run.GeneratedTrees.Select(t => Path.GetFileName(t.FilePath)).ToArray();
            string generated = string.Join("\n", run.GeneratedTrees.Select(t => t.ToString()));
            return (generatorDiagnostics, output.GetDiagnostics(), files, generated);
        }

        private static CSharpCompilation Compile(string source, bool includeCore, CSharpParseOptions? options = null)
        {
            // The framework only: the test's own dependencies (WinIPC.Core among them) are also trusted platform assemblies.
            string framework = Path.GetDirectoryName(typeof(object).Assembly.Location)!;
            string[] platform = ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!)
                .Split(Path.PathSeparator)
                .Where(path => string.Equals(Path.GetDirectoryName(path), framework, StringComparison.Ordinal))
                .ToArray();
            var references = platform.Select(path => MetadataReference.CreateFromFile(path)).ToList();
            references.Add(MetadataReference.CreateFromFile(typeof(IpcContractAttribute).Assembly.Location));
            if (includeCore)
            {
                references.Add(MetadataReference.CreateFromFile(typeof(IpcHost).Assembly.Location));
            }

            return CSharpCompilation.Create(
                "Contracts",
                new[] { CSharpSyntaxTree.ParseText(source, options ?? Options, path: "Contract.cs") },
                references,
                new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, nullableContextOptions: options is null ? NullableContextOptions.Enable : NullableContextOptions.Disable)
                    .WithSpecificDiagnosticOptions(new[] { new KeyValuePair<string, ReportDiagnostic>("CS1591", ReportDiagnostic.Suppress) })); // the test sources have no docs
        }
    }
}
#endif
