using System;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Threading.Tasks;
using WinIPC.Windows;
using WinIPC.Windows.Security;
using Xunit;

namespace WinIPC.Tests;

/// <summary>Allowed-app rules with real identities, hashes and signatures over named pipes. Windows only.</summary>
public class WindowsRuleTests
{
    private static readonly IIpcSerializer<string> Str = IpcSerializers.Utf8String;

    private static string NewPipeName() => "winipc-rules-" + Guid.NewGuid().ToString("N");

    private static string SelfPath()
    {
        using Process self = Process.GetCurrentProcess();
        return self.MainModule!.FileName!;
    }

    private static string FileSha256(string path)
    {
        using FileStream stream = File.OpenRead(path);
        using SHA256 sha = SHA256.Create();
        return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", string.Empty);
    }

    private static async Task<bool> ConnectsAsync(Action<IpcAppRules> rules)
    {
        string name = NewPipeName();
        using IpcHost host = new IpcHostBuilder(name).UseNamedPipes(o => o.Access = PipeAccess.CurrentUser()).AllowApps(rules).Build();
        host.Requests.Handle("echo", Str, Str, (string s, IpcRequestContext _) => s);
        await host.StartAsync();

        using IpcClient client = new IpcClientBuilder(name).UseNamedPipes().Build();
        try
        {
            await client.ConnectAsync();
            return (await client.Requests.SendAsync("echo", "x", Str, Str)).Value == "x";
        }
        catch (IpcHandshakeException)
        {
            return false;
        }
    }

#pragma warning disable CA1416 // Guarded by WindowsFact.
    [WindowsFact]
    public async Task Executable_rule_matches_the_real_image_path()
    {
        Assert.True(await ConnectsAsync(r => r.Executable(SelfPath())));
        Assert.True(await ConnectsAsync(r => r.Executable(Path.Combine(Path.GetDirectoryName(SelfPath())!, "*"))));
        Assert.False(await ConnectsAsync(r => r.Executable(@"C:\Nowhere\fake.exe")));
    }

    [WindowsFact]
    public async Task Sha256_rule_checks_the_real_file()
    {
        string path = SelfPath();
        Assert.True(await ConnectsAsync(r => r.Add(IpcAppRule.Executable(path).WithSha256(FileSha256(path)))));
        Assert.False(await ConnectsAsync(r => r.Add(IpcAppRule.Executable(path).WithSha256(new string('0', 64)))));
    }

    [WindowsFact]
    public async Task Same_user_and_session_rules_match_this_process()
    {
        Assert.True(await ConnectsAsync(r => r.Add(IpcAppRule.AnyProcess().SameUser().SameSession())));
        Assert.True(await ConnectsAsync(r => r.Add(IpcAppRule.AnyProcess().User(WindowsSecurity.ReadCurrentProcessToken().UserSid!))));
        Assert.False(await ConnectsAsync(r => r.Add(IpcAppRule.AnyProcess().User("S-1-5-21-1-2-3-4"))));
        Assert.False(await ConnectsAsync(r => r.Add(IpcAppRule.AnyProcess().AppContainerOnly())));
    }

    [WindowsFact]
    public async Task Client_trusts_the_host_by_executable()
    {
        string name = NewPipeName();
        using IpcHost host = new IpcHostBuilder(name).UseNamedPipes().Build();
        await host.StartAsync();

        using IpcClient trusting = new IpcClientBuilder(name).UseNamedPipes().TrustHosts(r => r.Add(IpcAppRule.Executable(SelfPath()).SameUser())).Build();
        await trusting.ConnectAsync();

        using IpcClient wary = new IpcClientBuilder(name).UseNamedPipes().TrustHosts(r => r.Executable(@"C:\Windows\System32\services.exe")).Build();
        await Assert.ThrowsAsync<IpcHandshakeException>(() => wary.ConnectAsync());
    }

    [WindowsFact]
    public void Signer_of_a_signed_executable_is_read_and_trusted()
    {
        string dotnet = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe");
        Assert.True(File.Exists(dotnet), "dotnet.exe not found at " + dotnet);

        IpcSignerInfo? signer = ImageInspector.Signer(dotnet);
        Assert.NotNull(signer);
        Assert.True(signer!.IsTrusted);
        Assert.Contains("Microsoft", signer.Subject, StringComparison.Ordinal);
        Assert.Equal(40, signer.Thumbprint.Length);
        Assert.Equal(64, signer.Sha256Thumbprint.Length);
        Assert.Same(signer, ImageInspector.Signer(dotnet)); // cached
    }

    [WindowsFact]
    public void Unsigned_files_have_no_signer()
    {
        string unsigned = typeof(WindowsRuleTests).Assembly.Location;
        Assert.Null(ImageInspector.Signer(unsigned));
        Assert.Null(ImageInspector.Signer(@"C:\Nowhere\missing.exe"));
        Assert.Equal(FileSha256(unsigned), ImageInspector.Sha256(unsigned));
    }
#pragma warning restore CA1416
}
