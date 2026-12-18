using System;
using WinIPC;
using Xunit;

namespace WinIPC.Tests;

/// <summary>Allowed-app rules against made-up identities. Pure logic; runs on every OS.</summary>
public class AppRuleTests
{
    private const string Me = "S-1-5-21-1-2-3-1001";
    private const string Other = "S-1-5-21-1-2-3-1002";
    private const string Hash = "9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08";
    private const string Thumb = "AB12AB12AB12AB12AB12AB12AB12AB12AB12AB12";

    private sealed class FakeInspector : IIpcPeerInspector
    {
        public string? Hash { get; set; }

        public IpcSignerInfo? Signer { get; set; }

        public int HashCalls { get; private set; }

        public PeerIdentity GetLocalIdentity() => new(userSid: Me, logonSid: "S-1-5-5-0-1");

        public string? GetPeerImageSha256()
        {
            HashCalls++;
            return Hash;
        }

        public IpcSignerInfo? GetPeerSigner() => Signer;
    }

    private static IpcPeerCheck Peer(
        string? pfn = null,
        string? path = null,
        string user = Me,
        string logon = "S-1-5-5-0-1",
        IpcIntegrityLevel il = IpcIntegrityLevel.Medium,
        bool elevated = false,
        bool appContainer = false,
        FakeInspector? inspector = null)
        => new(IpcPeerRole.Client,
            new PeerIdentity(processId: 42, imagePath: path, userSid: user, logonSid: logon, integrityLevel: il, isElevated: elevated, isAppContainer: appContainer, packageFamilyName: pfn),
            "claimed",
            inspector ?? new FakeInspector());

    private static bool Matches(IpcAppRule rule, IpcPeerCheck peer) => new IpcAppRules().Add(rule).Validate(peer).IsAllowed;

    [Theory]
    [InlineData("Contoso.Agent_8wekyb3d8bbwe", "Contoso.Agent_8wekyb3d8bbwe", true)]
    [InlineData("Contoso.Agent_8wekyb3d8bbwe", "contoso.agent_8WEKYB3D8BBWE", true)]
    [InlineData("Contoso.*_8wekyb3d8bbwe", "Contoso.Tools_8wekyb3d8bbwe", true)]
    [InlineData("Contoso.*_8wekyb3d8bbwe", "Contoso.Tools_evilpublisher", false)]
    [InlineData("Contoso.Agent_8wekyb3d8bbwe", "Contoso.Agent_8wekyb3d8bbwe.Fake", false)]
    [InlineData("Contoso.Agent_8wekyb3d8bbwe", null, false)]
    public void Package_matches_family_names(string pattern, string? pfn, bool expected)
        => Assert.Equal(expected, Matches(IpcAppRule.Package(pattern), Peer(pfn: pfn)));

    [Theory]
    [InlineData(@"C:\Program Files\Contoso\tool.exe", @"C:\Program Files\Contoso\tool.exe", true)]
    [InlineData(@"C:\Program Files\Contoso\tool.exe", @"c:\program files\contoso\TOOL.EXE", true)]
    [InlineData(@"C:\Program Files\Contoso\*.exe", @"C:\Program Files\Contoso\agent.exe", true)]
    [InlineData(@"C:\Program Files\Contoso\tool.exe", @"C:\Users\x\tool.exe", false)]
    [InlineData(@"C:\Program Files\Contoso\*", @"C:\Program Files\Contoso\sub\evil.exe", false)]
    [InlineData(@"C:\Program Files\*\tool.exe", @"C:\Program Files\Contoso\tool.exe", true)]
    [InlineData(@"C:\Program Files\*\tool.exe", @"C:\Program Files\a\b\tool.exe", false)]
    [InlineData(@"C:\Program Files\Contoso\tool.exe", @"C:\Program Files\Contoso\tool.exe.bak", false)]
    [InlineData(@"C:\Program Files\Contoso\tool.exe", null, false)]
    public void Executable_matches_paths(string pattern, string? path, bool expected)
        => Assert.Equal(expected, Matches(IpcAppRule.Executable(pattern), Peer(path: path)));

    [Fact]
    public void Executable_expands_environment_variables()
    {
        string root = Environment.GetEnvironmentVariable("WINIPC_TEST_ROOT") ?? "/opt/winipc-test";
        Environment.SetEnvironmentVariable("WINIPC_TEST_ROOT", root);
        Assert.True(Matches(IpcAppRule.Executable("%WINIPC_TEST_ROOT%/app"), Peer(path: root + "/app")));
    }

    [Fact]
    public void SameUser_and_SameSession_compare_with_this_process()
    {
        Assert.True(Matches(IpcAppRule.AnyProcess().SameUser(), Peer()));
        Assert.False(Matches(IpcAppRule.AnyProcess().SameUser(), Peer(user: Other)));
        Assert.True(Matches(IpcAppRule.AnyProcess().SameSession(), Peer()));
        Assert.False(Matches(IpcAppRule.AnyProcess().SameSession(), Peer(logon: "S-1-5-5-0-2")));
    }

    [Fact]
    public void SameUser_fails_closed_without_an_inspector()
    {
        var check = new IpcPeerCheck(IpcPeerRole.Client, new PeerIdentity(userSid: Me), "x");
        Assert.False(Matches(IpcAppRule.AnyProcess().SameUser(), check));
    }

    [Fact]
    public void Integrity_elevation_and_appcontainer_conditions()
    {
        Assert.True(Matches(IpcAppRule.AnyProcess().MinimumIntegrity(IpcIntegrityLevel.Medium), Peer()));
        Assert.False(Matches(IpcAppRule.AnyProcess().MinimumIntegrity(IpcIntegrityLevel.High), Peer()));
        Assert.False(Matches(IpcAppRule.AnyProcess().MinimumIntegrity(IpcIntegrityLevel.Untrusted), Peer(il: IpcIntegrityLevel.Unknown)));
        Assert.True(Matches(IpcAppRule.AnyProcess().RequireElevated(), Peer(elevated: true)));
        Assert.False(Matches(IpcAppRule.AnyProcess().RequireElevated(), Peer()));
        Assert.True(Matches(IpcAppRule.AnyProcess().AppContainerOnly(), Peer(appContainer: true)));
        Assert.False(Matches(IpcAppRule.AnyProcess().AppContainerOnly(), Peer()));
        Assert.True(Matches(IpcAppRule.AnyProcess().User(Other), Peer(user: Other)));
    }

    [Fact]
    public void Sha256_condition_uses_the_inspector_and_caches()
    {
        var inspector = new FakeInspector { Hash = Hash };
        IpcPeerCheck peer = Peer(path: "x", inspector: inspector);
        var rules = new IpcAppRules()
            .Add(IpcAppRule.Executable("x").WithSha256(Hash.ToLowerInvariant()))
            .Add(IpcAppRule.Executable("x").WithSha256(Hash));
        Assert.True(rules.Validate(peer).IsAllowed);
        Assert.Equal(1, inspector.HashCalls);
        Assert.False(Matches(IpcAppRule.Executable("x").WithSha256(new string('0', 64)), peer));
    }

    [Fact]
    public void SignedBy_requires_a_trusted_signature_from_that_certificate()
    {
        string sha256 = new string('C', 64);
        var trusted = new FakeInspector { Signer = new IpcSignerInfo(Thumb, sha256, "CN=Contoso", isTrusted: true) };
        var untrusted = new FakeInspector { Signer = new IpcSignerInfo(Thumb, sha256, "CN=Contoso", isTrusted: false) };

        Assert.True(Matches(IpcAppRule.Publisher(Thumb), Peer(inspector: trusted)));
        Assert.True(Matches(IpcAppRule.Publisher(sha256.ToLowerInvariant()), Peer(inspector: trusted)));
        Assert.True(Matches(IpcAppRule.Publisher("ab 12 ab 12 ab 12 ab 12 ab 12 ab 12 ab 12 ab 12 ab 12 ab 12"), Peer(inspector: trusted)));
        Assert.False(Matches(IpcAppRule.Publisher(Thumb), Peer(inspector: untrusted)));
        Assert.False(Matches(IpcAppRule.Publisher(new string('D', 40)), Peer(inspector: trusted)));
        Assert.False(Matches(IpcAppRule.Publisher(Thumb), Peer()));
        Assert.True(Matches(IpcAppRule.AnyProcess().RequireSigned(), Peer(inspector: trusted)));
        Assert.False(Matches(IpcAppRule.AnyProcess().RequireSigned(), Peer(inspector: untrusted)));
    }

    [Theory]
    [InlineData("")]
    [InlineData("XYZ")]
    [InlineData("AB12")]
    public void Bad_thumbprints_and_hashes_are_rejected_up_front(string value)
    {
        Assert.Throws<ArgumentException>(() => IpcAppRule.Publisher(value));
        Assert.Throws<ArgumentException>(() => IpcAppRule.AnyProcess().WithSha256(value));
    }

    [Fact]
    public void A_throwing_custom_condition_rejects()
    {
        IpcPeerDecision decision = new IpcAppRules().Custom("boom", _ => throw new InvalidOperationException()).Validate(Peer());
        Assert.False(decision.IsAllowed);
        Assert.Contains("boom", decision.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Empty_rules_allow_nobody()
        => Assert.False(new IpcAppRules().Validate(Peer()).IsAllowed);

    [Fact]
    public void Permissions_are_the_union_of_matching_rules()
    {
        IpcPeerDecision decision = new IpcAppRules()
            .Add(IpcAppRule.AnyProcess().Grant("files.read"))
            .Add(IpcAppRule.AnyProcess().SameUser().Grant("files.write"))
            .Add(IpcAppRule.Package("Nope_x").Grant("admin"))
            .Validate(Peer());

        Assert.True(decision.Grants("files.read"));
        Assert.True(decision.Grants("files.write"));
        Assert.False(decision.Grants("admin"));
    }

    [Fact]
    public void A_rule_without_grants_grants_everything()
        => Assert.True(new IpcAppRules().Add(IpcAppRule.AnyProcess()).Validate(Peer()).Grants("anything"));

    [Fact]
    public void Rejection_reason_names_the_failed_condition()
    {
        IpcPeerDecision decision = new IpcAppRules().Add(IpcAppRule.AnyProcess().RequireElevated().Named("admins")).Validate(Peer());
        Assert.Contains("admins: elevated", decision.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Rules_are_immutable()
    {
        IpcAppRule any = IpcAppRule.AnyProcess();
        _ = any.RequireElevated();
        Assert.True(Matches(any, Peer()));
    }

    [Theory]
    [InlineData("files.*", "files.read", true)]
    [InlineData("files.*", "filesystem", false)]
    [InlineData("*", "x", true)]
    [InlineData("files.read", "files.read", true)]
    [InlineData("files.read", "files.read2", false)]
    public void Permission_patterns(string pattern, string action, bool needs)
    {
        var security = new IpcSecurityOptions().RequirePermission(pattern, "p");
        Assert.Equal(needs, security.FindMissingPermission(action, _ => false) == "p");
    }

    [Fact]
    public void Permission_pattern_with_inner_star_is_rejected()
        => Assert.Throws<ArgumentException>(() => new IpcSecurityOptions().RequirePermission("a*b", "p"));
}
