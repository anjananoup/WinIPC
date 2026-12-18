using System;
using WinIPC.Windows;
using Xunit;

namespace WinIPC.Tests;

/// <summary>SDDL building. Pure logic, so it runs on every OS.</summary>
public class PipeAccessTests
{
    private const string User = "S-1-5-21-1-2-3-1001";
    private const string Logon = "S-1-5-5-0-123456";

    private static string PackageSid(string pfn) => "S-1-15-2-" + pfn.Length;

    private static string? Build(PipeAccess access) => access.BuildSddl(User, Logon, PackageSid);

    [Fact]
    public void NamedPipeDefault_uses_the_os_default()
        => Assert.Null(Build(PipeAccess.NamedPipeDefault));

    [Fact]
    public void CurrentUser_denies_network_and_grants_only_the_user()
        => Assert.Equal($"D:P(D;;GA;;;NU)(A;;GA;;;{User})", Build(PipeAccess.CurrentUser()));

    [Fact]
    public void CurrentSession_grants_only_the_logon_sid()
    {
        string sddl = Build(PipeAccess.CurrentSession())!;
        Assert.Equal($"D:P(D;;GA;;;NU)(A;;GA;;;{Logon})", sddl);
        Assert.DoesNotContain(User, sddl, StringComparison.Ordinal);
    }

    [Fact]
    public void CurrentSession_without_a_logon_sid_fails()
        => Assert.Throws<IpcTransportException>(() => PipeAccess.CurrentSession().BuildSddl(User, null, PackageSid));

    [Fact]
    public void Users_grants_read_write_without_create_instance()
    {
        string sddl = Build(PipeAccess.Users("IU", "S-1-5-21-9-9-9-500"))!;
        Assert.Equal($"D:P(D;;GA;;;NU)(A;;GA;;;{User})(A;;0x12019b;;;IU)(A;;0x12019b;;;S-1-5-21-9-9-9-500)", sddl);
    }

    [Theory]
    [InlineData("")]
    [InlineData("iu")]
    [InlineData("S-1")]
    [InlineData("S-1-5-21-1)(A;;GA;;;WD")]
    [InlineData("Everyone")]
    public void Users_rejects_values_that_are_not_sids(string sid)
        => Assert.Throws<ArgumentException>(() => PipeAccess.Users(sid));

    [Fact]
    public void Users_needs_at_least_one_sid()
        => Assert.Throws<ArgumentException>(() => PipeAccess.Users());

    [Fact]
    public void Sddl_is_used_as_given()
        => Assert.Equal("D:(A;;GA;;;WD)", Build(PipeAccess.Sddl("D:(A;;GA;;;WD)")));

    [Fact]
    public void AllowPackages_adds_package_sids_and_a_low_label()
    {
        string sddl = Build(PipeAccess.CurrentUser().AllowPackages("Contoso.App_8wekyb3d8bbwe"))!;
        Assert.Equal($"D:P(D;;GA;;;NU)(A;;GA;;;{User})(A;;0x12019b;;;S-1-15-2-25)S:(ML;;NWNR;;;LW)", sddl);
    }

    [Fact]
    public void AllowPackages_is_not_allowed_with_default_or_sddl()
    {
        Assert.Throws<InvalidOperationException>(() => PipeAccess.NamedPipeDefault.AllowPackages("A_b"));
        Assert.Throws<InvalidOperationException>(() => PipeAccess.Sddl("D:").AllowPackages("A_b"));
    }

    [Theory]
    [InlineData("bad name")]
    [InlineData("x)(A;;GA;;;WD")]
    public void AllowPackages_rejects_bad_names(string name)
        => Assert.Throws<ArgumentException>(() => PipeAccess.CurrentUser().AllowPackages(name));

    [Fact]
    public void MinimumIntegrity_adds_a_label()
        => Assert.EndsWith("S:(ML;;NWNR;;;HI)", Build(PipeAccess.CurrentUser().MinimumIntegrity(IpcIntegrityLevel.High)), StringComparison.Ordinal);

    [Fact]
    public void MinimumIntegrity_above_low_conflicts_with_packages()
    {
        Assert.Throws<InvalidOperationException>(() => PipeAccess.CurrentUser().AllowPackages("A_b").MinimumIntegrity(IpcIntegrityLevel.Medium));
        Assert.Throws<InvalidOperationException>(() => PipeAccess.CurrentUser().MinimumIntegrity(IpcIntegrityLevel.High).AllowPackages("A_b"));
    }

    [Fact]
    public void MinimumIntegrity_rejects_levels_without_a_label()
        => Assert.Throws<ArgumentOutOfRangeException>(() => PipeAccess.CurrentUser().MinimumIntegrity(IpcIntegrityLevel.Unknown));

    [Fact]
    public void Instances_are_immutable()
    {
        PipeAccess user = PipeAccess.CurrentUser();
        _ = user.AllowPackages("A_b");
        Assert.Equal($"D:P(D;;GA;;;NU)(A;;GA;;;{User})", Build(user));
    }

    [Fact]
    public void Null_access_is_rejected()
        => Assert.Throws<ArgumentException>(() => new NamedPipeTransport(new NamedPipeTransportOptions { Access = null! }));
}
