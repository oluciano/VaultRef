using VaultRef;
using Xunit;

namespace VaultRef.Tests;

public class SettingsTests
{
    private static string File_(string json) { var f = Path.GetTempFileName(); File.WriteAllText(f, json); return f; }
    private static string? Env(string n) => n == "MY_SID" ? "sid-from-env" : null;

    [Fact]
    public void AppRole_reads_address_mount_and_role_id_from_file_and_secret_id_from_env()
    {
        var o = VaultSettings.Load(File_("""
        { "Vault": { "Address": "http://v:8200", "Mount": "kv",
            "Auth": { "Method": "AppRole", "RoleId": "rid", "SecretIdEnv": "MY_SID" } } }
        """), Env);

        Assert.Equal("http://v:8200/", o.Address.ToString());
        Assert.Equal("kv", o.Mount);
        Assert.IsType<AppRoleAuth>(o.Auth);
    }

    [Fact]
    public void Secret_id_can_come_from_a_mounted_file()
    {
        var sid = File_("sid-do-arquivo\n");
        var o = VaultSettings.Load(File_($$"""
        { "Vault": { "Address": "http://v", "Auth": { "Method": "approle", "RoleId": "r", "SecretIdFile": "{{sid}}" } } }
        """), Env);
        Assert.IsType<AppRoleAuth>(o.Auth);
    }

    [Fact]
    public void Kubernetes_needs_no_secret_at_all()
    {
        var o = VaultSettings.Load(File_("""
        { "Vault": { "Address": "http://v", "Auth": { "Method": "Kubernetes", "Role": "minha-app" } } }
        """), Env);
        Assert.IsType<KubernetesAuth>(o.Auth);
        Assert.Equal("secret", o.Mount);
    }

    [Theory]
    [InlineData("\"SecretId\": \"abc\"")]
    [InlineData("\"Token\": \"abc\"")]
    public void Literal_secret_in_file_is_rejected(string literal)
    {
        var ex = Assert.Throws<InvalidOperationException>(() => VaultSettings.Load(File_(
            "{ \"Vault\": { \"Address\": \"http://v\", \"Auth\": { \"Method\": \"AppRole\", \"RoleId\": \"r\", " + literal + " } } }"), Env));
        Assert.Contains("must not be stored in the file", ex.Message);
        Assert.DoesNotContain("abc", ex.Message);
    }

    [Fact]
    public void Unset_env_var_names_the_variable()
    {
        var ex = Assert.Throws<InvalidOperationException>(() => VaultSettings.Load(File_("""
        { "Vault": { "Address": "http://v", "Auth": { "Method": "AppRole", "RoleId": "r", "SecretIdEnv": "NAO_EXISTE" } } }
        """), Env));
        Assert.Contains("NAO_EXISTE", ex.Message);
    }

    [Fact]
    public void Missing_section_is_a_clear_error()
        => Assert.Contains("Vault", Assert.Throws<InvalidOperationException>(() => VaultSettings.Load(File_("{}"), Env)).Message);
}
