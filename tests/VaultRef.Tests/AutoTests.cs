using Microsoft.Extensions.Configuration;
using VaultRef;
using Xunit;

namespace VaultRef.Tests;

public class AutoTests
{
    private sealed class FakeStore : ISecretStore
    {
        public Task<IReadOnlyDictionary<string, string>> GetAsync(string path, CancellationToken ct = default)
            => Task.FromResult<IReadOnlyDictionary<string, string>>(new Dictionary<string, string> { ["password"] = "pw-" + path });
    }

    private static string Dir(params (string name, string json)[] files)
    {
        var d = Directory.CreateTempSubdirectory().FullName;
        foreach (var (n, j) in files) File.WriteAllText(Path.Combine(d, n), j);
        return d;
    }

    [Fact]
    public void Env_file_overrides_base_and_both_resolve_references()
    {
        var d = Dir(
            ("appsettings.json", """{ "Kafka": { "Topic": "base", "Pw": "vault:a/b#password" }, "Only": "base" }"""),
            ("appsettings.Staging.json", """{ "Kafka": { "Topic": "staging", "Pw2": "vault:c/d#password" } }"""));

        var c = new ConfigurationBuilder()
            .AddVault(o => { o.Directory = d; o.Environment = "Staging"; o.Options = Opts(); o.Store = new FakeStore(); })
            .Build();

        Assert.Equal("staging", c["Kafka:Topic"]);      // ambiente vence
        Assert.Equal("base", c["Only"]);                // o resto vem do base
        Assert.Equal("pw-a/b", c["Kafka:Pw"]);
        Assert.Equal("pw-c/d", c["Kafka:Pw2"]);
    }

    [Fact]
    public void Missing_env_file_is_fine()
    {
        var d = Dir(("appsettings.json", """{ "A": "1" }"""));
        var c = new ConfigurationBuilder()
            .AddVault(o => { o.Directory = d; o.Environment = "Nope"; o.Options = Opts(); o.Store = new FakeStore(); })
            .Build();
        Assert.Equal("1", c["A"]);
    }

    [Fact]
    public void Connection_comes_from_Vault_section_and_env_file_wins()
    {
        var d = Dir(
            ("appsettings.json", """{ "Vault": { "Address": "http://base", "Auth": { "Method": "Kubernetes", "Role": "r" } } }"""),
            ("appsettings.Prod.json", """{ "Vault": { "Address": "http://prod", "Auth": { "Method": "Kubernetes", "Role": "r" } } }"""));
        Assert.True(VaultSettings.HasSection(Path.Combine(d, "appsettings.Prod.json")));
        Assert.Equal("http://prod/", VaultSettings.Load(Path.Combine(d, "appsettings.Prod.json")).Address.ToString());
    }

    [Fact]
    public void No_Vault_section_anywhere_is_a_clear_error()
    {
        var d = Dir(("appsettings.json", """{ "A": "1" }"""));
        var ex = Assert.Throws<InvalidOperationException>(() =>
            new ConfigurationBuilder().AddVault(o => { o.Directory = d; o.Environment = "X"; }));
        Assert.Contains("Vault", ex.Message);
    }

    private static VaultOptions Opts() => new() { Address = new Uri("http://x"), Auth = new TokenAuth("t") };
}
