using Microsoft.Extensions.Configuration;
using VaultRef;
using Xunit;

namespace VaultRef.Tests;

public class ProviderTests
{
    private sealed class FakeStore : ISecretStore
    {
        public List<string> Calls { get; } = new();
        public Task<IReadOnlyDictionary<string, string>> GetAsync(string path, CancellationToken ct = default)
        {
            Calls.Add(path);
            if (path != "services_account/svc-customer") throw new KeyNotFoundException(path);
            return Task.FromResult<IReadOnlyDictionary<string, string>>(
                new Dictionary<string, string> { ["username"] = "svc", ["password"] = "pw" });
        }
    }

    private static (IConfigurationRoot Config, FakeStore Store) Build(string json)
    {
        var file = Path.GetTempFileName();
        File.WriteAllText(file, json);
        var store = new FakeStore();
        return (new ConfigurationBuilder().AddVaultJsonFile(file, store).Build(), store);
    }

    [Fact]
    public void Resolves_object_and_short_forms_and_keeps_plain_values()
    {
        var (c, store) = Build("""
        { "Kafka": {
            "Topic": "t", "Port": 9092, "Enabled": true,
            "SaslUsername": { "from": "vault:services_account/svc-customer", "key": "username" },
            "SaslPassword": "vault:services_account/svc-customer#password" } }
        """);

        Assert.Equal("t", c["Kafka:Topic"]);
        Assert.Equal("9092", c["Kafka:Port"]);
        Assert.Equal("True", c["Kafka:Enabled"], ignoreCase: true);
        Assert.Equal("svc", c["Kafka:SaslUsername"]);
        Assert.Equal("pw", c["Kafka:SaslPassword"]);
        Assert.Single(store.Calls); // mesmo segredo, uma única chamada
    }

    [Fact]
    public void Normal_section_with_other_properties_is_not_a_reference()
    {
        var (c, store) = Build("""{ "X": { "from": "a", "key": "b", "extra": 1 } }""");
        Assert.Equal("a", c["X:from"]);
        Assert.Empty(store.Calls);
    }

    [Fact]
    public void Missing_field_fails_loudly_naming_the_config_key()
    {
        var ex = Assert.Throws<KeyNotFoundException>(() =>
            Build("""{ "A": { "B": "vault:services_account/svc-customer#nope" } }"""));
        Assert.Contains("A:B", ex.Message);
    }

    [Theory]
    [InlineData("vault:a/b#c", true, "a/b", "c")]
    [InlineData("vault:/a/b/#c", true, "a/b", "c")]
    [InlineData("vault:a/b", false, null, null)]
    [InlineData("vault:a/b#", false, null, null)]
    [InlineData("http://x#y", false, null, null)]
    public void Parses_short_form(string text, bool ok, string? path, string? key)
    {
        Assert.Equal(ok, VaultReference.TryParse(text, out var r));
        Assert.Equal(path, r?.Path);
        Assert.Equal(key, r?.Key);
    }
}
